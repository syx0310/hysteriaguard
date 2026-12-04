#!/usr/bin/env python3
"""
Rigorous isolated-netns benchmark orchestrator for HysteriaGuard vs multiple baselines:
  - direct: Linux kernel unencapsulated veth routing baseline
  - wg-kernel / wg-kernel-mtu1420: Linux native kernel WireGuard (wireguard.ko)
  - wg-go: Official userspace WireGuard-Go (WireGuard/wireguard-go)
  - wg-quic / wg-quic-sal: RC-CHN/wg-quic (WireGuard over QUIC + FEC + Salamander)
  - hy2-bbr(-sal) / hy2-brutal(-sal): Official Hysteria 2 + client TUN (sing-tun)
  - hg-bbr(-sal/-mtu1380) / hg-brutal(-sal): HysteriaGuard (HTTP/3 CONNECT-IP L3)

Designed to run on a Linux host with passwordless sudo, producing reproducible
per-second CSV curves, paired netem PRNG seeds (via kernel TCA_NETEM_PRNG_SEED),
receiver-verified TCP_INFO bytes_acked and server-delivered goodput, userspace &
host-wide CPU-seconds/GB, peak RSS, outer wire bytes/GB, router queue backlog/drops,
and HysteriaGuard /metrics deltas.

Includes 12 preflight regression gates executed prior to the main benchmark matrix.

Usage:
  sudo python3 run_rigorous_bench.py --work-dir /dev/shm/hg-bench \
      --out-dir /dev/shm/hg-bench/results --repo-dir /home/siyixuan/codes/hysteriaguard-dev \
      --suites preflight,calibration,unthrottled,main,specials
"""

import argparse
import base64
import csv
import fcntl
import json
import os
import random
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

# Deterministic paired (fwd_seed, rev_seed) per seed index (1-based)
SEED_PAIRS = {
    1: (0x51A00101, 0x92B00102),
    2: (0x51A00201, 0x92B00202),
    3: (0x51A00301, 0x92B00302),
    4: (0x51A00401, 0x92B00402),
    5: (0x51A00501, 0x92B00502),
}

TUNED_TCP_RMEM = "4096 131072 33554432"
TUNED_TCP_WMEM = "4096 16384 33554432"
TUNED_CORE_MAX = 16777216  # 16 MiB

BENCH_TOKEN = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"
BENCH_SALAMANDER = "bench-salamander-obfs-key-2026"

CLK_TCK = os.sysconf(os.sysconf_names["SC_CLK_TCK"])

HG_METRIC_KEYS = [
    "tx_packets_total", "tx_bytes_total", "rx_packets_total", "rx_bytes_total",
    "outer_tx_packets_total", "outer_tx_bytes_total",
    "outer_rx_packets_total", "outer_rx_bytes_total",
    "tx_queue_drops_total", "rx_queue_drops_total", "quic_drops_total",
    "icmp_packet_too_big_total", "reconnects_total", "session_starts_total",
    "session_failures_total", "packets_lost_total", "bytes_lost_total",
    "fec_shards_sent_total", "fec_packets_recovered_total",
    "priority_packets_sent_total", "priority_duplicates_sent_total",
    "stale_drops_total", "ecn_marked_total",
    "tx_enqueue_overflow_drops_total", "tx_codel_max_age_drops_total",
    "tx_codel_target_drops_total", "tx_warmup_holds_total",
    "tx_warmup_overflow_drops_total", "quic_rcv_overflow_drops_total",
    "h3_stream_overflow_drops_total", "quic_snd_full_waits_total",
    "quic_packer_fit_drops_total", "quic_packer_peek_drops_total",
    "quic_mtu_too_large_drops_total", "rx_policer_drops_total",
    "ipv4_tx_fragments_total", "rx_oversized_ptb_total",
    "inner_mtu_bytes", "cwnd_bytes", "rtt_nanos", "session_active",
]


def sh(cmd, check=True, capture=True, timeout=None, env=None, cwd=None):
    return subprocess.run(
        cmd,
        shell=isinstance(cmd, str),
        check=check,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        text=True,
        timeout=timeout,
        env=env,
        cwd=cwd,
    )


def netns_cmd(ns, args):
    return ["ip", "netns", "exec", ns] + args


def read_sysctl(key):
    p = Path("/proc/sys") / key.replace(".", "/")
    return p.read_text().strip()


def write_sysctl(key, val):
    p = Path("/proc/sys") / key.replace(".", "/")
    p.write_text(str(val) + "\n")


def read_host_cpu_busy_s():
    """Return total non-idle host CPU seconds across all cores from /proc/stat."""
    try:
        line = Path("/proc/stat").read_text().splitlines()[0]
        parts = [int(x) for x in line.split()[1:]]
        # user, nice, system, idle, iowait, irq, softirq, steal
        idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
        busy = sum(parts) - idle
        return busy / float(CLK_TCK)
    except Exception:
        return 0.0


# ============================================================================
# Kernel TCA_NETEM_PRNG_SEED Netlink Helper
# ============================================================================

def apply_netem_seed_in_ns(ns, dev, seed_u64):
    """Apply TCA_NETEM_PRNG_SEED (attr 14, u64) to existing netem qdisc on dev in ns and assert readback."""
    script = f"""
import socket, struct, fcntl
dev = {dev!r}.encode()
seed_val = {int(seed_u64)}
s_io = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ifidx = struct.unpack('16sI', fcntl.ioctl(s_io.fileno(), 0x8933, struct.pack('16sI', dev, 0)))[1]
nl = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
nl.bind((0, 0))

def nla(t, payload):
    length = 4 + len(payload)
    pad = (4 - (length % 4)) % 4
    return struct.pack('HH', length, t) + payload + b'\\x00' * pad

def dump_netem(seq):
    req_body = struct.pack('BBHiIII', socket.AF_UNSPEC, 0, 0, ifidx, 0, 0, 0)
    nl.send(struct.pack('IHHII', 16 + len(req_body), 38, 1 | 0x300, seq, 0) + req_body)
    found = None
    done = False
    while not done:
        data = nl.recv(65536)
        off = 0
        while off + 16 <= len(data):
            mlen, mtype, mflags, mseq, mpid = struct.unpack_from('IHHII', data, off)
            if mtype == 3:
                done = True
                break
            if mtype == 36:
                fam, p1, p2, idx, handle, parent, info = struct.unpack_from('BBHiIII', data, off + 16)
                if idx == ifidx:
                    aoff = off + 36
                    end = off + mlen
                    kind = b""
                    opts = None
                    while aoff + 4 <= end:
                        alen, atype = struct.unpack_from('HH', data, aoff)
                        if alen < 4: break
                        val = data[aoff+4:aoff+alen]
                        if atype == 1: kind = val.rstrip(b'\\x00')
                        elif atype == 2: opts = val
                        aoff += (alen + 3) & ~3
                    if kind == b'netem':
                        found = (handle, parent, opts)
            off += (mlen + 3) & ~3
    return found

found = dump_netem(1)
assert found is not None, f"no netem qdisc found on {{dev}}"
handle, parent, opts = found
qopt = opts[:24]
rest = opts[24:]
new_rest = bytearray()
poff = 0
while poff + 4 <= len(rest):
    alen, atype = struct.unpack_from('HH', rest, poff)
    if alen < 4: break
    if atype != 14:
        new_rest += rest[poff:poff + ((alen + 3) & ~3)]
    poff += (alen + 3) & ~3
new_rest += nla(14, struct.pack('Q', seed_val))

attrs = nla(1, b'netem\\x00') + nla(2, qopt + bytes(new_rest))
body = struct.pack('BBHiIII', socket.AF_UNSPEC, 0, 0, ifidx, handle, parent, 0) + attrs
nl.send(struct.pack('IHHII', 16 + len(body), 36, 1 | 4 | 0x100 | 0x400, 2, 0) + body)
resp = nl.recv(65536)
mlen, mtype, mflags, mseq, mpid = struct.unpack_from('IHHII', resp, 0)
err = struct.unpack_from('i', resp, 16)[0] if mtype == 2 else -999
assert err == 0, f"set netem seed failed mtype={{mtype}} err={{err}}"

_, _, opts2 = dump_netem(3)
ro = opts2[24:]
po = 0
got = None
while po + 4 <= len(ro):
    rl, rt = struct.unpack_from('HH', ro, po)
    if rl < 4: break
    if rt == 14:
        got = struct.unpack_from('Q', ro, po+4)[0]
    po += (rl + 3) & ~3
assert got == seed_val, f"seed readback mismatch: got={{got}} want={{seed_val}}"
"""
    sh(["ip", "netns", "exec", ns, "python3", "-c", script], check=True)


# ============================================================================
# Kernel WireGuard Generic Netlink Helper (no external `wg` binary required)
# ============================================================================

def gen_x25519_keypair(wg_quic_bin=None):
    """Generate clamped Curve25519 (private_bytes, public_bytes) usable by kernel WG, wireguard-go, and wg-quic."""
    if wg_quic_bin and os.path.exists(wg_quic_bin):
        priv_b64 = sh([str(wg_quic_bin), "genkey"]).stdout.strip()
        pub_b64 = subprocess.run(
            [str(wg_quic_bin), "pubkey"],
            input=priv_b64 + "\n",
            text=True,
            capture_output=True,
            check=True,
        ).stdout.strip()
        return base64.b64decode(priv_b64), base64.b64decode(pub_b64)
    priv_der = subprocess.check_output(
        ["openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER"],
        stderr=subprocess.DEVNULL,
    )
    priv_arr = bytearray(priv_der[-32:])
    priv_arr[0] &= 248
    priv_arr[31] &= 127
    priv_arr[31] |= 64
    clamped_der = priv_der[:-32] + bytes(priv_arr)
    pub_der = subprocess.check_output(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=clamped_der,
        stderr=subprocess.DEVNULL,
    )
    return bytes(priv_arr), pub_der[-32:]


def configure_wg_uapi(ifname, cfg_text, timeout_s=6.0):
    """Configure userspace wireguard-go via /var/run/wireguard/<ifname>.sock UAPI."""
    sock_path = f"/var/run/wireguard/{ifname}.sock"
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if os.path.exists(sock_path):
            break
        time.sleep(0.03)
    if not os.path.exists(sock_path):
        raise RuntimeError(f"wireguard-go UAPI socket not found: {sock_path}")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(3.0)
        s.connect(sock_path)
        s.sendall(("set=1\n" + cfg_text.strip() + "\n\n").encode())
        resp = s.recv(4096).decode(errors="replace")
    finally:
        s.close()
    if "errno=0" not in resp:
        raise RuntimeError(f"wireguard-go UAPI set failed on {ifname}: {resp!r}")


def configure_kernel_wg_in_ns(ns, ifname, priv_hex, listen_port, peer_pub_hex, endpoint_ip, endpoint_port, allowed_cidrs):
    """Configure a Linux kernel WireGuard device via NETLINK_GENERIC WG_CMD_SET_DEVICE."""
    script = f"""
import ipaddress, socket, struct

def nla(t, p):
    l = 4 + len(p)
    return struct.pack('HH', l, t) + p + b'\\x00' * ((4 - (l % 4)) % 4)

nl = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16)
nl.bind((0, 0))

genl = struct.pack('BBH', 3, 1, 0) + nla(2, b'wireguard\\x00')
nl.send(struct.pack('IHHII', 16 + len(genl), 16, 1 | 4, 1, 0) + genl)
resp = nl.recv(65536)
mlen, mtype, _, _, _ = struct.unpack_from('IHHII', resp, 0)
assert mtype != 2, f"wireguard getfamily failed: {{struct.unpack_from('i', resp, 16)[0]}}"
fam_id = None
off = 20
while off + 4 <= mlen:
    al, at = struct.unpack_from('HH', resp, off)
    if at == 1:
        fam_id = struct.unpack_from('H', resp, off + 4)[0]
    off += (al + 3) & ~3
assert fam_id is not None

aips = bytearray()
for idx, cidr in enumerate({allowed_cidrs!r}):
    net = ipaddress.ip_network(cidr, strict=False)
    fam = socket.AF_INET6 if net.version == 6 else socket.AF_INET
    aip = nla(1, struct.pack('H', fam)) + nla(2, net.network_address.packed) + nla(3, struct.pack('B', net.prefixlen))
    aips += nla(0x8000 | idx, aip)

peer_attrs = nla(1, bytes.fromhex({peer_pub_hex!r}))
if {endpoint_ip!r}:
    sa = struct.pack('H', socket.AF_INET) + struct.pack('!H', {int(endpoint_port)}) + socket.inet_aton({endpoint_ip!r}) + b'\\x00' * 8
    peer_attrs += nla(4, sa)
peer_attrs += nla(0x8000 | 9, bytes(aips))
peers_list = nla(0x8000 | 0, peer_attrs)

dev_attrs = nla(2, {ifname!r}.encode() + b'\\x00') + nla(3, bytes.fromhex({priv_hex!r}))
if {int(listen_port)}:
    dev_attrs += nla(6, struct.pack('H', {int(listen_port)}))
dev_attrs += nla(0x8000 | 8, peers_list)

msg = struct.pack('BBH', 1, 1, 0) + dev_attrs
nl.send(struct.pack('IHHII', 16 + len(msg), fam_id, 1 | 4, 2, 0) + msg)
r2 = nl.recv(65536)
_, mt2, _, _, _ = struct.unpack_from('IHHII', r2, 0)
err = struct.unpack_from('i', r2, 16)[0] if mt2 == 2 else -999
assert err == 0, f"WG_CMD_SET_DEVICE err={{err}}"
"""
    sh(["ip", "netns", "exec", ns, "python3", "-c", script], check=True)


def configure_netem(ns_r, dev, delay_ms=0, rate_mbit=0, limit_pkts=2000, loss_spec=None, seed=None):
    """Configure netem on ns_r/dev. If no impairment, ensure no netem qdisc."""
    if delay_ms == 0 and rate_mbit == 0 and not loss_spec:
        sh(netns_cmd(ns_r, ["tc", "qdisc", "del", "dev", dev, "root"]), check=False)
        return
    cmd = ["tc", "qdisc", "replace", "dev", dev, "root", "netem", "limit", str(limit_pkts)]
    if delay_ms > 0:
        cmd += ["delay", f"{delay_ms}ms"]
    if loss_spec:
        cmd += loss_spec.split()
    if rate_mbit > 0:
        cmd += ["rate", f"{rate_mbit}mbit"]
    sh(netns_cmd(ns_r, cmd), check=True)
    if seed is not None and loss_spec:
        apply_netem_seed_in_ns(ns_r, dev, seed)


def read_tc_stats(ns_r, dev):
    res = sh(netns_cmd(ns_r, ["tc", "-s", "qdisc", "show", "dev", dev]), check=False)
    txt = res.stdout
    out = {"sent_bytes": 0, "sent_pkts": 0, "dropped": 0, "overlimits": 0, "backlog_bytes": 0, "backlog_pkts": 0}
    m = re.search(r"Sent (\d+) bytes (\d+) pkt \(dropped (\d+), overlimits (\d+)", txt)
    if m:
        out["sent_bytes"] = int(m.group(1))
        out["sent_pkts"] = int(m.group(2))
        out["dropped"] = int(m.group(3))
        out["overlimits"] = int(m.group(4))
    m2 = re.search(r"backlog (\d+)b (\d+)p", txt)
    if m2:
        out["backlog_bytes"] = int(m2.group(1))
        out["backlog_pkts"] = int(m2.group(2))
    return out


def read_if_stats(ns, dev):
    base = Path(f"/sys/class/net/{dev}/statistics")
    res = sh(netns_cmd(ns, ["cat", str(base / "tx_bytes"), str(base / "tx_packets"),
                            str(base / "rx_bytes"), str(base / "rx_packets")]), check=False)
    lines = res.stdout.strip().splitlines()
    if len(lines) == 4:
        return {
            "tx_bytes": int(lines[0]), "tx_packets": int(lines[1]),
            "rx_bytes": int(lines[2]), "rx_packets": int(lines[3]),
        }
    return {"tx_bytes": 0, "tx_packets": 0, "rx_bytes": 0, "rx_packets": 0}


def read_proc_cpu_rss(pid):
    cpu_s = 0.0
    vm_hwm_kib = 0
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        rp = stat.rfind(")")
        fields = stat[rp + 2:].split()
        utime = int(fields[11])
        stime = int(fields[12])
        cpu_s = (utime + stime) / float(CLK_TCK)
    except Exception:
        pass
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                vm_hwm_kib = int(line.split()[1])
                break
    except Exception:
        pass
    return cpu_s, vm_hwm_kib


def scrape_hg_metrics(ns, port):
    """Scrape Prometheus text metrics from 127.0.0.1:<port>/metrics inside ns."""
    code = f"""
import urllib.request
try:
    with urllib.request.urlopen('http://127.0.0.1:{port}/metrics', timeout=2) as r:
        print(r.read().decode())
except Exception:
    pass
"""
    res = sh(netns_cmd(ns, ["python3", "-c", code]), check=False)
    out = {}
    for line in res.stdout.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            continue
        k_full, v_str = parts
        k_name = k_full.split("{", 1)[0]
        if k_name.startswith("hysteriaguard_peer_"):
            short = k_name[len("hysteriaguard_peer_"):]
        elif k_name.startswith("hysteriaguard_"):
            short = k_name[len("hysteriaguard_"):]
        else:
            short = k_name
        if short in HG_METRIC_KEYS:
            try:
                out[short] = int(float(v_str))
            except ValueError:
                pass
    return out


def diff_metrics(before, after):
    delta = {}
    gauge_keys = {"inner_mtu_bytes", "cwnd_bytes", "rtt_nanos", "session_active"}
    for k in HG_METRIC_KEYS:
        if k in gauge_keys:
            if k in after:
                delta[k] = after[k]
        else:
            if k in after or k in before:
                delta[k] = after.get(k, 0) - before.get(k, 0)
    return delta


# ============================================================================
# Environment Setup: Certs, Keys, Modern .conf Config Generators
# ============================================================================

def prepare_credentials(work_dir, wg_quic_bin=None):
    cred_dir = Path(work_dir) / "creds"
    cred_dir.mkdir(parents=True, exist_ok=True)
    cert = cred_dir / "server.crt"
    key = cred_dir / "server.key"
    tok = cred_dir / "token.txt"
    if not cert.exists():
        sh([
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", str(key), "-out", str(cert),
            "-days", "30", "-nodes",
            "-subj", "/CN=bench.test",
            "-addext", "subjectAltName=DNS:bench.test,IP:10.99.2.2",
        ])
    spki_b64 = sh(
        f"openssl x509 -in {cert} -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64"
    ).stdout.strip()
    tok.write_text(BENCH_TOKEN + "\n")
    os.chmod(tok, 0o600)

    wg_keys_path = cred_dir / "wg_all_keys.json"
    if not wg_keys_path.exists():
        c_priv, c_pub = gen_x25519_keypair(wg_quic_bin)
        s_priv, s_pub = gen_x25519_keypair(wg_quic_bin)
        wg_keys_path.write_text(json.dumps({
            "client_priv_hex": c_priv.hex(),
            "client_pub_hex": c_pub.hex(),
            "server_priv_hex": s_priv.hex(),
            "server_pub_hex": s_pub.hex(),
            "client_priv_b64": base64.b64encode(c_priv).decode(),
            "client_pub_b64": base64.b64encode(c_pub).decode(),
            "server_priv_b64": base64.b64encode(s_priv).decode(),
            "server_pub_b64": base64.b64encode(s_pub).decode(),
        }, indent=2))
    wg_keys = json.loads(wg_keys_path.read_text())
    return {
        "cert": str(cert),
        "key": str(key),
        "spki_pin": f"sha256:{spki_b64}",
        "token": str(tok),
        "wg_keys": wg_keys,
    }


def render_hg_configs(
    creds,
    mode="bbr",
    mtu=1280,
    brutal_rate="100 Mbps",
    salamander="",
    idle_timeout="90s",
    disable_pmtud=False,
    datagram_gso=False,
    fec_warmup=False,
    full_tunnel=False,
    sanitized=False,
):
    """Render current WireGuard-style .conf configs that pass `hysteriaguard -check`."""
    tok_ref = "file:<REDACTED_TOKEN_FILE>" if sanitized else f"file:{creds['token']}"
    cert_ref = "<REDACTED_CERT_PEM>" if sanitized else creds["cert"]
    key_ref = "<REDACTED_KEY_PEM>" if sanitized else creds["key"]
    sal_ref = "<REDACTED_SALAMANDER_PSK>" if (sanitized and salamander) else salamander

    bw_lines = ""
    if mode == "brutal":
        bw_lines = f"MaxTx = {brutal_rate}\nMaxRx = {brutal_rate}\n"
    if fec_warmup:
        bw_lines += "FECWarmup = true\n"
    sal_line = f"Salamander = {sal_ref}\n" if sal_ref else ""
    pmtud_line = "DisablePMTUD = true\n" if disable_pmtud else ""
    gso_line = "DatagramGSO = true\n" if datagram_gso else ""
    cli_allowed = "0.0.0.0/0, ::/0" if full_tunnel else "10.70.0.1/32, fd00:70::1/128"

    server_cfg = f"""[Interface]
Name = hg0
Address = 10.70.0.1/24, fd00:70::1/64
MTU = {mtu}
ListenAddress = 10.99.2.2:4433
TLSCert = {cert_ref}
TLSKey = {key_ref}
IdleTimeout = {idle_timeout}
MetricsListenAddress = 127.0.0.1:9091
{sal_line}{pmtud_line}{gso_line}
[Peer]
Token = {tok_ref}
AllowedIPs = 10.70.0.2/32, fd00:70::2/128
{bw_lines}"""

    client_cfg = f"""[Interface]
Name = hg0
Address = 10.70.0.2/24, fd00:70::2/64
MTU = {mtu}
IdleTimeout = {idle_timeout}
MetricsListenAddress = 127.0.0.1:9090
{sal_line}{pmtud_line}{gso_line}
[Peer]
Endpoint = 10.99.2.2:4433
ServerName = bench.test
CAFile = {cert_ref}
Token = {tok_ref}
AllowedIPs = {cli_allowed}
{bw_lines}"""
    return server_cfg, client_cfg


def render_wgq_configs(creds, obfs="none", mtu=1280, sanitized=False):
    """Render RC-CHN/wg-quic v0.4.6 configs."""
    k = creds["wg_keys"]
    s_priv = "<REDACTED_SERVER_PRIVKEY>" if sanitized else k["server_priv_b64"]
    c_priv = "<REDACTED_CLIENT_PRIVKEY>" if sanitized else k["client_priv_b64"]
    s_pub = "<REDACTED_SERVER_PUBKEY>" if sanitized else k["server_pub_b64"]
    c_pub = "<REDACTED_CLIENT_PUBKEY>" if sanitized else k["client_pub_b64"]

    server_cfg = f"""# wg-quic: carrier = quic
# wg-quic: congestion = auto
# wg-quic: fec = auto
# wg-quic: obfs = {obfs}
[Interface]
PrivateKey = {s_priv}
ListenPort = 4433
MTU = {mtu}

[Peer]
PublicKey = {c_pub}
AllowedIPs = 10.70.0.2/32, fd00:70::2/128
"""
    client_cfg = f"""# wg-quic: carrier = quic
# wg-quic: congestion = auto
# wg-quic: fec = auto
# wg-quic: obfs = {obfs}
[Interface]
PrivateKey = {c_priv}
MTU = {mtu}

[Peer]
PublicKey = {s_pub}
Endpoint = 10.99.2.2:4433
AllowedIPs = 10.70.0.1/32, fd00:70::1/128
PersistentKeepalive = 10
"""
    return server_cfg, client_cfg


def render_hy2_configs(creds, mode="bbr", mtu=1280, brutal_rate="100 mbps", salamander="", sanitized=False):
    """Render official Hysteria 2 (app/v2.9.3) server & client TUN YAML configs."""
    cert_ref = "<REDACTED_CERT_PEM>" if sanitized else creds["cert"]
    key_ref = "<REDACTED_KEY_PEM>" if sanitized else creds["key"]
    auth_pw = "<REDACTED_AUTH_PASSWORD>" if sanitized else BENCH_TOKEN
    sal_pw = "<REDACTED_SALAMANDER_PSK>" if (sanitized and salamander) else salamander

    obfs_block = ""
    if sal_pw:
        obfs_block = f"""obfs:
  type: salamander
  salamander:
    password: {sal_pw}
"""
    bw_block = ""
    if mode == "brutal":
        bw_norm = brutal_rate.lower()
        bw_block = f"""bandwidth:
  up: {bw_norm}
  down: {bw_norm}
"""

    server_cfg = f"""listen: 10.99.2.2:4433
tls:
  cert: {cert_ref}
  key: {key_ref}
auth:
  type: password
  password: {auth_pw}
{obfs_block}congestion:
  type: bbr
  bbrProfile: standard
{bw_block}ignoreClientBandwidth: false
"""
    client_cfg = f"""server: 10.99.2.2:4433
auth: {auth_pw}
tls:
  sni: bench.test
  ca: {cert_ref}
{obfs_block}congestion:
  type: bbr
  bbrProfile: standard
{bw_block}tun:
  name: hy0
  mtu: {mtu}
  address:
    ipv4: 100.100.100.101/30
    ipv6: 2001::ffff:ffff:ffff:fff1/126
"""
    return server_cfg, client_cfg


# ============================================================================
# Isolated 3-Namespace Testbed Context Manager
# ============================================================================

class NetnsRig:
    def __init__(self, tag, tuned_buffers=True, outer_mtu=1500, strict_rp_filter=False):
        suffix = f"{os.getpid()}_{int(time.time()*1000) % 100000}_{re.sub(r'[^a-zA-Z0-9]', '', tag)[:8]}"
        self.ns_c = f"hgc_{suffix}"
        self.ns_r = f"hgr_{suffix}"
        self.ns_s = f"hgs_{suffix}"
        self.tuned_buffers = tuned_buffers
        self.outer_mtu = outer_mtu
        self.strict_rp_filter = strict_rp_filter
        self.procs = []
        self.uapi_socks = []

    def __enter__(self):
        self._created_host_veths = []
        vid = f"{os.getpid() % 0x10000:04x}{time.monotonic_ns() & 0xffff:04x}"
        tmp_c, tmp_rc = f"vc_{vid}", f"vrc_{vid}"
        tmp_rs, tmp_s = f"vrs_{vid}", f"vs_{vid}"
        try:
            for ns in (self.ns_c, self.ns_r, self.ns_s):
                sh(["ip", "netns", "add", ns])
                sh(netns_cmd(ns, ["ip", "link", "set", "lo", "up"]))

            # Create uniquely named veth pairs in the host namespace so we never
            # touch or delete pre-existing host interfaces named veth_c/veth_rs,
            # then move and rename them inside the isolated namespaces.
            sh(["ip", "link", "add", tmp_c, "type", "veth", "peer", "name", tmp_rc])
            self._created_host_veths.append(tmp_c)
            sh(["ip", "link", "add", tmp_rs, "type", "veth", "peer", "name", tmp_s])
            self._created_host_veths.append(tmp_rs)

            sh(["ip", "link", "set", tmp_c, "netns", self.ns_c])
            sh(["ip", "link", "set", tmp_rc, "netns", self.ns_r])
            self._created_host_veths.remove(tmp_c)
            sh(["ip", "link", "set", tmp_rs, "netns", self.ns_r])
            sh(["ip", "link", "set", tmp_s, "netns", self.ns_s])
            self._created_host_veths.remove(tmp_rs)

            sh(netns_cmd(self.ns_c, ["ip", "link", "set", tmp_c, "name", "veth_c"]))
            sh(netns_cmd(self.ns_r, ["ip", "link", "set", tmp_rc, "name", "veth_rc"]))
            sh(netns_cmd(self.ns_r, ["ip", "link", "set", tmp_rs, "name", "veth_rs"]))
            sh(netns_cmd(self.ns_s, ["ip", "link", "set", tmp_s, "name", "veth_s"]))
        except Exception:
            for dev in list(self._created_host_veths):
                sh(["ip", "link", "del", dev], check=False)
            self._created_host_veths.clear()
            for ns in (self.ns_c, self.ns_r, self.ns_s):
                sh(["ip", "netns", "del", ns], check=False)
            raise

        sh(netns_cmd(self.ns_c, ["ip", "addr", "add", "10.99.1.2/24", "dev", "veth_c"]))
        sh(netns_cmd(self.ns_r, ["ip", "addr", "add", "10.99.1.1/24", "dev", "veth_rc"]))
        sh(netns_cmd(self.ns_r, ["ip", "addr", "add", "10.99.2.1/24", "dev", "veth_rs"]))
        sh(netns_cmd(self.ns_s, ["ip", "addr", "add", "10.99.2.2/24", "dev", "veth_s"]))

        for ns, dev in [(self.ns_c, "veth_c"), (self.ns_r, "veth_rc"),
                        (self.ns_r, "veth_rs"), (self.ns_s, "veth_s")]:
            sh(netns_cmd(ns, ["ip", "link", "set", dev, "mtu", str(self.outer_mtu), "up"]))
            for feat in ("tso", "gso", "gro", "tx-udp-segmentation"):
                sh(netns_cmd(ns, ["ethtool", "-K", dev, feat, "off"]), check=False)

        sh(netns_cmd(self.ns_r, ["sysctl", "-qw", "net.ipv4.ip_forward=1"]))
        sh(netns_cmd(self.ns_c, ["ip", "route", "add", "default", "via", "10.99.1.1"]))
        sh(netns_cmd(self.ns_s, ["ip", "route", "add", "default", "via", "10.99.2.1"]))

        if self.strict_rp_filter:
            sh(netns_cmd(self.ns_c, ["sysctl", "-qw", "net.ipv4.conf.all.rp_filter=1"]))
            sh(netns_cmd(self.ns_c, ["sysctl", "-qw", "net.ipv4.conf.default.rp_filter=1"]))
            sh(netns_cmd(self.ns_c, ["sysctl", "-qw", "net.ipv4.conf.veth_c.rp_filter=1"]))

        for ns in (self.ns_c, self.ns_s):
            sh(netns_cmd(ns, ["sysctl", "-qw", "net.ipv4.tcp_no_metrics_save=1"]))
            sh(netns_cmd(ns, ["sysctl", "-qw", "net.ipv4.tcp_congestion_control=cubic"]))
            sh(netns_cmd(ns, ["sysctl", "-qw", "net.ipv4.tcp_ecn=2"]))
            if self.tuned_buffers:
                sh(netns_cmd(ns, ["sysctl", "-qw", f"net.ipv4.tcp_rmem={TUNED_TCP_RMEM}"]))
                sh(netns_cmd(ns, ["sysctl", "-qw", f"net.ipv4.tcp_wmem={TUNED_TCP_WMEM}"]))
        return self

    def spawn(self, ns, args, log_path=None, env=None):
        f = open(log_path, "w") if log_path else subprocess.DEVNULL
        p = subprocess.Popen(netns_cmd(ns, args), stdout=f, stderr=subprocess.STDOUT, text=True, env=env)
        self.procs.append((p, f))
        return p

    def cleanup_procs(self):
        for p, f in reversed(self.procs):
            if p.poll() is None:
                try:
                    p.terminate()
                except Exception:
                    pass
        deadline = time.time() + 3.0
        for p, f in reversed(self.procs):
            rem = max(0.05, deadline - time.time())
            try:
                p.wait(timeout=rem)
            except Exception:
                try:
                    p.kill()
                    p.wait(timeout=0.5)
                except Exception:
                    pass
            if f not in (None, subprocess.DEVNULL):
                try:
                    f.close()
                except Exception:
                    pass
        self.procs.clear()

    def __exit__(self, exc_type, exc, tb):
        self.cleanup_procs()
        for sock_p in self.uapi_socks:
            try:
                os.unlink(sock_p)
            except OSError:
                pass
        for ns in (self.ns_c, self.ns_r, self.ns_s):
            sh(["ip", "netns", "del", ns], check=False)


# ============================================================================
# Tunnel Startup Helpers
# ============================================================================

def wait_for_ping(ns_c, target_ip, timeout_s=15.0):
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        r = sh(netns_cmd(ns_c, ["ping", "-c", "1", "-W", "1", target_ip]), check=False)
        if r.returncode == 0:
            return round((time.time() - t0) * 1000.0, 2)
        time.sleep(0.05)
    return None


def wait_for_iface(ns, dev, timeout_s=8.0):
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        r = sh(netns_cmd(ns, ["ip", "link", "show", dev]), check=False)
        if r.returncode == 0:
            return True
        time.sleep(0.05)
    return False


def wait_for_hg_active(ns, port, timeout_s=10.0):
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        m = scrape_hg_metrics(ns, port)
        if m.get("session_active") == 1:
            return round((time.time() - t0) * 1000.0, 2)
        time.sleep(0.05)
    return None


def wait_for_tcp_banner(ns_c, target_ip, port, timeout_s=20.0):
    """Wait in a single ns_c Python process until TCP connect + 2-byte server banner succeeds."""
    code = f"""
import socket, time
deadline = time.monotonic() + {float(timeout_s)}
t0 = time.monotonic()
while time.monotonic() < deadline:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.2)
    try:
        s.connect(({target_ip!r}, {int(port)}))
        d = s.recv(4)
        s.close()
        if d.startswith(b"OK"):
            print(round((time.monotonic() - t0) * 1000.0, 2))
            raise SystemExit(0)
    except Exception:
        try:
            s.close()
        except Exception:
            pass
    time.sleep(0.04)
raise SystemExit(1)
"""
    r = sh(netns_cmd(ns_c, ["python3", "-c", code]), check=False, timeout=timeout_s + 5.0)
    if r.returncode == 0 and r.stdout.strip():
        return float(r.stdout.strip())
    return None


def start_tunnel(rig, contender, bins, creds, tmp_dir, mtu=1280, brutal_rate="100 Mbps"):
    """Start server & client for contender. Returns (server_proc, client_proc, target_ip, is_hg, log_paths, ready_ms)."""
    if contender == "direct":
        ready_ms = wait_for_ping(rig.ns_c, "10.99.2.2", timeout_s=5.0)
        return None, None, "10.99.2.2", False, {}, ready_ms

    if contender.startswith("wg-kernel"):
        wg_mtu = mtu
        if contender.endswith("-mtu1420"):
            wg_mtu = 1420
        k = creds["wg_keys"]
        sh(["modprobe", "wireguard"], check=False)

        sh(netns_cmd(rig.ns_s, ["ip", "link", "add", "wg0", "type", "wireguard"]))
        configure_kernel_wg_in_ns(
            rig.ns_s, "wg0", k["server_priv_hex"], 51820,
            k["client_pub_hex"], "", 0, ["10.70.0.2/32", "fd00:70::2/128"],
        )
        sh(netns_cmd(rig.ns_s, ["ip", "addr", "add", "10.70.0.1/24", "dev", "wg0"]))
        sh(netns_cmd(rig.ns_s, ["ip", "-6", "addr", "add", "fd00:70::1/64", "dev", "wg0"]))
        sh(netns_cmd(rig.ns_s, ["ip", "link", "set", "wg0", "mtu", str(wg_mtu), "up"]))

        t0 = time.time()
        sh(netns_cmd(rig.ns_c, ["ip", "link", "add", "wg0", "type", "wireguard"]))
        configure_kernel_wg_in_ns(
            rig.ns_c, "wg0", k["client_priv_hex"], 0,
            k["server_pub_hex"], "10.99.2.2", 51820, ["10.70.0.1/32", "fd00:70::1/128"],
        )
        sh(netns_cmd(rig.ns_c, ["ip", "addr", "add", "10.70.0.2/24", "dev", "wg0"]))
        sh(netns_cmd(rig.ns_c, ["ip", "-6", "addr", "add", "fd00:70::2/64", "dev", "wg0"]))
        sh(netns_cmd(rig.ns_c, ["ip", "link", "set", "wg0", "mtu", str(wg_mtu), "up"]))

        ready_delta = wait_for_ping(rig.ns_c, "10.70.0.1", timeout_s=35.0)
        ready_ms = round((time.time() - t0) * 1000.0, 2) if ready_delta is not None else None
        return None, None, "10.70.0.1", False, {}, ready_ms

    s_log = Path(tmp_dir) / "server.log"
    c_log = Path(tmp_dir) / "client.log"

    if contender.startswith("wg-go"):
        k = creds["wg_keys"]
        uid = f"{os.getpid() % 10000}_{int(time.monotonic_ns()) & 0xfff:03x}"
        if_s, if_c = f"wgs{uid}", f"wgc{uid}"
        rig.uapi_socks.extend([f"/var/run/wireguard/{if_s}.sock", f"/var/run/wireguard/{if_c}.sock"])
        env = dict(os.environ, WG_PROCESS_FOREGROUND="1")

        s_proc = rig.spawn(rig.ns_s, [bins["wg-go"], "-f", if_s], s_log, env=env)
        if not wait_for_iface(rig.ns_s, if_s):
            return s_proc, None, "10.70.0.1", False, {"server": str(s_log), "client": str(c_log)}, None
        configure_wg_uapi(
            if_s,
            f"private_key={k['server_priv_hex']}\nlisten_port=51820\n"
            f"public_key={k['client_pub_hex']}\nallowed_ip=10.70.0.2/32\nallowed_ip=fd00:70::2/128",
        )
        sh(netns_cmd(rig.ns_s, ["ip", "addr", "add", "10.70.0.1/24", "dev", if_s]))
        sh(netns_cmd(rig.ns_s, ["ip", "-6", "addr", "add", "fd00:70::1/64", "dev", if_s]))
        sh(netns_cmd(rig.ns_s, ["ip", "link", "set", if_s, "mtu", str(mtu), "up"]))

        t0 = time.time()
        c_proc = rig.spawn(rig.ns_c, [bins["wg-go"], "-f", if_c], c_log, env=env)
        if not wait_for_iface(rig.ns_c, if_c):
            return s_proc, c_proc, "10.70.0.1", False, {"server": str(s_log), "client": str(c_log)}, None
        configure_wg_uapi(
            if_c,
            f"private_key={k['client_priv_hex']}\n"
            f"public_key={k['server_pub_hex']}\nendpoint=10.99.2.2:51820\n"
            f"allowed_ip=10.70.0.1/32\nallowed_ip=fd00:70::1/128",
        )
        sh(netns_cmd(rig.ns_c, ["ip", "addr", "add", "10.70.0.2/24", "dev", if_c]))
        sh(netns_cmd(rig.ns_c, ["ip", "-6", "addr", "add", "fd00:70::2/64", "dev", if_c]))
        sh(netns_cmd(rig.ns_c, ["ip", "link", "set", if_c, "mtu", str(mtu), "up"]))

        ready_delta = wait_for_ping(rig.ns_c, "10.70.0.1", timeout_s=35.0)
        ready_ms = round((time.time() - t0) * 1000.0, 2) if ready_delta is not None else None
        return s_proc, c_proc, "10.70.0.1", False, {"server": str(s_log), "client": str(c_log)}, ready_ms

    if contender.startswith("wg-quic"):
        obfs = "salamander" if "-sal" in contender else "none"
        uid = f"{os.getpid() % 10000}_{int(time.monotonic_ns()) & 0xfff:03x}"
        if_s, if_c = f"wgqs{uid}", f"wgqc{uid}"
        rig.uapi_socks.extend([f"/var/run/wireguard/{if_s}.sock", f"/var/run/wireguard/{if_c}.sock"])

        s_cfg, c_cfg = render_wgq_configs(creds, obfs=obfs, mtu=mtu)
        s_conf = Path(tmp_dir) / "wgq_server.conf"
        c_conf = Path(tmp_dir) / "wgq_client.conf"
        s_conf.write_text(s_cfg)
        c_conf.write_text(c_cfg)

        s_proc = rig.spawn(rig.ns_s, [bins["wg-quic"], "run", str(s_conf), "--name", if_s], s_log)
        if not wait_for_iface(rig.ns_s, if_s):
            return s_proc, None, "10.70.0.1", False, {"server": str(s_log), "client": str(c_log)}, None
        sh(netns_cmd(rig.ns_s, ["ip", "addr", "add", "10.70.0.1/24", "dev", if_s]))
        sh(netns_cmd(rig.ns_s, ["ip", "-6", "addr", "add", "fd00:70::1/64", "dev", if_s]))
        sh(netns_cmd(rig.ns_s, ["ip", "link", "set", if_s, "mtu", str(mtu), "up"]))

        t0 = time.time()
        c_proc = rig.spawn(rig.ns_c, [bins["wg-quic"], "run", str(c_conf), "--name", if_c], c_log)
        if not wait_for_iface(rig.ns_c, if_c):
            return s_proc, c_proc, "10.70.0.1", False, {"server": str(s_log), "client": str(c_log)}, None
        sh(netns_cmd(rig.ns_c, ["ip", "addr", "add", "10.70.0.2/24", "dev", if_c]))
        sh(netns_cmd(rig.ns_c, ["ip", "-6", "addr", "add", "fd00:70::2/64", "dev", if_c]))
        sh(netns_cmd(rig.ns_c, ["ip", "link", "set", if_c, "mtu", str(mtu), "up"]))

        ready_delta = wait_for_ping(rig.ns_c, "10.70.0.1", timeout_s=35.0)
        ready_ms = round((time.time() - t0) * 1000.0, 2) if ready_delta is not None else None
        return s_proc, c_proc, "10.70.0.1", False, {"server": str(s_log), "client": str(c_log)}, ready_ms

    if contender.startswith("hy2-"):
        mode = "brutal" if "brutal" in contender else "bbr"
        sal = BENCH_SALAMANDER if "-sal" in contender else ""
        hy_rate = "10 gbps" if "-10g" in contender else brutal_rate.lower()
        s_cfg, c_cfg = render_hy2_configs(creds, mode=mode, mtu=mtu, brutal_rate=hy_rate, salamander=sal)
        s_conf = Path(tmp_dir) / "hy2_server.yaml"
        c_conf = Path(tmp_dir) / "hy2_client.yaml"
        s_conf.write_text(s_cfg)
        c_conf.write_text(c_cfg)

        sh(netns_cmd(rig.ns_s, ["ip", "addr", "add", "10.70.0.1/32", "dev", "lo"]), check=False)
        sh(netns_cmd(rig.ns_s, ["ip", "-6", "addr", "add", "fd00:70::1/128", "dev", "lo"]), check=False)

        banner_srv_code = (
            "import socket\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
            "s.bind(('10.70.0.1', 5209)); s.listen(8); s.settimeout(25.0)\n"
            "while True:\n"
            "    try:\n"
            "        c, _ = s.accept(); c.sendall(b'OK\\n'); c.close()\n"
            "    except Exception:\n"
            "        break\n"
        )
        banner_proc = subprocess.Popen(
            netns_cmd(rig.ns_s, ["python3", "-c", banner_srv_code]),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            s_proc = rig.spawn(
                rig.ns_s,
                [bins["hy2"], "--disable-update-check", "server", "-c", str(s_conf)],
                s_log,
            )
            time.sleep(0.15)
            t0 = time.time()
            c_proc = rig.spawn(
                rig.ns_c,
                [bins["hy2"], "--disable-update-check", "client", "-c", str(c_conf)],
                c_log,
            )
            if not wait_for_iface(rig.ns_c, "hy0", timeout_s=10.0):
                return s_proc, c_proc, "10.70.0.1", False, {"server": str(s_log), "client": str(c_log)}, None
            sh(netns_cmd(rig.ns_c, ["ip", "route", "replace", "10.70.0.1/32", "dev", "hy0"]))
            sh(netns_cmd(rig.ns_c, ["ip", "-6", "route", "replace", "fd00:70::1/128", "dev", "hy0"]))
            probe_ok = wait_for_tcp_banner(rig.ns_c, "10.70.0.1", 5209, timeout_s=20.0)
            ready_ms = round((time.time() - t0) * 1000.0, 2) if probe_ok is not None else None
        finally:
            banner_proc.terminate()
            try:
                banner_proc.wait(timeout=1.0)
            except Exception:
                banner_proc.kill()
        return s_proc, c_proc, "10.70.0.1", False, {"server": str(s_log), "client": str(c_log)}, ready_ms

    # HysteriaGuard variants: hg-bbr, hg-bbr-sal, hg-bbr-mtu1380, hg-brutal, hg-brutal-sal,
    # hg-brutal-10g, hg-brutal-10g-sal
    hg_bin = bins["hg"]
    mode = "brutal" if "brutal" in contender else "bbr"
    sal = BENCH_SALAMANDER if "-sal" in contender else ""
    datagram_gso = "-gso" in contender
    fec_warmup = "-fecwarmup" in contender
    hg_mtu = mtu
    if contender.endswith("-mtu1380"):
        hg_mtu = 1380
    if "-10g" in contender:
        brutal_rate = "10 Gbps"

    s_cfg, c_cfg = render_hg_configs(
        creds, mode=mode, mtu=hg_mtu, brutal_rate=brutal_rate, salamander=sal,
        datagram_gso=datagram_gso, fec_warmup=fec_warmup,
    )
    s_conf = Path(tmp_dir) / "hg_server.conf"
    c_conf = Path(tmp_dir) / "hg_client.conf"
    s_conf.write_text(s_cfg)
    c_conf.write_text(c_cfg)

    # Validate both generated configs with `-check` before launching!
    sh([hg_bin, "-check", "-config", str(s_conf)], check=True)
    sh([hg_bin, "-check", "-config", str(c_conf)], check=True)

    s_proc = rig.spawn(rig.ns_s, [hg_bin, "-config", str(s_conf)], s_log)
    if not wait_for_iface(rig.ns_s, "hg0"):
        return s_proc, None, "10.70.0.1", True, {"server": str(s_log), "client": str(c_log)}, None

    t0 = time.time()
    c_proc = rig.spawn(rig.ns_c, [hg_bin, "-config", str(c_conf)], c_log)
    if not wait_for_iface(rig.ns_c, "hg0"):
        return s_proc, c_proc, "10.70.0.1", True, {"server": str(s_log), "client": str(c_log)}, None

    ready_delta = wait_for_ping(rig.ns_c, "10.70.0.1", timeout_s=35.0)
    ready_ms = round((time.time() - t0) * 1000.0, 2) if ready_delta is not None else None
    return s_proc, c_proc, "10.70.0.1", True, {"server": str(s_log), "client": str(c_log)}, ready_ms


# ============================================================================
# Core Runner
# ============================================================================

class BenchRunner:
    def __init__(self, args):
        self.work_dir = Path(args.work_dir)
        self.out_dir = Path(args.out_dir)
        self.repo_dir = Path(args.repo_dir) if args.repo_dir else None
        self.go_bin = args.go_bin or shutil.which("go") or "/usr/local/go/bin/go"
        self.raw_dir = self.out_dir / "raw"
        self.per_sec_dir = self.raw_dir / "per_sec"
        self.fail_dir = self.raw_dir / "failures"
        self.cfg_dir = self.out_dir / "configs"
        for d in (self.raw_dir, self.per_sec_dir, self.fail_dir, self.cfg_dir):
            d.mkdir(parents=True, exist_ok=True)

        self.bins = {
            "benchtool": str(self.work_dir / "bin" / "benchtool"),
            "hg": str(self.work_dir / "bin" / "hysteriaguard"),
            "wg-go": str(self.work_dir / "bin" / "wireguard-go"),
            "wg-quic": str(self.work_dir / "bin" / "wg-quic"),
            "hy2": str(self.work_dir / "bin" / "hysteria"),
        }
        self.creds = prepare_credentials(self.work_dir, self.bins["wg-quic"])
        self.runs_jsonl = self.raw_dir / "runs.jsonl"
        self.completed = set()
        if self.runs_jsonl.exists():
            for line in self.runs_jsonl.read_text().splitlines():
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                    if rec.get("status") == "ok":
                        self.completed.add(rec["run_id"])
                except Exception:
                    pass
        self.save_sanitized_configs()
        self.save_environment_info()

    def save_sanitized_configs(self):
        for label, mode, sal in [
            ("hg_bbr", "bbr", ""),
            ("hg_bbr_sal", "bbr", BENCH_SALAMANDER),
            ("hg_brutal", "brutal", ""),
            ("hg_brutal_sal", "brutal", BENCH_SALAMANDER),
        ]:
            s, c = render_hg_configs(self.creds, mode=mode, mtu=1280, salamander=sal, sanitized=True)
            (self.cfg_dir / f"{label}_server.conf").write_text(s)
            (self.cfg_dir / f"{label}_client.conf").write_text(c)
        for label, obfs in [("wg_quic", "none"), ("wg_quic_sal", "salamander")]:
            s, c = render_wgq_configs(self.creds, obfs=obfs, mtu=1280, sanitized=True)
            (self.cfg_dir / f"{label}_server.conf").write_text(s)
            (self.cfg_dir / f"{label}_client.conf").write_text(c)
        for label, mode, sal in [
            ("hy2_bbr", "bbr", ""),
            ("hy2_bbr_sal", "bbr", BENCH_SALAMANDER),
            ("hy2_brutal", "brutal", ""),
            ("hy2_brutal_sal", "brutal", BENCH_SALAMANDER),
        ]:
            s, c = render_hy2_configs(self.creds, mode=mode, mtu=1280, salamander=sal, sanitized=True)
            (self.cfg_dir / f"{label}_server.yaml").write_text(s)
            (self.cfg_dir / f"{label}_client.yaml").write_text(c)
        (self.cfg_dir / "seeds.json").write_text(json.dumps(
            {str(k): {"fwd_seed": hex(v[0]), "rev_seed": hex(v[1])} for k, v in SEED_PAIRS.items()},
            indent=2,
        ))

    def save_environment_info(self):
        hg_commit = "working-tree"
        if self.repo_dir and (self.repo_dir / ".git").exists():
            r = sh(["git", "-C", str(self.repo_dir), "rev-parse", "--short", "HEAD"], check=False)
            if r.returncode == 0:
                hg_commit = r.stdout.strip()
        wg_ver = sh("modinfo -F version wireguard 2>/dev/null || echo builtin", check=False).stdout.strip()
        wggo_ver = sh([self.bins["wg-go"], "--version"], check=False).stdout.splitlines()[0] if os.path.exists(self.bins["wg-go"]) else "absent"
        wgq_ver = sh([self.bins["wg-quic"], "version"], check=False).stdout.strip() if os.path.exists(self.bins["wg-quic"]) else "absent"
        info = {
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "uname": sh("uname -a").stdout.strip(),
            "tc_version": sh("tc -V").stdout.strip(),
            "benchtool_version": sh([self.bins["benchtool"], "version"]).stdout.strip(),
            "hg_commit": hg_commit,
            "kernel_wireguard_version": wg_ver,
            "wireguard_go_version": wggo_ver,
            "wg_quic_version": wgq_ver,
            "hysteria2_version": "app/v2.9.3" if os.path.exists(self.bins["hy2"]) else "absent",
            "host_defaults": {
                "tcp_congestion_control": read_sysctl("net.ipv4.tcp_congestion_control"),
                "tcp_rmem": read_sysctl("net.ipv4.tcp_rmem"),
                "tcp_wmem": read_sysctl("net.ipv4.tcp_wmem"),
                "rmem_max": read_sysctl("net.core.rmem_max"),
                "wmem_max": read_sysctl("net.core.wmem_max"),
                "tcp_ecn": read_sysctl("net.ipv4.tcp_ecn"),
                "tcp_no_metrics_save": read_sysctl("net.ipv4.tcp_no_metrics_save"),
            },
            "tuned_netns": {
                "tcp_congestion_control": "cubic",
                "tcp_rmem": TUNED_TCP_RMEM,
                "tcp_wmem": TUNED_TCP_WMEM,
                "rmem_max": TUNED_CORE_MAX,
                "wmem_max": TUNED_CORE_MAX,
                "tcp_ecn": 2,
                "tcp_no_metrics_save": 1,
            },
        }
        (self.out_dir / "environment.json").write_text(json.dumps(info, indent=2) + "\n")

    def record(self, rec):
        with open(self.runs_jsonl, "a") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        if rec.get("status") == "ok":
            self.completed.add(rec["run_id"])
        status = rec.get("status", "?")
        mbps = rec.get("delivered_mbps", rec.get("full_mbps", rec.get("mbps", "-")))
        rtt = rec.get("avg_rtt_ms", "-")
        extra = ""
        if "last_8s_mbps" in rec:
            extra = (
                f" sender={rec.get('full_mbps','-')} rx_mbps={rec.get('receiver_mbps','-')}"
                f" rx_tx={rec.get('rx_tx_ratio','-')}"
                f" cpu/GB={rec.get('cpu_sec_per_gb','-')} hostCPU/GB={rec.get('host_cpu_sec_per_gb','-')}"
                f" wire/GB={rec.get('outer_gb_per_gb','-')}"
            )
        print(f"[{time.strftime('%H:%M:%S')}] {rec['run_id']} status={status} mbps={mbps} rtt={rtt}{extra}", flush=True)

    def save_failure(self, run_id, log_paths, err_msg):
        out = [f"ERROR: {err_msg}\n"]
        for k, p in (log_paths or {}).items():
            try:
                txt = Path(p).read_text()[-4000:]
                out.append(f"=== {k} ({p}) ===\n{txt}\n")
            except Exception:
                pass
        (self.fail_dir / f"{run_id}.log").write_text("\n".join(out))

    # ========================================================================
    # Preflight Regression Gates (Run BEFORE Main Matrix!)
    # ========================================================================

    def run_preflight(self):
        print("\n=== SUITE 0: Preflight Correctness Gates (IPv6 1280B, rp_filter=1, Dormant 1st Pkt, FEC Silent Tail) ===", flush=True)
        write_sysctl("net.core.rmem_max", TUNED_CORE_MAX)
        write_sysctl("net.core.wmem_max", TUNED_CORE_MAX)
        results = {}

        # Gate 1a: outer_mtu=1500 IPv6 1280B delivery (normal & Salamander, KeepAlive=0)
        for mode, sal in [("normal", ""), ("salamander", BENCH_SALAMANDER)]:
            with tempfile.TemporaryDirectory(prefix="hgpre_") as td, NetnsRig(f"p1a_{mode}", outer_mtu=1500) as rig:
                s_cfg, c_cfg = render_hg_configs(self.creds, mode="bbr", mtu=1280, salamander=sal)
                s_conf, c_conf = Path(td) / "s.conf", Path(td) / "c.conf"
                s_conf.write_text(s_cfg); c_conf.write_text(c_cfg)
                sh([self.bins["hg"], "-check", "-config", str(s_conf)])
                sh([self.bins["hg"], "-check", "-config", str(c_conf)])
                rig.spawn(rig.ns_s, [self.bins["hg"], "-config", str(s_conf)], Path(td) / "s.log")
                assert wait_for_iface(rig.ns_s, "hg0")
                rig.spawn(rig.ns_c, [self.bins["hg"], "-config", str(c_conf)], Path(td) / "c.log")
                assert wait_for_hg_active(rig.ns_c, 9090, timeout_s=6.0) is not None
                time.sleep(0.35)  # allow idle background 1280B verifier to finish
                srv_code = """
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.settimeout(4.0); s.bind(('fd00:70::1', 55555))
got = 0
for _ in range(5):
    try:
        d, a = s.recvfrom(4096); s.sendto(d, a); got += 1
    except socket.timeout:
        break
print(got)
"""
                cli_code = """
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IPV6, 62, 1)
s.settimeout(1.0); s.bind(('fd00:70::2', 55554))
ok = 0
for i in range(5):
    p = f'p{i}-'.encode().ljust(1232, b'X')
    s.sendto(p, ('fd00:70::1', 55555))
    try:
        r, _ = s.recvfrom(4096)
        if r == p: ok += 1
    except socket.timeout:
        pass
print(ok)
"""
                sp = subprocess.Popen(netns_cmd(rig.ns_s, ["python3", "-c", srv_code]), stdout=subprocess.PIPE, text=True)
                time.sleep(0.1)
                c_ok = int(sh(netns_cmd(rig.ns_c, ["python3", "-c", cli_code])).stdout.strip())
                s_ok = int(sp.communicate(timeout=6)[0].strip())
                assert c_ok == 5 and s_ok == 5, f"Preflight 1a {mode} failed: cli={c_ok} srv={s_ok}"
                results[f"ipv6_1280_mtu1500_{mode}"] = {"ok": True, "delivered": f"{c_ok}/5"}
                print(f"[PREFLIGHT PASS] ipv6_1280_mtu1500_{mode}: {c_ok}/5 delivered (first packet OK)", flush=True)

        # Gate 1b: outer_mtu=1320 fail-close + Gate 1c: DisablePMTUD=true fail-fast
        for mode, sal in [("normal", ""), ("salamander", BENCH_SALAMANDER)]:
            with tempfile.TemporaryDirectory(prefix="hgpre_") as td, NetnsRig(f"p1b_{mode}", outer_mtu=1320) as rig:
                s_cfg, c_cfg = render_hg_configs(self.creds, mode="bbr", mtu=1280, salamander=sal)
                s_conf, c_conf = Path(td) / "s.conf", Path(td) / "c.conf"
                s_conf.write_text(s_cfg); c_conf.write_text(c_cfg)
                s_log, c_log = Path(td) / "s.log", Path(td) / "c.log"
                rig.spawn(rig.ns_s, [self.bins["hg"], "-config", str(s_conf)], s_log)
                assert wait_for_iface(rig.ns_s, "hg0")
                rig.spawn(rig.ns_c, [self.bins["hg"], "-config", str(c_conf)], c_log)
                assert wait_for_hg_active(rig.ns_c, 9090, timeout_s=6.0) is not None
                failed = False
                for _ in range(130):
                    if scrape_hg_metrics(rig.ns_c, 9090).get("session_failures_total", 0) >= 1:
                        failed = True
                        break
                    time.sleep(0.1)
                rig.cleanup_procs()
                logs_txt = s_log.read_text() + c_log.read_text()
                assert failed and "cannot carry the IPv6 minimum inner MTU" in logs_txt, f"1b {mode} did not fail-close"
                results[f"ipv6_1280_mtu1320_failclose_{mode}"] = {"ok": True}
                print(f"[PREFLIGHT PASS] ipv6_1280_mtu1320_failclose_{mode}: closed with ErrMinimumMTUUnavailable", flush=True)

            with tempfile.TemporaryDirectory(prefix="hgpre_") as td, NetnsRig(f"p1c_{mode}", outer_mtu=1500) as rig:
                s_cfg, c_cfg = render_hg_configs(self.creds, mode="bbr", mtu=1280, salamander=sal, disable_pmtud=True)
                s_conf, c_conf = Path(td) / "s.conf", Path(td) / "c.conf"
                s_conf.write_text(s_cfg); c_conf.write_text(c_cfg)
                s_log, c_log = Path(td) / "s.log", Path(td) / "c.log"
                rig.spawn(rig.ns_s, [self.bins["hg"], "-config", str(s_conf)], s_log)
                assert wait_for_iface(rig.ns_s, "hg0")
                rig.spawn(rig.ns_c, [self.bins["hg"], "-config", str(c_conf)], c_log)
                fast_fail = False
                for _ in range(40):
                    m = scrape_hg_metrics(rig.ns_c, 9090)
                    if m.get("session_failures_total", 0) >= 1:
                        assert m.get("session_starts_total", 0) == 0 and m.get("session_active", 0) == 0
                        fast_fail = True
                        break
                    time.sleep(0.05)
                rig.cleanup_procs()
                assert fast_fail and "DisablePMTUD" in (s_log.read_text() + c_log.read_text())
                results[f"disable_pmtud_failfast_{mode}"] = {"ok": True}
                print(f"[PREFLIGHT PASS] disable_pmtud_failfast_{mode}: failed fast without going active", flush=True)

        # Gate 1d: Borderline outer MTU (1352 normal, 1360 Salamander) stays online past 10s ProbeTimeout
        for mode, sal, outer_mtu in [("normal", "", 1352), ("salamander", BENCH_SALAMANDER, 1360)]:
            with tempfile.TemporaryDirectory(prefix="hgpre_") as td, NetnsRig(f"p1d_{mode}", outer_mtu=outer_mtu) as rig:
                s_cfg, c_cfg = render_hg_configs(self.creds, mode="bbr", mtu=1280, salamander=sal)
                s_conf, c_conf = Path(td) / "s.conf", Path(td) / "c.conf"
                s_conf.write_text(s_cfg); c_conf.write_text(c_cfg)
                rig.spawn(rig.ns_s, [self.bins["hg"], "-config", str(s_conf)], Path(td) / "s.log")
                assert wait_for_iface(rig.ns_s, "hg0")
                rig.spawn(rig.ns_c, [self.bins["hg"], "-config", str(c_conf)], Path(td) / "c.log")
                assert wait_for_hg_active(rig.ns_c, 9090, timeout_s=6.0) is not None
                srv_code = """
import socket, time
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.settimeout(1.0); s.bind(('fd00:70::1', 55556))
end = time.monotonic() + 14.0
got = 0
while time.monotonic() < end:
    try:
        d, a = s.recvfrom(4096)
        s.sendto(d, a)
        got += 1
        if got >= 24:
            break
    except socket.timeout:
        pass
print(got)
"""
                cli_code = """
import socket, time
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IPV6, 62, 1)
s.settimeout(1.0); s.bind(('fd00:70::2', 55553))
time.sleep(0.35)
ok = 0
for i in range(24):
    p = f'b{i:02d}-'.encode().ljust(1232, b'B')
    s.sendto(p, ('fd00:70::1', 55556))
    try:
        r, _ = s.recvfrom(4096)
        if r == p:
            ok += 1
    except socket.timeout:
        pass
    time.sleep(0.5)
print(ok)
"""
                sp = subprocess.Popen(netns_cmd(rig.ns_s, ["python3", "-c", srv_code]), stdout=subprocess.PIPE, text=True)
                time.sleep(0.1)
                c_ok = int(sh(netns_cmd(rig.ns_c, ["python3", "-c", cli_code]), timeout=25).stdout.strip())
                s_ok = int(sp.communicate(timeout=10)[0].strip())
                mc = scrape_hg_metrics(rig.ns_c, 9090)
                ms = scrape_hg_metrics(rig.ns_s, 9091)
                assert c_ok >= 22 and s_ok >= 22, f"Preflight 1d {mode} outer={outer_mtu} delivery: cli={c_ok} srv={s_ok}"
                assert mc.get("session_active", 0) == 1 and mc.get("session_failures_total", 1) == 0, f"client metrics={mc}"
                assert ms.get("session_active", 0) == 1 and ms.get("session_failures_total", 1) == 0, f"server metrics={ms}"
                results[f"ipv6_1280_borderline_mtu{outer_mtu}_{mode}"] = {
                    "ok": True, "delivered": f"{c_ok}/24",
                    "client_failures": mc.get("session_failures_total", 0),
                }
                print(f"[PREFLIGHT PASS] ipv6_1280_borderline_mtu{outer_mtu}_{mode}: {c_ok}/24 over 12s, still active, 0 failures", flush=True)

        # Gate 2: Linux Full-Tunnel 0.0.0.0/0 under strict rp_filter=1 + clean nft/rule teardown
        with tempfile.TemporaryDirectory(prefix="hgpre_") as td, NetnsRig("p2_rp", outer_mtu=1500, strict_rp_filter=True) as rig:
            s_cfg, c_cfg = render_hg_configs(self.creds, mode="bbr", mtu=1280, full_tunnel=True)
            s_conf, c_conf = Path(td) / "s.conf", Path(td) / "c.conf"
            s_conf.write_text(s_cfg); c_conf.write_text(c_cfg)
            rig.spawn(rig.ns_s, [self.bins["hg"], "-config", str(s_conf)], Path(td) / "s.log")
            assert wait_for_iface(rig.ns_s, "hg0")
            rig.spawn(rig.ns_c, [self.bins["hg"], "-config", str(c_conf)], Path(td) / "c.log")
            assert wait_for_hg_active(rig.ns_c, 9090, timeout_s=6.0) is not None
            assert wait_for_ping(rig.ns_c, "10.70.0.1", timeout_s=5.0) is not None
            nft_live = sh(netns_cmd(rig.ns_c, ["nft", "list", "table", "ip", "hg-route-hg0"])).stdout
            assert "ct mark" in nft_live
            rig.cleanup_procs()
            nft_after = sh(netns_cmd(rig.ns_c, ["nft", "list", "tables"])).stdout.strip()
            assert nft_after == "", f"leftover nft tables: {nft_after}"
            results["linux_full_tunnel_rp_filter_1"] = {"ok": True}
            print("[PREFLIGHT PASS] linux_full_tunnel_rp_filter_1: handshake + ping + clean nft teardown OK", flush=True)

        # Gate 3: Dormant wakeup first ordinary bulk UDP packet over 650 ms RTT
        with tempfile.TemporaryDirectory(prefix="hgpre_") as td, NetnsRig("p3_dorm", outer_mtu=1500) as rig:
            configure_netem(rig.ns_r, "veth_rs", delay_ms=325, limit_pkts=2000)
            configure_netem(rig.ns_r, "veth_rc", delay_ms=325, limit_pkts=2000)
            s_cfg, c_cfg = render_hg_configs(self.creds, mode="bbr", mtu=1280, idle_timeout="3s")
            s_conf, c_conf = Path(td) / "s.conf", Path(td) / "c.conf"
            s_conf.write_text(s_cfg); c_conf.write_text(c_cfg)
            rig.spawn(rig.ns_s, [self.bins["hg"], "-config", str(s_conf)], Path(td) / "s.log")
            assert wait_for_iface(rig.ns_s, "hg0")
            rig.spawn(rig.ns_c, [self.bins["hg"], "-config", str(c_conf)], Path(td) / "c.log")
            assert wait_for_hg_active(rig.ns_c, 9090, timeout_s=10.0) is not None
            parked = False
            for _ in range(100):
                if scrape_hg_metrics(rig.ns_c, 9090).get("session_active", 1) == 0:
                    parked = True
                    break
                time.sleep(0.1)
            assert parked, "peer never parked dormant"
            srv_udp = "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(8); s.bind(('10.70.0.1',50001)); d,_=s.recvfrom(2048); print(d.decode())"
            sp = subprocess.Popen(netns_cmd(rig.ns_s, ["python3", "-c", srv_udp]), stdout=subprocess.PIPE, text=True)
            time.sleep(0.1)
            t0 = time.monotonic()
            sh(netns_cmd(rig.ns_c, ["python3", "-c", "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('10.70.0.2',50000)); s.sendto(b'WAKE-1',('10.70.0.1',50001))"]))
            got = sp.communicate(timeout=10)[0].strip()
            wake_ms = round((time.monotonic() - t0) * 1000.0, 1)
            stale = scrape_hg_metrics(rig.ns_c, 9090).get("stale_drops_total", -1)
            assert got == "WAKE-1" and stale == 0, f"dormant wakeup failed: got={got!r} stale={stale}"
            results["dormant_wakeup_first_udp_650ms_rtt"] = {"ok": True, "wake_ms": wake_ms, "stale_drops": stale}
            print(f"[PREFLIGHT PASS] dormant_wakeup_first_udp_650ms_rtt: delivered in {wake_ms} ms, stale_drops={stale}", flush=True)

        # Gate 4: FEC silent-tail 25ms active flush (unit proof)
        if self.repo_dir and (self.repo_dir / "go.mod").exists() and os.path.exists(self.go_bin):
            env = dict(os.environ, PATH=os.path.dirname(self.go_bin) + ":" + os.environ.get("PATH", ""))
            sh([self.go_bin, "test", "-count=1", "-run", "TestSessionFlushesHeldFECShardOnSilence", "./transport/hysteria/session"],
               env=env, cwd=str(self.repo_dir), check=True)
            results["fec_silent_25ms_unit_gate"] = {"ok": True}
            print("[PREFLIGHT PASS] fec_silent_25ms_unit_gate: TestSessionFlushesHeldFECShardOnSilence OK", flush=True)

        # Gate 5: Mid-session outer path MTU downgrade (1500 -> 1380) recovers TCP throughput automatically
        with tempfile.TemporaryDirectory(prefix="hgpre_") as td, NetnsRig("p5_pmtu", outer_mtu=1500) as rig:
            configure_netem(rig.ns_r, "veth_rs", delay_ms=20, rate_mbit=150, limit_pkts=2000)
            configure_netem(rig.ns_r, "veth_rc", delay_ms=20, rate_mbit=150, limit_pkts=2000)
            s_cfg, c_cfg = render_hg_configs(self.creds, mode="bbr", mtu=1360)
            s_conf, c_conf = Path(td) / "s.conf", Path(td) / "c.conf"
            s_conf.write_text(s_cfg); c_conf.write_text(c_cfg)
            rig.spawn(rig.ns_s, [self.bins["hg"], "-config", str(s_conf)], Path(td) / "s.log")
            assert wait_for_iface(rig.ns_s, "hg0")
            rig.spawn(rig.ns_c, [self.bins["hg"], "-config", str(c_conf)], Path(td) / "c.log")
            assert wait_for_hg_active(rig.ns_c, 9090, timeout_s=6.0) is not None
            time.sleep(0.35)
            rig.spawn(rig.ns_s, [self.bins["benchtool"], "tcp-server", "-listen", ":5201", "-ctl", ":5202"])
            time.sleep(0.15)
            def _drop_outer():
                time.sleep(5.0)
                sh(netns_cmd(rig.ns_r, ["ip", "link", "set", "veth_rs", "mtu", "1380"]), check=False)
                sh(netns_cmd(rig.ns_s, ["ip", "link", "set", "veth_s", "mtu", "1380"]), check=False)
            thr = threading.Thread(target=_drop_outer, daemon=True)
            thr.start()
            sum_json = Path(td) / "pmtu_tcp.json"
            sh(netns_cmd(rig.ns_c, [
                self.bins["benchtool"], "tcp-client",
                "-target", "10.70.0.1:5201", "-ctl", "http://10.70.0.1:5202",
                "-streams", "1", "-duration", "14", "-connect-timeout", "10s",
                "-summary-json", str(sum_json),
            ]), check=True, timeout=35)
            thr.join(timeout=2.0)
            tsum = json.loads(sum_json.read_text())
            mc = scrape_hg_metrics(rig.ns_c, 9090)
            iv = tsum.get("interval_mbps", [])
            tail4 = round(sum(iv[-4:]) / max(1, len(iv[-4:])), 2) if iv else 0.0
            inner_mtu_after = mc.get("inner_mtu_bytes", 1360)
            assert tsum.get("receiver_stats_ok", False) and tsum.get("receiver_bytes", 0) > 0, f"stats incomplete: {tsum}"
            assert tail4 >= 10.0 and inner_mtu_after < 1360, f"mid-session PMTU did not recover: tail4={tail4} Mbps inner_mtu={inner_mtu_after} iv={iv}"
            assert mc.get("session_failures_total", 1) == 0, f"unexpected session failure during PMTU downgrade: {mc}"
            results["mid_session_pmtu_downgrade_1500_to_1380"] = {
                "ok": True, "tail4_mbps": tail4, "inner_mtu_after": inner_mtu_after, "interval_mbps": iv,
            }
            print(f"[PREFLIGHT PASS] mid_session_pmtu_downgrade_1500_to_1380: recovered to {tail4} Mbps, inner_mtu={int(inner_mtu_after)}B", flush=True)

        (self.out_dir / "preflight.json").write_text(json.dumps(results, indent=2) + "\n")
        print("=== ALL PREFLIGHT GATES PASSED ===\n", flush=True)

    # ========================================================================
    # Single-Run Executors
    # ========================================================================

    def run_tcp_case(
        self,
        run_id,
        suite,
        contender,
        rate_mbit,
        rtt_ms,
        fwd_loss_spec,
        rev_loss_spec,
        streams,
        duration_s,
        seed_id=1,
        mtu=1280,
        tuned_buffers=True,
        tcp_rate_mbps=0.0,
        run_rpc=False,
        competing_cubic=False,
        time_varying=False,
        mid_pmtu_downgrade=False,
        capture_ptb=False,
    ):
        if run_id in self.completed:
            print(f"[SKIP] {run_id}", flush=True)
            return

        fwd_seed, rev_seed = SEED_PAIRS.get(seed_id, (0x51A00001 + seed_id, 0x92B00002 + seed_id))
        half_delay = rtt_ms // 2
        limit_pkts = 4000 if rtt_ms >= 150 else 2000
        if rate_mbit == 0 and rtt_ms > 0:
            limit_pkts = 100000

        with tempfile.TemporaryDirectory(prefix="hgrun_") as tmp_dir:
            with NetnsRig(run_id, tuned_buffers=tuned_buffers) as rig:
                configure_netem(rig.ns_r, "veth_rs", delay_ms=half_delay, rate_mbit=rate_mbit,
                                limit_pkts=limit_pkts, loss_spec=fwd_loss_spec, seed=fwd_seed)
                configure_netem(rig.ns_r, "veth_rc", delay_ms=half_delay, rate_mbit=rate_mbit,
                                limit_pkts=limit_pkts, loss_spec=rev_loss_spec, seed=rev_seed)

                s_proc, c_proc, target_ip, is_hg, logs, ready_ms = start_tunnel(
                    rig, contender, self.bins, self.creds, tmp_dir, mtu=mtu
                )
                if ready_ms is None:
                    self.save_failure(run_id, logs, "tunnel failed to become ready (ping timeout)")
                    self.record({
                        "run_id": run_id, "suite": suite, "contender": contender,
                        "rate_mbit": rate_mbit, "rtt_ms": rtt_ms,
                        "fwd_loss": fwd_loss_spec or "0%", "rev_loss": rev_loss_spec or "0%",
                        "streams": streams, "duration_s": duration_s, "seed_id": seed_id,
                        "mtu": mtu, "status": "fail_tunnel_ready",
                    })
                    return

                # Allow HG background 1280B MTU verification to settle on higher-MTU runs
                if is_hg and (mtu > 1280 or contender.endswith("-mtu1380")):
                    time.sleep(0.35)

                rig.spawn(rig.ns_s, [self.bins["benchtool"], "tcp-server", "-listen", ":5201", "-ctl", ":5202"])
                if run_rpc:
                    rig.spawn(rig.ns_s, [self.bins["benchtool"], "rpc-server", "-listen", ":5401"])
                if competing_cubic:
                    rig.spawn(rig.ns_s, [self.bins["benchtool"], "tcp-server", "-listen", ":5211", "-ctl", ":5212"])
                time.sleep(0.15)

                ptb_dump_proc = None
                ptb_pcap = Path(tmp_dir) / "ptb_hg0.txt"
                if capture_ptb and is_hg:
                    ptb_dump_proc = rig.spawn(
                        rig.ns_c,
                        ["tcpdump", "-n", "-i", "hg0", "-c", "80", "icmp or tcp"],
                        ptb_pcap,
                    )
                    time.sleep(0.1)

                tc_fwd_0 = read_tc_stats(rig.ns_r, "veth_rs")
                tc_rev_0 = read_tc_stats(rig.ns_r, "veth_rc")
                if_fwd_0 = read_if_stats(rig.ns_r, "veth_rs")
                if_rev_0 = read_if_stats(rig.ns_r, "veth_rc")
                c_cpu_0, _ = read_proc_cpu_rss(c_proc.pid) if c_proc else (0.0, 0)
                s_cpu_0, _ = read_proc_cpu_rss(s_proc.pid) if s_proc else (0.0, 0)
                host_cpu_0 = read_host_cpu_busy_s()
                m_c_0 = scrape_hg_metrics(rig.ns_c, 9090) if is_hg else {}
                m_s_0 = scrape_hg_metrics(rig.ns_s, 9091) if is_hg else {}

                stop_mon = threading.Event()
                peak_backlog = {"fwd_pkts": 0, "rev_pkts": 0}
                metrics_trace = []
                phase_rx_snaps = {}

                def read_server_rx_bytes():
                    code = "import json,urllib.request; print(json.loads(urllib.request.urlopen('http://127.0.0.1:5202/stats',timeout=1).read().decode()).get('rx_bytes',0))"
                    r = sh(netns_cmd(rig.ns_s, ["python3", "-c", code]), check=False)
                    try:
                        return int(r.stdout.strip())
                    except Exception:
                        return 0

                def monitor_loop():
                    t_start = time.time()
                    phase = 0
                    pmtu_dropped = False
                    while not stop_mon.is_set():
                        elapsed = time.time() - t_start
                        tf = read_tc_stats(rig.ns_r, "veth_rs")
                        tr = read_tc_stats(rig.ns_r, "veth_rc")
                        if tf["backlog_pkts"] > peak_backlog["fwd_pkts"]:
                            peak_backlog["fwd_pkts"] = tf["backlog_pkts"]
                        if tr["backlog_pkts"] > peak_backlog["rev_pkts"]:
                            peak_backlog["rev_pkts"] = tr["backlog_pkts"]
                        if time_varying:
                            if phase == 0 and elapsed >= 15.0:
                                phase = 1
                                phase_rx_snaps["t15_bytes"] = read_server_rx_bytes()
                                phase_rx_snaps["t15_s"] = elapsed
                                configure_netem(rig.ns_r, "veth_rs", delay_ms=half_delay, rate_mbit=rate_mbit,
                                                limit_pkts=limit_pkts, loss_spec="loss random 10%", seed=fwd_seed)
                                configure_netem(rig.ns_r, "veth_rc", delay_ms=half_delay, rate_mbit=rate_mbit,
                                                limit_pkts=limit_pkts, loss_spec="loss random 10%", seed=rev_seed)
                            elif phase == 1 and elapsed >= 30.0:
                                phase = 2
                                phase_rx_snaps["t30_bytes"] = read_server_rx_bytes()
                                phase_rx_snaps["t30_s"] = elapsed
                                configure_netem(rig.ns_r, "veth_rs", delay_ms=half_delay, rate_mbit=rate_mbit,
                                                limit_pkts=limit_pkts, loss_spec=None, seed=None)
                                configure_netem(rig.ns_r, "veth_rc", delay_ms=half_delay, rate_mbit=rate_mbit,
                                                limit_pkts=limit_pkts, loss_spec=None, seed=None)
                            if is_hg:
                                mc = scrape_hg_metrics(rig.ns_c, 9090)
                                metrics_trace.append({
                                    "t_s": round(elapsed, 2), "phase": phase,
                                    "tx_pkts": mc.get("tx_packets_total", 0),
                                    "outer_tx_pkts": mc.get("outer_tx_packets_total", 0),
                                    "fec_shards": mc.get("fec_shards_sent_total", 0),
                                    "fec_recov": mc.get("fec_packets_recovered_total", 0),
                                    "lost": mc.get("packets_lost_total", 0),
                                })
                        if mid_pmtu_downgrade:
                            if not pmtu_dropped and elapsed >= 6.0:
                                pmtu_dropped = True
                                sh(netns_cmd(rig.ns_r, ["ip", "link", "set", "veth_rs", "mtu", "1380"]))
                                sh(netns_cmd(rig.ns_s, ["ip", "link", "set", "veth_s", "mtu", "1380"]))
                            if is_hg:
                                mc = scrape_hg_metrics(rig.ns_c, 9090)
                                metrics_trace.append({
                                    "t_s": round(elapsed, 2), "pmtu_dropped": pmtu_dropped,
                                    "inner_mtu": mc.get("inner_mtu_bytes", 0),
                                    "ptb": mc.get("icmp_packet_too_big_total", 0),
                                    "session_failures": mc.get("session_failures_total", 0),
                                })
                        stop_mon.wait(0.5 if not (time_varying or mid_pmtu_downgrade) else 1.0)

                mon_thr = threading.Thread(target=monitor_loop, daemon=True)
                mon_thr.start()

                rpc_json_path = Path(tmp_dir) / "rpc.json"
                rpc_csv_path = self.per_sec_dir / f"{run_id}_rpc.csv"
                rpc_proc = None
                if run_rpc:
                    rpc_proc = subprocess.Popen(
                        netns_cmd(rig.ns_c, [
                            self.bins["benchtool"], "rpc-client",
                            "-target", f"{target_ip}:5401",
                            "-duration", f"{duration_s}s",
                            "-interval-ms", "100",
                            "-timeout-ms", "2000",
                            "-csv", str(rpc_csv_path),
                            "-summary-json", str(rpc_json_path),
                        ]),
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    )

                comp_json_path = Path(tmp_dir) / "competing.json"
                comp_csv_path = self.per_sec_dir / f"{run_id}_competing.csv"
                comp_proc = None
                if competing_cubic:
                    comp_proc = subprocess.Popen(
                        netns_cmd(rig.ns_c, [
                            self.bins["benchtool"], "tcp-client",
                            "-target", "10.99.2.2:5211",
                            "-ctl", "http://10.99.2.2:5212",
                            "-streams", "1",
                            "-duration", str(duration_s),
                            "-per-sec-csv", str(comp_csv_path),
                            "-summary-json", str(comp_json_path),
                        ]),
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    )

                per_sec_csv = self.per_sec_dir / f"{run_id}.csv"
                sum_json = Path(tmp_dir) / "tcp_summary.json"
                tcp_cmd = [
                    self.bins["benchtool"], "tcp-client",
                    "-target", f"{target_ip}:5201",
                    "-ctl", f"http://{target_ip}:5202",
                    "-streams", str(streams),
                    "-duration", str(duration_s),
                    "-rate-mbps", str(tcp_rate_mbps),
                    "-connect-timeout", "10s",
                    "-per-sec-csv", str(per_sec_csv),
                    "-summary-json", str(sum_json),
                ]
                tcp_res = sh(netns_cmd(rig.ns_c, tcp_cmd), check=False, timeout=duration_s + 30)

                if rpc_proc:
                    rpc_proc.wait(timeout=15)
                if comp_proc:
                    comp_proc.wait(timeout=15)

                stop_mon.set()
                mon_thr.join(timeout=2.0)

                tc_fwd_1 = read_tc_stats(rig.ns_r, "veth_rs")
                tc_rev_1 = read_tc_stats(rig.ns_r, "veth_rc")
                if_fwd_1 = read_if_stats(rig.ns_r, "veth_rs")
                if_rev_1 = read_if_stats(rig.ns_r, "veth_rc")
                c_cpu_1, c_rss_kib = read_proc_cpu_rss(c_proc.pid) if c_proc else (0.0, 0)
                s_cpu_1, s_rss_kib = read_proc_cpu_rss(s_proc.pid) if s_proc else (0.0, 0)
                host_cpu_1 = read_host_cpu_busy_s()
                m_c_1 = scrape_hg_metrics(rig.ns_c, 9090) if is_hg else {}
                m_s_1 = scrape_hg_metrics(rig.ns_s, 9091) if is_hg else {}

                ptb_summary = None
                if capture_ptb and ptb_dump_proc:
                    if ptb_dump_proc.poll() is None:
                        ptb_dump_proc.terminate()
                        try:
                            ptb_dump_proc.wait(timeout=1.0)
                        except Exception:
                            pass
                    txt = ptb_pcap.read_text() if ptb_pcap.exists() else ""
                    ptb_lines = [l for l in txt.splitlines() if "unreachable" in l or "need to frag" in l or "ICMP" in l]
                    tcp_lens = [int(m) for m in re.findall(r"length (\d+)", txt) if int(m) > 0]
                    ptb_summary = {
                        "ptb_lines_count": len(ptb_lines),
                        "ptb_sample": ptb_lines[:3],
                        "tcp_pkt_lens_max": max(tcp_lens) if tcp_lens else 0,
                        "tcp_pkt_lens_p50": sorted(tcp_lens)[len(tcp_lens) // 2] if tcp_lens else 0,
                    }

                if not sum_json.exists():
                    self.save_failure(run_id, logs, f"benchtool failed rc={tcp_res.returncode} stderr={tcp_res.stderr}")
                    self.record({
                        "run_id": run_id, "suite": suite, "contender": contender,
                        "status": "fail_tcp_client", "error": tcp_res.stderr[-400:],
                    })
                    return

                tsum = json.loads(sum_json.read_text())
                bytes_acked = tsum.get("sender_bytes_acked", 0)
                receiver_bytes = tsum.get("receiver_bytes", 0)
                receiver_stats_ok = bool(tsum.get("receiver_stats_ok", receiver_bytes > 0))
                if not receiver_stats_ok:
                    local_rx = read_server_rx_bytes()
                    if local_rx > 0 or bytes_acked == 0 or mid_pmtu_downgrade:
                        receiver_bytes = local_rx
                        receiver_stats_ok = True
                is_l4_proxy = contender.startswith("hy2-")
                gb_acked = bytes_acked / 1e9 if bytes_acked > 0 else 0.0
                gb_received = receiver_bytes / 1e9 if receiver_bytes > 0 else 0.0
                effective_gb = gb_received if (is_l4_proxy and gb_received > 0) else gb_acked
                receiver_mbps = round(receiver_bytes * 8.0 / (float(duration_s) * 1e6), 3) if duration_s > 0 else 0.0
                full_mbps = tsum.get("full_mbps", 0)
                delivered_mbps = receiver_mbps if is_l4_proxy else full_mbps

                outer_fwd_bytes = max(0, if_fwd_1["tx_bytes"] - if_fwd_0["tx_bytes"])
                outer_rev_bytes = max(0, if_rev_1["tx_bytes"] - if_rev_0["tx_bytes"])
                outer_total_bytes = outer_fwd_bytes + outer_rev_bytes
                c_cpu_delta = max(0.0, c_cpu_1 - c_cpu_0)
                s_cpu_delta = max(0.0, s_cpu_1 - s_cpu_0)
                host_cpu_delta = max(0.0, host_cpu_1 - host_cpu_0)

                effective_mtu = 1420 if contender.endswith("-mtu1420") else (1380 if contender.endswith("-mtu1380") else mtu)
                connected = (tsum.get("connected_streams", 0) == streams)
                stats_complete = receiver_stats_ok and (bytes_acked == 0 or receiver_bytes > 0 or mid_pmtu_downgrade)
                assertion_passed = True
                assertion_reason = ""
                if bytes_acked == 0:
                    assertion_passed = False
                    assertion_reason = "zero_sender_bytes_acked"
                elif mid_pmtu_downgrade and is_hg:
                    iv = tsum.get("interval_mbps", [])
                    tail4 = sum(iv[-4:]) / max(1, len(iv[-4:])) if iv else 0.0
                    trace_mtus = [
                        t["inner_mtu"] for t in metrics_trace
                        if t.get("pmtu_dropped") and t.get("inner_mtu", 0) > 0
                    ]
                    if m_c_1.get("inner_mtu_bytes", 0) > 0:
                        trace_mtus.append(m_c_1["inner_mtu_bytes"])
                    min_inner = min(trace_mtus) if trace_mtus else effective_mtu
                    if tail4 < 5.0:
                        assertion_passed = False
                        assertion_reason = f"mid_pmtu_downgrade_not_recovered(tail4={tail4:.2f}Mbps)"
                    elif min_inner >= effective_mtu:
                        assertion_passed = False
                        assertion_reason = f"mid_pmtu_downgrade_inner_mtu_unchanged({min_inner})"
                if connected and stats_complete and assertion_passed:
                    status = "ok"
                elif not connected:
                    status = "partial_or_fail"
                elif not stats_complete:
                    status = "fail_stats"
                else:
                    status = "fail_assertion"

                rec = {
                    "run_id": run_id,
                    "suite": suite,
                    "contender": contender,
                    "is_l4_proxy": is_l4_proxy,
                    "rate_mbit": rate_mbit,
                    "rtt_ms": rtt_ms,
                    "fwd_loss": fwd_loss_spec or "0%",
                    "rev_loss": rev_loss_spec or "0%",
                    "streams": streams,
                    "duration_s": duration_s,
                    "seed_id": seed_id,
                    "fwd_seed": hex(fwd_seed),
                    "rev_seed": hex(rev_seed),
                    "mtu": effective_mtu,
                    "tuned_buffers": tuned_buffers,
                    "tcp_rate_mbps": tcp_rate_mbps,
                    "connected": connected,
                    "stats_complete": stats_complete,
                    "receiver_stats_ok": receiver_stats_ok,
                    "receiver_stats_error": tsum.get("receiver_stats_error", ""),
                    "assertion_passed": assertion_passed,
                    "assertion_reason": assertion_reason,
                    "status": status,
                    "tunnel_ready_ms": ready_ms,
                    "tcp_connect_median_ms": tsum.get("connect_median_ms", 0),
                    "tcp_connect_max_ms": tsum.get("connect_max_ms", 0),
                    "failed_streams": tsum.get("failed_streams", 0),
                    "sender_bytes_acked": bytes_acked,
                    "receiver_bytes": receiver_bytes,
                    "rx_tx_ratio": tsum.get("rx_tx_ratio", 0),
                    "full_mbps": full_mbps,
                    "receiver_mbps": receiver_mbps,
                    "delivered_mbps": delivered_mbps,
                    "first_8s_mbps": tsum.get("first_8s_mbps", 0),
                    "last_half_mbps": tsum.get("last_half_mbps", 0),
                    "last_8s_mbps": tsum.get("last_8s_mbps", 0),
                    "total_retrans": tsum.get("total_retrans", 0),
                    "avg_rtt_ms": None if is_l4_proxy else tsum.get("avg_rtt_ms", 0),
                    "local_tcp_rtt_ms": tsum.get("avg_rtt_ms", 0) if is_l4_proxy else None,
                    "p95_rtt_ms": None if is_l4_proxy else tsum.get("p95_rtt_ms", 0),
                    "avg_cwnd_pkts": tsum.get("avg_cwnd_pkts", 0),
                    "max_cwnd_pkts": tsum.get("max_cwnd_pkts", 0),
                    "avg_mss_bytes": tsum.get("avg_mss_bytes", 0),
                    "min_mss_bytes": tsum.get("min_mss_bytes", 0),
                    "interval_mbps": tsum.get("interval_mbps", []),
                    "client_cpu_s": round(c_cpu_delta, 3),
                    "server_cpu_s": round(s_cpu_delta, 3),
                    "host_cpu_s": round(host_cpu_delta, 3),
                    "client_peak_rss_kib": c_rss_kib,
                    "server_peak_rss_kib": s_rss_kib,
                    "cpu_sec_per_gb": round((c_cpu_delta + s_cpu_delta) / effective_gb, 2) if (effective_gb > 1e-4 and (c_proc or s_proc)) else None,
                    "host_cpu_sec_per_gb": round(host_cpu_delta / effective_gb, 2) if effective_gb > 1e-4 else None,
                    "outer_fwd_bytes": outer_fwd_bytes,
                    "outer_rev_bytes": outer_rev_bytes,
                    "outer_gb_per_gb": round((outer_total_bytes / 1e9) / effective_gb, 3) if effective_gb > 1e-4 else None,
                    "router_fwd_dropped": max(0, tc_fwd_1["dropped"] - tc_fwd_0["dropped"]),
                    "router_rev_dropped": max(0, tc_rev_1["dropped"] - tc_rev_0["dropped"]),
                    "router_fwd_peak_backlog_pkts": peak_backlog["fwd_pkts"],
                    "router_rev_peak_backlog_pkts": peak_backlog["rev_pkts"],
                    "per_sec_csv": f"raw/per_sec/{run_id}.csv",
                }
                if time_varying and "t15_bytes" in phase_rx_snaps and "t30_bytes" in phase_rx_snaps:
                    b15 = phase_rx_snaps["t15_bytes"]
                    b30 = phase_rx_snaps["t30_bytes"]
                    t15 = max(1.0, phase_rx_snaps.get("t15_s", 15.0))
                    t30 = max(t15 + 1.0, phase_rx_snaps.get("t30_s", 30.0))
                    t45 = max(t30 + 1.0, float(duration_s))
                    rec["timevar_rx_phases"] = {
                        "phase0_mbps": round(b15 * 8.0 / (t15 * 1e6), 2),
                        "phase1_mbps": round(max(0, b30 - b15) * 8.0 / ((t30 - t15) * 1e6), 2),
                        "phase2_mbps": round(max(0, receiver_bytes - b30) * 8.0 / ((t45 - t30) * 1e6), 2),
                    }
                if is_hg:
                    rec["hg_client_metrics"] = diff_metrics(m_c_0, m_c_1)
                    rec["hg_server_metrics"] = diff_metrics(m_s_0, m_s_1)
                if run_rpc and rpc_json_path.exists():
                    rec["rpc"] = json.loads(rpc_json_path.read_text())
                if competing_cubic and comp_json_path.exists():
                    rec["competing_cubic"] = json.loads(comp_json_path.read_text())
                if metrics_trace:
                    trace_path = self.per_sec_dir / f"{run_id}_trace.json"
                    trace_path.write_text(json.dumps(metrics_trace, indent=2))
                    rec["metrics_trace"] = f"raw/per_sec/{run_id}_trace.json"
                if ptb_summary:
                    rec["ptb_capture"] = ptb_summary
                if rec["status"] != "ok":
                    self.save_failure(run_id, logs, f"status={rec['status']} err={tsum.get('error','')}")

                self.record(rec)

    def run_udp_tail_case(self, run_id, contender, rtt_ms, loss_pct, seed_id=1):
        if run_id in self.completed:
            print(f"[SKIP] {run_id}", flush=True)
            return
        fwd_seed, rev_seed = SEED_PAIRS[seed_id]
        loss_spec = f"loss random {loss_pct}%" if loss_pct > 0 else None
        with tempfile.TemporaryDirectory(prefix="hgtail_") as tmp_dir:
            with NetnsRig(run_id, tuned_buffers=True) as rig:
                configure_netem(rig.ns_r, "veth_rs", delay_ms=rtt_ms // 2, rate_mbit=150,
                                limit_pkts=2000, loss_spec=loss_spec, seed=fwd_seed)
                configure_netem(rig.ns_r, "veth_rc", delay_ms=rtt_ms // 2, rate_mbit=150,
                                limit_pkts=2000, loss_spec=loss_spec, seed=rev_seed)
                s_proc, c_proc, target_ip, is_hg, logs, ready_ms = start_tunnel(
                    rig, contender, self.bins, self.creds, tmp_dir, mtu=1280
                )
                if ready_ms is None:
                    self.save_failure(run_id, logs, "tunnel not ready for udp tail")
                    self.record({"run_id": run_id, "suite": "special_tail", "contender": contender, "status": "fail_tunnel_ready"})
                    return
                rig.spawn(rig.ns_s, [self.bins["benchtool"], "udp-server", "-listen", ":5301", "-ctl", ":5302"])
                time.sleep(0.15)
                if loss_pct > 0:
                    sh(netns_cmd(rig.ns_c, [
                        self.bins["benchtool"], "udp-client", "-mode", "preheat",
                        "-target", f"{target_ip}:5301", "-rate-mbps", "10", "-duration", "2s", "-pkt-size", "900",
                    ]), check=False)
                    time.sleep(0.2)
                tail_json = Path(tmp_dir) / "tail.json"
                sh(netns_cmd(rig.ns_c, [
                    self.bins["benchtool"], "udp-client", "-mode", "tail",
                    "-target", f"{target_ip}:5301", "-ctl", f"http://{target_ip}:5302",
                    "-count", "200", "-interval-ms", "2", "-pkt-size", "900",
                    "-silence-ms", "1200", "-summary-json", str(tail_json),
                ]), check=False)
                tsum = json.loads(tail_json.read_text()) if tail_json.exists() else {}
                stats_ok = bool(tsum) and tsum.get("sent", 0) > 0
                assert_ok = stats_ok and tsum.get("unique_received", tsum.get("received", 0)) > 0
                rec = {
                    "run_id": run_id, "suite": "special_tail", "contender": contender,
                    "rtt_ms": rtt_ms, "loss_pct": loss_pct, "seed_id": seed_id,
                    "connected": True, "stats_complete": stats_ok, "assertion_passed": assert_ok,
                    "status": "ok" if assert_ok else "fail", "tail": tsum,
                }
                self.record(rec)

    # ========================================================================
    # Benchmark Suites
    # ========================================================================

    def run_calibration(self):
        print("\n=== SUITE 1: Direct Unencapsulated Calibration ===", flush=True)
        write_sysctl("net.core.rmem_max", TUNED_CORE_MAX)
        write_sysctl("net.core.wmem_max", TUNED_CORE_MAX)
        with NetnsRig("cal_rtt", tuned_buffers=True) as rig:
            rtt_checks = {}
            for rtt in (40, 200):
                configure_netem(rig.ns_r, "veth_rs", delay_ms=rtt // 2, rate_mbit=150, limit_pkts=4000)
                configure_netem(rig.ns_r, "veth_rc", delay_ms=rtt // 2, rate_mbit=150, limit_pkts=4000)
                p_fwd = sh(netns_cmd(rig.ns_c, ["ping", "-c", "10", "-i", "0.05", "10.99.2.2"])).stdout
                p_rev = sh(netns_cmd(rig.ns_s, ["ping", "-c", "10", "-i", "0.05", "10.99.1.2"])).stdout
                rtt_checks[f"{rtt}ms"] = {
                    "c_to_s": p_fwd.strip().splitlines()[-1],
                    "s_to_c": p_rev.strip().splitlines()[-1],
                }
            (self.out_dir / "calibration_rtt.json").write_text(json.dumps(rtt_checks, indent=2) + "\n")
            print("Empty RTT checks:", rtt_checks, flush=True)

        for rate, rtt in [(150, 40), (150, 200)]:
            for st in (1, 4):
                self.run_tcp_case(f"cal_direct_{rate}M_{rtt}ms_{st}S", "calibration", "direct",
                                  rate, rtt, None, None, st, 8, seed_id=1)

    def run_unthrottled(self):
        print("\n=== SUITE 2: Unthrottled Peak Throughput & Salamander Overhead ===", flush=True)
        write_sysctl("net.core.rmem_max", TUNED_CORE_MAX)
        write_sysctl("net.core.wmem_max", TUNED_CORE_MAX)

        contenders_0ms = [
            "direct", "wg-kernel", "wg-kernel-mtu1420", "wg-go",
            "wg-quic", "wg-quic-sal",
            "hy2-bbr", "hy2-bbr-sal", "hy2-brutal-10g", "hy2-brutal-10g-sal",
            "hg-bbr", "hg-bbr-sal", "hg-bbr-mtu1380", "hg-bbr-gso",
            "hg-brutal-10g", "hg-brutal-10g-sal",
        ]
        seed2_skip = {
            "wg-kernel-mtu1420", "wg-quic-sal",
            "hy2-bbr-sal", "hy2-brutal-10g-sal",
            "hg-bbr-mtu1380", "hg-brutal-10g-sal",
        }
        for seed in (1, 2):
            order = list(contenders_0ms)
            random.Random(9000 + seed).shuffle(order)
            for c in order:
                for st in (1, 4):
                    if seed == 2 and c in seed2_skip:
                        continue
                    self.run_tcp_case(f"peak_0ms_{c}_{st}S_s{seed}", "unthrottled", c,
                                      0, 0, None, None, st, 7, seed_id=seed, mtu=1280)

        contenders_40ms = [
            "direct", "wg-kernel", "wg-kernel-mtu1420", "wg-go",
            "wg-quic", "hy2-bbr", "hy2-brutal-10g",
            "hg-bbr", "hg-bbr-sal", "hg-bbr-gso", "hg-brutal-10g",
        ]
        for c in contenders_40ms:
            for st in (1, 4):
                self.run_tcp_case(f"peak_40ms_{c}_{st}S_s1", "unthrottled", c,
                                  0, 40, None, None, st, 9, seed_id=1, mtu=1280)

    def run_main_matrix(self):
        print("\n=== SUITE 3: WAN Loss & Latency Matrix (HysteriaGuard vs All Baselines) ===", flush=True)
        write_sysctl("net.core.rmem_max", TUNED_CORE_MAX)
        write_sysctl("net.core.wmem_max", TUNED_CORE_MAX)

        core_contenders = [
            "wg-kernel", "wg-go", "wg-quic",
            "hy2-bbr", "hy2-brutal",
            "hg-bbr", "hg-bbr-sal", "hg-brutal", "hg-brutal-sal",
        ]
        extra_sal_contenders = ["wg-quic-sal", "hy2-bbr-sal", "hy2-brutal-sal"]
        conditions = [
            # (rate, rtt, loss_pct, dur_1s, dur_4s)
            (150, 40, 0, 10, 8),
            (150, 40, 2, 10, 8),
            (150, 40, 5, 10, 8),
            (150, 40, 10, 10, 8),
            (150, 40, 15, 10, 8),
            (150, 200, 0, 12, 9),
            (150, 200, 5, 12, 9),
            (150, 200, 10, 12, 9),
            (150, 200, 15, 12, 9),
        ]
        sal_cells = {(40, 0), (40, 5), (40, 15), (200, 0), (200, 10)}
        wg1420_cells = {(40, 0), (40, 5), (40, 10), (200, 0), (200, 5)}

        # 1-Stream paired runs
        for rate, rtt, loss, dur1, _ in conditions:
            loss_spec = f"loss random {loss}%" if loss > 0 else None
            for seed in (1, 2):
                order = list(core_contenders)
                if seed == 1 and (rtt, loss) in sal_cells:
                    order.extend(extra_sal_contenders)
                if seed == 1 and (rtt, loss) in wg1420_cells:
                    order.append("wg-kernel-mtu1420")
                if seed == 1 and loss == 0:
                    order.append("hg-bbr-gso")
                if loss in (10, 15):
                    order.append("hg-bbr-fecwarmup")
                random.Random(rate * 1000 + rtt * 10 + loss + seed * 97).shuffle(order)
                for c in order:
                    if seed == 2 and c.endswith("-sal"):
                        continue
                    rid = f"main_{rate}M_{rtt}ms_L{loss}_{c}_1S_s{seed}"
                    self.run_tcp_case(rid, "main_1s", c, rate, rtt, loss_spec, loss_spec, 1, dur1, seed_id=seed)

        # 4-Stream paired runs (Seed 1)
        for rate, rtt, loss, _, dur4 in conditions:
            loss_spec = f"loss random {loss}%" if loss > 0 else None
            order = list(core_contenders)
            if (rtt, loss) in sal_cells:
                order.extend(extra_sal_contenders)
            if (rtt, loss) in wg1420_cells:
                order.append("wg-kernel-mtu1420")
            if loss == 0:
                order.append("hg-bbr-gso")
            if loss in (10, 15):
                order.append("hg-bbr-fecwarmup")
            random.Random(rate * 2000 + rtt * 20 + loss + 1).shuffle(order)
            for c in order:
                if c in ("hg-bbr-sal", "hg-brutal-sal") and (rtt, loss) not in sal_cells:
                    continue
                rid = f"main_{rate}M_{rtt}ms_L{loss}_{c}_4S_s1"
                self.run_tcp_case(rid, "main_4s", c, rate, rtt, loss_spec, loss_spec, 4, dur4, seed_id=1)

    def run_specials(self):
        write_sysctl("net.core.rmem_max", TUNED_CORE_MAX)
        write_sysctl("net.core.wmem_max", TUNED_CORE_MAX)

        print("\n=== SUITE 4: Special Scenarios (Asymmetric, Burst, Dynamic, RPC, Shared CUBIC, Tail UDP, MTU 1360) ===", flush=True)
        active = ["wg-kernel", "wg-go", "wg-quic", "hy2-bbr", "hy2-brutal", "hg-bbr", "hg-brutal"]

        # Asymmetric loss & Burst loss (gemodel ~5%, avg burst 4)
        for label, fl, rl in [("fwd5_rev0", "loss random 5%", None), ("fwd0_rev5", None, "loss random 5%")]:
            for c in active:
                self.run_tcp_case(f"sp_asym_{label}_{c}_1S_s1", "special_asym", c,
                                  150, 40, fl, rl, 1, 10, seed_id=1)

        burst_spec = "loss gemodel 1.316% 25% 100% 0%"
        for c in active:
            self.run_tcp_case(f"sp_burst5pct_len4_{c}_1S_s1", "special_burst", c,
                              150, 40, burst_spec, burst_spec, 1, 10, seed_id=1)

        # Time-varying 0% -> 10% -> 0% (45s single persistent conn)
        for c in active:
            self.run_tcp_case(f"sp_timevar_0_10_0_{c}_1S_s1", "special_timevar", c,
                              150, 40, None, None, 1, 45, seed_id=1, time_varying=True)

        # Interactive RPC under load (0% and 5% loss)
        for loss in (0, 5):
            loss_spec = f"loss random {loss}%" if loss > 0 else None
            for c in ["wg-kernel", "wg-go", "wg-quic", "hy2-bbr", "hy2-brutal", "hg-bbr", "hg-bbr-sal", "hg-brutal"]:
                self.run_tcp_case(f"sp_rpc_fullload_L{loss}_{c}_s1", "special_rpc", c,
                                  150, 40, loss_spec, loss_spec, 1, 10, seed_id=1, tcp_rate_mbps=0.0, run_rpc=True)
                if loss == 0:
                    self.run_tcp_case(f"sp_rpc_fixed60M_L0_{c}_s1", "special_rpc", c,
                                      150, 40, None, None, 1, 10, seed_id=1, tcp_rate_mbps=60.0, run_rpc=True)

        # Shared bottleneck with competing plain Linux CUBIC flow
        for loss in (0, 5):
            loss_spec = f"loss random {loss}%" if loss > 0 else None
            for c in active:
                self.run_tcp_case(f"sp_shared_L{loss}_{c}_s1", "special_shared", c,
                                  150, 40, loss_spec, loss_spec, 1, 10, seed_id=1, competing_cubic=True)

        # Short UDP burst -> silence (tail packet delivery verifying active 25ms FEC flush)
        for loss in (0, 5, 10):
            for c in ["wg-kernel", "wg-go", "wg-quic", "hy2-bbr", "hy2-bbr-sal", "hg-bbr", "hg-bbr-sal"]:
                self.run_udp_tail_case(f"sp_tail_L{loss}_{c}_s1", c, 40, loss, seed_id=1)

        # MTU 1360 & Mid-transfer outer path MTU drop (1500 -> 1380)
        for loss in (0, 5):
            loss_spec = f"loss random {loss}%" if loss > 0 else None
            self.run_tcp_case(f"sp_mtu1360_L{loss}_hg-brutal_1S_s1", "special_mtu", "hg-brutal",
                              150, 40, loss_spec, loss_spec, 1, 10, seed_id=1, mtu=1360, capture_ptb=True)
        for c in ["hg-bbr", "wg-kernel", "wg-quic", "hy2-bbr"]:
            self.run_tcp_case(f"sp_mid_pmtu_downgrade_{c}_s1", "special_pmtu_drop", c,
                              150, 40, None, None, 1, 16, seed_id=1, mtu=1360, mid_pmtu_downgrade=True)

    def write_summary_csv(self):
        if not self.runs_jsonl.exists():
            return
        rows = [json.loads(l) for l in self.runs_jsonl.read_text().splitlines() if l.strip()]
        fields = [
            "run_id", "suite", "contender", "is_l4_proxy", "rate_mbit", "rtt_ms", "fwd_loss", "rev_loss",
            "streams", "duration_s", "seed_id", "mtu",
            "connected", "stats_complete", "assertion_passed", "assertion_reason", "status",
            "tunnel_ready_ms", "tcp_connect_median_ms", "failed_streams",
            "sender_bytes_acked", "receiver_bytes", "rx_tx_ratio",
            "full_mbps", "receiver_mbps", "delivered_mbps", "first_8s_mbps", "last_half_mbps", "last_8s_mbps",
            "total_retrans", "avg_rtt_ms", "local_tcp_rtt_ms", "p95_rtt_ms",
            "avg_cwnd_pkts", "max_cwnd_pkts", "avg_mss_bytes", "min_mss_bytes",
            "client_cpu_s", "server_cpu_s", "host_cpu_s",
            "client_peak_rss_kib", "server_peak_rss_kib",
            "cpu_sec_per_gb", "host_cpu_sec_per_gb", "outer_gb_per_gb",
            "router_fwd_dropped", "router_rev_dropped",
            "router_fwd_peak_backlog_pkts", "router_rev_peak_backlog_pkts",
        ]
        out_csv = self.raw_dir / "runs_summary.csv"
        with open(out_csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            for r in rows:
                w.writerow(r)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work-dir", default="/dev/shm/hg-bench")
    ap.add_argument("--out-dir", default="/dev/shm/hg-bench/results")
    ap.add_argument("--repo-dir", default="")
    ap.add_argument("--go-bin", default="")
    ap.add_argument("--suites", default="preflight,calibration,unthrottled,main,specials",
                    help="Comma-separated suites: preflight,calibration,unthrottled,main,specials")
    args = ap.parse_args()

    orig_rmem = read_sysctl("net.core.rmem_max")
    orig_wmem = read_sysctl("net.core.wmem_max")
    t_start = time.time()
    runner = BenchRunner(args)
    suites = [s.strip() for s in args.suites.split(",") if s.strip()]
    try:
        if "preflight" in suites:
            runner.run_preflight()
        if "calibration" in suites:
            runner.run_calibration()
        if "unthrottled" in suites:
            runner.run_unthrottled()
        if "main" in suites:
            runner.run_main_matrix()
        if "specials" in suites:
            runner.run_specials()
    finally:
        write_sysctl("net.core.rmem_max", orig_rmem)
        write_sysctl("net.core.wmem_max", orig_wmem)
        runner.write_summary_csv()
        print(f"\nDONE in {(time.time()-t_start)/60.0:.2f} min. Restored rmem_max={orig_rmem} wmem_max={orig_wmem}.", flush=True)


if __name__ == "__main__":
    main()
