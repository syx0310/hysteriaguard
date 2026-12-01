#!/usr/bin/env python3
"""
Rigorous isolated-netns benchmark orchestrator for HysteriaGuard vs wg-quic.

Designed to run on a Linux host with passwordless sudo, producing reproducible
per-second CSV curves, paired netem PRNG seeds (via kernel TCA_NETEM_PRNG_SEED),
receiver-verified TCP_INFO bytes_acked, CPU-seconds/GB, peak RSS, outer wire
bytes/GB, router queue backlog/drops, and HysteriaGuard /metrics deltas.

Usage:
  sudo python3 run_rigorous_bench.py --work-dir /tmp/hg-rigorous \
      --out-dir /tmp/hg-rigorous/results --suites calibration,unthrottled
"""

import argparse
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
import urllib.request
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

CLIENT_PEER_ID = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
SERVER_PEER_ID = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
BENCH_TOKEN = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"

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
    "inner_mtu_bytes", "cwnd_bytes", "rtt_nanos",
]


def sh(cmd, check=True, capture=True, timeout=None, env=None):
    return subprocess.run(
        cmd,
        shell=isinstance(cmd, str),
        check=check,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        text=True,
        timeout=timeout,
        env=env,
    )


def netns_cmd(ns, args):
    return ["ip", "netns", "exec", ns] + args


def read_sysctl(key):
    p = Path("/proc/sys") / key.replace(".", "/")
    return p.read_text().strip()


def write_sysctl(key, val):
    p = Path("/proc/sys") / key.replace(".", "/")
    p.write_text(str(val) + "\n")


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
    gauge_keys = {"inner_mtu_bytes", "cwnd_bytes", "rtt_nanos"}
    for k in HG_METRIC_KEYS:
        if k in gauge_keys:
            if k in after:
                delta[k] = after[k]
        else:
            if k in after or k in before:
                delta[k] = after.get(k, 0) - before.get(k, 0)
    return delta


# ============================================================================
# Environment Setup: Certs, Keys, Config Generators
# ============================================================================

def prepare_credentials(work_dir, wg_quic_bin):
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
    tok.write_text(BENCH_TOKEN + "\n")
    os.chmod(tok, 0o600)

    wg_keys_path = cred_dir / "wg_keys.json"
    if not wg_keys_path.exists():
        c_priv = sh([str(wg_quic_bin), "genkey"]).stdout.strip()
        c_pub = subprocess.run([str(wg_quic_bin), "pubkey"], input=c_priv + "\n",
                               text=True, capture_output=True, check=True).stdout.strip()
        s_priv = sh([str(wg_quic_bin), "genkey"]).stdout.strip()
        s_pub = subprocess.run([str(wg_quic_bin), "pubkey"], input=s_priv + "\n",
                               text=True, capture_output=True, check=True).stdout.strip()
        wg_keys_path.write_text(json.dumps({
            "client_priv": c_priv, "client_pub": c_pub,
            "server_priv": s_priv, "server_pub": s_pub,
        }, indent=2))
    wg_keys = json.loads(wg_keys_path.read_text())
    return {"cert": str(cert), "key": str(key), "token": str(tok), "wg_keys": wg_keys}


def render_hg_configs(creds, mode, mtu=1280, brutal_rate="100 Mbps", sanitized=False):
    tok_ref = "file:<REDACTED_TOKEN_FILE>" if sanitized else f"file:{creds['token']}"
    cert_ref = "<REDACTED_CERT_PEM>" if sanitized else creds["cert"]
    key_ref = "<REDACTED_KEY_PEM>" if sanitized else creds["key"]
    bw_lines = ""
    if mode == "brutal":
        bw_lines = f'MaxTx = "{brutal_rate}"\nMaxRx = "{brutal_rate}"\n'

    server_cfg = f"""Version = 1

[Interface]
Name = "hg0"
Address = ["10.70.0.1/24"]
MTU = {mtu}
PeerID = "{SERVER_PEER_ID}"
ListenAddress = "10.99.2.2:4433"
AuthProfile = "masquerade-token"
TLSCertificate = "{cert_ref}"
TLSPrivateKey = "{key_ref}"

[Transport]
HandshakeTimeout = "10s"
IdleTimeout = "30s"
KeepAlive = "500ms"
IgnoreClientBandwidth = false
QueueBytes = 4194304
InboundQueueBytes = 4194304
MetricsListenAddress = "127.0.0.1:9091"

[[Peer]]
PeerID = "{CLIENT_PEER_ID}"
Role = "accept"
AuthProfile = "masquerade-token"
Token = "{tok_ref}"
AllowedIPs = ["10.70.0.2/32"]
SourceIPs = ["10.70.0.2/32"]
RoutesToPeer = ["10.70.0.1/32"]
RoutesByPeer = ["10.70.0.2/32"]
{bw_lines}FallbackCongestion = "bbr"
BBRProfile = "standard"
QueueBytes = 4194304
DuplicateSessionPolicy = "replace-old"
"""

    client_cfg = f"""Version = 1

[Interface]
Name = "hg0"
Address = ["10.70.0.2/24"]
MTU = {mtu}
PeerID = "{CLIENT_PEER_ID}"

[Transport]
HandshakeTimeout = "10s"
IdleTimeout = "30s"
KeepAlive = "500ms"
IgnoreClientBandwidth = false
QueueBytes = 4194304
InboundQueueBytes = 4194304
MetricsListenAddress = "127.0.0.1:9090"

[[Peer]]
PeerID = "{SERVER_PEER_ID}"
Role = "dial"
AuthProfile = "masquerade-token"
Endpoint = "10.99.2.2:4433"
ServerName = "bench.test"
CAFile = "{cert_ref}"
Token = "{tok_ref}"
AllowedIPs = ["10.70.0.1/32"]
SourceIPs = ["10.70.0.1/32"]
RoutesToPeer = ["10.70.0.2/32"]
RoutesByPeer = ["10.70.0.1/32"]
{bw_lines}FallbackCongestion = "bbr"
BBRProfile = "standard"
QueueBytes = 4194304
ReconnectMin = "1s"
ReconnectMax = "10s"
DuplicateSessionPolicy = "replace-old"
"""
    return server_cfg, client_cfg


def render_wgq_configs(creds, obfs="none", mtu=1280, sanitized=False):
    k = creds["wg_keys"]
    s_priv = "<REDACTED_SERVER_PRIVKEY>" if sanitized else k["server_priv"]
    c_priv = "<REDACTED_CLIENT_PRIVKEY>" if sanitized else k["client_priv"]
    s_pub = "<REDACTED_SERVER_PUBKEY>" if sanitized else k["server_pub"]
    c_pub = "<REDACTED_CLIENT_PUBKEY>" if sanitized else k["client_pub"]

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
AllowedIPs = 10.70.0.2/32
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
AllowedIPs = 10.70.0.1/32
PersistentKeepalive = 10
"""
    return server_cfg, client_cfg


# ============================================================================
# Isolated 3-Namespace Testbed Context Manager
# ============================================================================

class NetnsRig:
    def __init__(self, tag, tuned_buffers=True, outer_mtu=1500):
        suffix = f"{os.getpid()}_{int(time.time()*1000) % 100000}_{tag[:8]}"
        self.ns_c = f"hgc_{suffix}"
        self.ns_r = f"hgr_{suffix}"
        self.ns_s = f"hgs_{suffix}"
        self.tuned_buffers = tuned_buffers
        self.outer_mtu = outer_mtu
        self.procs = []

    def __enter__(self):
        for ns in (self.ns_c, self.ns_r, self.ns_s):
            sh(["ip", "netns", "add", ns])
            sh(netns_cmd(ns, ["ip", "link", "set", "lo", "up"]))

        # Create veth pairs: ns_c(veth_c) <-> ns_r(veth_rc), ns_r(veth_rs) <-> ns_s(veth_s)
        for stale in ("veth_c", "veth_rs"):
            sh(["ip", "link", "del", stale], check=False)
        sh(["ip", "link", "add", "veth_c", "type", "veth", "peer", "name", "veth_rc"])
        sh(["ip", "link", "add", "veth_rs", "type", "veth", "peer", "name", "veth_s"])
        sh(["ip", "link", "set", "veth_c", "netns", self.ns_c])
        sh(["ip", "link", "set", "veth_rc", "netns", self.ns_r])
        sh(["ip", "link", "set", "veth_rs", "netns", self.ns_r])
        sh(["ip", "link", "set", "veth_s", "netns", self.ns_s])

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

        for ns in (self.ns_c, self.ns_s):
            sh(netns_cmd(ns, ["sysctl", "-qw", "net.ipv4.tcp_no_metrics_save=1"]))
            sh(netns_cmd(ns, ["sysctl", "-qw", "net.ipv4.tcp_congestion_control=cubic"]))
            sh(netns_cmd(ns, ["sysctl", "-qw", "net.ipv4.tcp_ecn=2"]))
            if self.tuned_buffers:
                sh(netns_cmd(ns, ["sysctl", "-qw", f"net.ipv4.tcp_rmem={TUNED_TCP_RMEM}"]))
                sh(netns_cmd(ns, ["sysctl", "-qw", f"net.ipv4.tcp_wmem={TUNED_TCP_WMEM}"]))
        return self

    def spawn(self, ns, args, log_path=None):
        f = open(log_path, "w") if log_path else subprocess.DEVNULL
        p = subprocess.Popen(netns_cmd(ns, args), stdout=f, stderr=subprocess.STDOUT, text=True)
        self.procs.append((p, f))
        return p

    def cleanup_procs(self):
        for p, f in reversed(self.procs):
            if p.poll() is None:
                try:
                    p.terminate()
                except Exception:
                    pass
        deadline = time.time() + 1.5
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


def start_tunnel(rig, contender, bins, creds, tmp_dir, mtu=1280, brutal_rate="100 Mbps"):
    """Start server & client for contender. Returns (server_proc, client_proc, target_ip, is_hg, log_paths)."""
    if contender == "direct":
        ready_ms = wait_for_ping(rig.ns_c, "10.99.2.2", timeout_s=5.0)
        return None, None, "10.99.2.2", False, {}, ready_ms

    s_log = Path(tmp_dir) / "server.log"
    c_log = Path(tmp_dir) / "client.log"

    if contender.startswith("wg-quic"):
        obfs = "salamander" if "salamander" in contender else "none"
        s_cfg, c_cfg = render_wgq_configs(creds, obfs=obfs, mtu=mtu)
        s_conf = Path(tmp_dir) / "wg_server.conf"
        c_conf = Path(tmp_dir) / "wg_client.conf"
        s_conf.write_text(s_cfg)
        c_conf.write_text(c_cfg)

        s_proc = rig.spawn(rig.ns_s, [bins["wg-quic"], "run", str(s_conf), "--name", "wg0"], s_log)
        if not wait_for_iface(rig.ns_s, "wg0"):
            return s_proc, None, "10.70.0.1", False, {"server": str(s_log), "client": str(c_log)}, None
        sh(netns_cmd(rig.ns_s, ["ip", "addr", "add", "10.70.0.1/24", "dev", "wg0"]))
        sh(netns_cmd(rig.ns_s, ["ip", "link", "set", "wg0", "mtu", str(mtu), "up"]))

        t0 = time.time()
        c_proc = rig.spawn(rig.ns_c, [bins["wg-quic"], "run", str(c_conf), "--name", "wg0"], c_log)
        if not wait_for_iface(rig.ns_c, "wg0"):
            return s_proc, c_proc, "10.70.0.1", False, {"server": str(s_log), "client": str(c_log)}, None
        sh(netns_cmd(rig.ns_c, ["ip", "addr", "add", "10.70.0.2/24", "dev", "wg0"]))
        sh(netns_cmd(rig.ns_c, ["ip", "link", "set", "wg0", "mtu", str(mtu), "up"]))

        ready_delta = wait_for_ping(rig.ns_c, "10.70.0.1", timeout_s=15.0)
        ready_ms = round((time.time() - t0) * 1000.0, 2) if ready_delta is not None else None
        return s_proc, c_proc, "10.70.0.1", False, {"server": str(s_log), "client": str(c_log)}, ready_ms

    # HysteriaGuard variants:
    # hg-base-bbr, hg-base-brutal, hg-opt-bbr, hg-opt-brutal, hg-opt-brutal-10g,
    # hg-mix-opt-c-base-s, hg-mix-base-c-opt-s
    if contender == "hg-mix-opt-c-base-s":
        s_bin, c_bin, mode = bins["hg-base"], bins["hg-opt"], "bbr"
    elif contender == "hg-mix-base-c-opt-s":
        s_bin, c_bin, mode = bins["hg-opt"], bins["hg-base"], "bbr"
    else:
        s_bin = bins["hg-base"] if contender.startswith("hg-base") else bins["hg-opt"]
        c_bin = s_bin
        mode = "brutal" if "brutal" in contender else "bbr"
        if contender.endswith("-10g"):
            brutal_rate = "10 Gbps"

    s_cfg, c_cfg = render_hg_configs(creds, mode=mode, mtu=mtu, brutal_rate=brutal_rate)
    s_conf = Path(tmp_dir) / "hg_server.toml"
    c_conf = Path(tmp_dir) / "hg_client.toml"
    s_conf.write_text(s_cfg)
    c_conf.write_text(c_cfg)

    s_proc = rig.spawn(rig.ns_s, [s_bin, "-config", str(s_conf)], s_log)
    if not wait_for_iface(rig.ns_s, "hg0"):
        return s_proc, None, "10.70.0.1", True, {"server": str(s_log), "client": str(c_log)}, None

    t0 = time.time()
    c_proc = rig.spawn(rig.ns_c, [c_bin, "-config", str(c_conf)], c_log)
    if not wait_for_iface(rig.ns_c, "hg0"):
        return s_proc, c_proc, "10.70.0.1", True, {"server": str(s_log), "client": str(c_log)}, None

    ready_delta = wait_for_ping(rig.ns_c, "10.70.0.1", timeout_s=15.0)
    ready_ms = round((time.time() - t0) * 1000.0, 2) if ready_delta is not None else None
    return s_proc, c_proc, "10.70.0.1", True, {"server": str(s_log), "client": str(c_log)}, ready_ms


# ============================================================================
# Core Single-Run Executor
# ============================================================================

class BenchRunner:
    def __init__(self, args):
        self.work_dir = Path(args.work_dir)
        self.out_dir = Path(args.out_dir)
        self.raw_dir = self.out_dir / "raw"
        self.per_sec_dir = self.raw_dir / "per_sec"
        self.fail_dir = self.raw_dir / "failures"
        self.cfg_dir = self.out_dir / "configs"
        for d in (self.raw_dir, self.per_sec_dir, self.fail_dir, self.cfg_dir):
            d.mkdir(parents=True, exist_ok=True)

        self.bins = {
            "benchtool": str(self.work_dir / "bin" / "benchtool"),
            "hg-base": str(self.work_dir / "bin" / "hg-base"),
            "hg-opt": str(self.work_dir / "bin" / "hg-opt"),
            "wg-quic": str(self.work_dir / "bin" / "wg-quic"),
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
        for mode in ("bbr", "brutal"):
            s, c = render_hg_configs(self.creds, mode=mode, mtu=1280, sanitized=True)
            (self.cfg_dir / f"hg_{mode}_server.toml").write_text(s)
            (self.cfg_dir / f"hg_{mode}_client.toml").write_text(c)
        for obfs in ("none", "salamander"):
            s, c = render_wgq_configs(self.creds, obfs=obfs, mtu=1280, sanitized=True)
            (self.cfg_dir / f"wgquic_{obfs}_server.conf").write_text(s)
            (self.cfg_dir / f"wgquic_{obfs}_client.conf").write_text(c)
        (self.cfg_dir / "seeds.json").write_text(json.dumps(
            {str(k): {"fwd_seed": hex(v[0]), "rev_seed": hex(v[1])} for k, v in SEED_PAIRS.items()},
            indent=2
        ))

    def save_environment_info(self):
        info = {
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "uname": sh("uname -a").stdout.strip(),
            "tc_version": sh("tc -V").stdout.strip(),
            "benchtool_version": sh([self.bins["benchtool"], "version"]).stdout.strip(),
            "wg_quic_tag": "v0.4.6",
            "hg_base_commit": "913018b",
            "hg_opt_commit": "b06d822",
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
        mbps = rec.get("full_mbps", rec.get("mbps", "-"))
        rtt = rec.get("avg_rtt_ms", "-")
        extra = ""
        if "last_8s_mbps" in rec:
            extra = f" last8s={rec['last_8s_mbps']} rx_tx={rec.get('rx_tx_ratio','-')} cpu/GB={rec.get('cpu_sec_per_gb','-')} wire/GB={rec.get('outer_gb_per_gb','-')}"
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
        warm_udp_s=0,
        warm_udp_mbps=25.0,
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
                # Configure netem on router veth_rs (forward: client->server) and veth_rc (reverse: server->client)
                configure_netem(rig.ns_r, "veth_rs", delay_ms=half_delay, rate_mbit=rate_mbit,
                                limit_pkts=limit_pkts, loss_spec=fwd_loss_spec, seed=fwd_seed)
                configure_netem(rig.ns_r, "veth_rc", delay_ms=half_delay, rate_mbit=rate_mbit,
                                limit_pkts=limit_pkts, loss_spec=rev_loss_spec, seed=rev_seed)

                # Start tunnel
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
                        "mtu": mtu, "warm_udp_s": warm_udp_s, "status": "fail_tunnel_ready",
                    })
                    return

                # Start benchtool servers in ns_s
                rig.spawn(rig.ns_s, [self.bins["benchtool"], "tcp-server", "-listen", ":5201", "-ctl", ":5202"])
                if warm_udp_s > 0:
                    rig.spawn(rig.ns_s, [self.bins["benchtool"], "udp-server", "-listen", ":5301", "-ctl", ":5302"])
                if run_rpc:
                    rig.spawn(rig.ns_s, [self.bins["benchtool"], "rpc-server", "-listen", ":5401"])
                if competing_cubic:
                    rig.spawn(rig.ns_s, [self.bins["benchtool"], "tcp-server", "-listen", ":5211", "-ctl", ":5212"])
                time.sleep(0.15)

                # Optional warm-up UDP preheat on the same outer session
                warm_info = None
                if warm_udp_s > 0:
                    w_res = sh(netns_cmd(rig.ns_c, [
                        self.bins["benchtool"], "udp-client",
                        "-mode", "preheat",
                        "-target", f"{target_ip}:5301",
                        "-ctl", f"http://{target_ip}:5302",
                        "-rate-mbps", str(warm_udp_mbps),
                        "-duration", f"{warm_udp_s}s",
                        "-pkt-size", "1050",
                    ]), check=False)
                    try:
                        warm_info = json.loads(w_res.stdout.strip().splitlines()[-1])
                    except Exception:
                        warm_info = {"raw": w_res.stdout.strip()}

                # Optional tcpdump for MTU 1360 PTB & packet-size proof
                ptb_dump_proc = None
                ptb_pcap = Path(tmp_dir) / "ptb_hg0.txt"
                if capture_ptb:
                    ptb_dump_proc = rig.spawn(
                        rig.ns_c,
                        ["tcpdump", "-n", "-i", "hg0", "-c", "80", "icmp or tcp"],
                        ptb_pcap,
                    )
                    time.sleep(0.1)

                # Snapshot counters BEFORE transfer
                tc_fwd_0 = read_tc_stats(rig.ns_r, "veth_rs")
                tc_rev_0 = read_tc_stats(rig.ns_r, "veth_rc")
                if_fwd_0 = read_if_stats(rig.ns_r, "veth_rs")
                if_rev_0 = read_if_stats(rig.ns_r, "veth_rc")
                c_cpu_0, _ = read_proc_cpu_rss(c_proc.pid) if c_proc else (0.0, 0)
                s_cpu_0, _ = read_proc_cpu_rss(s_proc.pid) if s_proc else (0.0, 0)
                m_c_0 = scrape_hg_metrics(rig.ns_c, 9090) if is_hg else {}
                m_s_0 = scrape_hg_metrics(rig.ns_s, 9091) if is_hg else {}

                # Background monitors (peak router backlog, time-varying qdisc changes, mid-PMTU drop, 1s metrics)
                stop_mon = threading.Event()
                peak_backlog = {"fwd_pkts": 0, "rev_pkts": 0}
                metrics_trace = []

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
                                configure_netem(rig.ns_r, "veth_rs", delay_ms=half_delay, rate_mbit=rate_mbit,
                                                limit_pkts=limit_pkts, loss_spec="loss random 10%", seed=fwd_seed)
                                configure_netem(rig.ns_r, "veth_rc", delay_ms=half_delay, rate_mbit=rate_mbit,
                                                limit_pkts=limit_pkts, loss_spec="loss random 10%", seed=rev_seed)
                            elif phase == 1 and elapsed >= 30.0:
                                phase = 2
                                configure_netem(rig.ns_r, "veth_rs", delay_ms=half_delay, rate_mbit=rate_mbit,
                                                limit_pkts=limit_pkts, loss_spec=None, seed=None)
                                configure_netem(rig.ns_r, "veth_rc", delay_ms=half_delay, rate_mbit=rate_mbit,
                                                limit_pkts=limit_pkts, loss_spec=None, seed=None)
                            if is_hg:
                                mc = scrape_hg_metrics(rig.ns_c, 9090)
                                metrics_trace.append({
                                    "t_s": round(elapsed, 2),
                                    "phase": phase,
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
                                    "t_s": round(elapsed, 2),
                                    "pmtu_dropped": pmtu_dropped,
                                    "inner_mtu": mc.get("inner_mtu_bytes", 0),
                                    "ptb": mc.get("icmp_packet_too_big_total", 0),
                                    "session_failures": mc.get("session_failures_total", 0),
                                })
                        stop_mon.wait(0.5 if not (time_varying or mid_pmtu_downgrade) else 1.0)

                mon_thr = threading.Thread(target=monitor_loop, daemon=True)
                mon_thr.start()

                # Launch optional concurrent foreground RPC or competing plain CUBIC flow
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

                # Primary TCP client transfer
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

                # Snapshot counters AFTER transfer
                tc_fwd_1 = read_tc_stats(rig.ns_r, "veth_rs")
                tc_rev_1 = read_tc_stats(rig.ns_r, "veth_rc")
                if_fwd_1 = read_if_stats(rig.ns_r, "veth_rs")
                if_rev_1 = read_if_stats(rig.ns_r, "veth_rc")
                c_cpu_1, c_rss_kib = read_proc_cpu_rss(c_proc.pid) if c_proc else (0.0, 0)
                s_cpu_1, s_rss_kib = read_proc_cpu_rss(s_proc.pid) if s_proc else (0.0, 0)
                m_c_1 = scrape_hg_metrics(rig.ns_c, 9090) if is_hg else {}
                m_s_1 = scrape_hg_metrics(rig.ns_s, 9091) if is_hg else {}

                ptb_summary = None
                if capture_ptb:
                    if ptb_dump_proc and ptb_dump_proc.poll() is None:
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
                        "tcp_pkt_lens_p50": sorted(tcp_lens)[len(tcp_lens)//2] if tcp_lens else 0,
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
                gb_acked = bytes_acked / 1e9 if bytes_acked > 0 else 0.0

                outer_fwd_bytes = max(0, if_fwd_1["tx_bytes"] - if_fwd_0["tx_bytes"])
                outer_rev_bytes = max(0, if_rev_1["tx_bytes"] - if_rev_0["tx_bytes"])
                outer_total_bytes = outer_fwd_bytes + outer_rev_bytes
                c_cpu_delta = max(0.0, c_cpu_1 - c_cpu_0)
                s_cpu_delta = max(0.0, s_cpu_1 - s_cpu_0)

                rec = {
                    "run_id": run_id,
                    "suite": suite,
                    "contender": contender,
                    "rate_mbit": rate_mbit,
                    "rtt_ms": rtt_ms,
                    "fwd_loss": fwd_loss_spec or "0%",
                    "rev_loss": rev_loss_spec or "0%",
                    "streams": streams,
                    "duration_s": duration_s,
                    "seed_id": seed_id,
                    "fwd_seed": hex(fwd_seed),
                    "rev_seed": hex(rev_seed),
                    "mtu": mtu,
                    "tuned_buffers": tuned_buffers,
                    "warm_udp_s": warm_udp_s,
                    "tcp_rate_mbps": tcp_rate_mbps,
                    "status": "ok" if tsum.get("connected_streams", 0) == streams else "partial_or_fail",
                    "tunnel_ready_ms": ready_ms,
                    "tcp_connect_median_ms": tsum.get("connect_median_ms", 0),
                    "tcp_connect_max_ms": tsum.get("connect_max_ms", 0),
                    "failed_streams": tsum.get("failed_streams", 0),
                    "sender_bytes_acked": bytes_acked,
                    "receiver_bytes": tsum.get("receiver_bytes", 0),
                    "rx_tx_ratio": tsum.get("rx_tx_ratio", 0),
                    "full_mbps": tsum.get("full_mbps", 0),
                    "first_8s_mbps": tsum.get("first_8s_mbps", 0),
                    "legacy_40ms_mbps": tsum.get("legacy_40ms_mbps", 0),
                    "legacy_200ms_mbps": tsum.get("legacy_200ms_mbps", 0),
                    "last_half_mbps": tsum.get("last_half_mbps", 0),
                    "last_8s_mbps": tsum.get("last_8s_mbps", 0),
                    "total_retrans": tsum.get("total_retrans", 0),
                    "avg_rtt_ms": tsum.get("avg_rtt_ms", 0),
                    "p95_rtt_ms": tsum.get("p95_rtt_ms", 0),
                    "avg_cwnd_pkts": tsum.get("avg_cwnd_pkts", 0),
                    "max_cwnd_pkts": tsum.get("max_cwnd_pkts", 0),
                    "avg_mss_bytes": tsum.get("avg_mss_bytes", 0),
                    "min_mss_bytes": tsum.get("min_mss_bytes", 0),
                    "avg_snd_wnd_bytes": tsum.get("avg_snd_wnd_bytes", 0),
                    "avg_rcv_space_bytes": tsum.get("avg_rcv_space_bytes", 0),
                    "interval_mbps": tsum.get("interval_mbps", []),
                    "client_cpu_s": round(c_cpu_delta, 3),
                    "server_cpu_s": round(s_cpu_delta, 3),
                    "client_peak_rss_kib": c_rss_kib,
                    "server_peak_rss_kib": s_rss_kib,
                    "cpu_sec_per_gb": round((c_cpu_delta + s_cpu_delta) / gb_acked, 2) if gb_acked > 1e-4 else None,
                    "outer_fwd_bytes": outer_fwd_bytes,
                    "outer_rev_bytes": outer_rev_bytes,
                    "outer_gb_per_gb": round((outer_total_bytes / 1e9) / gb_acked, 3) if gb_acked > 1e-4 else None,
                    "router_fwd_dropped": max(0, tc_fwd_1["dropped"] - tc_fwd_0["dropped"]),
                    "router_rev_dropped": max(0, tc_rev_1["dropped"] - tc_rev_0["dropped"]),
                    "router_fwd_peak_backlog_pkts": peak_backlog["fwd_pkts"],
                    "router_rev_peak_backlog_pkts": peak_backlog["rev_pkts"],
                    "per_sec_csv": f"raw/per_sec/{run_id}.csv",
                }
                if is_hg:
                    rec["hg_client_metrics"] = diff_metrics(m_c_0, m_c_1)
                    rec["hg_server_metrics"] = diff_metrics(m_s_0, m_s_1)
                if warm_info:
                    rec["warm_info"] = warm_info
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
                    self.record({"run_id": run_id, "suite": "special4_tail", "contender": contender, "status": "fail_tunnel_ready"})
                    return
                rig.spawn(rig.ns_s, [self.bins["benchtool"], "udp-server", "-listen", ":5301", "-ctl", ":5302"])
                time.sleep(0.15)
                # Warm slightly with 2s UDP so FEC is active at target loss rate before testing burst-to-silence tail!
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
                rec = {
                    "run_id": run_id, "suite": "special4_tail", "contender": contender,
                    "rtt_ms": rtt_ms, "loss_pct": loss_pct, "seed_id": seed_id,
                    "status": "ok" if tsum else "fail", "tail": tsum,
                }
                self.record(rec)

    # ========================================================================
    # Suites
    # ========================================================================

    def run_calibration(self):
        print("\n=== SUITE 1: Direct Calibration (No Tunnel) ===", flush=True)
        # 1a. Host-default buffer calibration (4M tcp_wmem, 208K rmem_max/wmem_max)
        orig_rmem = read_sysctl("net.core.rmem_max")
        orig_wmem = read_sysctl("net.core.wmem_max")
        write_sysctl("net.core.rmem_max", orig_rmem)
        write_sysctl("net.core.wmem_max", orig_wmem)
        self.run_tcp_case("cal_defaultbuf_direct_150M_200ms_1S", "calibration", "direct",
                          150, 200, None, None, 1, 10, seed_id=1, tuned_buffers=False)
        self.run_tcp_case("cal_defaultbuf_direct_unlim_0ms_1S", "calibration", "direct",
                          0, 0, None, None, 1, 8, seed_id=1, tuned_buffers=False)

        # 1b. Tuned buffer calibration
        write_sysctl("net.core.rmem_max", TUNED_CORE_MAX)
        write_sysctl("net.core.wmem_max", TUNED_CORE_MAX)
        # Verify empty RTT in both directions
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

        for rate, rtt in [(150, 40), (150, 200), (100, 40)]:
            for st in (1, 4):
                self.run_tcp_case(f"cal_tuned_direct_{rate}M_{rtt}ms_{st}S", "calibration", "direct",
                                  rate, rtt, None, None, st, 10, seed_id=1, tuned_buffers=True)

    def run_unthrottled(self):
        print("\n=== SUITE 2: Unthrottled Peak Throughput (No Rate Limit) ===", flush=True)
        write_sysctl("net.core.rmem_max", TUNED_CORE_MAX)
        write_sysctl("net.core.wmem_max", TUNED_CORE_MAX)

        contenders_0ms = ["direct", "hg-base-bbr", "hg-opt-bbr", "hg-opt-brutal-10g", "wg-quic-none"]
        for seed in (1, 2):
            order = list(contenders_0ms)
            random.Random(9000 + seed).shuffle(order)
            for c in order:
                for st in (1, 4):
                    self.run_tcp_case(f"peak_0ms_{c}_{st}S_s{seed}", "unthrottled", c,
                                      0, 0, None, None, st, 7, seed_id=seed, mtu=1280)

        # Supplemental 0ms: wg-quic salamander & hg-opt-bbr at MTU 1360
        for st in (1, 4):
            self.run_tcp_case(f"peak_0ms_wg-quic-salamander_{st}S_s1", "unthrottled", "wg-quic-salamander",
                              0, 0, None, None, st, 7, seed_id=1, mtu=1280)
            self.run_tcp_case(f"peak_0ms_hg-opt-bbr_mtu1360_{st}S_s1", "unthrottled", "hg-opt-bbr",
                              0, 0, None, None, st, 7, seed_id=1, mtu=1360)

        # 40ms unthrottled (realistic latency, no bandwidth cap)
        for c in ["direct", "hg-opt-bbr", "hg-opt-brutal-10g", "wg-quic-none"]:
            for st in (1, 4):
                self.run_tcp_case(f"peak_40ms_{c}_{st}S_s1", "unthrottled", c,
                                  0, 40, None, None, st, 10, seed_id=1, mtu=1280)

    def run_main_and_warm(self):
        print("\n=== SUITE 3: Main Matrix (11 conditions x 5 configs, paired seeds) ===", flush=True)
        write_sysctl("net.core.rmem_max", TUNED_CORE_MAX)
        write_sysctl("net.core.wmem_max", TUNED_CORE_MAX)

        all_configs = ["hg-base-bbr", "hg-base-brutal", "hg-opt-bbr", "hg-opt-brutal", "wg-quic-none"]
        conditions = [
            # (rate, rtt, loss_pct, dur_1s, dur_4s)
            (150, 40, 0, 10, 9),
            (150, 40, 2, 10, 9),
            (150, 40, 5, 10, 9),
            (150, 40, 10, 10, 9),
            (150, 40, 15, 10, 9),
            (100, 40, 5, 10, 9),
            (150, 200, 0, 12, 10),
            (150, 200, 2, 12, 10),
            (150, 200, 5, 12, 10),
            (150, 200, 10, 12, 10),
            (150, 200, 15, 12, 10),
        ]

        # Define which (rate, rtt, loss, contender) get 3 seeds on 1S (the anomaly & clean-tie cells)
        three_seed_cells = {
            (150, 40, 0, "hg-opt-bbr"), (150, 40, 0, "wg-quic-none"),
            (150, 40, 2, "hg-opt-bbr"), (150, 40, 5, "hg-opt-bbr"),
            (150, 40, 15, "hg-opt-brutal"),
            (150, 200, 0, "hg-base-bbr"), (150, 200, 0, "hg-opt-bbr"), (150, 200, 0, "wg-quic-none"),
            (150, 200, 5, "hg-opt-brutal"), (150, 200, 10, "hg-opt-brutal"),
        }

        # 1-Stream paired runs across seeds 1..3 (randomized config order inside each (cond, seed))
        for rate, rtt, loss, dur1, _ in conditions:
            loss_spec = f"loss random {loss}%" if loss > 0 else None
            for seed in (1, 2, 3):
                order = list(all_configs)
                random.Random(rate * 1000 + rtt * 10 + loss + seed * 97).shuffle(order)
                for c in order:
                    # Determine target seed count for this cell
                    if (rate, rtt, loss, c) in three_seed_cells:
                        n_seeds = 3
                    elif c.startswith("hg-base") and loss > 0:
                        n_seeds = 1
                    else:
                        n_seeds = 2
                    if seed > n_seeds:
                        continue
                    rid = f"main_{rate}M_{rtt}ms_L{loss}_{c}_1S_s{seed}"
                    self.run_tcp_case(rid, "main_1s", c, rate, rtt, loss_spec, loss_spec, 1, dur1, seed_id=seed)

        # 4-Stream paired runs (Seed 1 across all 11 x 5 = 55 cells, randomized order per cond)
        for rate, rtt, loss, _, dur4 in conditions:
            loss_spec = f"loss random {loss}%" if loss > 0 else None
            order = list(all_configs)
            random.Random(rate * 2000 + rtt * 20 + loss + 1).shuffle(order)
            for c in order:
                rid = f"main_{rate}M_{rtt}ms_L{loss}_{c}_4S_s1"
                self.run_tcp_case(rid, "main_4s", c, rate, rtt, loss_spec, loss_spec, 4, dur4, seed_id=1)

        # Special 1: Warm UDP-preheat pairing on the 7 anomaly cells (same seeds!) + 60s extended ramp on 200ms/0% BBR
        print("\n=== SUITE 4: Special 1 — Cold vs Warm Anomaly Pairing & 60s Ramp ===", flush=True)
        warm_targets = [
            # (rate, rtt, loss, contender, dur, seeds)
            (150, 40, 2, "hg-opt-bbr", 10, [1, 2, 3]),
            (150, 40, 5, "hg-opt-bbr", 10, [1, 2]),
            (150, 200, 0, "hg-opt-bbr", 12, [1, 2, 3]),
            (150, 200, 0, "hg-base-bbr", 12, [1, 2]),
            (150, 40, 15, "hg-opt-brutal", 10, [1, 2]),
            (150, 200, 5, "hg-opt-brutal", 12, [1, 2, 3]),
            (150, 200, 10, "hg-opt-brutal", 12, [1, 2]),
        ]
        for rate, rtt, loss, c, dur, seeds in warm_targets:
            loss_spec = f"loss random {loss}%" if loss > 0 else None
            for seed in seeds:
                rid = f"sp1_warm_{rate}M_{rtt}ms_L{loss}_{c}_1S_s{seed}"
                self.run_tcp_case(rid, "special1_warm", c, rate, rtt, loss_spec, loss_spec,
                                  1, dur, seed_id=seed, warm_udp_s=6, warm_udp_mbps=25.0)

        # Extended 60s ramp for 200ms 0% BBR (old vs new) & 200ms 5% BBR (new)
        for c in ("hg-base-bbr", "hg-opt-bbr"):
            self.run_tcp_case(f"sp1_ramp60s_200ms_L0_{c}_1S_s1", "special1_ramp", c,
                              150, 200, None, None, 1, 60, seed_id=1)

    def run_specials_2_3_4(self):
        write_sysctl("net.core.rmem_max", TUNED_CORE_MAX)
        write_sysctl("net.core.wmem_max", TUNED_CORE_MAX)

        print("\n=== SUITE 5: Special 2 — Asymmetric, Burst (gemodel), Time-Varying ===", flush=True)
        active = ["hg-opt-bbr", "hg-opt-brutal", "wg-quic-none"]
        # 2a. Asymmetric 5%/0%, 0%/5%, 5%/5% (150M, 40ms, 1S)
        for label, fl, rl in [("fwd5_rev0", "loss random 5%", None),
                              ("fwd0_rev5", None, "loss random 5%"),
                              ("fwd5_rev5", "loss random 5%", "loss random 5%")]:
            for c in active:
                self.run_tcp_case(f"sp2_asym_{label}_{c}_1S_s1", "special2_asym", c,
                                  150, 40, fl, rl, 1, 10, seed_id=1)

        # 2b. Burst gemodel (~5% avg loss, ~4 pkt avg burst: p=1.316%, r=25%, 1-h=100%, 1-k=0%)
        burst_spec = "loss gemodel 1.316% 25% 100% 0%"
        for st in (1, 4):
            for c in active:
                self.run_tcp_case(f"sp2_burst5pct_len4_{c}_{st}S_s1", "special2_burst", c,
                                  150, 40, burst_spec, burst_spec, st, 10, seed_id=1)

        # 2c. Time-varying 0% -> 10% -> 0% (15s each = 45s single persistent conn)
        for c in active:
            self.run_tcp_case(f"sp2_timevar_0_10_0_{c}_1S_s1", "special2_timevar", c,
                              150, 40, None, None, 1, 45, seed_id=1, time_varying=True)

        print("\n=== SUITE 6: Special 3 — Interactive RPC Latency & Shared CUBIC Bottleneck ===", flush=True)
        # 3a. Full-load and Fixed 60 Mbps background + foreground small TCP RPCs (150M, 40ms, 0% loss)
        for c in ["hg-base-bbr", "hg-opt-bbr", "hg-opt-brutal", "wg-quic-none"]:
            self.run_tcp_case(f"sp3_rpc_fullload_{c}_s1", "special3_rpc", c,
                              150, 40, None, None, 1, 10, seed_id=1, tcp_rate_mbps=0.0, run_rpc=True)
            self.run_tcp_case(f"sp3_rpc_fixed60M_{c}_s1", "special3_rpc", c,
                              150, 40, None, None, 1, 10, seed_id=1, tcp_rate_mbps=60.0, run_rpc=True)

        # 3b. Shared bottleneck with competing plain Linux CUBIC flow at same 40ms RTT (0% & 5% loss)
        for loss in (0, 5):
            loss_spec = f"loss random {loss}%" if loss > 0 else None
            for c in active:
                self.run_tcp_case(f"sp3_shared_L{loss}_{c}_s1", "special3_shared", c,
                                  150, 40, loss_spec, loss_spec, 1, 12, seed_id=1, competing_cubic=True)

        print("\n=== SUITE 7: Special 4 — MTU 1360, Mixed Compat, Tail UDP, Mid-Transfer PMTU Drop ===", flush=True)
        # 4a. MTU 1360 @ 0% & 5% with tcpdump capture
        for loss in (0, 5):
            loss_spec = f"loss random {loss}%" if loss > 0 else None
            for c in ("hg-base-brutal", "hg-opt-brutal"):
                self.run_tcp_case(f"sp4_mtu1360_L{loss}_{c}_1S_s1", "special4_mtu", c,
                                  150, 40, loss_spec, loss_spec, 1, 10, seed_id=1, mtu=1360, capture_ptb=True)

        # 4b. Mixed-version backward compatibility (new client/old server & old client/new server)
        for loss in (0, 5):
            loss_spec = f"loss random {loss}%" if loss > 0 else None
            for c in ("hg-mix-opt-c-base-s", "hg-mix-base-c-opt-s"):
                self.run_tcp_case(f"sp4_compat_L{loss}_{c}_1S_s1", "special4_compat", c,
                                  150, 40, loss_spec, loss_spec, 1, 8, seed_id=1, mtu=1280)

        # 4c. Sequenced short UDP burst -> silence (tail packet delivery)
        for loss in (0, 5, 10):
            for c in ("hg-base-bbr", "hg-opt-bbr", "wg-quic-none"):
                self.run_udp_tail_case(f"sp4_tail_L{loss}_{c}_s1", c, 40, loss, seed_id=1)

        # 4d. Mid-transfer outer path MTU downgrade (1500 -> 1380 at t=6s)
        self.run_tcp_case("sp4_mid_pmtu_downgrade_hg-opt-bbr_s1", "special4_pmtu_drop", "hg-opt-bbr",
                          150, 40, None, None, 1, 16, seed_id=1, mtu=1360, mid_pmtu_downgrade=True)

    def write_summary_csv(self):
        if not self.runs_jsonl.exists():
            return
        rows = [json.loads(l) for l in self.runs_jsonl.read_text().splitlines() if l.strip()]
        fields = [
            "run_id", "suite", "contender", "rate_mbit", "rtt_ms", "fwd_loss", "rev_loss",
            "streams", "duration_s", "seed_id", "mtu", "warm_udp_s", "status",
            "tunnel_ready_ms", "tcp_connect_median_ms", "failed_streams",
            "sender_bytes_acked", "receiver_bytes", "rx_tx_ratio",
            "full_mbps", "first_8s_mbps", "legacy_40ms_mbps", "legacy_200ms_mbps",
            "last_half_mbps", "last_8s_mbps", "total_retrans", "avg_rtt_ms", "p95_rtt_ms",
            "avg_cwnd_pkts", "max_cwnd_pkts", "avg_mss_bytes", "min_mss_bytes",
            "avg_snd_wnd_bytes", "avg_rcv_space_bytes",
            "client_cpu_s", "server_cpu_s", "client_peak_rss_kib", "server_peak_rss_kib",
            "cpu_sec_per_gb", "outer_gb_per_gb",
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
    ap.add_argument("--work-dir", default="/tmp/hg-rigorous")
    ap.add_argument("--out-dir", default="/tmp/hg-rigorous/results")
    ap.add_argument("--suites", default="calibration,unthrottled,main_warm,specials",
                    help="Comma-separated suites: calibration,unthrottled,main_warm,specials")
    args = ap.parse_args()

    orig_rmem = read_sysctl("net.core.rmem_max")
    orig_wmem = read_sysctl("net.core.wmem_max")
    t_start = time.time()
    runner = BenchRunner(args)
    suites = [s.strip() for s in args.suites.split(",") if s.strip()]
    try:
        if "calibration" in suites:
            runner.run_calibration()
        if "unthrottled" in suites:
            runner.run_unthrottled()
        if "main_warm" in suites:
            runner.run_main_and_warm()
        if "specials" in suites:
            runner.run_specials_2_3_4()
    finally:
        # Always restore host-global UDP socket buffer sysctls
        write_sysctl("net.core.rmem_max", orig_rmem)
        write_sysctl("net.core.wmem_max", orig_wmem)
        runner.write_summary_csv()
        print(f"\nDONE in {(time.time()-t_start)/60.0:.2f} min. Restored rmem_max={orig_rmem} wmem_max={orig_wmem}.", flush=True)


if __name__ == "__main__":
    main()
