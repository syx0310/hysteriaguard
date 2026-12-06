# HysteriaGuard (`hyg`)

English | [简体中文](README.zh-CN.md)

HysteriaGuard (`hyg`) is a layer-3 TUN VPN daemon built on **RFC 9484 CONNECT-IP over QUIC/HTTP/3**. It combines WireGuard-style `.conf` configuration, routing (`Table = auto | off | <id>`), and single-binary CLI operations (`hyg up`, `hyg show`, `hyg reload`, `hyg down`) with Hysteria2's Brutal and BBR congestion control, adaptive Reed-Solomon FEC, Salamander UDP obfuscation, HTTP/3 masquerading, and built-in DDNS endpoint tracking.

> **Pure Layer-3 Tunneling**: Every datagram carries a complete IPv4 or IPv6 packet. TCP, UDP, ICMP/ICMPv6, GRE, IPsec ESP, and routing protocols (BGP, OSPF/OSPFv3 over `fe80::` / `ff02::`) traverse the tunnel unchanged—without local TCP termination, user-space L4 proxy stacks, or stream splitting. HysteriaGuard does not use the WireGuard Noise handshake or wire framing and does not interoperate with WireGuard peers.

---

## Highlights

- **All-in-One `hyg` CLI & WireGuard-Style `.conf`**: One binary manages interface lifecycle (`up`, `down`, `run`, `reload`, `check`), live inspection (`hyg` / `hyg show` over `/run/hyg/<iface>.sock`), DDNS control (`reresolve`), and credential generation (`genkey`, `spkipin`).
- **High-Loss & Long-Fat WAN Performance**:
  - Per-direction **Brutal** (fixed-rate loss-compensated pacing) or **BBR** (`standard`, `conservative`, `aggressive`) negotiated during handshake.
  - **Adaptive RS-v1 FEC** (`GF(2^8)`): zero-overhead raw datagram bypass below `0.2%` loss; automatic parity & burst interleaving on lossy paths.
  - **L3 Priority & CoDel AQM**: dedicated priority lane for TCP `SYN`/`FIN`/`RST`, pure ACKs, ICMP, and small DNS/NTP packets; CoDel + RFC 3168 ECN `CE` marking on bulk traffic.
- **Obfuscation, Masquerading & Flexible Auth**:
  - Hysteria2-compatible **Salamander** UDP obfuscation (supporting Linux `recvmmsg`, UDP GSO, and ECN).
  - Unauthenticated or non-CONNECT-IP HTTP/3 traffic can reverse-proxy an upstream `MasqueradeURL`.
  - **Token** authentication, **mTLS** (`ClientCA` + `SPKIPin`), or both simultaneously on a single listener. Secrets accept literals, `env:VAR`, or `file:/abs/path` and are redacted across logs, CLI output, and qlogs.
- **Built-in DDNS & Zero-Traffic Dormant Mode**:
  - Hostname `Endpoint` peers automatically track IP changes (`DDNSInterval = 30s` default) and switch sessions seamlessly without recreating the TUN interface or dropping active sessions during transient DNS outages.
  - With `PersistentKeepalive = 0` (default), idle dial peers park in `dormant` mode with **zero UDP and zero DNS traffic**, waking instantly on the next outbound packet.
- **Routing & Path MTU Resilience**:
  - `Table = auto` installs `AllowedIPs` routes automatically and configures `FwMark` + `ip rule` + `nft`/`iptables` UDP `CONNMARK` on Linux for full-tunnel (`0.0.0.0/0`, `::/0`) compatibility with strict `rp_filter=1`. `Table = off` leaves routing to BGP/OSPF daemons (FRR, BIRD).
  - Bidirectional `MaxInnerPacketBytes` negotiation, fast non-blocking DPLPMTUD, mid-session PMTU blackhole recovery, RFC 791 `DF=0` IPv4 fragmentation, and local ICMP/ICMPv6 Packet Too Big synthesis.

---

## Build & Install

Requires **Go 1.26** or newer.

```sh
make
sudo make install
```

This installs the `hyg` binary to `/usr/bin/hyg` (override with `PREFIX` or `BINDIR`).

---

## Quick Start

### 1. Generate a Shared Token (and Optional Certificate Pin)

```sh
hyg genkey
# Example output: 8fK2mP9xQ4nL7vR1tY6wZ3cB5jH0sD8eA2uF4gJ6kM8

# For self-signed server certificates, compute the leaf SPKI SHA-256 pin:
hyg spkipin /etc/hyg/server-cert.pem
```

### 2. Create Server & Client Configurations

**Server (`/etc/hyg/hyg0.conf`)**:

```ini
[Interface]
Address = 10.70.0.1/24
ListenPort = 4433
TLSCert = /etc/hyg/fullchain.pem
TLSKey = /etc/hyg/privkey.pem
Salamander = file:/etc/hyg/salamander.key
MasqueradeURL = https://example.com

[Peer]
Token = file:/etc/hyg/peer1.token
AllowedIPs = 10.70.0.2/32
MaxTx = 200 Mbps
MaxRx = 200 Mbps
```

**Client (`/etc/hyg/hyg0.conf`)**:

```ini
[Interface]
Address = 10.70.0.2/32
Salamander = file:/etc/hyg/salamander.key

[Peer]
Endpoint = gw.example.com:4433
Token = file:/etc/hyg/peer1.token
AllowedIPs = 10.70.0.0/24
MaxTx = 100 Mbps
MaxRx = 200 Mbps
```

*(See [`hysteriaguard.conf.example`](hysteriaguard.conf.example) for self-signed `Insecure + SPKIPin`, mTLS, full-tunnel, and `Table = off` BGP/DN42 configurations.)*

### 3. Validate, Start & Inspect

```sh
# Validate syntax, credentials, certificates, and routing rules without side effects
sudo hyg check hyg0

# Start in the background (waits synchronously for TUN, routes, and PostUp hooks)
sudo hyg up hyg0

# Inspect live tunnel status (`hyg` with no arguments runs `hyg show`)
sudo hyg
```

Example `hyg` output:

```text
interface: hyg0
  addresses: 10.70.0.2/32
  mtu: 1280 (datagram gso: off)

peer: 8fK2mP9xQ4nL7vR1tY6wZ3cB5jH0sD8eA2uF4gJ6kM8
  role: dial (auth: token, obfs: salamander)
  endpoint: gw.example.com:4433 -> 203.0.113.42:4433 (ddns: 30s, checked 6s ago)
  allowed ips: 10.70.0.0/24
  session: active (uptime: 2h 14m 9s, rtt: 36.4 ms, inner mtu: 1398 B)
  congestion: brutal (tx target: 100.0 Mbps)
  fec: rs-v1 (parity: 1/16, interleave: 1, warmup: off, sent: 142 shards, recovered: 19 pkts)
  latest receive: 1s ago
  transfer: 4.18 GiB received, 912.40 MiB sent
```

---

## CLI Overview

| Command | Description |
| --- | --- |
| `hyg` / `hyg show [all \| interfaces \| <iface>] [--json]` | Show live interface, peer, congestion, FEC, PMTU, and DDNS status |
| `hyg show <iface> <field>` | Query specific fields: `peers`, `endpoints`, `allowed-ips`, `latest-handshakes`, `latest-receives`, `transfer`, `persistent-keepalive`, `listen-port`, `fwmark`, `pmtu`, `fec`, `ddns`, `dump` |
| `hyg up [-v] <iface \| path>` | Start an interface daemon in the background and wait for readiness |
| `hyg down <iface \| path>` | Gracefully stop a running interface (`PreDown` -> route cleanup -> `PostDown`) |
| `hyg run [-v] <iface \| path>` | Run in the foreground (for `systemd` `hyg@.service` or containers) |
| `hyg reload [all \| <iface \| path>]` | Atomically validate and reload configuration without recreating the TUN device |
| `hyg reresolve [--force] [--json] <iface> [--] [peer]` | Immediately re-resolve DDNS hostname endpoints (reconnects if IP changed or `--force`) |
| `hyg check <iface \| path>` | Validate configuration, secret files/env vars, and TLS material offline |
| `hyg genkey` | Generate a 43-character unpadded base64url authentication token |
| `hyg spkipin [cert-file \| -]` | Compute the `sha256:<base64>` SPKI pin of a PEM/DER X.509 certificate |
| `hyg version` | Print build version |

When given a bare interface name such as `hyg0`, `hyg` searches `$HYG_CONFIG_DIR` (if set), `/etc/hyg/hyg0.conf`, and `/etc/hysteriaguard/hyg0.conf` (plus `/usr/local/etc/hyg` and `/opt/homebrew/etc/hyg` on macOS/BSD).

### Running with `systemd`

```ini
# /etc/systemd/system/hyg@.service
[Unit]
Description=HysteriaGuard Tunnel (%i)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=/usr/bin/hyg check /etc/hyg/%i.conf
ExecStart=/usr/bin/hyg run /etc/hyg/%i.conf
ExecReload=/usr/bin/hyg reload %i
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

---

## Platforms

`hyg` uses cross-platform TUN drivers and configures interfaces by invoking OS network tools directly as argument arrays (never via a shell, except for user-defined `PreUp`/`PostUp`/`PreDown`/`PostDown` hooks):

- **Linux**: `ip` (+ `nft` or `iptables` when automatic full-tunnel policy routing is active)
- **macOS, FreeBSD, OpenBSD**: `ifconfig` and `route` (`Name` must be `utun` / `utun[0-9]+` on macOS and `tun` / `tun[0-9]+` on OpenBSD)
- **Windows**: Wintun + `netsh`

---

## Documentation

- **Configuration & Operations Guide**: [English](docs/configuration.md) | [简体中文](docs/configuration.zh-CN.md)
- **Architecture & Wire Protocol**: [English](docs/architecture.md) | [简体中文](docs/architecture.zh-CN.md)
- **Multi-Baseline Network Benchmarks**: [简体中文](docs/benchmarks.md)
- **Example Configurations**: [`hysteriaguard.conf.example`](hysteriaguard.conf.example)

## License

MIT. Retained and adapted components preserve their upstream license notices.
