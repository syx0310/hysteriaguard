# HysteriaGuard Configuration & Operations Guide

English | [简体中文](configuration.zh-CN.md)

HysteriaGuard uses a pure WireGuard-style `.conf` INI format with one `[Interface]` section and one or more `[Peer]` sections. Start from [`hysteriaguard.conf.example`](../hysteriaguard.conf.example).

## 1. CLI Usage

```sh
# Generate a 43-character unpadded base64url token (32 random bytes)
hysteriaguard genkey

# Validate syntax, secrets, TLS material, and policy without opening sockets or running hooks
hysteriaguard -config /etc/hysteriaguard/hg0.conf -check

# Start the daemon
sudo -E hysteriaguard -config /etc/hysteriaguard/hg0.conf

# Verbose debug logging or version check
sudo -E hysteriaguard -config /etc/hysteriaguard/hg0.conf -verbose
hysteriaguard -version
```

## 2. File Syntax Rules

- **Sections**: Exactly one `[Interface]` section and between `1` and `64` `[Peer]` sections (bounded by the 256 MiB aggregate peer TX queue limit at 4 MiB per peer). Section headers and key names are **case-insensitive** (matching `wg-quick`). Legacy TOML sections (e.g., `[Transport]`, `[[Peer]]`) and top-level keys are rejected.
- **Key/Value**: `Key = Value` (leading/trailing spaces and tabs around key and value are trimmed).
- **Comments**: Full-line comments starting with `#` or `;`. Inline comments are not stripped (values preserve `#` and `;`, which is essential for shell hooks and secrets).
- **Repeatable keys**:
  - `Address` and `AllowedIPs` may be repeated across multiple lines and/or comma-separated on one line.
  - `PreUp`, `PostUp`, `PreDown`, and `PostDown` may be repeated; each line is one complete shell command (commas are preserved verbatim).
  - All other keys must appear at most once per section.
- **Limits**: Max config file size `1 MiB`; max `256` interface addresses; max `4,096` `AllowedIPs` prefixes per peer (`16,384` total across all peers).

## 3. `[Interface]` Reference

### Core Keys

| Key | Type | Default | Description & Validation |
| --- | --- | --- | --- |
| `Name` | string | Config filename stem (`hg0.conf` -> `hg0`); `utun` on macOS, `tun` on OpenBSD | TUN interface name. Allowed chars: `[A-Za-z0-9_.-]`, cannot start with `-`. Immutable across `SIGHUP`. |
| `Address` | IP / CIDR list | *(empty)* | Repeatable / comma-separated unicast host addresses assigned to the TUN interface (e.g., `10.70.0.2/32, fd00:70::2/128`, RFC 3021 `/31` like `172.16.0.0/31`, or `fe80::1/64`). Bare IPs without `/mask` default to `/32` (IPv4) or `/128` (IPv6). IPv4-mapped IPv6 addresses are rejected. May be omitted when assigning addresses in `PostUp`. Immutable across `SIGHUP`. |
| `MTU` | integer | `1280` | TUN interface MTU (`1280`–`65534`). Must leave room for QUIC/HTTP/3 (+ Salamander) overhead; `1280`–`1360` is recommended for standard 1500-byte Internet paths. Immutable across `SIGHUP`. |
| `Table` | `auto` \| `off` \| `<id\|name>` | `auto` | Controls automatic kernel routing for peers' `AllowedIPs` (matching `wg-quick`). `auto`: installs non-`/0` routes (skipping prefixes already covered on the interface, such as kernel-connected `/24` or `/31` routes) and on Linux uses `FwMark` + `ip rule` policy routing plus `nft` (or `iptables` fallback) UDP `CONNMARK` save/restore for `0.0.0.0/0` (compatible with strict `rp_filter=1`). `off`: installs no `AllowedIPs` routes or rules (ideal for `/31`, `PostUp ip addr ... peer ...`, or BGP/FRR/BIRD). `<id\|name>` (Linux only, `1`–`4294967295` or table name): installs all `AllowedIPs` routes directly into that table with no `ip rule` or auto `FwMark`. Immutable across `SIGHUP`. |
| `ListenPort` | uint16 (`1`–`65535`) | *(unset)* | UDP listen port on all interfaces (`:<port>`). Mutually exclusive with `ListenAddress`. Required (or `ListenAddress`) when any accept `[Peer]` (without `Endpoint`) exists; forbidden if all peers dial out. |
| `ListenAddress` | `[host]:port` | *(unset)* | Explicit UDP listen address and port (e.g., `0.0.0.0:4433` or `[::]:4433`). Mutually exclusive with `ListenPort`. |
| `TLSCert` | file path | *(unset)* | Server TLS certificate PEM file (leaf + intermediates). Required when listening; forbidden when no accept peer exists. |
| `TLSKey` | file path | *(unset)* | Server TLS private key PEM file. Required when listening. |
| `ClientCA` | file path | *(unset)* | Client CA bundle PEM file for mTLS accept peers. Required when any accept peer omits `Token`; optional when all accept peers use `Token`. |
| `Salamander` | secret | *(unset)* | Default Hysteria2-compatible Salamander UDP obfuscation PSK (plaintext, `env:VAR`, or `file:/abs/path`, `>= 4` bytes). Applies to the listener and is inherited by all dial peers unless overridden. |
| `MasqueradeURL` | HTTP(S) URL | *(unset)* | Upstream HTTP(S) URL (no embedded userinfo) reverse-proxied for non-CONNECT-IP or unauthenticated HTTP/3 requests on the listener. If omitted, unauthenticated requests receive `404 Not Found`. |
| `FwMark` | uint32 | `0` | Socket mark (`SO_MARK` on Linux) applied to outer QUIC UDP sockets for policy routing (`ip rule`). Accepts decimal or `0x` hex (e.g., `0xca6c`). |
| `PreUp` | command (repeatable) | *(none)* | Shell commands run in order **before** TUN creation. |
| `PostUp` | command (repeatable) | *(none)* | Shell commands run in order **after** TUN configuration and start. Failure triggers `PreDown`/`PostDown` rollback. |
| `PreDown` | command (repeatable) | *(none)* | Shell commands run in order **before** stopping the device on shutdown or `PostUp` rollback. |
| `PostDown` | command (repeatable) | *(none)* | Shell commands run in order **after** closing the device and transport. |

### Optional / Advanced Keys

| Key | Type | Default | Description & Validation |
| --- | --- | --- | --- |
| `BindInterface` | string | *(unset)* | Bind outer UDP sockets to a specific OS network interface (e.g., `eth0` via `SO_BINDTODEVICE` on Linux) to avoid routing loops. |
| `MetricsListenAddress` | numeric `ip:port` | *(unset)* | Exposes Prometheus text metrics exclusively at `GET /metrics` (e.g., `127.0.0.1:9100`). Host must be a numeric IP (not a hostname). Can be changed live across `SIGHUP`. |
| `IgnoreClientBandwidth` | bool | `false` | Server-side override: ignores client `MaxTx`/`MaxRx` hints, advertises `auto`, and forces BBR congestion control in both directions. |
| `IdleTimeout` | duration | `90s` | QUIC `MaxIdleTimeout` (e.g., `30s`, `2m`). When a dial peer with `PersistentKeepalive = 0` hits this timeout, it parks in `dormant` mode with zero background UDP traffic. |
| `DisablePMTUD` | bool | `false` | Disables QUIC DPLPMTUD (`quic.Config.DisablePathMTUDiscovery`). Leave `false` in normal use; if enabled and the initial QUIC ceiling cannot carry RFC 9484's mandatory 1280-byte IPv6 minimum packet, the session fails fast with `ErrMinimumMTUUnavailable`. |
| `DatagramGSO` | bool | `false` | Enables WAN-paced QUIC UDP GSO multi-packet batching on outer UDP sockets (`EnableDatagramGSOBatching`). Useful on high-bandwidth links (>= 1 Gbps) where per-packet `sendmsg` syscall overhead dominates; leave `false` by default. |
| `QLogDirectory` | dir path | *(unset)* | Writes QUIC/HTTP/3 qlog traces into this directory for diagnostics (`HysteriaGuard-Auth` headers are automatically redacted). Leave unset in normal operation. |

## 4. `[Peer]` Reference

A peer's **role** and **authentication mode** are derived automatically—there are no explicit `Role`, `AuthProfile`, or `PeerID` keys:
- **Role**: `[Peer]` with `Endpoint` = **dial** (client); `[Peer]` without `Endpoint` = **accept** (server).
- **Auth**: `[Peer]` with `Token` = **Token auth**; `[Peer]` without `Token` = **mTLS auth**.

### Core Keys

| Key | Type | Default | Applies To | Description & Validation |
| --- | --- | --- | --- | --- |
| `Endpoint` | `host:port` | *(unset)* | Dial | Remote server hostname or IP and UDP port (e.g., `vpn.example.org:4433` or `[2001:db8::1]:4433`). Omit on server accept peers. |
| `Token` | secret | *(unset)* | Dial & Accept | Shared authentication token (plaintext, `env:VAR`, or `file:/abs/path`, `1`–`256` bytes; generate 43-char base64url with `hysteriaguard genkey`). Mutually exclusive with mTLS credentials (`TLSCert`/`TLSKey` on dial, `SPKIPin` on accept). |
| `AllowedIPs` | CIDR list | *(required)* | Dial & Accept | Repeatable / comma-separated network prefixes (e.g., `10.80.0.0/16, fd00:80::/64`). **Bidirectional**: selects outbound TUN packets for this peer, authorizes inbound source IPs from this peer (including link-local `fe80::`, IPv6 fragments, and ESP when covered), and drives kernel route installation unless `Table = off`. Host bits are masked automatically (e.g., `10.70.0.2/24` -> `10.70.0.0/24`); exact duplicates across peers are rejected. |
| `MaxTx` | bandwidth | `auto` (`0`) | Dial & Accept | Maximum transmit rate ceiling (e.g., `100 Mbps`, `50MB/s`, `1 Gbps`, or `auto`). Negotiates Brutal when non-zero; falls back to BBR when `auto`/unset. |
| `MaxRx` | bandwidth | `auto` (`0`) | Dial & Accept | Maximum receive rate ceiling advertised to the remote peer. |
| `PersistentKeepalive` | duration or seconds | `0` (disabled) | Dial | Keepalive interval (accepts bare seconds like `25` or Go durations like `25s`). Default `0` enables `dormant` zero-traffic idle parking with instant outbound wakeup. Set e.g. `25s` to keep NAT pinhole alive. |
| `ServerName` | string | `Endpoint` host | Dial | TLS SNI and HTTP/3 `:authority`. Useful when connecting via bare IP or CDN/SNI front while verifying a domain certificate. |
| `CAFile` | file path | *(system CAs)* | Dial | Private CA bundle PEM file used to verify the server certificate instead of system root CAs. |
| `SPKIPin` | `sha256:<base64>` | *(unset)* | Dial & Accept | SHA-256 digest of the remote leaf certificate's SubjectPublicKeyInfo (base64, padded or unpadded). On **dial**, pins the server cert (mandatory when `Insecure = true`). On **accept** (mTLS mode), identifies and pins the client cert. |
| `Insecure` | bool | `false` | Dial | Skips X.509 chain/hostname verification (for self-signed certs on bare IPs). **Requires `SPKIPin`**—setting `Insecure = true` without `SPKIPin` is rejected. |
| `TLSCert` | file path | *(unset)* | Dial (mTLS) | Client certificate PEM file when authenticating via mTLS (omit `Token`). |
| `TLSKey` | file path | *(unset)* | Dial (mTLS) | Client private key PEM file when authenticating via mTLS. |
| `Salamander` | secret or `none` | *(inherit `[Interface]`)* | Dial | Per-peer Salamander PSK override (plaintext, `env:`, `file:`, `>= 4` bytes). Set `Salamander = none` to explicitly disable an `[Interface]`-level Salamander key for this peer. |

### Optional / Advanced Keys

| Key | Type | Default | Applies To | Description & Validation |
| --- | --- | --- | --- | --- |
| `BBRProfile` | enum | `standard` | Dial & Accept | BBR tuning profile when BBR congestion control is active: `standard`, `conservative`, or `aggressive`. |
| `FECWarmup` | bool | `false` | Dial & Accept | Enables bounded session-start RS-v1 FEC parity warmup (1 parity shard per 16-packet group, capped at 48 data shards or 12 parity shards until the first real transport loss sample arrives) to protect initial TCP slow-start bursts on high-RTT, lossy paths. |

### Supported Bandwidth Units
`MaxTx` and `MaxRx` accept `auto` (meaning `0` / BBR fallback) or `<number>[ ]<unit>` resolving to an exact integer bytes/second:
- Decimal bytes/s: `Bps` / `B/s`, `KBps` / `KB/s` ($10^3$), `MBps` / `MB/s` ($10^6$), `GBps` / `GB/s` ($10^9$).
- Decimal bits/s: `bps` / `bit/s`, `Kbps` / `kbit/s`, `Mbps` / `Mbit/s`, `Gbps` / `Gbit/s`.

## 5. Secrets & TLS Verification Matrix

### Secret Syntax (`Token` and `Salamander`)
| Form | Example | Notes |
| --- | --- | --- |
| Environment variable (recommended) | `Token = env:HG_PEER_TOKEN` | Read at startup and on `SIGHUP`. Pass `-E` when running via `sudo`. |
| File reference (recommended) | `Token = file:/etc/hysteriaguard/peer.key` | Must be an absolute path to a regular file (trailing `\r`/`\n` trimmed). |
| Plaintext literal | `Token = <43-char-token>` | Supported for WireGuard-like simplicity; protect `.conf` with `chmod 600`. |

### Server Certificate Verification Matrix (Dial Peer)
| Scenario | `CAFile` | `SPKIPin` | `Insecure` | Verification Behavior |
| --- | --- | --- | --- | --- |
| **1. Public CA (default)** | unset | unset | `false` | Verifies chain + `ServerName` against OS system root CAs. |
| **2. Public CA + Pin** | unset | set | `false` | Verifies chain + `ServerName` against OS system root CAs **and** checks leaf SPKI pin. |
| **3. Private CA** | set | unset | `false` | Verifies chain + `ServerName` against `CAFile`. |
| **4. Private CA + Pin** | set | set | `false` | Verifies chain + `ServerName` against `CAFile` **and** checks leaf SPKI pin. |
| **5. Self-signed / Bare IP** | unset | **required** | `true` | Skips X.509 chain & hostname checks; **enforces exact leaf `SPKIPin`**. |
| *(Rejected)* | any | **unset** | `true` | **Validation error**: `Insecure requires SPKIPin`. |

Extract a leaf certificate's `SPKIPin` with OpenSSL:

```sh
echo "sha256:$(openssl x509 -in leaf.pem -pubkey -noout \
  | openssl pkey -pubin -outform DER \
  | openssl dgst -sha256 -binary \
  | openssl base64 -A)"
```

## 6. Bandwidth & Congestion Control Negotiation Matrix

| Server `IgnoreClientBandwidth` | Client `MaxTx` | Server `MaxRx` | Client -> Server Controller |
| --- | --- | --- | --- |
| `true` | any | any | **BBR** (server advertises `auto`) |
| `false` | `0` (`auto`) | any | **BBR** |
| `false` | `> 0` | `0` (`auto`) | **Brutal** at `client.MaxTx` |
| `false` | `> 0` | `> 0` | **Brutal** at `min(client.MaxTx, server.MaxRx)` |

| Server `IgnoreClientBandwidth` | Client `MaxRx` | Server `MaxTx` | Server -> Client Controller |
| --- | --- | --- | --- |
| `true` | any | any | **BBR** |
| `false` | `0` (`auto`) | any | **BBR** (server does not guess a Brutal rate when client `MaxRx` is `0`) |
| `false` | `> 0` | `0` (`auto`) | **Brutal** at `client.MaxRx` |
| `false` | `> 0` | `> 0` | **Brutal** at `min(client.MaxRx, server.MaxTx)` |

## 7. Lifecycle Hooks & Reload (`SIGHUP`)

- **Execution**: Hooks run sequentially in configuration order through `/bin/sh -c` (Unix) or `cmd /C` (Windows) with a **30-second timeout per command**.
- **Substitutions & Environment**: Every `%i` token in a hook command is replaced with the actual interface name (e.g., `hg0`, or kernel-assigned `utun4` on macOS), and `HG_INTERFACE=<name>` is exported into the hook environment.
- **Startup Order**: `PreUp` -> create TUN -> add peers -> bind metrics -> configure OS IP/MTU/UP -> install managed routes/rules & apply auto `FwMark` (when `Table != off`) -> start packet loops -> `PostUp` -> refresh local interface addresses for synthetic ICMP PTB.
  - If any `PreUp` fails, startup aborts before creating the TUN device.
  - If any `PostUp` fails (or startup is canceled), the daemon automatically runs `PreDown` -> remove managed routes/rules -> close device/transport -> `PostDown` on a fresh rollback context before exiting non-zero.
- **Shutdown Order (`SIGINT`/`SIGTERM`)**: `PreDown` -> remove managed routes/rules -> close device/transport/metrics -> `PostDown`. (Errors in teardown hooks are collected and logged, without preventing remaining teardown steps.)
- **Validation (`-check`)**: Validates configuration, credentials, and platform `Table` rules without creating a TUN device, binding sockets, touching routes, or running any hooks.
- **Live Reload (`SIGHUP` on Unix)**:
  - Re-reads `.conf` and secret files/env vars, validates the complete snapshot, updates transport/peers and managed routes/rules transactionally, and rolls back automatically on failure.
  - **Does NOT re-run** `PreUp`, `PostUp`, `PreDown`, or `PostDown`.
  - `Name`, `Address`, `MTU`, and `Table` are immutable across `SIGHUP` (changing them requires a restart). `MetricsListenAddress`, peers, tokens, `AllowedIPs` (plus managed routes), `PersistentKeepalive`, `MaxTx`/`MaxRx`, and Salamander keys can be updated via `SIGHUP`.

## 8. Deployment Recipes

### 8.1 Minimal Public-Certificate Client + Server (Token + Salamander + Linux NAT)

**Server (`/etc/hysteriaguard/hg0.conf`)**:

```ini
[Interface]
Address = 10.70.0.1/24
MTU = 1360
ListenPort = 4433
TLSCert = /etc/hysteriaguard/fullchain.pem
TLSKey = /etc/hysteriaguard/privkey.pem
Salamander = file:/etc/hysteriaguard/salamander.key
MasqueradeURL = https://example.com
MetricsListenAddress = 127.0.0.1:9100
PostUp = sysctl -w net.ipv4.ip_forward=1
PostUp = iptables -A FORWARD -i %i -s 10.70.0.0/24 -j ACCEPT
PostUp = iptables -A FORWARD -o %i -d 10.70.0.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
PostUp = iptables -t nat -A POSTROUTING -s 10.70.0.0/24 -o eth0 -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -s 10.70.0.0/24 -j ACCEPT
PostDown = iptables -D FORWARD -o %i -d 10.70.0.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -s 10.70.0.0/24 -o eth0 -j MASQUERADE

[Peer]
Token = file:/etc/hysteriaguard/client1.token
AllowedIPs = 10.70.0.2/32
MaxTx = 200 Mbps
MaxRx = 200 Mbps
```

**Client (`/etc/hysteriaguard/hg0.conf`)** *(with default `Table = auto`, routes for `AllowedIPs` are installed and cleaned up automatically)*:

```ini
[Interface]
Address = 10.70.0.2/32
MTU = 1360
Salamander = file:/etc/hysteriaguard/salamander.key

[Peer]
Endpoint = vpn.example.org:4433
Token = file:/etc/hysteriaguard/client1.token
AllowedIPs = 10.70.0.0/24, 10.80.0.0/16
MaxTx = 100 Mbps
MaxRx = 200 Mbps
```

### 8.2 Self-Signed Server on Bare IP (`Insecure = true` + `SPKIPin` + Full Tunnel)

With default `Table = auto` on Linux, `AllowedIPs = 0.0.0.0/0` automatically selects an unused `FwMark`/table (starting at `51820`), marks outer QUIC sockets, installs `not fwmark` + `suppress_prefixlength 0` rules to avoid routing loops, and cleans them up on exit:

```ini
[Interface]
Address = 10.70.0.2/32

[Peer]
Endpoint = 192.0.2.10:4433
Insecure = true
SPKIPin = sha256:REPLACE_WITH_SERVER_LEAF_SPKI_BASE64=
Token = env:HG_PEER_TOKEN
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25s
```

### 8.3 Point-to-Point (`/31` or `PostUp peer`) with `Table = off` (BGP / DN42 / FRR / BIRD)

**Option A — RFC 3021 `/31` connected subnet** (the kernel creates `172.16.0.0/31 dev hg0 proto kernel scope link`; `Table = off` keeps `0.0.0.0/0` out of system routing tables):

```ini
[Interface]
Address = 172.16.0.0/31
Table = off

[Peer]
Endpoint = vpn.example.org:4433
Token = env:HG_PEER_TOKEN
AllowedIPs = 0.0.0.0/0, ::/0
```

**Option B — Omitted `Address` + `PostUp` peer address** (local addresses are refreshed automatically after `PostUp` so ICMP PTB continues to work; `fe80::` link-local also works natively for BGP unnumbered):

```ini
[Interface]
Table = off
PostUp = /sbin/ip addr add dev %i 172.16.19.254/32 peer 172.16.73.254/32
PostUp = /sbin/ip -6 addr add dev %i fe80::1/64

[Peer]
Endpoint = vpn.example.org:4433
Token = env:HG_PEER_TOKEN
AllowedIPs = 0.0.0.0/0, ::/0
```

### 8.4 Mixed mTLS + Token Server on One Listener

```ini
[Interface]
Address = 10.70.0.1/24
ListenPort = 4433
TLSCert = /etc/hysteriaguard/server-chain.pem
TLSKey = /etc/hysteriaguard/server-key.pem
ClientCA = /etc/hysteriaguard/client-ca.pem

# Peer 1: mTLS (no Token; identified by client cert SPKIPin)
[Peer]
SPKIPin = sha256:REPLACE_WITH_CLIENT1_LEAF_SPKI_BASE64=
AllowedIPs = 10.70.0.2/32

# Peer 2: Token (coexists on the same listener without a client cert)
[Peer]
Token = file:/etc/hysteriaguard/client2.token
AllowedIPs = 10.70.0.3/32
```

### 8.5 Linux `systemd` Unit Example

```ini
# /etc/systemd/system/hysteriaguard@.service
[Unit]
Description=HysteriaGuard Tunnel (%i)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=/usr/bin/hysteriaguard -config /etc/hysteriaguard/%i.conf -check
ExecStart=/usr/bin/hysteriaguard -config /etc/hysteriaguard/%i.conf
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

Enable and reload:

```sh
sudo systemctl enable --now hysteriaguard@hg0
sudo systemctl reload hysteriaguard@hg0
```

## 9. Observability & Troubleshooting

### Key Prometheus Metrics (`GET /metrics`)
When `MetricsListenAddress` is set under `[Interface]`, the daemon exposes bounded Prometheus text metrics (labeled by derived `peer_id`):

| Metric | Meaning |
| --- | --- |
| `hysteriaguard_peer_session_active` | `1` when an active CONNECT-IP session is up, `0` when disconnected or `dormant` |
| `hysteriaguard_peer_inner_mtu_bytes` | Current effective inner IP MTU (adjusted for outer PMTU and FEC overhead) |
| `hysteriaguard_peer_rtt_nanoseconds` / `cwnd_bytes` | Smoothed outer QUIC RTT and congestion window |
| `hysteriaguard_peer_quic_gso_enabled` | `1` if kernel UDP GSO is active on the socket |
| `hysteriaguard_peer_icmp_packet_too_big_total` | Synthetic local ICMPv4/ICMPv6 PTB packets generated |
| `hysteriaguard_peer_fec_shards_sent_total` / `fec_packets_recovered_total` | Adaptive RS-v1 FEC activity and recovered inner packets |
| `hysteriaguard_peer_tx_packets_total` / `rx_packets_total` | Inner L3 packets forwarded per peer |
| `hysteriaguard_peer_packets_lost_total` / `quic_drops_total` | Outer QUIC losses and local QUIC send drops |
| `hysteriaguard_peer_stale_drops_total` / `ecn_marked_total` | CoDel AQM drops and RFC 3168 ECN CE markings |
| `hysteriaguard_peer_reconnects_total` / `session_failures_total` | Reconnect attempts and failed sessions (stays unchanged while `dormant`) |
| `hysteriaguard_auth_failures_total` / `auth_limited_total` | Listener authentication rejections and rate-limiter hits |

### Common Troubleshooting Checks
- **Routing loop / tunnel disconnects as soon as routes are added**: Ensure the QUIC `Endpoint` IP routes out the physical NIC (not through `hg0`), or configure `FwMark` + `ip rule` / `BindInterface`.
- **Large TCP transfers stall on PPPoE / encapsulated links**: Lower `MTU` in `[Interface]` to `1280`–`1360` and inspect `hysteriaguard_peer_inner_mtu_bytes` and `hysteriaguard_peer_icmp_packet_too_big_total`.
- **`PostUp` fails with permission error**: Verify the daemon runs with `CAP_NET_ADMIN` / `root` (and `CAP_NET_RAW` if using `BindInterface` / `FwMark`).
- **UDP buffers on high-throughput Linux hosts**: If `outer_rx` / kernel UDP drops occur under heavy load, check `sysctl net.core.rmem_max net.core.wmem_max` (e.g., raising to `7500000` bytes is standard for high-rate QUIC).

## See Also

- [Architecture & Wire Protocol](architecture.md) ([简体中文](architecture.zh-CN.md))
- [Example Configuration (`hysteriaguard.conf.example`)](../hysteriaguard.conf.example)
