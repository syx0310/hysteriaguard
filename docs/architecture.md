# HysteriaGuard Architecture

English | [简体中文](architecture.zh-CN.md)

HysteriaGuard (`hyg`) is a layer-3 VPN daemon that transports raw IPv4/IPv6 packets over QUIC DATAGRAM using RFC 9484 CONNECT-IP, combining WireGuard-style `.conf` configuration, routing, and single-binary CLI ergonomics with Hysteria2-style congestion control (Brutal and BBR), Salamander UDP obfuscation, built-in DDNS endpoint tracking, and adaptive L3 resilience mechanisms.

## 1. Design Principles & Positioning

- **Pure Layer-3 TUN Data Plane**: Every tunnel datagram carries one complete IPv4 or IPv6 packet (including its IP header). TCP, UDP, ICMP, ICMPv6, GRE, IPsec ESP, and routing protocols (BGP, OSPF/OSPFv3 over `fe80::` / `ff02::`) traverse the tunnel transparently without local TCP/UDP termination, user-space L4 stacks, or stream splitting.
- **Not WireGuard-over-QUIC**: HysteriaGuard does not implement the WireGuard Noise handshake, WireGuard UDP framing, or WireGuard UAPI, and does not interoperate with WireGuard peers. Instead, it provides its own all-in-one `hyg` CLI (`up`, `down`, `run`, `show`, `reload`, `reresolve`, `check`, `genkey`, `spkipin`) backed by an authenticated local control socket (`/run/hyg/<iface>.sock`), while retaining the cross-platform OS TUN layer (`tun/`, `rwcancel/`) from `wireguard-go`.
- **Datagram-Optimized QUIC Engine (`quic-go-hysteria`)**: HysteriaGuard builds on `github.com/syx0310/quic-go-hysteria` (configured via `replace` in [`go.mod`](../go.mod) atop `apernet/quic-go`), adding datagram-tunnel optimizations without breaking standard HTTP/3 wire compatibility: dual-budget ring-buffer datagram queues, batched receive (`ReceiveDatagramBatch`), zero-copy front-headroom transmit (`SendDatagramWithHeadroom`), non-blocking priority control frames (`SendPriorityDatagram`), fast startup DPLPMTUD (`EnableFastPMTUD`), 1200-byte PTO probe clamping, and optional WAN sub-burst-paced UDP GSO batching (`EnableDatagramGSOBatching`).
- **WireGuard-Style Route Management (`Table = auto | off | <id|name>`)**: Like `wg-quick`, HysteriaGuard defaults to `Table = auto` and automatically installs kernel routes for `AllowedIPs`—skipping prefixes already covered by connected interface routes (such as `/24` or RFC 3021 `/31` addresses on Linux) and using `FwMark` + `ip rule` policy routing plus `nft` (or `iptables` fallback) UDP `CONNMARK` save/restore on Linux for `0.0.0.0/0` / `::/0` to prevent routing loops even under strict `rp_filter=1`. Setting `Table = off` disables all automatic route installation for manual, `/31`, `PostUp ip addr ... peer ...`, or BGP/FRR/BIRD setups.

## 2. System Layering & Data Flow

```mermaid
flowchart TD
    subgraph OS["OS Network Stack"]
        TUN["TUN Device (L3 IPv4/IPv6)"]
    end

    subgraph Daemon["daemon/ & config/"]
        CLI["hyg CLI (up / down / show / reload / reresolve / check)"]
        CONF["WireGuard .conf Parser & Credential Resolver"]
        RT["Runtime, Control Socket (/run/hyg/*.sock), Hooks, /metrics"]
    end

    subgraph Device["device/ (RawDevice)"]
        ROUTE["Longest-Prefix Outbound Router & Inbound RPF Check (AllowedIPs)"]
        INQ["Bounded Inbound Queue (4 MiB)"]
    end

    subgraph Transport["transport/hysteria/ (Manager & ActiveSession)"]
        AQM["L3 Classifier + Priority Lane + CoDel AQM + RFC 3168 ECN CE"]
        PMTU["Fast PMTU Sync, DF=0 IPv4 Frag (ipv4frag/) & Local ICMP/ICMPv6 PTB"]
        FEC["Adaptive RS-v1 FEC Encoder / Decoder (Context ID 2/3/4)"]
        CIP["RFC 9484 CONNECT-IP Session (HTTP/3 Extended CONNECT)"]
        CC["Congestion Control: Brutal / BBR (standard, conservative, aggressive)"]
        DIAL["Dormant-Capable Dialer, DDNS Watchdog & Masquerade Listener"]
    end

    subgraph QUIC["syx0310/quic-go-hysteria + transport/hysteria/obfs/"]
        H3["HTTP/3 + QUIC DATAGRAM (TLS 1.3, Zero-Copy Headroom & Batch RX)"]
        OBFS["Optional Salamander UDP Obfuscation (ReadBatch / GSO / ECN)"]
        UDP["OS UDP Socket (FwMark / BindInterface / Optional DatagramGSO)"]
    end

    CLI <-->|"Unix Socket + Cookie"| RT
    CONF --> RT
    RT --> Device
    RT --> Transport
    TUN <--> ROUTE
    ROUTE --> AQM
    INQ --> TUN
    AQM --> PMTU
    PMTU --> FEC
    FEC <--> CIP
    CIP <--> H3
    CC -.-> H3
    DIAL -.-> CIP
    H3 <--> OBFS
    OBFS <--> UDP
    CIP --> INQ
    PMTU -.->|"Local ICMP/ICMPv6 PTB"| INQ
```

### Outbound Path (TUN -> Wire)
1. **TUN Read & Front Headroom**: `device.RawDevice` reads L3 packets in batches from the OS TUN device (supporting Linux `IFF_VNET_HDR` GSO/GRO offload when available) into pooled buffers with reserved 32-byte front headroom so downstream HTTP/3 Context IDs, RS-v1 FEC headers, and QUIC DATAGRAM frames can be prepended in-place without extra heap allocations.
2. **Routing & Policy**: Each packet's destination IP is matched against per-peer `AllowedIPs` via longest-prefix lookup (including link-local `fe80::`/multicast `ff02::`, IPv6 fragments, and IPsec ESP whenever permitted by `AllowedIPs`, matching WireGuard's pure L3 semantics).
3. **Wakeup (Dormant Dial Peers)**: If the target dial peer is parked in `dormant` state (`PersistentKeepalive = 0` after idle timeout), the outbound packet immediately triggers zero-backoff session dialing.
4. **L3 Classification & AQM**: [`transport/hysteria/l3aqm.go`](../transport/hysteria/l3aqm.go) classifies packets in $O(1)$ without mutating TCP/UDP end-to-end semantics:
   - `l3ClassControl` (TCP `SYN`, `SYN-ACK`, `FIN`, `RST`): priority lane + loss-adaptive redundant copy under packet loss (idempotent per RFC 9293, never triggers dupACK).
   - `l3ClassPriority` (pure zero-payload TCP `ACK`/SACK, ICMP, ICMPv6, small DNS/NTP UDP $\le 128$ B): priority lane, bypassing bulk CoDel drops.
   - `l3ClassBulk` (all other IP traffic): bounded FIFO with CoDel delay-based AQM; packets carrying `ECT(0)`/`ECT(1)` are marked `CE` (`0b11`) in-place per RFC 3168 before resorting to drops.
5. **PMTU, Warmup Hold, `DF=0` IPv4 Fragmentation & ICMP PTB**:
   - During the brief initial DPLPMTUD probe window after handshake, packets up to `TargetInnerMTU` are held briefly (`maxWarmupHoldPkts = 32` / `64 KiB`) instead of triggering premature PTB oscillation before path MTU promotion completes.
   - Once steady-state `innerMTU` (`>= 1280`) is established, oversize IPv4 packets with `DF=0` are fragmented transparently per RFC 791 in [`transport/hysteria/ipv4frag/`](../transport/hysteria/ipv4frag), whereas `DF=1` IPv4 and IPv6 oversize packets are dropped immediately with a synthetic ICMPv4 Fragmentation Needed (Type 3 Code 4) or ICMPv6 Packet Too Big (Type 2 Code 0) injected back into the local TUN device. Local interface addresses are refreshed atomically after `PostUp` so synthetic PTB works even when `Address` is configured via `PostUp`.
6. **Optional Adaptive RS-v1 FEC**: When outer link loss is below `0.2%` (and optional `[Peer] FECWarmup` is inactive or completed), packets take the zero-overhead raw Context ID `0` fast path. Under loss, packets are encoded into Reed-Solomon groups (`GF(2^8)`) using Context ID `2` (data) and `3` (parity).
7. **QUIC DATAGRAM & Salamander**: Datagrams pass via zero-copy headroom APIs into `quic-go-hysteria` (paced by Brutal or BBR, with optional WAN-paced `DatagramGSO` batching) and are optionally obfuscated per UDP packet (or per GSO segment on Linux) by Salamander before hitting the OS UDP socket.

### Inbound Path (Wire -> TUN)
1. **Salamander Deobfuscation**: On Linux, the `obfs` wrapper intercepts `ReadBatch` (`recvmmsg`) in addition to `ReadFrom`, ensuring `quic-go`'s fast receive path never bypasses Salamander while preserving ECN control messages (`OOB`).
2. **Batched QUIC / HTTP/3 Datagram Receive**: `session.Session` drains bursts of QUIC datagrams via `ReceiveDatagramBatch`, validates HTTP/3 Context IDs, dispatches Context ID `0` directly or passes Context ID `2`/`3` into the RS-v1 FEC decoder, and processes Context ID `4` receiver feedback via the non-blocking priority datagram lane.
3. **Asymmetric MTU Check, Inbound RPF & Policy Enforcement**: Packets exceeding the local interface `MTU` are dropped with a synthetic ICMP/ICMPv6 PTB returned to the remote sender (`rx_oversized_ptb_total`). `device.RawDevice` then verifies that the packet's IP source address falls within the sending peer's configured `AllowedIPs` (strict bidirectional `AllowedIPs`) and validates IP header integrity.
4. **Bounded Inbound Queue -> TUN**: Verified packets enter the bounded 4 MiB inbound queue and are written in batches to the OS TUN device.

## 3. Wire Protocol

### 3.1 QUIC & TLS 1.3 Layer
- **ALPN**: Standard HTTP/3 (`h3`), configured via `http3.ConfigureTLSConfig`.
- **0-RTT**: Explicitly disabled (`Allow0RTT: false`) to prevent replay attacks on CONNECT-IP handshakes.
- **QUIC DATAGRAM**: Mandatory (`EnableDatagrams: true`, `MaxDatagramFrameSize: 65535`). Connections that fail to negotiate bidirectional QUIC DATAGRAM support are rejected.

### 3.2 HTTP/3 Extended CONNECT-IP Handshake (RFC 9484)
A dial peer opens an HTTP/3 Extended `CONNECT` request stream:

| Field / Header | Value / Semantics |
| --- | --- |
| `:method` | `CONNECT` |
| `:protocol` | `connect-ip` |
| `:scheme` | `https` |
| `:path` | `/.well-known/masque/ip/*/*/` |
| `:authority` | Peer `ServerName` (defaults to `Endpoint` host) |
| `Capsule-Protocol` | `?1` |
| `HysteriaGuard-Version` | `1` |
| `HysteriaGuard-Peer-ID` | 32-byte derived peer identity (base64url) |
| `HysteriaGuard-Auth` | Token credential (only in Token mode; omitted in mTLS mode; redacted in qlog) |
| `HysteriaGuard-CC-RX` | Client advertised receive bandwidth in bytes/s (`0` means auto/unspecified) |
| `HysteriaGuard-FEC` | `rs-v1` (negotiates adaptive RS-v1 FEC extension) |
| `HysteriaGuard-Max-Packet` | Client TUN `MTU` ceiling in bytes (`MaxInnerPacketBytes`, `1280`–`65535`) |
| `HysteriaGuard-Padding` | Optional handshake padding |

On successful authentication, the server responds with HTTP status **`233`** (Hysteria convention), `Capsule-Protocol: ?1`, `HysteriaGuard-Version: 1`, `HysteriaGuard-CC-RX` (`auto` or bytes/s ceiling), `HysteriaGuard-Session` (unique replay-protected session marker), `HysteriaGuard-FEC: rs-v1`, and `HysteriaGuard-Max-Packet` (server TUN `MTU` ceiling).

Any non-CONNECT-IP or unauthenticated HTTP/3 request is served by the configured `MasqueradeURL` reverse proxy (or `404 Not Found` if unset), preventing active probing from distinguishing a HysteriaGuard server from an ordinary HTTP/3 endpoint.

### 3.3 HTTP Datagram Context IDs

| Context ID | Purpose | Wire Format (after 1-byte QUIC varint Context ID) |
| --- | --- | --- |
| `0` | Raw IP packet (RFC 9484 default fast path) | Complete IPv4 or IPv6 packet |
| `2` | Adaptive RS-v1 FEC data shard | `groupID(4) \|\| epoch(1) \|\| shardIdx(1) \|\| origLen(2) \|\| ipPacket` |
| `3` | Adaptive RS-v1 FEC parity shard | `groupID(4) \|\| epoch(1) \|\| parityIdx(1) \|\| k(1) \|\| r(1) \|\| parityShard` |
| `4` | Adaptive RS-v1 FEC receiver feedback | `groupID(4) \|\| epoch(1) \|\| total(1) \|\| missing(1) \|\| recovered(1)` |

Peers that do not negotiate `HysteriaGuard-FEC: rs-v1` use Context ID `0` exclusively and silently discard unknown non-zero Context IDs per RFC 9484.

### 3.4 Salamander UDP Obfuscation (Hysteria2-Compatible)
Implemented in [`transport/hysteria/obfs/`](../transport/hysteria/obfs):
- **Wire Format**: `[salt (8 random bytes)] || (plaintext XOR keystream)`, where `key = BLAKE2b-256(psk || salt)` repeated every 32 bytes.
- **Minimum PSK Length**: 4 bytes.
- **Overhead**: Exactly 8 bytes per UDP datagram (accounted for automatically by QUIC DPLPMTUD and inner MTU calculation).
- **Linux Kernel Optimization Compatibility**:
  - **Receive (`ReadBatch`)**: Wraps `quic-go`'s `batchConn` interface on Linux so `recvmmsg` batches are deobfuscated per message while keeping ECN OOB metadata intact.
  - **Transmit (GSO)**: Splits `UDP_SEGMENT` coalesced buffers into individual GSO segments, assigns each segment an independent fresh 8-byte salt, and adjusts the `UDP_SEGMENT` segment size by `+8` bytes (falling back cleanly to per-packet writes if a segmented send returns an error).
  - **Socket Control**: Exposes `Unwrap()` / `SyscallConn()` so `SO_MARK` (`FwMark`) and `SO_BINDTODEVICE` (`BindInterface`) continue to operate identically.

## 4. Transport & Performance Mechanics

### 4.1 Congestion Control, Bandwidth Negotiation & Optional Datagram GSO
Each sending direction (`client -> server` and `server -> client`) selects its congestion controller independently during the CONNECT-IP handshake:
- **Brutal**: Selected when a positive target bandwidth is negotiated (`min(sender_MaxTx, receiver_MaxRx)` when both are specified, or the single specified bound). Uses loss-compensated fixed-rate pacing adapted from Hysteria2, ideal for high-loss or policed links.
- **BBR** (fallback default): Selected when negotiated rate is `0` (`auto`) or when the server sets `IgnoreClientBandwidth = true`. Supports three tunable profiles via `BBRProfile`: `standard` (default), `conservative`, and `aggressive`, including loss-recovery fixes for `PROBE_BW` under sustained packet loss.
- **Optional `[Interface] DatagramGSO`**: Disabled by default (`false`). When enabled on high-bandwidth links (`>= 1 Gbps`), outer QUIC datagrams coalesce into WAN sub-burst-paced UDP GSO batches to amortize per-packet `sendmsg` syscall overhead without causing micro-burst queue drops on bottleneck routers.

### 4.2 Fast PMTU, Bidirectional MTU Negotiation, `DF=0` IPv4 Fragmentation & Mid-Session Recovery
HysteriaGuard preserves WireGuard-like fast activation while enforcing RFC 9484 §7.2's mandatory 1280-byte IPv6 minimum inner MTU and handling asymmetric or fluctuating path MTUs:
- **Instant Activation & Bidirectional Cap**: Sessions activate immediately after the HTTP/3 `233` response, with `EnableFastPMTUD` quickly promoting outer QUIC PMTU and `HysteriaGuard-Max-Packet` bounding effective `innerMTU` to `min(outerPathCeiling, localMTU, remoteMTU)`.
- **Background 1280-Byte Verifier (with Borderline Echo Confirmation)**: If the initial QUIC datagram ceiling is below `1280` bytes, a background worker nudges QUIC DPLPMTUD via bounded 1-byte wake datagrams until `ProbeInnerPacketCeiling` reaches `>= 1280` and exits immediately. In borderline zones (`ProbeInnerPacketCeiling < 1280 <= RawInnerPacketCeiling`, e.g., `outer_mtu = 1352` plain or `outer_mtu = 1360` with Salamander), HysteriaGuard verifies bidirectional 1280-byte delivery via an internal RFC 9484 §7.2 ICMPv6 Echo Request/Reply (intercepted before RX policing/TUN). If 1280-byte delivery cannot be established within the probe timeout or `DisablePMTUD = true` leaves the ceiling below 1280 bytes, the session closes cleanly with `ErrMinimumMTUUnavailable`.
- **Mid-Session PMTU Downgrade Detection & Recovery**: Active sessions monitor for large-packet blackhole stalls (`>= 1280B` outbound traffic with stalled inner RX or `>= 50%` transport loss). On blackhole confirmation, HysteriaGuard runs a bounded RFC 9484 §7.2 ICMPv6 Echo binary search, clamps `innerMTU` immediately to `1280` and refines to the verified ceiling (with 12B packer headroom), emits `EventPathMTUChanged` so local ICMP PTB shrinks active TCP MSS without dropping the session, and probes periodically (every `30s`) for upward recovery.
- **`DF=0` IPv4 Fragmentation & Synthetic ICMP PTB**: Oversize IPv4 packets allowing fragmentation (`DF=0`) are split into RFC 791-compliant inner IPv4 fragments (`ipv4frag/`), while `DF=1` IPv4 and IPv6 oversize packets generate immediate local ICMPv4/ICMPv6 PTB responses.

### 4.3 Adaptive L3 Reed-Solomon FEC (`rs-v1`) & Optional Warmup
- Starts in **zero-overhead bypass mode** (`parity = 0`, Context ID `0`) when outer loss is `< 0.2%`.
- Optional `[Peer] FECWarmup = true` (default `false`) enables bounded session-start parity (`1` parity shard per group, capped at `48` data shards or `12` parity shards until the first real transport loss sample arrives) to protect initial TCP slow-start bursts on high-RTT, lossy links.
- Under sustained loss, dynamically computes binomial parity shards (`k` up to 16 default / 24 max data shards, `r` up to 16 parity shards, interleave depth up to 2 for burst losses) targeting unrecovered group failure probability `<= 0.1%`, driven by both outer QUIC loss counters and Context ID `4` receiver feedback (sent over `SendPriorityDatagram`).
- The FEC receive loop wakes on the decoder's earliest hold deadline (`25 ms` maximum hold window) so trailing shards followed by silence are flushed promptly. Returns to zero-overhead bypass after 16 consecutive clean loss windows.

### 4.4 Dormant Idle Mode (`PersistentKeepalive = 0`)
- By default, `PersistentKeepalive = 0` (disabled). After `IdleTimeout` (default `90s`) with no traffic, QUIC closes with `*quic.IdleTimeoutError`.
- Instead of spinning in a background reconnect loop, the dialer transitions the peer into **`dormant`** mode: **zero UDP packets, zero DNS queries, zero reconnect attempts, zero error counters**.
- The instant an outbound IP packet matching that peer's `AllowedIPs` arrives on the TUN interface, the dialer wakes with zero backoff. Packets queued during a dormant redial (`5 s` connect-wait window) measure CoDel sojourn from session readiness (`readyAt`) so wakeup packets are not falsely dropped during high-RTT handshakes.

### 4.5 Built-in DDNS Endpoint Tracking (`DDNSInterval`)
Implemented in [`transport/hysteria/ddns.go`](../transport/hysteria/ddns.go):
- **Single-IP Primary Tracking**: Dial peers configured with a hostname `Endpoint` enable periodic re-resolution by default (`DDNSInterval = 30s`, minimum `5s`, `0` or `off` disables periodic polling; rejected on bare-IP and accept peers). Multi-IP CDN load-balancing or Happy Eyeballs probing is intentionally out of scope: HysteriaGuard tracks the primary resolved address (`resolved[0]`) deterministically.
- **Seamless Session Handover**: When `resolved[0]` differs from the active session's `RemoteAddr`, the watchdog cancels only the current QUIC session (guarded by `dialSeq` and session `incarnation` counters to prevent races) and immediately dials the new IP with zero backoff while keeping the TUN interface, routes, and queued packets intact.
- **Transient DNS Fault Tolerance**: If an upstream DNS lookup times out or fails while a session is active, HysteriaGuard increments `ddns_failures_total` and keeps the healthy session running undisturbed.
- **Unanswered-TX Early Check & Dormant Suspension**: If inner TX packets flow for `8s` with zero inbound packets, HysteriaGuard sends an internal liveness Echo; at `10s` without inbound traffic, it triggers a cooldown-bounded (`5s`) immediate DDNS lookup so IP changes behind longer `DDNSInterval` values recover rapidly. Polling suspends completely while a peer is `dormant`, and `hyg reresolve` triggers immediate on-demand checks over the control socket.

## 5. Security Model

- **Derived `PeerID` (Zero Manual IDs)**:
  - **Token mode**: `PeerID = SHA-256("hysteriaguard-v1-token-peer-id\x00" || token)`. Servers retain only the SHA-256 digest of accept-peer tokens in memory (never the plaintext token).
  - **mTLS mode**: `PeerID = SHA-256(client leaf SubjectPublicKeyInfo DER)`.
  - Both modes can coexist on the same listener (`tls.VerifyClientCertIfGiven` is selected automatically when a server has both mTLS and Token peers).
- **TLS 1.3 Verification & Mandatory Pinning on `Insecure`**:
  - By default, dial peers verify server certificates against system root CAs using `ServerName` (defaulting to the `Endpoint` host).
  - `Insecure = true` skips X.509 chain/hostname verification **only when paired with a mandatory `SPKIPin`** (`sha256:<base64>` of the leaf certificate's SubjectPublicKeyInfo). Bare unpinned `Insecure = true` is rejected at config validation time.
- **Local Control Socket Isolation (`/run/hyg/<iface>.sock`)**:
  - Unix runtime directories are opened with `O_DIRECTORY | O_NOFOLLOW`, verified for `0700` permissions and daemon UID ownership, locked per interface via an exclusive kernel file lock (`<iface>.lock`), and guarded by a `0600` per-instance random token (`<iface>.cookie` passed in `X-Hyg-Auth` and verified in constant time).
  - Control status snapshots (`GET /v1/status` / `hyg show`) expose operational state and counters only—plaintext tokens, Salamander PSKs, and TLS private keys are never serialized over the control socket.
- **Anti-DoS & Replay Defense**:
  - Bounded unauthenticated connection cap (`256`), authentication rate limiter (`128/s`, burst `256`), concurrent authentication cap (`64`), and 24-hour session marker replay cache.
  - Strict bounded memory ceilings across config files (`1 MiB`), TLS credential material (`16 MiB`), per-peer TX queue (`4 MiB` shared across bulk and priority lanes), aggregate TX queues (`256 MiB`, max 64 peers), and inbound queue (`4 MiB`).
- **Secret Redaction**:
  - `Config`, `InterfaceConfig`, `PeerConfig`, `SecretRef`, and `SalamanderPassword` all implement custom `String()`, `Format()`, `LogValue()`, and `MarshalJSON()` redaction.
  - QLog tracing wraps HTTP/3 headers through `h3qlog.RedactHeaders` so `HysteriaGuard-Auth` and similar sensitive headers are stripped before hitting disk.
  - Hook `stderr` output is redacted on failure unless matching a fixed allowlist of safe OS error phrases (preventing credential leaks from shell commands into logs).

## 6. Codebase Map

| Package | Responsibility |
| --- | --- |
| [`main.go`](../main.go) | Process entrypoint forwarding to `daemon.Main` (`hyg` binary) |
| [`config/`](../config) | WireGuard `.conf` parser (`wgconf.go`), `DDNSInterval`/bandwidth/scalar types, schema validation, secret/TLS resolver, config fingerprinting |
| [`daemon/`](../daemon) | `hyg` CLI (`up`, `down`, `run`, `show`, `reload`, `reresolve`, `check`, `genkey`, `spkipin`, `version`), authenticated local Control Socket (`control*.go`), `Runtime` orchestration, lifecycle hooks, OS interface & WireGuard-style route/policy/CONNMARK manager (`routes*.go`), transactional live reload, Prometheus `/metrics` server |
| [`device/`](../device) | L3 `RawDevice` (with 32B front headroom), longest-prefix `AllowedIPs` router, inbound RPF validation, bounded inbound queue |
| [`transport/`](../transport) | Transport-agnostic `Manager` / `Event` / `PeerID` interfaces, pooled packet queues, and test harnesses |
| [`transport/hysteria/`](../transport/hysteria) | QUIC `Manager`, `ActiveSession`, `Dialer` (dormant mode), DDNS watchdog (`ddns.go`), redacted status snapshots (`status.go`), `Listener`, L3 Priority/CoDel AQM (`l3aqm.go`), Prometheus metrics, qlog redaction, socket options (`FwMark`, `BindInterface`) |
| [`transport/hysteria/connectip/`](../transport/hysteria/connectip) | RFC 9484 CONNECT-IP metadata (`HysteriaGuard-Max-Packet`, `HysteriaGuard-FEC`), capsules, datagram framing, and policy checks |
| [`transport/hysteria/session/`](../transport/hysteria/session) | HTTP/3 Extended CONNECT client/server, masquerade fallback, zero-copy headroom send & batched datagram receive |
| [`transport/hysteria/congestion/`](../transport/hysteria/congestion) | Bandwidth negotiation (`SelectServer`/`SelectClient`), Brutal and BBR controllers (`bbr/`, `brutal/`, `common/`) |
| [`transport/hysteria/fec/`](../transport/hysteria/fec) | Adaptive Reed-Solomon `GF(2^8)` FEC encoder, decoder, warmup/loss controller, and wire codec |
| [`transport/hysteria/ipv4frag/`](../transport/hysteria/ipv4frag) | RFC 791 `DF=0` inner IPv4 fragmentation helper |
| [`transport/hysteria/obfs/`](../transport/hysteria/obfs) | Hysteria2-compatible Salamander obfuscator and Linux `ReadBatch`/GSO/ECN socket wrapper |
| [`transport/hysteria/icmp/`](../transport/hysteria/icmp) | Local ICMPv4 Fragmentation Needed and ICMPv6 Packet Too Big packet synthesis |
| [`transport/hysteria/pmtu/`](../transport/hysteria/pmtu) | Path MTU bounds and helper types |
| [`tun/`](../tun), [`rwcancel/`](../rwcancel) | Cross-platform TUN drivers (Linux, macOS, FreeBSD, OpenBSD, Windows) retained from `wireguard-go` |

## See Also

- [Project Overview (`README.md`)](../README.md) ([简体中文](../README.zh-CN.md))
- [Configuration & Operations Guide](configuration.md) ([简体中文](configuration.zh-CN.md))
- [Isolated Network Benchmarks (`benchmarks.md`)](benchmarks.md)
- [Example Configuration (`hysteriaguard.conf.example`)](../hysteriaguard.conf.example)
