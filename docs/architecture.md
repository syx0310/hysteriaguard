# HysteriaGuard Architecture

English | [简体中文](architecture.zh-CN.md)

HysteriaGuard is a layer-3 VPN daemon that transports raw IPv4/IPv6 packets over QUIC DATAGRAM using RFC 9484 CONNECT-IP, combining WireGuard-style interface/routing ergonomics with Hysteria2-style congestion control (Brutal and BBR), Salamander UDP obfuscation, and adaptive L3 resilience mechanisms.

## 1. Design Principles & Positioning

- **Pure Layer-3 TUN Data Plane**: Every tunnel datagram carries one complete IPv4 or IPv6 packet (including its IP header). TCP, UDP, ICMP, ICMPv6, GRE, and other IP protocols traverse the tunnel transparently without local TCP/UDP termination or flow splitting.
- **Not WireGuard-over-QUIC**: HysteriaGuard does not implement the WireGuard Noise handshake, WireGuard UDP framing, `wg` CLI, or WireGuard UAPI. Only the cross-platform OS TUN layer (`tun/`, `rwcancel/`) is retained from `wireguard-go`.
- **Zero Custom `quic-go` Fork**: HysteriaGuard depends directly on `github.com/apernet/quic-go` (the same upstream QUIC library maintained by the Hysteria2 project) without local patches or `go.mod` `replace` directives.
- **WireGuard-Style Route Management (`Table = auto | off | <id|name>`)**: Like `wg-quick`, HysteriaGuard defaults to `Table = auto` and automatically installs kernel routes for `AllowedIPs`—skipping prefixes already covered by connected interface routes (such as `/24` or RFC 3021 `/31` addresses on Linux) and using `FwMark` + `ip rule` policy routing on Linux for `0.0.0.0/0` / `::/0` to avoid recursive routing loops. Setting `Table = off` disables all automatic route installation for manual, `/31`, `PostUp ip addr ... peer ...`, or BGP/FRR/BIRD setups.

## 2. System Layering & Data Flow

```mermaid
flowchart TD
    subgraph OS["OS Network Stack"]
        TUN["TUN Device (L3 IPv4/IPv6)"]
    end

    subgraph Daemon["daemon/ & config/"]
        CONF["WireGuard .conf Parser & Resolver"]
        RT["Runtime, SIGHUP Reload, Lifecycle Hooks, Prometheus /metrics"]
    end

    subgraph Device["device/ (RawDevice)"]
        ROUTE["Longest-Prefix Outbound Router & Inbound RPF Check (AllowedIPs)"]
        INQ["Bounded Inbound Queue (4 MiB)"]
    end

    subgraph Transport["transport/hysteria/ (Manager & ActiveSession)"]
        AQM["L3 Classifier + Priority Lane + CoDel AQM + RFC 3168 ECN CE"]
        PMTU["Non-blocking PMTU Sync & Local ICMP/ICMPv6 PTB Generator"]
        FEC["Adaptive RS-v1 FEC Encoder / Decoder (Context ID 2/3/4)"]
        CIP["RFC 9484 CONNECT-IP Session (HTTP/3 Extended CONNECT)"]
        CC["Congestion Control: Brutal / BBR (standard, conservative, aggressive)"]
        DIAL["Dormant-Capable Dialer & Masquerade-Capable Listener"]
    end

    subgraph QUIC["github.com/apernet/quic-go + transport/hysteria/obfs/"]
        H3["HTTP/3 + QUIC DATAGRAM (TLS 1.3)"]
        OBFS["Optional Salamander UDP Obfuscation (ReadBatch / GSO / ECN)"]
        UDP["OS UDP Socket (FwMark / BindInterface)"]
    end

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
1. **TUN Read**: `device.RawDevice` reads L3 packets in batches from the OS TUN device (supporting Linux `IFF_VNET_HDR` GSO/GRO offload when available).
2. **Routing & Policy**: Each packet's destination IP is matched against per-peer `AllowedIPs` via longest-prefix lookup (including link-local `fe80::`/multicast `ff02::`, IPv6 fragments, and IPsec ESP whenever permitted by `AllowedIPs`, matching WireGuard's pure L3 semantics).
3. **Wakeup (Dormant Dial Peers)**: If the target dial peer is parked in `dormant` state (`PersistentKeepalive = 0` after idle timeout), the outbound packet immediately triggers zero-backoff session dialing.
4. **L3 Classification & AQM**: `transport/hysteria/l3aqm.go` classifies packets in $O(1)$ without mutating TCP/UDP end-to-end semantics:
   - `l3ClassControl` (TCP `SYN`, `SYN-ACK`, `FIN`, `RST`): priority lane + loss-adaptive redundant copy under packet loss (idempotent per RFC 9293, never triggers dupACK).
   - `l3ClassPriority` (pure zero-payload TCP `ACK`/SACK, ICMP, ICMPv6, small DNS/NTP UDP $\le 128$ B): priority lane, bypassing bulk CoDel drops.
   - `l3ClassBulk` (all other IP traffic): bounded FIFO with CoDel delay-based AQM; packets carrying `ECT(0)`/`ECT(1)` are marked `CE` (`0b11`) in-place per RFC 3168 before resorting to drops.
5. **PMTU & ICMP PTB Check**: If the packet exceeds the active session's inner MTU ceiling (when `>= 1280`), HysteriaGuard drops it immediately and injects a synthetic ICMPv4 Fragmentation Needed (Type 3 Code 4) or ICMPv6 Packet Too Big (Type 2 Code 0) message back into the local TUN device so inner TCP/UDP senders reduce MSS/MTU without blackholing. After `PostUp` completes, local interface addresses are refreshed atomically from the OS so synthetic ICMP PTB still works even when `Address` is omitted in `.conf` and configured via `PostUp` (e.g., `ip addr add ... peer ...`).
6. **Optional Adaptive RS-v1 FEC**: When outer link loss is below `0.2%`, packets take the zero-overhead raw Context ID `0` fast path. Above `0.2%` loss, packets are encoded into Reed-Solomon groups (`GF(2^8)`) using Context ID `2` (data) and `3` (parity).
7. **QUIC DATAGRAM & Salamander**: The HTTP/3 datagram is passed to `apernet/quic-go` (paced by Brutal or BBR) and optionally obfuscated per UDP packet (or per GSO segment on Linux) by Salamander before hitting the OS UDP socket.

### Inbound Path (Wire -> TUN)
1. **Salamander Deobfuscation**: On Linux, the `obfs` wrapper intercepts `ReadBatch` (`recvmmsg`) in addition to `ReadFrom`, ensuring `quic-go`'s fast receive path never bypasses Salamander while preserving ECN control messages (`OOB`).
2. **QUIC / HTTP/3 Datagram Receive**: `session.Session` validates HTTP/3 Context IDs and dispatches Context ID `0` directly or passes Context ID `2`/`3`/`4` into the FEC decoder and feedback loop.
3. **Inbound RPF & Policy Enforcement**: `device.RawDevice` verifies that the packet's IP source address falls within the sending peer's configured `AllowedIPs` (strict WireGuard-style bidirectional `AllowedIPs`) and validates IP header integrity.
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
| `HysteriaGuard-Padding` | Optional handshake padding |

On successful authentication, the server responds with HTTP status **`233`** (Hysteria convention), `Capsule-Protocol: ?1`, `HysteriaGuard-Version: 1`, `HysteriaGuard-CC-RX` (`auto` or bytes/s ceiling), `HysteriaGuard-Session` (unique replay-protected session marker), and `HysteriaGuard-FEC: rs-v1`.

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
Implemented in [transport/hysteria/obfs/](../transport/hysteria/obfs):
- **Wire Format**: `[salt (8 random bytes)] || (plaintext XOR keystream)`, where `key = BLAKE2b-256(psk || salt)` repeated every 32 bytes.
- **Minimum PSK Length**: 4 bytes.
- **Overhead**: Exactly 8 bytes per UDP datagram (accounted for automatically by QUIC DPLPMTUD and inner MTU calculation).
- **Linux Kernel Optimization Compatibility**:
  - **Receive (`ReadBatch`)**: Wraps `quic-go`'s `batchConn` interface on Linux so `recvmmsg` batches are deobfuscated per message while keeping ECN OOB metadata intact.
  - **Transmit (GSO)**: Splits `UDP_SEGMENT` coalesced buffers into individual GSO segments, assigns each segment an independent fresh 8-byte salt, and adjusts the `UDP_SEGMENT` segment size by `+8` bytes (falling back cleanly to per-packet writes if a segmented send returns an error).
  - **Socket Control**: Exposes `Unwrap()` / `SyscallConn()` so `SO_MARK` (`FwMark`) and `SO_BINDTODEVICE` (`BindInterface`) continue to operate identically.

## 4. Transport & Performance Mechanics

### 4.1 Congestion Control & Bandwidth Negotiation
Each sending direction (`client -> server` and `server -> client`) selects its congestion controller independently during the CONNECT-IP handshake:
- **Brutal**: Selected when a positive target bandwidth is negotiated (`min(sender_MaxTx, receiver_MaxRx)` when both are specified, or the single specified bound). Uses loss-compensated fixed-rate pacing adapted from Hysteria2, ideal for high-loss or policed links.
- **BBR** (fallback default): Selected when negotiated rate is `0` (`auto`) or when the server sets `IgnoreClientBandwidth = true`. Supports three tunable profiles via `BBRProfile`: `standard` (default), `conservative`, and `aggressive`, including loss-recovery fixes for `PROBE_BW` under sustained packet loss.

### 4.2 Non-Blocking PMTU, Background 1280-Byte Verification, Mid-Session Recovery & ICMP PTB
HysteriaGuard preserves WireGuard-like fast activation while still enforcing RFC 9484 §7.2's mandatory 1280-byte IPv6 minimum inner MTU and recovering from mid-session path MTU drops:
- **Instant Activation**: When `DisablePMTUD = false` (default), sessions activate immediately after the HTTP/3 `233` handshake response so small packets can flow without a blocking 10-second startup wait.
- **Background 1280-Byte Verifier (with Borderline Echo Confirmation)**: If the initial QUIC datagram ceiling is below `1280` bytes, a dedicated background worker nudges QUIC DPLPMTUD via bounded 1-byte wake datagrams (independent of user traffic and `PersistentKeepalive`) until `ProbeInnerPacketCeiling` reaches `>= 1280`, syncs the promoted path MTU, and exits immediately (zero ongoing keepalive traffic). When the path sits in the borderline zone (`ProbeInnerPacketCeiling < 1280 <= RawInnerPacketCeiling`, e.g., `outer_mtu = 1352` normal or `outer_mtu = 1360` with Salamander where `MaxDatagramPayloadSize = 1286`), HysteriaGuard verifies actual bidirectional 1280-byte delivery via an internal RFC 9484 §7.2 ICMPv6 Echo Request/Reply (1232-byte payload over Context ID 0, intercepted before RX policing/TUN) instead of falsely closing on the conservative 7-byte packer margin. If actual 1280-byte delivery cannot be established within the probe timeout (e.g., an outer 1320-byte link), or if `DisablePMTUD = true` leaves the raw ceiling below 1280 bytes, HysteriaGuard closes the CONNECT-IP request stream with `ErrMinimumMTUUnavailable`.
- **Mid-Session PMTU Downgrade Detection & Recovery**: Because `apernet/quic-go`'s DPLPMTUD only searches upward and Linux `IP_PMTUDISC_PROBE` ignores cached route PMTU drops, HysteriaGuard monitors active sessions for large-packet blackhole stalls (`>= 1280B` outbound traffic with stalled inner RX or `>= 50%` transport loss). On blackhole confirmation, it runs a bounded RFC 9484 §7.2 ICMPv6 Echo binary search, drops `innerMTU` immediately to `1280` and refines to the safe verified ceiling (retaining 12B packer headroom), emits `EventPathMTUChanged` so local ICMP PTB shrinks active TCP MSS without dropping the session, and checks periodically (every 30s) for upward path recovery. If a mid-session drop falls below 1280 bytes while small packets still pass, the session fails-close with `ErrMinimumMTUUnavailable`.
- **Zero-Wire-Packet Local Ceiling Sync & ICMP PTB**: In steady state, `syncPathMTU()` queries `apernet/quic-go`'s local datagram ceiling via `CurrentDatagramSizeError()` (synchronizing both upward promotions and downward reductions within any verified cap) without transmitting probe datagrams, and oversize packets trigger immediate local ICMPv4/ICMPv6 PTB generation so TCP MSS/MTU converges cleanly.

### 4.3 Adaptive L3 Reed-Solomon FEC (`rs-v1`)
- Starts in **zero-overhead bypass mode** (`parity = 0`, Context ID `0`) when outer loss is `< 0.2%`.
- Dynamically computes binomial parity shards (`k` up to 16 default / 24 max data shards, `r` up to 16 parity shards, interleave depth up to 2 for burst losses) targeting unrecovered group failure probability `<= 0.1%`, driven by both outer QUIC loss counters and Context ID `4` receiver feedback.
- The FEC receive loop actively wakes on the decoder's earliest hold deadline (`25 ms` maximum hold window) via a bounded receive timeout context, so trailing packets followed by traffic silence are released promptly even when no further datagrams arrive.
- Returns to zero-overhead bypass automatically after 16 consecutive clean loss windows.

### 4.4 Dormant Idle Mode (`PersistentKeepalive = 0`)
- By default, `PersistentKeepalive = 0` (disabled).
- After `IdleTimeout` (default `90s`) with no traffic, QUIC closes the connection with `*quic.IdleTimeoutError`.
- Instead of entering a background reconnect loop, the dialer detects the idle timeout (including via `context.Cause`) and transitions the peer into a **`dormant`** state: **zero UDP packets, zero reconnect attempts, zero error counters**.
- The instant any outbound IP packet matching that peer's `AllowedIPs` arrives on the TUN interface, the dialer wakes up with zero backoff and establishes a fresh session. Packets queued while waiting for a dormant redial (up to a bounded `5 s` connect-wait window) have their CoDel congestion sojourn measured from session readiness (`readyAt`) so ordinary bulk UDP wakeup packets are not falsely expired as stale during high-RTT handshakes.
- Setting `PersistentKeepalive > 0` (e.g., `25s`) disables dormant parking and keeps the QUIC session and NAT mapping alive continuously.

## 5. Security Model

- **Derived `PeerID` (Zero Manual IDs)**:
  - **Token mode**: `PeerID = SHA-256("hysteriaguard-v1-token-peer-id\x00" || token)`. Servers retain only the SHA-256 digest of accept-peer tokens in memory (never the plaintext token).
  - **mTLS mode**: `PeerID = SHA-256(client leaf SubjectPublicKeyInfo DER)`.
  - Both modes can coexist on the same listener (`tls.VerifyClientCertIfGiven` is selected automatically when a server has both mTLS and Token peers).
- **TLS 1.3 Verification & Mandatory Pinning on `Insecure`**:
  - By default, dial peers verify server certificates against system root CAs using `ServerName` (defaulting to the `Endpoint` host).
  - `Insecure = true` skips X.509 chain/hostname verification **only when paired with a mandatory `SPKIPin`** (`sha256:<base64>` of the leaf certificate's SubjectPublicKeyInfo). Bare unpinned `Insecure = true` is rejected at config validation time.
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
| [main.go](../main.go) | Process entrypoint forwarding to `daemon.Main` |
| [config/](../config) | WireGuard `.conf` parser (`wgconf.go`), schema validation, secret/TLS resolver, config fingerprinting |
| [daemon/](../daemon) | CLI (`-config`, `-check`, `-version`, `-verbose`, `genkey`), `Runtime` orchestration, `PreUp`/`PostUp`/`PreDown`/`PostDown` hooks, OS interface configuration, WireGuard-style kernel route & policy routing manager (`routes.go`), `SIGHUP` transactional reload with rollback, Prometheus `/metrics` HTTP server |
| [device/](../device) | L3 `RawDevice`, longest-prefix `AllowedIPs` router, inbound RPF validation, bounded inbound queue |
| [transport/](../transport) | Transport-agnostic `Manager` / `Event` / `PeerID` interfaces and test harnesses |
| [transport/hysteria/](../transport/hysteria) | QUIC `Manager`, `ActiveSession`, `Dialer` (with dormant mode), `Listener`, L3 Priority/CoDel AQM (`l3aqm.go`), Prometheus transport metrics, qlog redaction, platform socket options (`FwMark`, `BindInterface`) |
| [transport/hysteria/connectip/](../transport/hysteria/connectip) | RFC 9484 CONNECT-IP metadata, capsules, datagram framing, and policy checks |
| [transport/hysteria/session/](../transport/hysteria/session) | HTTP/3 Extended CONNECT client/server, masquerade fallback, datagram receive validation |
| [transport/hysteria/congestion/](../transport/hysteria/congestion) | Bandwidth negotiation (`SelectServer`/`SelectClient`), Brutal and BBR controllers (`bbr/`, `brutal/`, `common/`) |
| [transport/hysteria/fec/](../transport/hysteria/fec) | Adaptive Reed-Solomon `GF(2^8)` FEC encoder, decoder, controller, and wire codec |
| [transport/hysteria/obfs/](../transport/hysteria/obfs) | Hysteria2-compatible Salamander obfuscator and Linux `ReadBatch`/GSO/ECN socket wrapper |
| [transport/hysteria/icmp/](../transport/hysteria/icmp) | Local ICMPv4 Fragmentation Needed and ICMPv6 Packet Too Big packet synthesis |
| [transport/hysteria/pmtu/](../transport/hysteria/pmtu) | Path MTU bounds and helper types |
| [tun/](../tun), [rwcancel/](../rwcancel) | Cross-platform TUN drivers (Linux, macOS, FreeBSD, OpenBSD, Windows) retained from `wireguard-go` |

## See Also

- [Configuration & Operations Guide](configuration.md) ([简体中文](configuration.zh-CN.md))
- [Example Configuration (`hysteriaguard.conf.example`)](../hysteriaguard.conf.example)
