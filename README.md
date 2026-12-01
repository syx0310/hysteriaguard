# HysteriaGuard

HysteriaGuard carries raw IP packets as RFC 9484 CONNECT-IP HTTP Datagrams over
QUIC. QUIC/TLS authentication, Hysteria bandwidth negotiation, Brutal or BBR
congestion control, optional Salamander UDP obfuscation, and QUIC DATAGRAM
replace the WireGuard transport protocol.

This is not WireGuard-over-QUIC. It does not emit WireGuard handshake or
transport messages, does not interoperate with WireGuard peers, and does not
support the `wg` CLI or WireGuard UAPI.

The TUN data plane is always layer 3. Every CONNECT-IP Context ID 0 datagram
contains one complete IPv4 or IPv6 packet, including its IP header. ICMP and
non-TCP/UDP IP protocols are carried unchanged. HysteriaGuard does not provide
an HY2-style TCP/UDP-only TUN stack, locally terminate inner transport flows,
or split TCP flows into reliable QUIC streams.

## Build

Go 1.26 or newer is required.

```sh
make
sudo make install
```

The binary is `hysteriaguard`.

## Configuration

Configuration uses a WireGuard-style `.conf` INI format with one `[Interface]`
section and one or more `[Peer]` sections. Start from
[`hysteriaguard.conf.example`](hysteriaguard.conf.example).

```sh
hysteriaguard genkey
export HG_PEER_TOKEN='<43-character unpadded base64url token>'
hysteriaguard -config /etc/hysteriaguard/hg0.conf -check
sudo -E hysteriaguard -config /etc/hysteriaguard/hg0.conf
```

`hysteriaguard genkey` generates a 43-character unpadded base64url token.
`-verbose` enables debug logging and `-version` prints the build version.

Key behaviors:

- **Interface naming**: `Name` defaults to the `.conf` filename stem (for
  example `hg0.conf` -> `hg0`), except on macOS (`utun`) and OpenBSD (`tun`).
- **Secrets**: `Token` and `Salamander` accept plaintext values, `env:VAR`, or
  `file:/absolute/path` (`env:` or `file:` is recommended in production; secrets
  are redacted from logs and qlogs).
- **Automatic role and auth derivation**: A `[Peer]` with `Endpoint` dials out;
  a `[Peer]` without `Endpoint` accepts inbound connections (requiring
  `ListenPort` or `ListenAddress` with `TLSCert` and `TLSKey` under
  `[Interface]`). Setting `Token` selects token authentication; omitting `Token`
  selects mTLS (`ClientCA` on the server, `TLSCert`/`TLSKey` on the client, and
  per-peer `SPKIPin`). Token and mTLS peers may share one listener.
- **TLS verification**: Dial peers verify server certificates against system
  root CAs by default (`ServerName` defaults to the `Endpoint` hostname).
  Private CAs or self-signed certificates can use `CAFile` and/or `SPKIPin`;
  setting `Insecure = true` requires `SPKIPin`.
- **Obfuscation**: Setting `Salamander` under `[Interface]` (or per dial
  `[Peer]`) enables Hysteria2-compatible Salamander UDP obfuscation.
- **Routing (`AllowedIPs` and `Table`)**: `AllowedIPs` is bidirectional,
  matching WireGuard semantics: it selects outbound TUN packets for a peer and
  authorizes inbound source addresses from that peer (host bits are masked
  automatically; link-local `fe80::`, IPv6 fragments, and ESP pass whenever
  permitted by `AllowedIPs`). By default (`Table = auto`), HysteriaGuard
  installs kernel routes for `AllowedIPs` like `wg-quick`, skipping prefixes
  already covered by connected interface routes (such as `/24` or `/31`
  point-to-point addresses) and using `FwMark` + `ip rule` policy routing on
  Linux for `0.0.0.0/0` / `::/0` to prevent routing loops. Set `Table = off` to
  manage routes manually (for example with `/31`, BGP/BIRD/FRR, or
  `PostUp = /sbin/ip addr add dev %i <local>/32 peer <remote>/32`), or set
  `Table = <id|name>` on Linux to write into a dedicated routing table.
- **Keepalive and dormant mode**: `PersistentKeepalive` defaults to `0`
  (disabled). After the QUIC idle timeout (`IdleTimeout`, default `90s`), a dial
  peer parks in a dormant state with zero background UDP traffic and reconnects
  immediately when the next outbound TUN packet arrives. Set a non-zero value
  (for example `PersistentKeepalive = 25s`) to keep NAT mappings open.

Example point-to-point interface with `Table = off` in `[Interface]`:

```ini
Table = off
PostUp = /sbin/ip addr add dev %i 172.16.19.254/32 peer 172.16.73.254/32
```

## Lifecycle and Hooks

`[Interface]` supports repeatable `PreUp`, `PostUp`, `PreDown`, and `PostDown`
hooks. Commands run sequentially in configuration order through `/bin/sh -c`
(Unix) or `cmd /C` (Windows) with a 30-second timeout per command, `%i`
substituted with the interface name, and `HG_INTERFACE` exported in the
environment:

- `-check` validates configuration and credentials without creating a TUN
  device, opening sockets, modifying routes, or executing any hooks.
- `PreUp` runs before TUN creation; `PostUp` runs after the TUN device,
  addresses, and managed routes are configured and started (local addresses are
  refreshed after `PostUp` so ICMP Packet Too Big works even when `Address` is
  configured via `PostUp`). If a `PostUp` hook fails, startup aborts and runs
  `PreDown`, route cleanup, device close, and `PostDown` rollback before
  exiting.
- `SIGINT` and `SIGTERM` run `PreDown`, clean up managed routes/rules, close
  the device and transport, and run `PostDown`.

On Unix, `SIGHUP` loads and resolves a complete new snapshot, validates it,
stops packet processing, reloads the QUIC manager, updates peers and managed
routes without re-running `PreUp`/`PostUp`/`PreDown`/`PostDown` hooks. A failed
step attempts to restore and restart the previous catalog; if rollback also
fails, the daemon terminates.

`Name`, `Address`, `MTU`, and `Table` are immutable across `SIGHUP`; changing
them requires a process restart. Changing `MetricsListenAddress` is supported
live when the new address can be bound while the old listener remains active.

If `MetricsListenAddress` under `[Interface]` is non-empty, the daemon exposes
bounded Prometheus text metrics only at `GET /metrics`. `QLogDirectory` under
`[Interface]` should only be enabled for diagnostics.

## Platforms

The daemon creates TUN devices using the retained cross-platform TUN code and
configures interfaces by executing argument arrays directly, never through a
shell:

- Linux: `ip`
- macOS, FreeBSD, and OpenBSD: `ifconfig`
- Windows: `netsh`

On macOS, `Name` must be `utun` or `utun[0-9]+`; using `utun` lets the kernel
choose the numeric suffix. On OpenBSD it must likewise be `tun` or `tun[0-9]+`.
HysteriaGuard queries and configures the actual assigned name.

The relevant command must be installed and the process must have permission to
create and configure a TUN device.

## Documentation

- Architecture & Wire Protocol: [English](docs/architecture.md) | [简体中文](docs/architecture.zh-CN.md)
- Configuration & Operations Guide: [English](docs/configuration.md) | [简体中文](docs/configuration.zh-CN.md)

## License

MIT. Retained and adapted components preserve their upstream license notices.
