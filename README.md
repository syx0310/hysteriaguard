# HysteriaGuard

HysteriaGuard carries raw IP packets as RFC 9484 CONNECT-IP HTTP Datagrams over
QUIC. QUIC/TLS authentication, Hysteria bandwidth negotiation, Brutal or BBR
congestion control, and QUIC DATAGRAM replace the WireGuard transport protocol.

This is not WireGuard-over-QUIC. It does not emit WireGuard handshake or
transport messages, does not interoperate with WireGuard peers, and does not
support the `wg` CLI or WireGuard UAPI.

The TUN data plane is always layer 3. Every CONNECT-IP Context ID 0 datagram
contains one complete IPv4 or IPv6 packet, including its IP header. ICMP and
non-TCP/UDP IP protocols are carried unchanged. HysteriaGuard does not provide
an HY2-style TCP/UDP-only TUN stack, locally terminate inner transport flows,
or split TCP flows into reliable QUIC streams.

## Build

Go 1.25 or newer is required.

```sh
make
sudo make install
```

The binary is `hysteriaguard`.

## Configuration

Configuration uses WireGuard-shaped TOML with one `[Interface]`, one
`[Transport]`, and repeated `[[Peer]]` tables. Start from
[`hysteriaguard.toml.example`](hysteriaguard.toml.example).

```sh
export HG_PEER_TOKEN='<43-character unpadded base64url token>'
hysteriaguard -config /etc/hysteriaguard.toml -check
sudo -E hysteriaguard -config /etc/hysteriaguard.toml
```

Secrets are references such as `env:HG_PEER_TOKEN` or an absolute `file:` path;
plaintext tokens are not accepted in TOML. `-verbose` enables debug logging and
`-version` prints the build version.

The policy fields have separate directions:

- `AllowedIPs` selects outbound TUN packets for a peer.
- `SourceIPs` authorizes packet source addresses received from that peer.
- `AssignedToPeer`, when present, narrows `SourceIPs` to assigned addresses.
- `RoutesToPeer` authorizes inbound destinations and is advertised to the peer.
- `AssignedByPeer` and `RoutesByPeer` are ceilings for state received from the peer; they do not widen static raw-device policy.
- `QueueBytes` bounds the peer's transport queue backing storage.

HysteriaGuard configures the TUN name, addresses, MTU, and administrative-up
state. It deliberately does **not** install kernel routes for `AllowedIPs`.
Administrators or a network manager must install routes explicitly and must
keep each QUIC endpoint reachable outside the tunnel. This avoids recursive
default-route capture.

Example Linux route setup:

```sh
ip route add 10.80.0.0/16 dev hg0
```

## Lifecycle

`SIGINT` and `SIGTERM` stop the daemon. On Unix, `SIGHUP` loads and resolves a
complete new snapshot, validates it, stops packet processing, reloads the QUIC
manager, and removes/re-adds every peer. A failed step attempts to restore and
restart the old catalog; if that rollback also fails, the daemon terminates.

TUN name, address, MTU, and inbound queue size are immutable across `SIGHUP`;
changing them requires a process restart. Changing the metrics listen address
is supported when the new address can be bound while the old listener remains
active.

If `Transport.MetricsListenAddress` is non-empty, the daemon exposes bounded
Prometheus text metrics only at `GET /metrics`. The HTTP server limits active
connections and concurrent requests and applies read, write, header, and idle
timeouts. `Transport.QLogDirectory` should only be enabled for diagnostics.

## Platforms

The daemon creates TUN devices using the retained wireguard-go platform code.
It configures interfaces by executing argument arrays directly, never through a
shell:

- Linux: `ip`
- macOS, FreeBSD, and OpenBSD: `ifconfig`
- Windows: `netsh`

On macOS, `Interface.Name` must be `utun` or `utun[0-9]+`; using `utun` lets the
kernel choose the numeric suffix. On OpenBSD it must likewise be `tun` or
`tun[0-9]+`. HysteriaGuard queries and configures the actual assigned name.

The relevant command must be installed and the process must have permission to
create and configure a TUN device.

## License

MIT. Retained and adapted components preserve their upstream license notices.
