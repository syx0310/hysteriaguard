// SPDX-License-Identifier: MIT

package hysteria

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net"
	"net/netip"
	"time"

	quic "github.com/apernet/quic-go"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/pmtu"
	"github.com/syx0310/hysteriaguard/transport/hysteria/session"
)

const maxResolvedEndpointAddresses = 64

func (m *Manager) startPeerSupervisor(run *managerRun, peer *managedPeer) {
	if run == nil || peer == nil {
		return
	}
	peer.mu.Lock()
	role := peer.spec.Role()
	removed := peer.removed
	if !removed && role == config.RoleDial && peer.supervisorDone != nil && peer.supervisorRunID == run.id {
		peer.mu.Unlock()
		return
	}
	supervisorContext, supervisorCancel := context.WithCancel(run.ctx)
	done := make(chan struct{})
	if !removed && role == config.RoleDial {
		peer.supervisorCancel = supervisorCancel
		peer.supervisorDone = done
		peer.supervisorRunID = run.id
	}
	peer.mu.Unlock()
	if removed || role != config.RoleDial {
		supervisorCancel()
		return
	}
	if !run.spawn(func() {
		defer supervisorCancel()
		m.runDialPeer(supervisorContext, run, peer)
		peer.mu.Lock()
		if peer.supervisorDone == done {
			peer.supervisorCancel = nil
			peer.supervisorDone = nil
			peer.supervisorRunID = 0
		}
		peer.mu.Unlock()
		close(done)
	}) {
		supervisorCancel()
		peer.mu.Lock()
		if peer.supervisorDone == done {
			peer.supervisorCancel = nil
			peer.supervisorDone = nil
			peer.supervisorRunID = 0
		}
		peer.mu.Unlock()
		close(done)
	}
}

func (m *Manager) runDialPeer(ctx context.Context, run *managerRun, peer *managedPeer) {
	peer.mu.Lock()
	minimumBackoff := peer.spec.ReconnectMin()
	maximumBackoff := peer.spec.ReconnectMax()
	peer.mu.Unlock()
	if minimumBackoff <= 0 {
		minimumBackoff = time.Second
	}
	if maximumBackoff < minimumBackoff {
		maximumBackoff = minimumBackoff
	}
	backoff := minimumBackoff
	for firstAttempt := true; ctx.Err() == nil; firstAttempt = false {
		if !firstAttempt {
			peer.metrics.reconnects.Add(1)
		}

		// Keep the attempt cancellable through both idle parking and backoff.
		// ReloadConfig and UpdatePeer can then restart it at any point.
		attemptCtx, cancel := context.WithCancel(ctx)
		peer.mu.Lock()
		peer.dialSeq++
		peer.dialCancel = cancel
		spec := peer.spec
		removed := peer.removed
		peer.mu.Unlock()
		if removed {
			cancel()
			return
		}
		wasActive, err := m.dialPeerOnce(attemptCtx, run, peer, spec)
		if wasActive && !errors.Is(err, pmtu.ErrMinimumMTUUnavailable) {
			backoff = minimumBackoff
		}
		var idleErr *quic.IdleTimeoutError
		switch {
		case attemptCtx.Err() != nil:
		case wasActive && errors.As(err, &idleErr) && spec.PersistentKeepalive() == 0:
			select {
			case <-peer.wakeDial:
			default:
			}
			if !peer.hasPendingOutbound() {
				m.logger.Debug("idle QUIC dial peer is dormant", "peer_id", encodeTransportPeerID(peer.id))
				peer.dormant.Store(true)
				select {
				case <-peer.wakeDial:
				case <-attemptCtx.Done():
				}
				peer.dormant.Store(false)
			}
		default:
			if err != nil {
				peer.metrics.sessionFailures.Add(1)
				m.logger.Warn("QUIC peer session failed",
					"peer_id", encodeTransportPeerID(peer.id),
					"role", config.RoleDial,
					"error", err,
				)
			}
			timer := time.NewTimer(m.jitterBackoff(backoff))
			select {
			case <-timer.C:
			case <-attemptCtx.Done():
				timer.Stop()
			}
			if backoff <= maximumBackoff/2 {
				backoff *= 2
			} else {
				backoff = maximumBackoff
			}
		}
		if attemptCtx.Err() != nil {
			backoff = minimumBackoff
		}
		peer.mu.Lock()
		peer.dialCancel = nil
		peer.mu.Unlock()
		cancel()
	}
}

func (m *Manager) dialPeerOnce(ctx context.Context, run *managerRun, peer *managedPeer, spec config.ResolvedPeer) (bool, error) {
	endpoint := spec.Endpoint()
	addresses := peer.takeCachedDDNSAddrs(m.clockNow(), endpoint)
	if len(addresses) == 0 {
		var err error
		addresses, err = m.resolvePeerEndpoint(ctx, 0, peer, endpoint)
		if err != nil {
			return false, err
		}
	}
	var attemptErrors []error
	for _, remote := range addresses {
		wasActive, attemptErr := m.dialPeerAddress(ctx, run, peer, spec, remote)
		if attemptErr == nil || wasActive || ctx.Err() != nil {
			return wasActive, attemptErr
		}
		attemptErrors = append(attemptErrors, attemptErr)
	}
	return false, errors.Join(attemptErrors...)
}

func (m *Manager) resolveEndpoint(ctx context.Context, endpoint config.HostPort) ([]netip.AddrPort, error) {
	host := endpoint.Host()
	port := endpoint.Port()
	if host == "" || port == 0 {
		return nil, errors.New("dial endpoint is empty")
	}
	if address, err := netip.ParseAddr(host); err == nil {
		if !validRemoteAddress(address) {
			return nil, fmt.Errorf("dial endpoint address %s is unsafe", address)
		}
		return []netip.AddrPort{netip.AddrPortFrom(address, port)}, nil
	}
	addresses, err := m.options.Resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve endpoint %q: %w", host, err)
	}
	if len(addresses) > maxResolvedEndpointAddresses {
		return nil, fmt.Errorf("resolve endpoint %q: %d addresses exceeds limit %d", host, len(addresses), maxResolvedEndpointAddresses)
	}
	resolved := make([]netip.AddrPort, 0, len(addresses))
	seen := make(map[netip.Addr]struct{}, len(addresses))
	for _, address := range addresses {
		address = address.WithZone("").Unmap()
		if !validRemoteAddress(address) {
			continue
		}
		if _, exists := seen[address]; exists {
			continue
		}
		seen[address] = struct{}{}
		resolved = append(resolved, netip.AddrPortFrom(address, port))
	}
	if len(resolved) == 0 {
		return nil, fmt.Errorf("resolve endpoint %q: no safe IP addresses", host)
	}
	return resolved, nil
}

func validRemoteAddress(address netip.Addr) bool {
	return address.IsValid() && !address.IsUnspecified() && !address.IsMulticast()
}

func (m *Manager) dialPeerAddress(ctx context.Context, run *managerRun, peer *managedPeer, spec config.ResolvedPeer, remote netip.AddrPort) (bool, error) {
	network := "udp6"
	local := "[::]:0"
	if remote.Addr().Is4() {
		network = "udp4"
		local = "0.0.0.0:0"
	}
	packetConn, err := m.openPacketConn(ctx, run, network, local, spec.Salamander())
	if err != nil {
		return false, err
	}
	defer m.closePacketConn(packetConn)
	quicTransport := &quic.Transport{Conn: packetConn, ConnectionIDLength: 4}
	defer quicTransport.Close()
	tlsConfig, ok := spec.ClientTLSConfig()
	if !ok {
		return false, errors.New("dial peer TLS configuration is unavailable")
	}
	handshakeContext, cancelHandshake := context.WithTimeout(ctx, run.spec.transport.HandshakeTimeout())
	qLimits := m.runDatagramQueueLimits(run)
	client, err := session.DialClient(
		handshakeContext,
		quicTransport,
		net.UDPAddrFromAddrPort(remote),
		session.ClientConfig{
			TLSConfig:                   tlsConfig,
			QUICConfig:                  m.quicConfig(run, spec.PersistentKeepalive()),
			Limits:                      run.limits,
			MaxStreamDatagramQueueLen:   qLimits.h3StreamLen,
			MaxStreamDatagramQueueBytes: qLimits.h3StreamBytes,
		},
	)
	if err != nil {
		cancelHandshake()
		return false, err
	}
	defer client.Close()
	token := spec.Token()
	auth := encodeAuthToken(token)
	clear(token)
	request := session.RequestConfig{
		Authority: spec.ServerName(),
		Path:      run.spec.transport.ConnectIPPath(),
		Version:   connectip.CurrentVersion,
		Auth: connectip.AuthRequest{
			PeerID:              connectip.PeerID(spec.PeerID()),
			Auth:                auth,
			ReceiveBandwidth:    spec.MaxRx(),
			FEC:                 connectip.FECProtocolRSv1,
			MaxInnerPacketBytes: run.device.MaxInnerPacketSize,
		},
		SessionMarkers: peer.markers,
	}
	connected, err := client.OpenSession(handshakeContext, request)
	request.Auth.Auth = ""
	auth = ""
	cancelHandshake()
	if err != nil {
		return false, err
	}
	return m.runDialSession(ctx, run, peer, connected)
}

func (m *Manager) jitterBackoff(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	var bytes [8]byte
	m.randMu.Lock()
	_, err := io.ReadFull(m.options.Rand, bytes[:])
	m.randMu.Unlock()
	if err != nil {
		return base
	}
	// Uniform factor in [0.5, 1.5), with integer arithmetic and saturation.
	parts := uint64(1_000_000)
	factor := uint64(500_000) + binary.BigEndian.Uint64(bytes[:])%parts
	high, low := bits.Mul64(uint64(base), factor)
	value, _ := bits.Div64(high, low, parts)
	if value > math.MaxInt64 {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(value)
}

func encodeTransportPeerID(id transport.PeerID) string {
	return base64.RawURLEncoding.EncodeToString(id[:])
}
