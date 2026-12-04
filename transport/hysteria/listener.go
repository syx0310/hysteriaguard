// SPDX-License-Identifier: MIT

package hysteria

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"

	quic "github.com/apernet/quic-go"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria/congestion"
	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/session"
)

var ErrUnauthenticatedConnectionLimit = errors.New("unauthenticated QUIC connection limit reached")

type admissionLeaseKey struct{}

type admissionLease struct {
	once sync.Once
	sema chan struct{}
}

func (l *admissionLease) release() {
	if l == nil {
		return
	}
	l.once.Do(func() { <-l.sema })
}

type listenerRuntime struct {
	manager         *Manager
	run             *managerRun
	packetConn      net.PacketConn
	transport       *quic.Transport
	server          *session.Server
	limiter         *authLimiter
	admission       chan struct{}
	closeMasquerade func()
	closeOnce       sync.Once
}

func (l *listenerRuntime) close() {
	if l == nil {
		return
	}
	l.closeOnce.Do(func() {
		if l.server != nil {
			_ = l.server.Close()
		}
		if l.closeMasquerade != nil {
			l.closeMasquerade()
		}
		if l.transport != nil {
			_ = l.transport.Close()
		}
		if l.manager != nil && l.packetConn != nil {
			_ = l.manager.closePacketConn(l.packetConn)
		}
	})
}

func (m *Manager) startRunNetwork(run *managerRun) error {
	if !runtimeHasAcceptPeers(run.spec) {
		return nil
	}
	listenAddress := run.spec.interface_.ListenAddress().String()
	if listenAddress == "" {
		return fmt.Errorf("start QUIC listener: %w: empty address", ErrInvalidManagerConfig)
	}
	packetConn, err := m.openPacketConn(run.ctx, run, "udp", listenAddress, run.spec.interface_.Salamander())
	if err != nil {
		return fmt.Errorf("start QUIC listener: %w", err)
	}
	listener := &listenerRuntime{
		manager:    m,
		run:        run,
		packetConn: packetConn,
		admission:  make(chan struct{}, run.spec.transport.MaxUnauthenticatedConnections()),
	}
	limiter, err := m.newRunAuthLimiter(run.spec)
	if err != nil {
		listener.close()
		return err
	}
	listener.limiter = limiter
	quicTransport := &quic.Transport{
		Conn:                packetConn,
		ConnectionIDLength:  4,
		VerifySourceAddress: func(net.Addr) bool { return true },
	}
	quicTransport.ConnContext = listener.connectionContext
	listener.transport = quicTransport

	tlsConfig, ok := run.spec.interface_.ServerTLSConfig()
	if !ok {
		listener.close()
		return fmt.Errorf("start QUIC listener: %w: missing TLS configuration", ErrInvalidManagerConfig)
	}
	if tlsConfig.ClientAuth == tls.VerifyClientCertIfGiven || tlsConfig.ClientAuth == tls.RequireAndVerifyClientCert {
		optionalClientCert := tlsConfig.ClientAuth == tls.VerifyClientCertIfGiven
		previousVerification := tlsConfig.VerifyConnection
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if previousVerification != nil {
				if err := previousVerification(state); err != nil {
					return err
				}
			}
			if len(state.PeerCertificates) == 0 && optionalClientCert {
				return nil // A token peer authenticates at CONNECT-IP.
			}
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
				return session.ErrAuthentication
			}
			digest := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
			peer := m.activePeer(transport.PeerID(digest))
			if peer == nil {
				return session.ErrAuthentication
			}
			peer.mu.Lock()
			allowed := !peer.removed && peer.spec.Role() == config.RoleAccept && peer.spec.AuthProfile() == config.ProfileSecureMTLS
			peer.mu.Unlock()
			if !allowed {
				return session.ErrAuthentication
			}
			return nil
		}
	}
	masquerade, closeMasquerade := m.newMasqueradeHandler(run.spec)
	listener.closeMasquerade = closeMasquerade
	qLimits := m.runDatagramQueueLimits(run)
	server, err := session.ListenServer(quicTransport, session.ServerConfig{
		TLSConfig:                   tlsConfig,
		QUICConfig:                  m.quicConfig(run, 0),
		Path:                        run.spec.transport.ConnectIPPath(),
		Version:                     connectip.CurrentVersion,
		Limits:                      run.limits,
		MaxStreamDatagramQueueLen:   qLimits.h3StreamLen,
		MaxStreamDatagramQueueBytes: qLimits.h3StreamBytes,
		Authenticate:                listener.authenticate,
		Masquerade:                  masquerade,
	})
	if err != nil {
		listener.close()
		return err
	}
	listener.server = server
	run.resourceMu.Lock()
	run.listener = listener
	run.resourceMu.Unlock()
	return nil
}

func (m *Manager) startRunNetworkWorkers(run *managerRun) bool {
	if run == nil {
		return false
	}
	run.resourceMu.Lock()
	listener := run.listener
	run.resourceMu.Unlock()
	if listener == nil {
		return true
	}
	return run.spawn(listener.acceptLoop)
}

func runtimeHasAcceptPeers(spec *runtimeConfig) bool {
	if spec == nil {
		return false
	}
	for _, peer := range spec.peers {
		if peer.Role() == config.RoleAccept {
			return true
		}
	}
	return false
}

func (m *Manager) newRunAuthLimiter(spec *runtimeConfig) (*authLimiter, error) {
	globalRate := spec.transport.AuthAttemptsPerSecond()
	globalBurst := spec.transport.AuthBurst()
	sourceRate := m.options.PerSourceAuthRate
	if sourceRate == 0 {
		sourceRate = globalRate / defaultPerSourceAuthDivisor
		if sourceRate < 1 {
			sourceRate = 1
		}
	}
	sourceBurst := m.options.PerSourceAuthBurst
	if sourceBurst == 0 {
		sourceBurst = globalBurst / defaultPerSourceAuthDivisor
		if sourceBurst < 1 {
			sourceBurst = 1
		}
	}
	maxSources := spec.transport.MaxUnauthenticatedConnections() * 8
	if maxSources > maximumAuthSources {
		maxSources = maximumAuthSources
	}
	return newAuthLimiter(authLimiterConfig{
		globalRatePerSecond: float64(globalRate),
		globalBurst:         globalBurst,
		sourceRatePerSecond: float64(sourceRate),
		sourceBurst:         sourceBurst,
		maxSources:          maxSources,
		clock:               m.options.Clock,
	})
}

func (l *listenerRuntime) connectionContext(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
	select {
	case l.admission <- struct{}{}:
	default:
		return nil, ErrUnauthenticatedConnectionLimit
	}
	lease := &admissionLease{sema: l.admission}
	context.AfterFunc(ctx, lease.release)
	ctx = context.WithValue(ctx, admissionLeaseKey{}, lease)
	return ctx, nil
}

func (l *listenerRuntime) authenticate(ctx context.Context, connection session.AuthenticationContext, request connectip.AuthRequest) (session.Authentication, error) {
	remote := connection.RemoteAddr()
	if !remote.IsValid() || !l.limiter.allow(remote.Addr()) {
		l.manager.metrics.authLimited.Add(1)
		return session.Authentication{}, session.ErrAuthentication
	}
	id := transport.PeerID(request.PeerID)
	peer := l.manager.activePeer(id)
	if peer == nil {
		l.manager.metrics.authFailures.Add(1)
		return session.Authentication{}, session.ErrAuthentication
	}
	peer.mu.Lock()
	spec := peer.spec
	removed := peer.removed
	peer.mu.Unlock()
	if removed || spec.Role() != config.RoleAccept {
		l.manager.metrics.authFailures.Add(1)
		return session.Authentication{}, session.ErrAuthentication
	}

	authenticated := false
	switch spec.AuthProfile() {
	case config.ProfileMasqueradeToken:
		token := decodeAuthToken(request.Auth)
		authenticated = spec.MatchesToken(token)
		clear(token)
	case config.ProfileSecureMTLS:
		state := connection.TLSConnectionState()
		if request.Auth == "" && len(state.VerifiedChains) > 0 && len(state.PeerCertificates) > 0 && state.PeerCertificates[0] != nil {
			digest := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
			authenticated = subtle.ConstantTimeCompare(digest[:], id[:]) == 1
		}
	}
	if !authenticated {
		l.manager.metrics.authFailures.Add(1)
		return session.Authentication{}, session.ErrAuthentication
	}

	fallback, err := congestion.ParseFallback(spec.FallbackCongestion())
	if err != nil {
		l.manager.metrics.authFailures.Add(1)
		return session.Authentication{}, session.ErrAuthentication
	}
	decision, err := congestion.SelectServer(
		request.ReceiveBandwidth,
		spec.MaxTx(),
		spec.MaxRx(),
		l.run.spec.transport.IgnoreClientBandwidth(),
		fallback,
	)
	if err != nil {
		l.manager.metrics.authFailures.Add(1)
		return session.Authentication{}, session.ErrAuthentication
	}
	// Authentication may race RemovePeer after the initial lookup. Revalidate
	// the exact active object immediately before releasing admission and
	// returning success; the immutable run catalog alone is not activation.
	if l.manager.activePeer(id) != peer {
		l.manager.metrics.authFailures.Add(1)
		return session.Authentication{}, session.ErrAuthentication
	}
	peer.mu.Lock()
	stillActive := !peer.removed && peer.spec.Role() == config.RoleAccept && peer.spec.AuthProfile() == spec.AuthProfile()
	peer.mu.Unlock()
	if !stillActive {
		l.manager.metrics.authFailures.Add(1)
		return session.Authentication{}, session.ErrAuthentication
	}
	if lease, _ := ctx.Value(admissionLeaseKey{}).(*admissionLease); lease != nil {
		lease.release()
	}
	negotiatedFEC := ""
	if request.FEC == connectip.FECProtocolRSv1 {
		negotiatedFEC = connectip.FECProtocolRSv1
	}
	return session.Authentication{
		PeerID: connectip.PeerID(id),
		ReceiveBandwidth: connectip.BandwidthResponse{
			Auto:           decision.Response.Auto,
			BytesPerSecond: decision.Response.Limit,
		},
		FEC:                 negotiatedFEC,
		MaxInnerPacketBytes: l.run.device.MaxInnerPacketSize,
	}, nil
}

func (m *Manager) activePeer(id transport.PeerID) *managedPeer {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing || m.terminal {
		return nil
	}
	return m.peers[id]
}

func (l *listenerRuntime) acceptLoop() {
	for {
		accepted, err := l.server.Accept(l.run.ctx)
		if err != nil {
			if l.run.ctx.Err() != nil || errors.Is(err, session.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return
			}
			l.manager.logger.Error("QUIC listener accept loop failed", "error", err)
			l.run.cancel()
			return
		}
		id := transport.PeerID(accepted.PeerID())
		peer := l.manager.activePeer(id)
		if peer == nil {
			_ = accepted.Close()
			continue
		}
		setup := peer.tryAcquireSetup()
		if setup == nil {
			_ = accepted.Close()
			continue
		}
		operationContext, finishOperation, ok := peer.beginOperation(l.run.ctx)
		if !ok {
			setup.release()
			_ = accepted.Close()
			continue
		}
		if !l.run.spawn(func() {
			defer finishOperation()
			l.manager.runAcceptedSession(operationContext, l.run, peer, accepted, setup)
		}) {
			setup.release()
			finishOperation()
			_ = accepted.Close()
			return
		}
	}
}

func (m *Manager) stopRunNetwork(run *managerRun) {
	if run == nil {
		return
	}
	run.resourceMu.Lock()
	listener := run.listener
	run.listener = nil
	run.resourceMu.Unlock()
	if listener != nil {
		listener.close()
	}
}
