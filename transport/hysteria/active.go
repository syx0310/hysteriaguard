// SPDX-License-Identifier: MIT

package hysteria

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/apernet/quic-go"
	quiccongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/http3"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria/congestion"
	"github.com/syx0310/hysteriaguard/transport/hysteria/congestion/bbr"
	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/fec"
	"github.com/syx0310/hysteriaguard/transport/hysteria/icmp"
	"github.com/syx0310/hysteriaguard/transport/hysteria/ipv4frag"
	"github.com/syx0310/hysteriaguard/transport/hysteria/pmtu"
	"github.com/syx0310/hysteriaguard/transport/hysteria/session"
)

const (
	fecFlushDelay      = 2 * time.Millisecond
	fecSampleInterval  = 40 * time.Millisecond
	maxWarmupHoldPkts  = 32
	maxWarmupHoldBytes = 64 << 10
	maxPendingPTBPkts  = 8
	// maxConnectWaitAge bounds how long a bulk packet queued while waiting for
	// a dormant peer to dial or reconnect is shielded from CoDel stale-expiry.
	// Congestion sojourn is measured from activeSession.readyAt once the
	// session can actually transmit.
	maxConnectWaitAge = 5 * time.Second
)

var (
	ErrDuplicateSessionRejected = errors.New("duplicate peer session rejected")
	ErrSessionNoLongerCurrent   = errors.New("session no longer belongs to the active manager run")
)

// Share inbound queue capacity across the peer catalog. Each pooled packet
// is charged its full reusable payload capacity.
const maximumAggregateSessionInboundQueueBytes = config.MaxPeers * transport.MaxInnerPacketSize

// Capsule state can retain address and route metadata for every active peer.
// Divide a process-wide budget by the immutable run catalog so a maximally
// populated listener cannot multiply the per-session protocol ceiling.
const maximumAggregateSessionCapsuleStateBytes = 256 << 20

type packetBatchSession interface {
	SendPackets(context.Context, [][]byte) (int, error)
	ProbeInnerPacketCeiling(*quic.DatagramTooLargeError) int
	WakePathMTUDiscovery(context.Context) error
	Close() error
}

type extensionDatagramSender interface {
	SendExtensionDatagrams(context.Context, [][]byte) (int, error)
}

type headroomPacketSender interface {
	SendPacketsWithHeadroom(context.Context, []session.HeadroomPacket) (int, error)
}

type extensionHeadroomSender interface {
	SendExtensionHeadroom(context.Context, []fec.HeadroomFrame) (int, error)
}

type packetBatchReceiver interface {
	ReceivePacketsBorrowedBatch(context.Context, [][]byte) (int, error)
	Close() error
}

type packetBorrowedReceiver interface {
	ReceivePacketBorrowed(context.Context) ([]byte, error)
}

type activeSession struct {
	manager  *Manager
	run      *managerRun
	peer     *managedPeer
	session  *session.Session
	outbound packetBatchSession
	inbound  packetBatchReceiver
	spec     config.ResolvedPeer
	server   bool

	ctx                 context.Context
	cancel              context.CancelFunc
	done                chan struct{}
	generation          uint64
	incarnation         uint64
	localMaxMTU         int
	maxInnerMTU         int
	initialProbeCeiling int
	initialRawCeiling   int
	readyAt             time.Time
	terminalErr         atomic.Pointer[error]
	mtuMu               sync.Mutex // serializes ceiling changes and their public events
	nextMTUSync         atomic.Int64
	innerMTU            atomic.Int64
	publishedMTU        atomic.Int64
	verifiedMaxMTU      atomic.Int64 // 0 = uncapped; >0 = active mid-session Echo-verified ceiling
	minMTUVerified      atomic.Bool
	warmupDeadlineNS    atomic.Int64
	startupClimbUntilNS atomic.Int64
	ptbDebounceUntilNS  atomic.Int64
	pendingPTBPackets   []*transport.Packet
	inboundPTBLimiter   *icmp.Limiter
	reprobing           atomic.Bool
	lastReprobeAt       atomic.Int64
	pmtuStallClearedAt  atomic.Int64
	pmtuClearedSeq      atomic.Uint64
	pmtuOrderSeq        atomic.Uint64
	txLargePackets      atomic.Uint64
	rxL3Packets         atomic.Uint64
	lastLargeTXSeq      atomic.Uint64
	lastInnerRXSeq      atomic.Uint64
	pmtuReplyCh         chan []byte
	pmtuProbeMu         sync.Mutex
	pmtuProbeWaiters    map[uint64]chan int
	pmtuSeq             atomic.Uint32
	rxQueue             *transport.PacketQueue
	policer             *congestion.Policer
	capsules            *connectip.CapsuleState
	allocator           *addressAllocator
	controller          quiccongestion.CongestionControl
	congestionSelection congestion.Selection
	lastLocalAddr       string
	lastRemoteAddr      string
	localAddrPtr        atomic.Pointer[string]
	remoteAddrPtr       atomic.Pointer[string]
	lastOuterRXNano     atomic.Int64
	reprobe             chan struct{}
	workers             sync.WaitGroup
	setupCtx            context.Context
	readyAtNano         atomic.Int64
	fecController       *fec.Controller
	fecEncoder          *fec.Encoder
	fecFeedbackCh       chan []byte
	fecMaxInner         atomic.Int64

	// Only the send worker observes warm-up rejections and sends wake datagrams.
	lastMTUWake    time.Time
	lastWarmReject time.Time
	warmSince      time.Time
}

func (m *Manager) runDialSession(ctx context.Context, run *managerRun, peer *managedPeer, connected *session.Session) (bool, error) {
	setup := peer.tryAcquireSetup()
	if setup == nil {
		_ = connected.Close()
		return false, ErrPeerSessionSetupBusy
	}
	return m.runManagedSession(ctx, run, peer, connected, false, setup)
}

func (m *Manager) runAcceptedSession(ctx context.Context, run *managerRun, peer *managedPeer, accepted *session.Session, setup *peerSetupLease) {
	active, err := m.runManagedSession(ctx, run, peer, accepted, true, setup)
	if err != nil && ctx.Err() == nil && run.ctx.Err() == nil {
		peer.metrics.sessionFailures.Add(1)
		m.logger.Warn("accepted QUIC peer session failed",
			"peer_id", encodeTransportPeerID(peer.id),
			"role", config.RoleAccept,
			"active", active,
			"error", err,
		)
	}
}

func (m *Manager) runManagedSession(ctx context.Context, run *managerRun, peer *managedPeer, connected *session.Session, server bool, setup *peerSetupLease) (bool, error) {
	if setup == nil {
		if connected != nil {
			_ = connected.Close()
		}
		return false, ErrPeerSessionSetupBusy
	}
	if connected == nil {
		setup.release()
		return false, errors.New("nil CONNECT-IP session")
	}
	setupHeld := true
	defer func() {
		if setupHeld {
			setup.release()
		}
	}()
	prepared, err := m.prepareActiveSession(ctx, run, peer, connected, server)
	if err != nil {
		_ = connected.CloseWithError(err)
		return false, err
	}
	if err := m.installActiveSession(prepared); err != nil {
		_, releases := prepared.rxQueue.CloseDeferred()
		m.submitCallbacks(releases.ReleaseDeferred())
		_ = connected.Close()
		return false, err
	}
	setup.release()
	setupHeld = false
	return true, m.serveActiveSession(prepared)
}

func (m *Manager) prepareActiveSession(ctx context.Context, run *managerRun, peer *managedPeer, connected *session.Session, server bool) (*activeSession, error) {
	if err := ValidateDatagramState(connected.ConnectionState()); err != nil {
		return nil, err
	}
	peer.mu.Lock()
	spec := peer.spec
	incarnation := peer.config.Incarnation
	removed := peer.removed
	peer.mu.Unlock()
	if removed || incarnation == 0 {
		return nil, transport.ErrUnknownPeer
	}
	expectedRole := config.RoleDial
	if server {
		expectedRole = config.RoleAccept
	}
	if spec.Role() != expectedRole {
		return nil, fmt.Errorf("peer role changed during session setup")
	}
	localMaxMTU := run.device.MaxInnerPacketSize
	peerMaxMTU := connected.Response().MaxInnerPacketBytes
	if server {
		peerMaxMTU = connected.Request().MaxInnerPacketBytes
	}
	effectiveMaxMTU := localMaxMTU
	if peerMaxMTU >= pmtu.MinimumIPv6InnerMTU && peerMaxMTU < effectiveMaxMTU {
		effectiveMaxMTU = peerMaxMTU
	}
	maximum := min(effectiveMaxMTU, connected.MaximumProbeInnerPacketSize())
	if configured := m.options.PMTUConfig.MaximumInnerMTU; configured > 0 {
		maximum = min(maximum, configured)
	}
	if maximum < pmtu.MinimumIPv6InnerMTU {
		return nil, pmtu.ErrMinimumMTUUnavailable
	}
	sizeError, err := m.currentDatagramSize(connected)
	if err != nil {
		return nil, fmt.Errorf("query QUIC datagram ceiling: %w", err)
	}
	initialProbeCeiling := connected.ProbeInnerPacketCeiling(sizeError)
	initialRawCeiling := connected.RawInnerPacketCeiling(sizeError)
	if run.spec.transport.DisablePMTUD() && initialRawCeiling < pmtu.MinimumIPv6InnerMTU {
		return nil, fmt.Errorf("%w: DisablePMTUD is enabled with QUIC inner ceiling %d bytes", pmtu.ErrMinimumMTUUnavailable, initialRawCeiling)
	}
	outerPacketSize := connected.ProbeOuterPacketCeiling(sizeError)
	if outerPacketSize < int(quiccongestion.MinInitialPacketSize) || outerPacketSize > int(quiccongestion.MaxPacketBufferSize) {
		return nil, fmt.Errorf("QUIC outer packet estimate %d is outside controller bounds", outerPacketSize)
	}
	selection, err := selectSessionCongestion(spec, connected, server, run.spec.transport.IgnoreClientBandwidth())
	if err != nil {
		return nil, err
	}
	controller, err := congestion.Install(connected.QUICConn(), congestion.ControllerConfig{
		Selection:               selection,
		BBRProfile:              bbr.Profile(spec.BBRProfile()),
		InstallState:            congestion.InstallStateFreshDefaultReno,
		CurrentMaxDatagramSize:  quiccongestion.ByteCount(outerPacketSize),
		DisableLossCompensation: spec.DisableLossCompensation(),
	})
	if err != nil {
		return nil, fmt.Errorf("install congestion controller: %w", err)
	}
	capsules, err := newPeerCapsuleState(run.limits.Capsule, spec)
	if err != nil {
		return nil, err
	}
	capsuleContext, cancelCapsules := context.WithTimeout(ctx, run.spec.transport.HandshakeTimeout())
	err = sendStaticCapsules(capsuleContext, connected, spec)
	cancelCapsules()
	if err != nil {
		return nil, err
	}
	inboundQueueBytes, err := sessionInboundQueueLimit(run)
	if err != nil {
		return nil, err
	}
	rxQueue, err := transport.NewPacketQueue(inboundQueueBytes)
	if err != nil {
		return nil, err
	}
	policerRate := spec.MaxRx()
	if server && run.spec.transport.IgnoreClientBandwidth() {
		policerRate = 0
	}
	initialMTU, fecMaxInner := sessionPathMTU(connected, sizeError, maximum)
	var fecCtrl *fec.Controller
	var fecEnc *fec.Encoder
	var fecFeedbackCh chan []byte
	if connected.FECNegotiated() {
		fecCtrl = fec.NewController(fec.DefaultDataShards)
		if spec.FECWarmup() || m.options.ExperimentalEnableFECWarmup {
			fecCtrl.EnableStartupWarmup()
		}
		// Initialize transport loss baseline at (0, 0) so losses during QUIC
		// handshake contribute to the first loss sample.
		fecCtrl.ObserveTransport(0, 0)
		fecEnc = fec.NewEncoder(fec.DefaultDataShards, fecCtrl)
		fecDec := fec.NewDecoder()
		fecFeedbackCh = make(chan []byte, 64)
		connected.EnableFECReceive(
			fecDec,
			m.options.Clock,
			func(fb fec.Feedback) {
				fecCtrl.ObserveFeedback(fb)
			},
			func(wire []byte) {
				select {
				case fecFeedbackCh <- wire:
					peer.signalSend()
				default:
				}
			},
			func(recovered int) {
				peer.metrics.fecPacketsRecovered.Add(uint64(recovered))
			},
		)
	}
	policer, err := newPeerPolicer(policerRate, inboundQueueBytes, run.device.MaxInnerPacketSize, m.options.Clock())
	if err != nil {
		_, releases := rxQueue.CloseDeferred()
		m.submitCallbacks(releases.ReleaseDeferred())
		return nil, err
	}
	inboundLimiter, _ := icmp.NewLimiter(icmp.LimiterConfig{
		RatePerSecond: 10,
		Burst:         20,
		MaxPeers:      4,
		MaxEntries:    256,
		Clock:         m.options.Clock,
	})
	active := &activeSession{
		manager:             m,
		run:                 run,
		peer:                peer,
		session:             connected,
		outbound:            connected,
		inbound:             connected,
		spec:                spec,
		server:              server,
		incarnation:         incarnation,
		done:                make(chan struct{}),
		rxQueue:             rxQueue,
		policer:             policer,
		capsules:            capsules,
		allocator:           newAddressAllocator(spec.AssignedToPeer()),
		controller:          controller,
		congestionSelection: selection,
		lastLocalAddr:       netAddrString(connected.QUICConn().LocalAddr()),
		lastRemoteAddr:      netAddrString(connected.QUICConn().RemoteAddr()),
		fecController:       fecCtrl,
		fecEncoder:          fecEnc,
		fecFeedbackCh:       fecFeedbackCh,
		localMaxMTU:         localMaxMTU,
		maxInnerMTU:         maximum,
		initialProbeCeiling: initialProbeCeiling,
		initialRawCeiling:   initialRawCeiling,
		inboundPTBLimiter:   inboundLimiter,
		pmtuReplyCh:         make(chan []byte, 32),
		pmtuProbeWaiters:    make(map[uint64]chan int, 4),
		reprobe:             make(chan struct{}, 1),
		setupCtx:            ctx,
	}
	active.innerMTU.Store(int64(initialMTU))
	active.fecMaxInner.Store(int64(fecMaxInner))
	active.minMTUVerified.Store(run.spec.transport.DisablePMTUD() || initialProbeCeiling >= pmtu.MinimumIPv6InnerMTU)
	initialLocal := active.lastLocalAddr
	initialRemote := active.lastRemoteAddr
	active.localAddrPtr.Store(&initialLocal)
	active.remoteAddrPtr.Store(&initialRemote)
	connected.EnableOversizedInboundHandler(active.handleOversizedInboundPacket)
	return active, nil
}

func sessionInboundQueueLimit(run *managerRun) (int, error) {
	if run == nil || run.spec == nil || len(run.spec.peers) == 0 {
		return 0, fmt.Errorf("%w: empty runtime peer catalog", ErrInvalidManagerConfig)
	}
	limit := run.spec.transport.InboundQueueBytes()
	minimum := run.device.MaxInnerPacketSize
	if limit < minimum {
		limit = minimum
	}
	share := maximumAggregateSessionInboundQueueBytes / len(run.spec.peers)
	if limit > share {
		limit = share
	}
	if limit < minimum {
		return 0, fmt.Errorf("%w: derived inbound queue cannot retain one run packet buffer", ErrInvalidManagerConfig)
	}
	return limit, nil
}

func sessionCapsuleStateLimit(configured, catalogPeers int) (int, error) {
	if configured <= 0 || catalogPeers <= 0 || catalogPeers > config.MaxPeers {
		return 0, fmt.Errorf("%w: invalid capsule state budget inputs", ErrInvalidManagerConfig)
	}
	share := maximumAggregateSessionCapsuleStateBytes / catalogPeers
	if configured < share {
		return configured, nil
	}
	return share, nil
}

// During startup the advertised IP MTU retains the IPv6 minimum. FEC may
// only protect packets that actually fit the current transport ceiling.
func sessionPathMTU(s *session.Session, size *quic.DatagramTooLargeError, maximum int) (innerMTU, fecMaxInner int) {
	innerMTU = min(maximum, max(pmtu.MinimumIPv6InnerMTU, s.ProbeInnerPacketCeiling(size)))
	if s.FECNegotiated() {
		fecSafe := s.TransportInnerCeiling(size) - fec.MaxDatagramOverhead
		fecMaxInner = max(0, min(s.MaxDatagramBytes()-1-fec.MaxDatagramOverhead, fecSafe))
		if fecMaxInner >= pmtu.MinimumIPv6InnerMTU {
			innerMTU = min(innerMTU, fecMaxInner)
		}
	}
	return innerMTU, fecMaxInner
}

func selectSessionCongestion(spec config.ResolvedPeer, connected *session.Session, server bool, ignoreClientBandwidth bool) (congestion.Selection, error) {
	fallback, err := congestion.ParseFallback(spec.FallbackCongestion())
	if err != nil {
		return congestion.Selection{}, err
	}
	if server {
		decision, err := congestion.SelectServer(
			connected.Request().ReceiveBandwidth,
			spec.MaxTx(),
			spec.MaxRx(),
			ignoreClientBandwidth,
			fallback,
		)
		return decision.TX, err
	}
	response := connected.Response().ReceiveBandwidth
	return congestion.SelectClient(spec.MaxTx(), congestion.ReceiveAdvertisement{
		Auto:  response.Auto,
		Limit: response.BytesPerSecond,
	}, fallback)
}

func newPeerPolicer(rate uint64, queueBytes, innerMTU int, now time.Time) (*congestion.Policer, error) {
	if rate == 0 {
		return congestion.NewPolicer(0, 0, now)
	}
	burst := uint64(queueBytes)
	if burst > rate {
		burst = rate
	}
	if burst < uint64(innerMTU) {
		burst = uint64(innerMTU)
	}
	return congestion.NewPolicer(rate, burst, now)
}

func (m *Manager) installActiveSession(active *activeSession) error {
	peer := active.peer
	peer.installMu.Lock()
	defer peer.installMu.Unlock()

	peer.mu.Lock()
	if peer.removed {
		peer.mu.Unlock()
		return transport.ErrUnknownPeer
	}
	old := peer.active
	policy := peer.spec.DuplicateSessionPolicy()
	peer.mu.Unlock()
	if old != nil {
		if policy == "reject-new" {
			return ErrDuplicateSessionRejected
		}
		old.cancel()
		_ = old.session.Close()
		<-old.done
	}
	if !m.runIsCurrent(active.run) {
		return ErrSessionNoLongerCurrent
	}
	active.ctx, active.cancel = context.WithCancel(active.setupCtx)
	generation, err := m.nextGeneration()
	if err != nil {
		active.cancel()
		return err
	}
	active.generation = generation
	peer.mu.Lock()
	if peer.removed {
		peer.mu.Unlock()
		active.cancel()
		return transport.ErrUnknownPeer
	}
	peer.active = active
	peer.mu.Unlock()
	return nil
}

func (m *Manager) runIsCurrent(run *managerRun) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running && m.run == run && !m.closing && !m.terminal
}

func (m *Manager) serveActiveSession(active *activeSession) error {
	defer close(active.done)
	rxQueueGauge := m.metrics.bindPeerRXQueue(active.peer.id, active.peer.metrics, active.rxQueue)
	defer active.peer.metrics.rxQueue.clear(rxQueueGauge)
	mtu := int(active.innerMTU.Load())
	if mtu < pmtu.MinimumIPv6InnerMTU {
		active.cancel()
		_ = active.session.Close()
		m.clearActiveSession(active)
		return pmtu.ErrMinimumMTUUnavailable
	}
	if m.options.Clock != nil {
		active.readyAt = m.options.Clock()
	} else {
		active.readyAt = time.Now()
	}
	active.readyAtNano.Store(active.readyAt.UnixNano())
	active.lastOuterRXNano.Store(active.readyAt.UnixNano())
	active.peer.lastHandshakeNano.Store(active.readyAt.UnixNano())
	warmupDur := 800 * time.Millisecond
	if conn := active.session.QUICConn(); conn != nil {
		if srtt := conn.ConnectionStats().SmoothedRTT; srtt > 0 {
			warmupDur = min(max(8*srtt, 500*time.Millisecond), 2200*time.Millisecond)
		}
	}
	if !active.minMTUVerified.Load() {
		active.warmupDeadlineNS.Store(active.readyAt.Add(warmupDur).UnixNano())
	}
	startupTargetMTU := 0
	if !active.run.spec.transport.DisablePMTUD() && active.maxInnerMTU > mtu {
		// Defer RawDevice local PTB/fragmentation below maxInnerMTU during the brief
		// startup DPLPMTUD climb so an early 1380B packet enters warmupHold instead
		// of poisoning the kernel route cache with a premature 1280B PTB.
		startupTargetMTU = active.maxInnerMTU
		climbDur := min(max(warmupDur, 400*time.Millisecond), 600*time.Millisecond)
		active.startupClimbUntilNS.Store(active.readyAt.Add(climbDur).UnixNano())
	}
	active.publishedMTU.Store(int64(mtu))
	active.peer.metrics.sessionStarts.Add(1)
	window, observed := active.currentCongestionWindow()
	active.updateCongestionWindow(window, observed)
	active.peer.metrics.active.Store(true)
	active.peer.metrics.innerMTU.Store(int64(mtu))
	if !m.emitSessionUp(active.ctx, transport.Event{
		PeerID:         active.peer.id,
		RunGeneration:  active.run.device.RunGeneration,
		Incarnation:    active.incarnation,
		Generation:     active.generation,
		Type:           transport.EventSessionUp,
		InnerMTU:       mtu,
		TargetInnerMTU: startupTargetMTU,
	}) {
		active.cancel()
	}
	if active.ctx.Err() == nil {
		m.emitContext(active.ctx, transport.Event{
			PeerID:        active.peer.id,
			RunGeneration: active.run.device.RunGeneration,
			Incarnation:   active.incarnation,
			Generation:    active.generation,
			Type:          transport.EventPathMTUChanged,
			InnerMTU:      mtu,
		})
	}
	active.startWorker(active.sendPackets)
	active.startWorker(active.receivePackets)
	active.startWorker(active.dispatchPackets)
	active.startWorker(active.receiveCapsules)
	active.startWorker(active.collectQUICStats)
	if !active.server && active.spec.Endpoint().IsDomain() {
		active.startWorker(active.watchDDNS)
	}
	if active.initialProbeCeiling < pmtu.MinimumIPv6InnerMTU {
		active.startWorker(active.verifyMinimumMTU)
	}
	select {
	case <-active.session.Done():
	case <-active.ctx.Done():
	}
	active.cancel()
	if term := active.terminalErr.Load(); term != nil {
		_ = active.session.CloseWithError(*term)
	} else {
		_ = active.session.Close()
	}
	_, releases := active.rxQueue.CloseDeferred()
	callbacks := releases.ReleaseDeferred()
	active.workers.Wait()
	callbacks.Append(active.releasePendingPTBDeferred())
	m.clearActiveSession(active)
	active.peer.metrics.active.Store(false)
	active.peer.metrics.innerMTU.Store(0)
	active.peer.metrics.rttNanos.Store(0)
	closeErr := active.session.Err()
	if term := active.terminalErr.Load(); term != nil {
		closeErr = *term
	} else {
		// A stream reader can observe the transport closing before its context
		// carries the cause. QUIC's connection context is final after Close.
		connCause := context.Cause(active.session.QUICConn().Context())
		var idleErr *quic.IdleTimeoutError
		var appErr *quic.ApplicationError
		if errors.As(connCause, &idleErr) {
			closeErr = idleErr
		} else if errors.As(connCause, &appErr) && appErr.ErrorMessage == pmtu.ErrMinimumMTUUnavailable.Error() {
			closeErr = fmt.Errorf("%w: remote peer closed session", pmtu.ErrMinimumMTUUnavailable)
		}
	}
	m.emitLifecycle(transport.Event{
		PeerID:        active.peer.id,
		RunGeneration: active.run.device.RunGeneration,
		Incarnation:   active.incarnation,
		Generation:    active.generation,
		Type:          transport.EventSessionDown,
		Err:           closeErr,
		InnerMTU:      mtu,
	})
	m.submitCallbacks(callbacks)
	return closeErr
}

func (a *activeSession) startWorker(worker func()) {
	a.workers.Add(1)
	go func() {
		defer a.workers.Done()
		worker()
	}()
}

func (m *Manager) clearActiveSession(active *activeSession) {
	active.peer.mu.Lock()
	if active.peer.active == active {
		active.peer.active = nil
	}
	active.peer.mu.Unlock()
}

func (a *activeSession) current() bool {
	a.peer.mu.Lock()
	defer a.peer.mu.Unlock()
	return !a.peer.removed && a.peer.active == a
}

func (a *activeSession) sendPackets() {
	var packets [transport.MaxTUNBatchSize]*transport.Packet
	var payloads [transport.MaxTUNBatchSize][]byte
	batchSize := 1
	if a.run != nil && a.run.device.TUNBatchSize > 0 && a.run.device.TUNBatchSize <= len(packets) {
		batchSize = a.run.device.TUNBatchSize
	}
	// Compatibility path for unit fixtures that construct managedPeer without
	// AddPeer (no priorityQueue / sendWake / FEC).
	if (a.peer.priorityQueue == nil || a.peer.sendWake == nil) && a.fecEncoder == nil {
		for {
			count := a.peer.queue.DequeueBatch(a.ctx, packets[:batchSize])
			if count == 0 {
				return
			}
			if !a.sendOutboundBatch(packets[:count], payloads[:count]) {
				clear(packets[:count])
				return
			}
			clear(packets[:count])
		}
	}

	var prioPackets [transport.MaxTUNBatchSize]*transport.Packet
	var codel codelAQM
	var flushTimer *time.Timer
	var flushC <-chan time.Time
	var warmupTimer *time.Timer
	var warmupC <-chan time.Time
	var holdQueue []*transport.Packet
	var holdBytes int
	var lastSample time.Time
	var samplePkts int
	var cachedRTT time.Duration

	stopFlushTimer := func() {
		if flushTimer != nil {
			if !flushTimer.Stop() {
				select {
				case <-flushTimer.C:
				default:
				}
			}
			flushC = nil
		}
	}
	armFlushTimer := func() {
		if flushC != nil {
			return
		}
		if flushTimer == nil {
			flushTimer = time.NewTimer(fecFlushDelay)
		} else {
			flushTimer.Reset(fecFlushDelay)
		}
		flushC = flushTimer.C
	}
	stopWarmupTimer := func() {
		if warmupTimer != nil {
			if !warmupTimer.Stop() {
				select {
				case <-warmupTimer.C:
				default:
				}
			}
			warmupC = nil
		}
	}
	armWarmupTimer := func(wait time.Duration) {
		if warmupC != nil {
			return
		}
		if wait < 5*time.Millisecond {
			wait = 5 * time.Millisecond
		}
		if warmupTimer == nil {
			warmupTimer = time.NewTimer(wait)
		} else {
			warmupTimer.Reset(wait)
		}
		warmupC = warmupTimer.C
	}
	defer func() {
		stopFlushTimer()
		stopWarmupTimer()
		if len(holdQueue) > 0 {
			a.requeueOutboundToQueue(holdQueue, false)
			clear(holdQueue)
		}
	}()

	for {
		if a.ctx.Err() != nil {
			return
		}
		if !a.drainFECFeedback() {
			return
		}
		if !a.drainPMTUReply() {
			return
		}
		now := time.Now()
		if a.manager != nil && a.manager.options.Clock != nil {
			now = a.manager.options.Clock()
		}
		if a.session != nil && a.session.QUICConn() != nil && (lastSample.IsZero() || now.Sub(lastSample) >= fecSampleInterval || samplePkts >= 32) {
			a.sampleTransportForFEC(&cachedRTT)
			lastSample = now
			samplePkts = 0
		}

		// 1. Drain priority/control lane first (never CoDel-dropped and never blocked by warmupHold).
		if a.peer.priorityQueue != nil {
			if prioCount := a.peer.priorityQueue.TryDequeueBatch(prioPackets[:batchSize]); prioCount > 0 {
				if !a.sendOutboundLane(prioPackets[:prioCount], payloads[:prioCount], true) {
					clear(prioPackets[:prioCount])
					return
				}
				clear(prioPackets[:prioCount])
				samplePkts += prioCount
				if a.fecEncoder != nil && a.fecEncoder.Pending() {
					armFlushTimer()
				} else {
					stopFlushTimer()
				}
				continue
			}
		}

		// 1b. Flush warmup-held packets in one FIFO batch once all held sizes fit
		// the promoted ceiling (or the bounded warmup deadline has elapsed).
		warmupCeil, warmupRem := a.currentWarmupHoldState(now)
		if len(holdQueue) > 0 {
			allFit := warmupCeil == 0
			if !allFit {
				allFit = true
				for _, hp := range holdQueue {
					if hp.Len() > warmupCeil {
						allFit = false
						break
					}
				}
			}
			if allFit {
				batch := holdQueue
				holdQueue = nil
				holdBytes = 0
				stopWarmupTimer()
				if !a.sendOutboundLane(batch, payloads[:len(batch)], false) {
					clear(batch)
					return
				}
				samplePkts += len(batch)
				clear(batch)
				continue
			}
		}

		// 2. Drain bulk lane with RFC 8289 CoDel AQM + RFC 3168 ECN CE.
		if bulkCount := a.peer.queue.TryDequeueBatch(packets[:batchSize]); bulkCount > 0 {
			kept := bulkCount
			if a.session != nil && a.manager != nil {
				kept = 0
				var droppedCallbacks transport.PacketReleaseCallbacks
				var staleDropCount, staleDropBytes, maxAgeDrops, targetDrops, ecnCount uint64
				for i := 0; i < bulkCount; i++ {
					pkt := packets[i]
					enqueuedAt := pkt.EnqueuedAt()
					if !enqueuedAt.IsZero() && !a.readyAt.IsZero() && enqueuedAt.Before(a.readyAt) &&
						a.readyAt.Sub(enqueuedAt) <= maxConnectWaitAge {
						enqueuedAt = a.readyAt
					}
					action := codel.decide(now, enqueuedAt, cachedRTT, pkt.Bytes())
					if action == codelDropMaxAge || action == codelDropTarget {
						staleDropCount++
						staleDropBytes += uint64(pkt.Len())
						if action == codelDropMaxAge {
							maxAgeDrops++
						} else {
							targetDrops++
						}
						deferred, _ := pkt.ReleaseDeferred()
						droppedCallbacks.Append(deferred)
						continue
					}
					if action == codelMarkedECN {
						ecnCount++
					}
					packets[kept] = pkt
					kept++
				}
				if staleDropCount > 0 {
					a.peer.metrics.staleDrops.Add(staleDropCount)
					if maxAgeDrops > 0 {
						a.peer.metrics.txCoDelMaxAgeDrops.Add(maxAgeDrops)
					}
					if targetDrops > 0 {
						a.peer.metrics.txCoDelTargetDrops.Add(targetDrops)
					}
					a.peer.metrics.txQueueDrops.Add(staleDropCount)
					a.peer.metrics.txQueueDropBytes.Add(staleDropBytes)
					a.manager.submitCallbacks(droppedCallbacks)
				}
				if ecnCount > 0 {
					a.peer.metrics.ecnMarked.Add(ecnCount)
				}
			}
			if kept > 0 {
				sendCount := kept
				if warmupCeil > 0 {
					sendCount = 0
					if len(holdQueue) == 0 {
						for sendCount < kept && packets[sendCount].Len() <= warmupCeil {
							sendCount++
						}
					}
				}
				if sendCount > 0 {
					if !a.sendOutboundLanePrefix(packets[:kept], payloads[:sendCount], sendCount, false) {
						clear(packets[:bulkCount])
						return
					}
					samplePkts += sendCount
				}
				if sendCount < kept {
					var overflowCallbacks transport.PacketReleaseCallbacks
					var overflowPkts, overflowBytes uint64
					for idx := sendCount; idx < kept; idx++ {
						hp := packets[idx]
						charge := hp.AccountedSize()
						if charge > maxWarmupHoldBytes {
							overflowPkts++
							overflowBytes += uint64(hp.Len())
							def, _ := hp.ReleaseDeferred()
							overflowCallbacks.Append(def)
							continue
						}
						for len(holdQueue) > 0 && (len(holdQueue) >= maxWarmupHoldPkts || holdBytes+charge > maxWarmupHoldBytes) {
							evicted := holdQueue[0]
							holdQueue[0] = nil
							holdQueue = holdQueue[1:]
							holdBytes = max(0, holdBytes-evicted.AccountedSize())
							overflowPkts++
							overflowBytes += uint64(evicted.Len())
							def, _ := evicted.ReleaseDeferred()
							overflowCallbacks.Append(def)
						}
						holdQueue = append(holdQueue, hp)
						holdBytes += charge
						a.peer.metrics.txWarmupHolds.Add(1)
					}
					if overflowPkts > 0 {
						a.peer.metrics.txWarmupOverflowDrops.Add(overflowPkts)
						a.peer.metrics.txQueueDrops.Add(overflowPkts)
						a.peer.metrics.txQueueDropBytes.Add(overflowBytes)
						a.manager.submitCallbacks(overflowCallbacks)
					}
					if a.lastMTUWake.IsZero() || now.Sub(a.lastMTUWake) >= 50*time.Millisecond {
						a.lastMTUWake = now
						if a.session != nil {
							_ = a.session.TryWakePathMTUDiscovery()
						}
					}
					armWarmupTimer(min(warmupRem, 15*time.Millisecond))
				}
			}
			clear(packets[:bulkCount])
			if a.fecEncoder != nil && a.fecEncoder.Pending() {
				armFlushTimer()
			} else {
				stopFlushTimer()
			}
			continue
		}

		// 3. Queues empty: check closed state and wait for work, warmup promotion, or FEC flush timer.
		_, _, _, bulkClosed := a.peer.queue.Stats()
		if bulkClosed && len(holdQueue) == 0 {
			return
		}
		if len(holdQueue) > 0 && warmupRem > 0 {
			armWarmupTimer(min(warmupRem, 15*time.Millisecond))
		}
		if a.fecEncoder != nil && a.fecEncoder.Pending() {
			armFlushTimer()
		} else {
			stopFlushTimer()
		}
		select {
		case <-a.ctx.Done():
			return
		case <-a.peer.sendWake:
		case <-warmupC:
			warmupC = nil
			a.syncPathMTU()
		case <-flushC:
			flushC = nil
			if !a.flushFECParity() {
				return
			}
		}
	}
}

func (a *activeSession) sampleTransportForFEC(cachedRTT *time.Duration) {
	if a.session == nil || a.session.QUICConn() == nil {
		return
	}
	stats := a.session.QUICConn().ConnectionStats()
	if stats.SmoothedRTT > 0 {
		*cachedRTT = stats.SmoothedRTT
	}
	if a.fecController == nil {
		return
	}
	packetsLost := stats.PacketsLost
	if a.controller != nil {
		if controllerStats, observed := congestion.Snapshot(a.controller); observed {
			packetsLost, _ = customControllerLoss(stats, controllerStats)
		}
	}
	a.fecController.ObserveTransport(stats.PacketsSent, packetsLost)
}

func (a *activeSession) drainFECFeedback() bool {
	if a.fecFeedbackCh == nil {
		return true
	}
	sender := a.outbound
	if sender == nil {
		sender = a.session
	}
	extSender, ok := sender.(extensionDatagramSender)
	if !ok {
		return true
	}
	var batch [32][]byte
	for rounds := 0; rounds < 2; rounds++ {
		n := 0
		for n < len(batch) {
			select {
			case wire := <-a.fecFeedbackCh:
				batch[n] = wire
				n++
			default:
				goto sendNow
			}
		}
	sendNow:
		if n == 0 {
			return true
		}
		if _, err := extSender.SendExtensionDatagrams(a.ctx, batch[:n]); err != nil {
			clear(batch[:n])
			if a.ctx.Err() != nil {
				return false
			}
			return true
		}
		clear(batch[:n])
		if n < len(batch) {
			return true
		}
	}
	if a.peer != nil && len(a.fecFeedbackCh) > 0 {
		a.peer.signalSend()
	}
	return true
}

func (a *activeSession) flushFECParity() bool {
	if a.fecEncoder == nil || !a.fecEncoder.Pending() {
		return true
	}
	sender := a.outbound
	if sender == nil {
		sender = a.session
	}
	extSender, ok := sender.(extensionDatagramSender)
	if !ok {
		_, _, _ = a.fecEncoder.Flush()
		return true
	}
	if hrExt, hasHR := sender.(extensionHeadroomSender); hasHR {
		var hrBuf [fec.MaxInterleave * fec.MaxParityShards]fec.HeadroomFrame
		hrFrames, _, err := a.fecEncoder.FlushHeadroom(hrBuf[:0])
		if err != nil || len(hrFrames) == 0 {
			return true
		}
		_, ok = a.sendFECHeadroomFrames(sender, hrExt, hrFrames, nil, nil, false)
		return ok
	}
	parities, _, err := a.fecEncoder.Flush()
	if err != nil || len(parities) == 0 {
		return true
	}
	_, ok = a.sendFECFrames(sender, extSender, parities, nil, nil, false)
	return ok
}

func (a *activeSession) sendOutboundLane(packets []*transport.Packet, payloads [][]byte, isPriority bool) bool {
	return a.sendOutboundLanePrefix(packets, payloads, len(packets), isPriority)
}

func (a *activeSession) sendOutboundLanePrefix(packets []*transport.Packet, payloads [][]byte, count int, isPriority bool) bool {
	if count == 0 {
		return true
	}
	a.syncPathMTUOnTraffic()
	fecActive := a.fecEncoder != nil && a.fecEncoder.Active()
	if !fecActive {
		if a.fecEncoder != nil && a.fecEncoder.Pending() {
			if !a.flushFECParity() {
				a.requeueOutboundToQueue(packets, isPriority)
				return false
			}
		}
		return a.sendOutboundPrefixToQueue(packets, payloads, count, isPriority)
	}

	sender := a.outbound
	if sender == nil {
		sender = a.session
	}
	extSender, hasExt := sender.(extensionDatagramSender)
	if sender == nil || !hasExt {
		return a.sendOutboundPrefixToQueue(packets, payloads, count, isPriority)
	}

	return a.sendOutboundBatchFEC(sender, extSender, packets, payloads, count, isPriority)
}

func (a *activeSession) sendOutboundBatchFEC(sender packetBatchSession, extSender extensionDatagramSender, packets []*transport.Packet, payloads [][]byte, count int, isPriority bool) bool {
	if hrExt, hasHR := sender.(extensionHeadroomSender); hasHR {
		return a.sendOutboundBatchFECHeadroom(sender, hrExt, packets, payloads, count, isPriority)
	}
	var frames [][]byte
	var dataAt [transport.MaxTUNBatchSize]int
	for first := 0; first < count; {
		if a.ctx.Err() != nil || !a.current() {
			a.requeueOutboundToQueue(packets[first:], isPriority)
			return false
		}

		if !a.validateOutboundFECPacket(packets[first]) {
			a.peer.metrics.quicDrops.Add(1)
			def, _ := packets[first].ReleaseDeferred()
			a.manager.submitCallbacks(def)
			first++
			continue
		}

		frames = frames[:0]
		last := first
		limit := min(a.innerMTU.Load(), a.fecMaxInner.Load())
		for last < count && last-first < len(dataAt) && len(frames) < 24 && int64(packets[last].Len()) <= limit {
			if !a.validateOutboundFECPacket(packets[last]) {
				break
			}
			packet := packets[last].Bytes()
			datagrams, _, err := a.fecEncoder.Add(packet)
			if err != nil || len(datagrams) == 0 {
				break
			}
			// Changing interleave can flush parity ahead of the new data shard.
			var data []byte
			for _, datagram := range datagrams {
				if datagram[0] == byte(fec.ContextIDData) {
					data = datagram
					dataAt[last-first] = len(frames)
				}
				frames = append(frames, datagram)
			}
			if isPriority && classifyL3Packet(packet) == l3ClassControl {
				loss := a.fecController.LossRate()
				if loss >= 0.01 {
					frames = append(frames, data)
				}
				if loss >= 0.08 {
					frames = append(frames, data)
				}
			}
			last++
		}
		if first == last {
			if !a.sendOutboundPrefixToQueue(packets[first:], payloads[:1], 1, isPriority) {
				return false
			}
			first++
			continue
		}
		consumed, ok := a.sendFECFrames(sender, extSender, frames, packets[first:last], dataAt[:last-first], isPriority)
		clear(frames)
		first += consumed
		if !ok {
			a.requeueOutboundToQueue(packets[first:], isPriority)
			return false
		}
	}
	return true
}

// dataAt maps each IP packet to its primary data frame. Parity and redundant
// data frames have no packet ownership. A partial send consumes only the
// accepted prefix, keeping the offending packet available for ICMP feedback.
func (a *activeSession) sendFECFrames(sender packetBatchSession, extSender extensionDatagramSender, frames [][]byte, packets []*transport.Packet, dataAt []int, isPriority bool) (consumed int, ok bool) {
	for start := 0; start < len(frames); {
		sent, err := extSender.SendExtensionDatagrams(a.ctx, frames[start:])
		end := start + max(0, min(sent, len(frames)-start))
		var parity int
		for _, frame := range frames[start:end] {
			if frame[0] == byte(fec.ContextIDParity) {
				parity++
			}
		}
		before := consumed
		for consumed < len(dataAt) && dataAt[consumed] < end {
			consumed++
		}
		a.releaseOutbound(packets[before:consumed], isPriority)
		if parity > 0 {
			a.peer.metrics.fecShardsSent.Add(uint64(parity))
		}
		if duplicates := end - start - parity - (consumed - before); duplicates > 0 {
			a.peer.metrics.priorityDuplicatesSent.Add(uint64(duplicates))
		}
		if err == nil && sent == len(frames)-start {
			return consumed, true
		}
		if end < len(frames) && err != nil {
			var packet *transport.Packet
			if consumed < len(dataAt) && dataAt[consumed] == end {
				packet = packets[consumed]
			}
			if a.handleFrameError(sender, err, packet) {
				if packet != nil {
					consumed++
				}
				start = end + 1
				continue
			}
		}
		_ = sender.Close()
		return consumed, false
	}
	return consumed, true
}

func (a *activeSession) validateOutboundFECPacket(pkt *transport.Packet) bool {
	if pkt == nil || pkt.Released() {
		return false
	}
	if a.session == nil || (a.outbound != nil && a.outbound != a.session) {
		return true
	}
	return a.session.ValidateOutboundIP(pkt.Bytes(), pkt.ValidatedIP()) == nil
}

func (a *activeSession) sendOutboundBatchFECHeadroom(sender packetBatchSession, hrExt extensionHeadroomSender, packets []*transport.Packet, payloads [][]byte, count int, isPriority bool) bool {
	var hrStorage [64]fec.HeadroomFrame
	var dataAt [transport.MaxTUNBatchSize]int
	for first := 0; first < count; {
		if a.ctx.Err() != nil || !a.current() {
			a.requeueOutboundToQueue(packets[first:], isPriority)
			return false
		}
		if first > 0 && !a.fecEncoder.Active() && !a.fecEncoder.Pending() {
			return a.sendOutboundPrefixToQueue(packets[first:], payloads, count-first, isPriority)
		}
		if !a.validateOutboundFECPacket(packets[first]) {
			a.peer.metrics.quicDrops.Add(1)
			def, _ := packets[first].ReleaseDeferred()
			a.manager.submitCallbacks(def)
			first++
			continue
		}

		frames := hrStorage[:0]
		last := first
		parityInBatch := 0
		limit := min(a.innerMTU.Load(), a.fecMaxInner.Load())
		for last < count && last-first < len(dataAt) && len(frames) < 24 && parityInBatch == 0 && int64(packets[last].Len()) <= limit {
			if last > first && !a.fecEncoder.Active() && !a.fecEncoder.Pending() {
				break
			}
			pkt := packets[last]
			if !a.validateOutboundFECPacket(pkt) {
				break
			}
			buf, offset := pkt.Buffer()
			ipView := buf[offset:]
			var dataPos, nP int
			var err error
			frames, dataPos, nP, err = a.fecEncoder.AddWithHeadroom(frames, buf, offset)
			if err != nil || dataPos < 0 {
				break
			}
			parityInBatch += nP
			dataFrame := frames[dataPos]
			dataAt[last-first] = dataPos
			if isPriority && classifyL3Packet(ipView) == l3ClassControl {
				loss := a.fecController.LossRate()
				if loss >= 0.01 {
					dupWire := append([]byte(nil), dataFrame.Buf[dataFrame.Offset:]...)
					dupFrame := fec.HeadroomFrame{Buf: dupWire, Offset: 0}
					frames = append(frames, dupFrame)
					if loss >= 0.08 {
						frames = append(frames, dupFrame)
					}
				}
			}
			last++
		}
		if first == last {
			if !a.sendOutboundPrefixToQueue(packets[first:], payloads[:1], 1, isPriority) {
				return false
			}
			first++
			continue
		}
		consumed, ok := a.sendFECHeadroomFrames(sender, hrExt, frames, packets[first:last], dataAt[:last-first], isPriority)
		clear(frames)
		first += consumed
		if !ok {
			a.requeueOutboundToQueue(packets[first:], isPriority)
			return false
		}
	}
	return true
}

func (a *activeSession) sendFECHeadroomFrames(sender packetBatchSession, hrExt extensionHeadroomSender, frames []fec.HeadroomFrame, packets []*transport.Packet, dataAt []int, isPriority bool) (consumed int, ok bool) {
	for start := 0; start < len(frames); {
		sent, err := hrExt.SendExtensionHeadroom(a.ctx, frames[start:])
		end := start + max(0, min(sent, len(frames)-start))
		var parity int
		for _, frame := range frames[start:end] {
			if frame.Offset < len(frame.Buf) && frame.Buf[frame.Offset] == byte(fec.ContextIDParity) {
				parity++
			}
		}
		before := consumed
		for consumed < len(dataAt) && dataAt[consumed] < end {
			consumed++
		}
		a.releaseOutbound(packets[before:consumed], isPriority)
		if parity > 0 {
			a.peer.metrics.fecShardsSent.Add(uint64(parity))
		}
		if duplicates := end - start - parity - (consumed - before); duplicates > 0 {
			a.peer.metrics.priorityDuplicatesSent.Add(uint64(duplicates))
		}
		if err == nil && sent == len(frames)-start {
			return consumed, true
		}
		if end < len(frames) && err != nil {
			var packet *transport.Packet
			if consumed < len(dataAt) && dataAt[consumed] == end {
				packet = packets[consumed]
			}
			if a.handleFrameError(sender, err, packet) {
				if packet != nil {
					consumed++
				}
				start = end + 1
				continue
			}
		}
		_ = sender.Close()
		return consumed, false
	}
	return consumed, true
}

func (a *activeSession) sendOutboundBatch(packets []*transport.Packet, payloads [][]byte) bool {
	return a.sendOutboundBatchToQueue(packets, payloads, false)
}

// sendOutboundBatchToQueue consumes ownership of packets. It returns false after
// restoring every unsent packet in FIFO order when the active session must end.
func (a *activeSession) sendOutboundBatchToQueue(packets []*transport.Packet, payloads [][]byte, isPriority bool) bool {
	return a.sendOutboundPrefixToQueue(packets, payloads, len(packets), isPriority)
}

// FEC can send a raw prefix when its extra framing no longer fits. On a
// terminal failure, prepend the full unsent suffix in a single operation.
func (a *activeSession) sendOutboundPrefixToQueue(packets []*transport.Packet, payloads [][]byte, count int, isPriority bool) bool {
	if count == 0 {
		return true
	}
	sender := a.outbound
	if sender == nil {
		sender = a.session
	}
	if sender == nil {
		a.requeueOutboundToQueue(packets, isPriority)
		return false
	}

	for first := 0; first < count; {
		if a.ctx.Err() != nil || !a.current() {
			a.requeueOutboundToQueue(packets[first:], isPriority)
			return false
		}
		mtu := int(a.innerMTU.Load())
		if packets[first].Len() > mtu {
			if ipv4frag.CanFragment(packets[first].Bytes(), mtu) {
				if frags, fragErr := ipv4frag.Fragment(packets[first].Bytes(), mtu); fragErr == nil && len(frags) > 0 {
					fragHandled := true
					var totalFragsSent int
					for len(frags) > 0 {
						sentFrags, sendErr := sender.SendPackets(a.ctx, frags)
						if sentFrags < 0 {
							sentFrags = 0
						} else if sentFrags > len(frags) {
							sentFrags = len(frags)
						}
						totalFragsSent += sentFrags
						frags = frags[sentFrags:]
						if len(frags) == 0 && sendErr == nil {
							break
						}
						if sendErr != nil && !a.handleFrameError(sender, sendErr, nil) {
							if totalFragsSent > 0 {
								a.peer.metrics.ipv4TxFragments.Add(uint64(totalFragsSent))
								a.releaseOutbound(packets[first:first+1], isPriority)
								requeue := make([]*transport.Packet, 0, len(frags)+len(packets[first+1:]))
								for _, rem := range frags {
									requeue = append(requeue, transport.NewPacketCopy(rem))
								}
								requeue = append(requeue, packets[first+1:]...)
								a.requeueOutboundToQueue(requeue, isPriority)
							} else {
								a.requeueOutboundToQueue(packets[first:], isPriority)
							}
							_ = sender.Close()
							return false
						}
						newMTU := int(a.innerMTU.Load())
						if newMTU < pmtu.MinimumIPv6InnerMTU || !ipv4frag.CanFragment(frags[0], newMTU) {
							fragHandled = false
							break
						}
						var reFrags [][]byte
						for _, rem := range frags {
							sub, subErr := ipv4frag.Fragment(rem, newMTU)
							if subErr != nil || len(sub) == 0 {
								fragHandled = false
								break
							}
							reFrags = append(reFrags, sub...)
						}
						if !fragHandled {
							break
						}
						frags = reFrags
					}
					if totalFragsSent > 0 {
						a.peer.metrics.ipv4TxFragments.Add(uint64(totalFragsSent))
					}
					if fragHandled {
						a.releaseOutbound(packets[first:first+1], isPriority)
						first++
						continue
					}
					if totalFragsSent > 0 {
						// Avoid emitting a contradictory PTB after part of the DF=0 datagram already went on the wire.
						a.releaseOutbound(packets[first:first+1], isPriority)
						first++
						continue
					}
				}
			}
			if a.emitOrDebounceOutboundTooLarge(packets[first], mtu) {
				continue
			}
			first++
			continue
		}

		last := first + 1
		for last < count && packets[last].Len() <= mtu {
			last++
		}
		attempted := last - first
		var sent int
		var err error
		if hrSender, hasHR := sender.(headroomPacketSender); hasHR {
			var hrBatch [transport.MaxTUNBatchSize]session.HeadroomPacket
			for index := first; index < last; index++ {
				pkt := packets[index]
				buf, offset := pkt.Buffer()
				hrBatch[index-first] = session.HeadroomPacket{
					Buf:         buf,
					Offset:      offset,
					ValidatedIP: pkt.ValidatedIP(),
				}
			}
			sent, err = hrSender.SendPacketsWithHeadroom(a.ctx, hrBatch[:attempted])
			clear(hrBatch[:attempted])
		} else {
			for index := first; index < last; index++ {
				payloads[index-first] = packets[index].Bytes()
			}
			sent, err = sender.SendPackets(a.ctx, payloads[:attempted])
			clear(payloads[:attempted])
		}
		if sent < 0 {
			sent = 0
		} else if sent > attempted {
			sent = attempted
		}
		a.releaseOutbound(packets[first:first+sent], isPriority)
		first += sent

		if err == nil && sent == attempted {
			continue
		}
		if err == nil {
			err = errors.New("packet batch sender returned a partial success without an error")
		}
		if first < last && a.handleFrameError(sender, err, packets[first]) {
			first++
			continue
		}
		a.requeueOutboundToQueue(packets[first:], isPriority)
		_ = sender.Close()
		return false
	}
	return true
}

func (a *activeSession) releaseOutbound(packets []*transport.Packet, isPriority bool) {
	if len(packets) == 0 {
		return
	}
	var bytes uint64
	var largePackets uint64
	var callbacks transport.PacketReleaseCallbacks
	for _, packet := range packets {
		n := packet.Len()
		bytes += uint64(n)
		if n >= pmtu.MinimumIPv6InnerMTU {
			largePackets++
		}
		deferred, _ := packet.ReleaseDeferred()
		callbacks.Append(deferred)
	}
	if largePackets > 0 {
		a.txLargePackets.Add(largePackets)
		a.lastLargeTXSeq.Store(a.pmtuOrderSeq.Add(1))
	}
	if isPriority {
		a.peer.metrics.priorityPacketsSent.Add(uint64(len(packets)))
	}
	a.peer.metrics.txPackets.Add(uint64(len(packets)))
	a.peer.metrics.txBytes.Add(bytes)
	a.manager.submitCallbacks(callbacks)
}

func (a *activeSession) requeueOutbound(packets []*transport.Packet) {
	a.requeueOutboundToQueue(packets, false)
}

func (a *activeSession) requeueOutboundToQueue(packets []*transport.Packet, isPriority bool) {
	queue := a.peer.queue
	if isPriority && a.peer.priorityQueue != nil {
		queue = a.peer.priorityQueue
	}
	result, releases := queue.PrependBatchDeferred(packets)
	callbacks := releases.ReleaseDeferred()
	a.manager.recordTXBatchQueueDrops(a.peer.metrics, result)
	a.manager.submitCallbacks(callbacks)
}

func (a *activeSession) maxInboundPacketSize() int {
	mtu := int(a.innerMTU.Load())
	if a.run != nil && a.run.device.MaxInnerPacketSize > mtu {
		return a.run.device.MaxInnerPacketSize
	}
	return mtu
}

// handleFrameError consumes a permanently rejected frame. packet is nil for
// parity or redundant frames, for which there is no IP packet to return.
func (a *activeSession) handleFrameError(sender packetBatchSession, err error, packet *transport.Packet) bool {
	var tooLarge *quic.DatagramTooLargeError
	if errors.As(err, &tooLarge) {
		ceiling := sender.ProbeInnerPacketCeiling(tooLarge)
		a.syncPathMTU()
		mtu := a.lowerMTU(ceiling, tooLarge)
		if ceiling < pmtu.MinimumIPv6InnerMTU {
			a.wakeAfterWarmupRejection(sender, ceiling)
		} else {
			a.lastWarmReject = time.Time{}
			if packet != nil && packet.Len() > mtu {
				a.peer.metrics.quicMTUTooLargeDrops.Add(1)
				a.peer.metrics.quicDrops.Add(1)
				if a.emitOrDebounceOutboundTooLarge(packet, mtu) {
					a.requeueOutboundToQueue([]*transport.Packet{packet}, false)
					if a.peer != nil {
						a.peer.signalSend()
					}
				}
				return true
			}
		}
		a.peer.metrics.quicMTUTooLargeDrops.Add(1)
	} else if !errors.Is(err, session.ErrPacketValidation) {
		return false
	}
	a.peer.metrics.quicDrops.Add(1)
	if packet != nil {
		deferred, _ := packet.ReleaseDeferred()
		a.manager.submitCallbacks(deferred)
	}
	return true
}

func (a *activeSession) minMTUProbeParams() (timeout, interval time.Duration) {
	cfg := pmtu.DefaultConfig()
	if a.manager != nil && a.manager.options.PMTUConfig != (pmtu.Config{}) {
		cfg = a.manager.options.PMTUConfig
	}
	timeout = cfg.ProbeTimeout
	if timeout <= 0 {
		timeout = pmtu.DefaultConfig().ProbeTimeout
	}
	interval = cfg.RetryInterval
	if interval <= 0 {
		interval = pmtu.DefaultConfig().RetryInterval
	}
	return timeout, interval
}

func (a *activeSession) failMinimumMTU(err error) {
	if err == nil {
		return
	}
	if !a.terminalErr.CompareAndSwap(nil, &err) {
		return
	}
	if a.manager != nil && a.manager.logger != nil {
		a.manager.logger.Warn("closing CONNECT-IP session: QUIC path cannot carry minimum IPv6 MTU",
			"peer_id", encodeTransportPeerID(a.peer.id),
			"error", err,
		)
	}
	if a.cancel != nil {
		a.cancel()
	}
}

// verifyMinimumMTU advances QUIC DPLPMTUD in the background until the path can
// carry RFC 9484's mandatory 1280-byte IPv6 minimum packet, or closes the
// CONNECT-IP request stream with pmtu.ErrMinimumMTUUnavailable on timeout.
// In the borderline zone (ProbeInnerPacketCeiling < 1280 <= RawInnerPacketCeiling),
// it confirms actual bidirectional 1280-byte delivery with an RFC 9484 §7.2
// ICMPv6 Echo Request/Reply before deciding whether to fail-close.
func (a *activeSession) verifyMinimumMTU() {
	if a.session == nil || a.manager == nil {
		return
	}
	timeout, interval := a.minMTUProbeParams()
	started := a.manager.options.Clock()
	deadline := started.Add(timeout)

	checkCeiling := func() (probeCeiling, rawCeiling int, alive bool) {
		sizeError, err := a.manager.currentDatagramSize(a.session)
		if err != nil {
			return 0, 0, false
		}
		return a.session.ProbeInnerPacketCeiling(sizeError), a.session.RawInnerPacketCeiling(sizeError), true
	}

	probeCeiling, rawCeiling, alive := checkCeiling()
	if !alive {
		return
	}
	if probeCeiling >= pmtu.MinimumIPv6InnerMTU {
		a.markMinMTUVerified()
		a.syncPathMTU()
		return
	}

	wakeInterval := interval
	if conn := a.session.QUICConn(); conn != nil {
		if rtt := conn.ConnectionStats().SmoothedRTT; rtt > 0 {
			rttWait := max(rtt+4*time.Millisecond, 10*time.Millisecond)
			wakeInterval = min(wakeInterval, rttWait)
		}
	}
	if wakeInterval > timeout/2 && timeout >= 2*time.Millisecond {
		wakeInterval = timeout / 2
	}
	if wakeInterval < time.Millisecond {
		wakeInterval = time.Millisecond
	}

	timer := time.NewTimer(wakeInterval)
	defer timer.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-a.session.Done():
			return
		case <-timer.C:
		}
		probeCeiling, rawCeiling, alive = checkCeiling()
		if !alive {
			return
		}
		if probeCeiling >= pmtu.MinimumIPv6InnerMTU {
			a.markMinMTUVerified()
			a.syncPathMTU()
			return
		}
		now := a.manager.options.Clock()
		if rawCeiling >= pmtu.MinimumIPv6InnerMTU {
			remaining := deadline.Sub(now)
			probeWait := min(a.probeAttemptWait(), max(20*time.Millisecond, remaining))
			if probeWait > 0 && a.probeRoundTripMTU(pmtu.MinimumIPv6InnerMTU, probeWait) {
				a.markMinMTUVerified()
				a.syncPathMTU()
				return
			}
			now = a.manager.options.Clock()
		}
		if !now.Before(deadline) {
			a.failMinimumMTU(fmt.Errorf("%w: QUIC path inner ceiling remained %d bytes (raw %d) after %s", pmtu.ErrMinimumMTUUnavailable, probeCeiling, rawCeiling, now.Sub(started).Round(time.Millisecond)))
			return
		}
		_ = a.session.WakePathMTUDiscovery(a.ctx)
		nextWait := interval
		if remaining := deadline.Sub(now); remaining < nextWait {
			nextWait = remaining
		}
		if nextWait < time.Millisecond {
			nextWait = time.Millisecond
		}
		timer.Reset(nextWait)
	}
}

func (a *activeSession) wakeAfterWarmupRejection(sender packetBatchSession, ceiling int) {
	now := a.manager.options.Clock()
	if a.lastWarmReject.IsZero() || now.Sub(a.lastWarmReject) > 2*time.Second {
		a.warmSince = now
	}
	a.lastWarmReject = now
	if a.lastMTUWake.IsZero() || now.Sub(a.lastMTUWake) >= 200*time.Millisecond {
		a.lastMTUWake = now
		_ = sender.WakePathMTUDiscovery(a.ctx)
	}
	timeout, _ := a.minMTUProbeParams()
	if now.Sub(a.warmSince) > timeout {
		a.failMinimumMTU(fmt.Errorf("%w: QUIC path inner ceiling remained %d bytes", pmtu.ErrMinimumMTUUnavailable, ceiling))
	}
}

func (a *activeSession) lowerMTU(ceiling int, sizeError *quic.DatagramTooLargeError) int {
	a.mtuMu.Lock()
	defer a.mtuMu.Unlock()
	if a.fecEncoder != nil {
		safe := max(0, ceiling-fec.MaxDatagramOverhead)
		if a.session != nil {
			_, safe = sessionPathMTU(a.session, sizeError, a.maxInnerMTU)
		}
		a.fecMaxInner.Store(min(a.fecMaxInner.Load(), int64(safe)))
	}
	current := int(a.innerMTU.Load())
	if ceiling < pmtu.MinimumIPv6InnerMTU || ceiling >= current {
		return current
	}
	a.innerMTU.Store(int64(ceiling))
	a.peer.metrics.innerMTU.Store(int64(ceiling))
	if a.clockNow().UnixNano() >= a.ptbDebounceUntilNS.Load() {
		a.publishedMTU.Store(int64(ceiling))
		a.manager.emitContext(a.ctx, transport.Event{
			PeerID: a.peer.id, RunGeneration: a.run.device.RunGeneration,
			Incarnation: a.incarnation, Generation: a.generation,
			Type: transport.EventPathMTUChanged, InnerMTU: ceiling,
		})
	}
	return ceiling
}

func (a *activeSession) emitOutboundTooLarge(packet *transport.Packet, mtu int) {
	a.manager.emitContext(a.ctx, transport.Event{
		PeerID:        a.peer.id,
		RunGeneration: a.run.device.RunGeneration,
		Incarnation:   a.incarnation,
		Generation:    a.generation,
		Type:          transport.EventOutboundPacketTooLarge,
		Packet:        packet,
		InnerMTU:      mtu,
	})
}

func (a *activeSession) receivePackets() {
	receiver := a.inbound
	if receiver == nil {
		receiver = a.session
	}
	if receiver == nil {
		return
	}
	batchSize := a.receivePacketBatchSize()
	if batchSize == 1 {
		if single, ok := receiver.(packetBorrowedReceiver); ok {
			a.receivePacketsSingle(receiver, single)
			return
		}
	}
	var borrowed [transport.MaxTUNBatchSize][]byte
	var packets [transport.MaxTUNBatchSize]*transport.Packet
	for a.receivePacketBatch(receiver, borrowed[:batchSize], packets[:batchSize]) {
	}
}

func (a *activeSession) receivePacketBatchSize() int {
	if a.run == nil || a.run.pool == nil {
		return 1
	}
	packetCost := a.run.pool.MaxPacketSize()
	batchSize := 1
	if a.run.device.TUNBatchSize <= 1 || a.run.device.TUNBatchSize > transport.MaxTUNBatchSize ||
		a.rxQueue == nil || packetCost <= 0 {
		return batchSize
	}
	batchSize = a.run.device.TUNBatchSize
	queueBatch := a.rxQueue.MaxBytes() / packetCost
	if queueBatch < 1 {
		queueBatch = 1
	}
	if batchSize > queueBatch {
		batchSize = queueBatch
	}
	return batchSize
}

// receivePacketsSingle preserves the original one-datagram receive path. In
// particular it avoids Session's batch receive machinery when the device
// requested one packet or the queue can retain only one pool backing.
func (a *activeSession) receivePacketsSingle(closer packetBatchReceiver, receiver packetBorrowedReceiver) {
	for {
		data, err := receiver.ReceivePacketBorrowed(a.ctx)
		if err != nil {
			if a.ctx.Err() == nil {
				_ = closer.Close()
			}
			return
		}
		a.syncPathMTUOnTraffic()
		if a.handleInboundPMTUProbe(data) {
			data = nil
			continue
		}
		if len(data) > a.maxInboundPacketSize() {
			data = nil
			a.peer.metrics.quicDrops.Add(1)
			continue
		}
		if !a.policer.Allow(a.manager.options.Clock(), len(data)) {
			data = nil
			a.peer.metrics.rxPolicerDrops.Add(1)
			continue
		}
		packet, err := a.run.pool.Copy(data)
		data = nil
		if err != nil {
			a.peer.metrics.quicDrops.Add(1)
			continue
		}
		a.rxL3Packets.Add(1)
		a.lastInnerRXSeq.Store(a.pmtuOrderSeq.Add(1))
		result, releases := a.rxQueue.EnqueueDeferred(packet)
		callbacks := releases.ReleaseDeferred()
		if result.DroppedPackets != 0 {
			a.peer.metrics.rxQueueDrops.Add(uint64(result.DroppedPackets))
			a.peer.metrics.rxQueueDropBytes.Add(uint64(result.DroppedBytes))
		}
		a.manager.submitCallbacks(callbacks)
		if !result.Accepted {
			if result.Reason == transport.QueueDropTail {
				continue
			}
			return
		}
	}
}

// receivePacketBatch finishes every borrowed-buffer copy before the next
// receive call and transfers all valid packets to rxQueue under one queue lock.
func (a *activeSession) receivePacketBatch(receiver packetBatchReceiver, borrowed [][]byte, packets []*transport.Packet) bool {
	if receiver == nil || len(borrowed) == 0 || len(packets) < len(borrowed) {
		return false
	}
	received, receiveErr := receiver.ReceivePacketsBorrowedBatch(a.ctx, borrowed)
	if received < 0 || received > len(borrowed) {
		invalidCount := received
		if received < 0 {
			received = 0
		} else {
			received = len(borrowed)
		}
		if receiveErr == nil {
			receiveErr = fmt.Errorf("packet batch receiver returned %d of %d packets", invalidCount, len(borrowed))
		}
	}

	if received > 0 {
		a.syncPathMTUOnTraffic()
	}
	queueOpen := a.admitReceivedPacketBatch(borrowed[:received], packets)
	clear(borrowed[received:])
	if receiveErr != nil {
		if a.ctx.Err() == nil {
			_ = receiver.Close()
		}
		return false
	}
	return queueOpen
}

// admitReceivedPacketBatch consumes borrowed packet views before returning and
// transfers accepted pool copies to the active generation's bounded RX queue.
func (a *activeSession) admitReceivedPacketBatch(borrowed [][]byte, packets []*transport.Packet) bool {
	if len(borrowed) > transport.MaxTUNBatchSize || len(packets) < len(borrowed) {
		return false
	}
	var sizes [transport.MaxTUNBatchSize]int
	var allowed [transport.MaxTUNBatchSize]bool
	var probeHandled [transport.MaxTUNBatchSize]bool
	eligible := false
	maxInbound := a.maxInboundPacketSize()
	for index, data := range borrowed {
		if a.handleInboundPMTUProbe(data) {
			probeHandled[index] = true
			continue
		}
		if len(data) <= maxInbound {
			sizes[index] = len(data)
			eligible = eligible || len(data) > 0
		}
	}
	if eligible {
		a.policer.AllowBatch(a.manager.options.Clock(), sizes[:len(borrowed)], allowed[:len(borrowed)])
	}

	accepted := 0
	quicDrops := 0
	policerDrops := 0
	for index, data := range borrowed {
		if probeHandled[index] {
			continue
		}
		if sizes[index] == 0 {
			quicDrops++
			continue
		}
		if !allowed[index] {
			policerDrops++
			continue
		}
		packet, err := a.run.pool.Copy(data)
		if err != nil {
			quicDrops++
			continue
		}
		packets[accepted] = packet
		accepted++
	}
	// The Session contract permits its next receive to recycle every returned
	// backing buffer, so don't retain even rejected borrowed slices across calls.
	clear(borrowed)
	if quicDrops != 0 {
		a.peer.metrics.quicDrops.Add(uint64(quicDrops))
	}
	if policerDrops != 0 {
		a.peer.metrics.rxPolicerDrops.Add(uint64(policerDrops))
	}

	queueClosed := false
	if accepted != 0 {
		a.rxL3Packets.Add(uint64(accepted))
		a.lastInnerRXSeq.Store(a.pmtuOrderSeq.Add(1))
		result, releases := a.rxQueue.EnqueueBatchDeferred(packets[:accepted])
		callbacks := releases.ReleaseDeferred()
		clear(packets[:accepted])
		if result.Dropped.Packets != 0 {
			a.peer.metrics.rxQueueDrops.Add(uint64(result.Dropped.Packets))
			a.peer.metrics.rxQueueDropBytes.Add(uint64(result.Dropped.Bytes))
		}
		queueClosed = result.Closed.Packets != 0
		a.manager.submitCallbacks(callbacks)
	}
	return !queueClosed
}

func (a *activeSession) dispatchPackets() {
	var packets [transport.MaxTUNBatchSize]*transport.Packet
	batchSize := 1
	if a.run != nil && a.run.device.TUNBatchSize > 0 && a.run.device.TUNBatchSize <= len(packets) {
		batchSize = a.run.device.TUNBatchSize
	}
	for {
		count := a.rxQueue.DequeueBatch(a.ctx, packets[:batchSize])
		if count == 0 {
			return
		}
		if !a.dispatchPacketBatch(packets[:count]) {
			clear(packets[:count])
			return
		}
		clear(packets[:count])
	}
}

// dispatchPacketBatch consumes packets and transfers them to one event only
// when this session remains current. False means event publication failed.
func (a *activeSession) dispatchPacketBatch(packets []*transport.Packet) bool {
	if len(packets) == 0 {
		return true
	}
	if !a.current() {
		a.manager.submitCallbacks((transport.Event{Packets: packets}).ReleaseDeferred())
		return true
	}
	event := transport.Event{
		PeerID:        a.peer.id,
		RunGeneration: a.run.device.RunGeneration,
		Incarnation:   a.incarnation,
		Generation:    a.generation,
	}
	var bytes uint64
	for _, packet := range packets {
		if packet != nil {
			bytes += uint64(packet.Len())
		}
	}
	if len(packets) == 1 {
		event.Type = transport.EventPacket
		event.Packet = packets[0]
	} else {
		event.Type = transport.EventPacketBatch
		event.Packets = append([]*transport.Packet(nil), packets...)
	}
	if !a.manager.emitContext(a.ctx, event) {
		return false
	}
	a.peer.metrics.rxPackets.Add(uint64(len(packets)))
	a.peer.metrics.rxBytes.Add(bytes)
	return true
}

func (a *activeSession) receiveCapsules() {
	addressAssignmentSeen := false
	routeAdvertisementSeen := false
	for {
		capsule, err := a.session.ReceiveCapsule(a.ctx)
		if err != nil {
			if a.ctx.Err() == nil {
				_ = a.session.Close()
			}
			return
		}
		if !dynamicCapsuleAllowed(a.spec, capsule, addressAssignmentSeen, routeAdvertisementSeen) {
			_ = a.session.Close()
			return
		}
		// Capsule state is session-local metadata. It never mutates RawDevice's
		// static source or destination routing policy.
		if err := a.capsules.Apply(capsule); err != nil {
			_ = a.session.Close()
			return
		}
		switch capsule.(type) {
		case *connectip.AddressAssign:
			addressAssignmentSeen = true
		case *connectip.RouteAdvertisement:
			routeAdvertisementSeen = true
		}
		request, ok := capsule.(*connectip.AddressRequest)
		if !ok {
			continue
		}
		response, err := a.allocator.assign(request)
		if err != nil {
			_ = a.session.Close()
			return
		}
		if err := a.session.SendCapsule(a.ctx, response); err != nil {
			_ = a.session.Close()
			return
		}
	}
}

func dynamicCapsuleAllowed(spec config.ResolvedPeer, capsule connectip.Capsule, addressAssignmentSeen, routeAdvertisementSeen bool) bool {
	switch capsule.(type) {
	case *connectip.AddressAssign:
		return !addressAssignmentSeen || spec.AcceptDynamicAddressCapsules()
	case *connectip.AddressRequest:
		return spec.AcceptDynamicAddressCapsules()
	case *connectip.RouteAdvertisement:
		return !routeAdvertisementSeen || spec.AcceptDynamicRouteCapsules()
	default:
		return true
	}
}

type quicSessionMetricTracker struct {
	outerTXBytes                        uint64
	outerTXPackets                      uint64
	outerRXBytes                        uint64
	outerRXPackets                      uint64
	packetsLost                         uint64
	bytesLost                           uint64
	connectIPMalformedPacketDrops       uint64
	connectIPMalformedPacketDropBytes   uint64
	connectIPUnknownContextDrops        uint64
	connectIPUnknownContextDropBytes    uint64
	connectIPMalformedPacketAbuseCloses uint64
	connectIPProtocolViolationCloses    uint64
	quicRcvOverflowDrops                uint64
	h3StreamOverflowDrops               uint64
	quicSndFullWaits                    uint64
	quicPackerFitDrops                  uint64
	quicPackerPeekDrops                 uint64
}

func (m *quicSessionMetricTracker) observeTransport(stats quic.ConnectionStats, metrics *PeerMetrics) {
	if metrics != nil {
		observeMetricDelta(stats.BytesSent, &m.outerTXBytes, &metrics.outerTXBytes)
		observeMetricDelta(stats.PacketsSent, &m.outerTXPackets, &metrics.outerTXPackets)
		observeMetricDelta(stats.BytesReceived, &m.outerRXBytes, &metrics.outerRXBytes)
		observeMetricDelta(stats.PacketsReceived, &m.outerRXPackets, &metrics.outerRXPackets)
	}
}

func (m *quicSessionMetricTracker) observeLoss(packetsLost, bytesLost uint64, metrics *PeerMetrics) {
	if metrics == nil {
		return
	}
	if packetsLost > m.packetsLost {
		metrics.packetsLost.Add(packetsLost - m.packetsLost)
		m.packetsLost = packetsLost
	}
	if bytesLost > m.bytesLost {
		metrics.bytesLost.Add(bytesLost - m.bytesLost)
		m.bytesLost = bytesLost
	}
}

func (m *quicSessionMetricTracker) observeDatagrams(stats session.CONNECTIPDatagramStats, metrics *PeerMetrics) {
	if metrics == nil {
		return
	}
	observeMetricDelta(stats.MalformedPacketDrops, &m.connectIPMalformedPacketDrops, &metrics.connectIPDatagram.malformedPacketDrops)
	observeMetricDelta(stats.MalformedPacketDropBytes, &m.connectIPMalformedPacketDropBytes, &metrics.connectIPDatagram.malformedPacketDropBytes)
	observeMetricDelta(stats.UnknownContextDrops, &m.connectIPUnknownContextDrops, &metrics.connectIPDatagram.unknownContextDrops)
	observeMetricDelta(stats.UnknownContextDropBytes, &m.connectIPUnknownContextDropBytes, &metrics.connectIPDatagram.unknownContextDropBytes)
	observeMetricDelta(stats.MalformedPacketAbuseCloses, &m.connectIPMalformedPacketAbuseCloses, &metrics.connectIPDatagram.malformedPacketAbuseCloses)
	observeMetricDelta(stats.ProtocolViolationCloses, &m.connectIPProtocolViolationCloses, &metrics.connectIPDatagram.protocolViolationCloses)
}

func (m *quicSessionMetricTracker) observeQUICDatagramQueue(stats quic.DatagramQueueStats, metrics *PeerMetrics) {
	if metrics == nil {
		return
	}
	observeMetricDelta(stats.ReceiveQueueOverflows, &m.quicRcvOverflowDrops, &metrics.quicRcvOverflowDrops)
	observeMetricDelta(stats.SendQueueFullWaits, &m.quicSndFullWaits, &metrics.quicSndFullWaits)
	observeMetricDelta(stats.PackerFitDrops, &m.quicPackerFitDrops, &metrics.quicPackerFitDrops)
	observeMetricDelta(stats.PackerPeekLimitDrops, &m.quicPackerPeekDrops, &metrics.quicPackerPeekDrops)
}

func (m *quicSessionMetricTracker) observeH3StreamDatagrams(stats http3.StreamDatagramStats, metrics *PeerMetrics) {
	if metrics == nil {
		return
	}
	observeMetricDelta(stats.ReceiveQueueOverflowDrops, &m.h3StreamOverflowDrops, &metrics.h3StreamOverflowDrops)
}

func observeMetricDelta(current uint64, previous *uint64, destination *atomic.Uint64) {
	if current <= *previous {
		return
	}
	destination.Add(current - *previous)
	*previous = current
}

// A loss callback captured before SetCongestionControl can reach old Reno
// after the custom controller is installed. Live native plus wrapper totals
// cover either side of that handoff; freezing an installation baseline cannot.
func customControllerLoss(nativeStats quic.ConnectionStats, controllerStats congestion.ControllerStats) (uint64, uint64) {
	return saturatingMetricAdd(nativeStats.PacketsLost, controllerStats.PacketsLost),
		saturatingMetricAdd(nativeStats.BytesLost, controllerStats.BytesLost)
}

func saturatingMetricAdd(value, delta uint64) uint64 {
	if ^uint64(0)-value < delta {
		return ^uint64(0)
	}
	return value + delta
}

func (a *activeSession) updateCongestionWindow(window int64, observed bool) {
	if a == nil || a.peer == nil || a.peer.metrics == nil || !observed || window <= 0 {
		return
	}
	a.peer.metrics.cwndBytes.Store(window)
}

func (a *activeSession) currentCongestionWindow() (int64, bool) {
	if a == nil {
		return 0, false
	}
	if a.controller != nil {
		controllerStats, observed := congestion.Snapshot(a.controller)
		window := int64(controllerStats.CongestionWindow)
		return window, observed && window > 0
	}
	if a.session == nil || a.session.QUICConn() == nil {
		return 0, false
	}
	window := int64(a.session.QUICConn().ConnectionStats().CongestionWindow)
	return window, window > 0
}

func netAddrString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

func (a *activeSession) reinstallCongestionAfterMigration() {
	if a == nil || a.controller == nil || a.session == nil {
		return
	}
	conn := a.session.QUICConn()
	if conn == nil {
		return
	}
	outerPacketSize := int(quiccongestion.MinInitialPacketSize)
	if sizeError, err := a.manager.currentDatagramSize(a.session); err == nil {
		estimated := a.session.ProbeOuterPacketCeiling(sizeError)
		outerPacketSize = min(max(estimated, int(quiccongestion.MinInitialPacketSize)), int(quiccongestion.MaxPacketBufferSize))
	}
	_ = congestion.Reinstall(conn, a.controller, congestion.ControllerConfig{
		Selection:               a.congestionSelection,
		BBRProfile:              bbr.Profile(a.spec.BBRProfile()),
		InstallState:            congestion.InstallStateFreshDefaultReno,
		CurrentMaxDatagramSize:  quiccongestion.ByteCount(outerPacketSize),
		DisableLossCompensation: a.spec.DisableLossCompensation(),
	})
}

func (a *activeSession) collectQUICStats() {
	ticker := time.NewTicker(min(250*time.Millisecond, a.manager.options.ReprobeInterval))
	defer ticker.Stop()
	var tracker quicSessionMetricTracker
	var lastLargeTX, lastInnerRX, lastInnerTX uint64
	var prevControllerSent uint64
	var lastLargeTXAt, lastInnerRXAt time.Time
	var unansweredTXSince time.Time
	var livenessEchoSent bool
	var seenInnerRX bool
	var sampledOnce bool
	sample := func() {
		prevOuterTX := tracker.outerTXPackets
		prevOuterRX := tracker.outerRXPackets
		prevLost := tracker.packetsLost
		conn := a.session.QUICConn()
		stats := conn.ConnectionStats()
		a.peer.metrics.gsoEnabled.Store(conn.ConnectionState().GSO)
		tracker.observeTransport(stats, a.peer.metrics)
		tracker.observeQUICDatagramQueue(conn.DatagramQueueStats(), a.peer.metrics)
		tracker.observeDatagrams(a.session.DatagramStats(), a.peer.metrics)
		tracker.observeH3StreamDatagrams(a.session.StreamDatagramStats(), a.peer.metrics)
		a.peer.metrics.rttNanos.Store(stats.SmoothedRTT.Nanoseconds())
		localAddr := netAddrString(conn.LocalAddr())
		remoteAddr := netAddrString(conn.RemoteAddr())
		addrChanged := localAddr != a.lastLocalAddr || remoteAddr != a.lastRemoteAddr
		if addrChanged {
			a.lastLocalAddr = localAddr
			a.lastRemoteAddr = remoteAddr
			localCopy := localAddr
			remoteCopy := remoteAddr
			a.localAddrPtr.Store(&localCopy)
			a.remoteAddrPtr.Store(&remoteCopy)
		}
		if a.controller != nil {
			controllerStats, observed := congestion.Snapshot(a.controller)
			detached := addrChanged || (sampledOnce && tracker.outerTXPackets-prevOuterTX >= 8 && observed && controllerStats.PacketsSent == prevControllerSent)
			if detached && a.ctx.Err() == nil && a.current() {
				a.reinstallCongestionAfterMigration()
				controllerStats, observed = congestion.Snapshot(a.controller)
			}
			if observed {
				prevControllerSent = controllerStats.PacketsSent
				packetsLost, bytesLost := customControllerLoss(stats, controllerStats)
				tracker.observeLoss(packetsLost, bytesLost, a.peer.metrics)
				a.updateCongestionWindow(int64(controllerStats.CongestionWindow), controllerStats.CongestionWindow > 0)
			}
		} else {
			tracker.observeLoss(stats.PacketsLost, stats.BytesLost, a.peer.metrics)
			a.updateCongestionWindow(int64(stats.CongestionWindow), stats.CongestionWindow > 0)
		}

		now := a.clockNow()
		curLargeTX := a.txLargePackets.Load()
		curInnerRX := a.rxL3Packets.Load()
		curInnerTX := a.peer.metrics.txPackets.Load()
		if !sampledOnce {
			sampledOnce = true
			lastLargeTX = curLargeTX
			lastInnerRX = curInnerRX
			lastInnerTX = curInnerTX
			if curInnerRX > 0 {
				seenInnerRX = true
				lastInnerRXAt = now
			}
			if curLargeTX > 0 {
				lastLargeTXAt = now
			}
			return
		}
		deltaLargeTX := curLargeTX - lastLargeTX
		deltaInnerRX := curInnerRX - lastInnerRX
		deltaInnerTX := curInnerTX - lastInnerTX
		lastLargeTX = curLargeTX
		lastInnerRX = curInnerRX
		lastInnerTX = curInnerTX
		if a.ctx.Err() != nil {
			return
		}

		nowNS := now.UnixNano()
		largeSeq := a.lastLargeTXSeq.Load()
		rxSeq := a.lastInnerRXSeq.Load()
		if cleared := a.pmtuStallClearedAt.Load(); cleared > 0 && !lastLargeTXAt.IsZero() && lastLargeTXAt.UnixNano() <= cleared {
			lastLargeTXAt = time.Time{}
		}
		if clearedSeq := a.pmtuClearedSeq.Load(); clearedSeq > 0 && largeSeq <= clearedSeq {
			largeSeq = 0
		}
		if deltaInnerRX > 0 {
			seenInnerRX = true
			lastInnerRXAt = now
		}
		if deltaLargeTX > 0 {
			lastLargeTXAt = now
		}

		deltaOuterTX := tracker.outerTXPackets - prevOuterTX
		deltaOuterRX := tracker.outerRXPackets - prevOuterRX
		deltaLost := tracker.packetsLost - prevLost
		if deltaOuterRX > 0 {
			a.lastOuterRXNano.Store(nowNS)
			unansweredTXSince = time.Time{}
			livenessEchoSent = false
		} else if !a.server && a.peer != nil {
			a.peer.mu.Lock()
			ddnsEnabled := a.peer.spec.Endpoint().IsDomain() && a.peer.spec.DDNSInterval() > 0
			a.peer.mu.Unlock()
			if !ddnsEnabled {
				unansweredTXSince = time.Time{}
				livenessEchoSent = false
			} else {
				if deltaInnerTX > 0 && unansweredTXSince.IsZero() {
					unansweredTXSince = now
				}
				if !unansweredTXSince.IsZero() {
					unansweredDur := now.Sub(unansweredTXSince)
					if !livenessEchoSent && unansweredDur >= ddnsLivenessEchoThreshold {
						livenessEchoSent = true
						a.sendDDNSLivenessEcho()
					}
					if unansweredDur >= ddnsUnansweredTXThreshold {
						a.peer.requestImmediateDDNSCheck(now)
					}
				}
			}
		}
		lastReprobe := a.lastReprobeAt.Load()
		rtt := stats.SmoothedRTT
		if rtt <= 0 {
			rtt = 40 * time.Millisecond
		}
		stallWindow := min(max(350*time.Millisecond, 6*rtt), 2*time.Second)
		curInnerMTU := int(a.innerMTU.Load())
		heavyLoss := (deltaLargeTX >= 4 && deltaOuterTX >= 8 && deltaLost*2 >= deltaOuterTX) ||
			(curInnerMTU > pmtu.MinimumIPv6InnerMTU && deltaLargeTX >= 16 && deltaLost >= 32 && deltaLost*4 >= deltaOuterTX)
		largeAfterRX := (!lastLargeTXAt.IsZero() && lastLargeTXAt.After(lastInnerRXAt)) ||
			(largeSeq > 0 && largeSeq > rxSeq)
		rxStall := seenInnerRX && largeAfterRX && now.Sub(lastInnerRXAt) >= stallWindow
		if (heavyLoss || rxStall) && (lastReprobe == 0 || nowNS-lastReprobe >= int64(5*time.Second)) {
			lastLargeTXAt = time.Time{}
			a.triggerMidSessionPMTUReprobe(curInnerMTU, false)
			return
		}
		if verified := int(a.verifiedMaxMTU.Load()); verified > 0 && verified < a.maxInnerMTU &&
			(lastReprobe == 0 || nowNS-lastReprobe >= int64(30*time.Second)) {
			a.triggerMidSessionPMTUReprobe(a.maxInnerMTU, true)
		}
	}
	defer a.peer.metrics.gsoEnabled.Store(false)
	defer a.peer.metrics.cwndBytes.Store(0)
	runQUICMetricSampler(a.session.Done(), ticker.C, a.reprobe, sample, a.syncPathMTU)
}

func runQUICMetricSampler(done <-chan struct{}, ticks <-chan time.Time, reprobe <-chan struct{}, sample, syncMTU func()) {
	sample()
	defer sample()
	for {
		select {
		case _, ok := <-ticks:
			if !ok {
				return
			}
			sample()
			syncMTU()
		case <-reprobe:
			syncMTU()
		case <-done:
			return
		}
	}
}

// Once ordinary and protected packets both fit the device MTU, the stats
// ticker handles subsequent path changes without checking a clock per batch.
func (a *activeSession) syncPathMTUOnTraffic() {
	if a.session == nil {
		return
	}
	current := a.innerMTU.Load()
	if current >= int64(a.maxInnerMTU) && (a.fecEncoder == nil || a.fecMaxInner.Load() >= current) {
		return
	}
	now := a.manager.options.Clock().UnixNano()
	next := a.nextMTUSync.Load()
	if now >= next && a.nextMTUSync.CompareAndSwap(next, now+int64(100*time.Millisecond)) {
		a.syncPathMTU()
	}
}

// CurrentDatagramSizeError reads the local QUIC send limit without queuing a
// packet. syncPathMTU synchronizes both upward promotions and downward ceiling
// changes (while respecting any Echo-verified mid-session cap).
func (a *activeSession) syncPathMTU() {
	if a.session == nil {
		return
	}
	a.mtuMu.Lock()
	defer a.mtuMu.Unlock()
	size, err := a.manager.currentDatagramSize(a.session)
	if err != nil || a.ctx.Err() != nil || !a.current() {
		return
	}
	capMax := a.maxInnerMTU
	if verified := int(a.verifiedMaxMTU.Load()); verified >= pmtu.MinimumIPv6InnerMTU && verified < capMax {
		capMax = verified
	}
	target, fecMaxInner := sessionPathMTU(a.session, size, capMax)
	if a.fecEncoder != nil && capMax < a.maxInnerMTU {
		fecMaxInner = min(fecMaxInner, max(0, capMax-fec.MaxDatagramOverhead))
		if fecMaxInner >= pmtu.MinimumIPv6InnerMTU {
			target = min(target, fecMaxInner)
		}
	}
	a.fecMaxInner.Store(int64(fecMaxInner))
	if size != nil && a.session.ProbeInnerPacketCeiling(size) >= pmtu.MinimumIPv6InnerMTU {
		a.markMinMTUVerified()
	}
	prevInner := int(a.innerMTU.Load())
	if target != prevInner {
		a.innerMTU.Store(int64(target))
		a.peer.metrics.innerMTU.Store(int64(target))
	}
	nowNS := a.clockNow().UnixNano()
	prevPub := int(a.publishedMTU.Load())
	if prevPub == 0 {
		prevPub = prevInner
	}
	if target < prevPub && (nowNS < a.startupClimbUntilNS.Load() || nowNS < a.ptbDebounceUntilNS.Load()) {
		return
	}
	if target == prevPub && target == prevInner && len(a.pendingPTBPackets) == 0 {
		return
	}
	a.publishedMTU.Store(int64(target))
	a.manager.emitContext(a.ctx, transport.Event{
		PeerID: a.peer.id, RunGeneration: a.run.device.RunGeneration, Incarnation: a.incarnation,
		Generation: a.generation, Type: transport.EventPathMTUChanged, InnerMTU: target,
	})
	a.flushPendingPTBLocked(target)
}

func (a *activeSession) markMinMTUVerified() {
	if a.minMTUVerified.CompareAndSwap(false, true) && a.peer != nil {
		a.peer.signalSend()
	}
}

func (a *activeSession) currentWarmupHoldState(now time.Time) (sendCeiling int, remaining time.Duration) {
	if a.session == nil || a.manager == nil {
		return 0, 0
	}
	nowNS := now.UnixNano()
	if !a.minMTUVerified.Load() {
		dl := a.warmupDeadlineNS.Load()
		if dl > 0 && nowNS < dl {
			sizeErr, err := a.manager.currentDatagramSize(a.session)
			if err == nil {
				if a.session.ProbeInnerPacketCeiling(sizeErr) >= pmtu.MinimumIPv6InnerMTU {
					a.minMTUVerified.Store(true)
					a.syncPathMTU()
				} else {
					raw := max(1, a.session.RawInnerPacketCeiling(sizeErr))
					return raw, time.Duration(dl - nowNS)
				}
			}
		}
	}
	climbDL := a.startupClimbUntilNS.Load()
	if climbDL > 0 && nowNS < climbDL {
		a.syncPathMTUOnTraffic()
		cur := int(a.innerMTU.Load())
		if cur < a.maxInnerMTU {
			return cur, time.Duration(climbDL - nowNS)
		}
	}
	return 0, 0
}

func (a *activeSession) emitOrDebounceOutboundTooLarge(packet *transport.Packet, mtu int) (retryInPlace bool) {
	if packet == nil {
		return false
	}
	a.mtuMu.Lock()
	curMTU := int(a.innerMTU.Load())
	if curMTU < pmtu.MinimumIPv6InnerMTU {
		curMTU = mtu
	}
	if packet.Len() <= curMTU {
		a.mtuMu.Unlock()
		return true
	}
	if a.clockNow().UnixNano() < a.ptbDebounceUntilNS.Load() {
		if len(a.pendingPTBPackets) >= maxPendingPTBPkts {
			evicted := a.pendingPTBPackets[0]
			a.pendingPTBPackets[0] = nil
			a.pendingPTBPackets = a.pendingPTBPackets[1:]
			def, _ := evicted.ReleaseDeferred()
			a.manager.submitCallbacks(def)
		}
		a.pendingPTBPackets = append(a.pendingPTBPackets, packet)
		a.mtuMu.Unlock()
		return false
	}
	a.emitOutboundTooLarge(packet, curMTU)
	a.mtuMu.Unlock()
	return false
}

func (a *activeSession) flushPendingPTBLocked(mtu int) {
	if len(a.pendingPTBPackets) == 0 {
		return
	}
	pending := a.pendingPTBPackets
	a.pendingPTBPackets = nil
	var requeue []*transport.Packet
	for _, pkt := range pending {
		if pkt == nil {
			continue
		}
		if pkt.Len() > mtu {
			a.emitOutboundTooLarge(pkt, mtu)
		} else {
			requeue = append(requeue, pkt)
		}
	}
	if len(requeue) > 0 {
		a.requeueOutboundToQueue(requeue, false)
	}
	if a.peer != nil && len(requeue) > 0 {
		a.peer.signalSend()
	}
}

func (a *activeSession) releasePendingPTBDeferred() (callbacks transport.PacketReleaseCallbacks) {
	a.mtuMu.Lock()
	pending := a.pendingPTBPackets
	a.pendingPTBPackets = nil
	a.mtuMu.Unlock()
	for _, pkt := range pending {
		if pkt != nil {
			def, _ := pkt.ReleaseDeferred()
			callbacks.Append(def)
		}
	}
	return callbacks
}

func (a *activeSession) inboundPTBSource(version byte) netip.Addr {
	if a.run != nil && a.run.spec != nil {
		for _, prefix := range a.run.spec.interface_.Addresses() {
			addr := prefix.Addr()
			if version == 4 && addr.Is4() && connectip.IsValidUnicastSource(addr) {
				return addr
			}
			if version == 6 && addr.Is6() && connectip.IsValidUnicastSource(addr) {
				return addr
			}
		}
	}
	if version == 4 {
		return netip.MustParseAddr("169.254.72.71")
	}
	if a.server {
		return pmtuProbeFallbackServer
	}
	return pmtuProbeFallbackClient
}

func (a *activeSession) handleOversizedInboundPacket(packet []byte) ([][]byte, bool) {
	if a.localMaxMTU < pmtu.MinimumIPv6InnerMTU || len(packet) <= a.localMaxMTU || len(packet) < 20 {
		return nil, false
	}
	if a.policer != nil && !a.policer.CanAfford(a.clockNow(), len(packet)) {
		a.peer.metrics.rxPolicerDrops.Add(1)
		return nil, true
	}
	if packet[0]>>4 == 4 && packet[6]&0x40 == 0 {
		frags, err := ipv4frag.Fragment(packet, a.localMaxMTU)
		if err != nil || len(frags) == 0 {
			return nil, false
		}
		return frags, true
	}
	if a.inboundPTBLimiter != nil {
		if ptb, err := icmp.LimitedPacketTooBig(a.inboundPTBLimiter, a.peer.id, packet, a.localMaxMTU, a.inboundPTBSource(packet[0]>>4)); err == nil {
			if a.enqueueOrSendControlReply(ptb) {
				a.peer.metrics.rxOversizedPTB.Add(1)
			}
		}
	}
	return nil, true
}

func (m *Manager) ReprobePeer(id transport.PeerID) error {
	m.mu.Lock()
	if m.closing || m.terminal {
		m.mu.Unlock()
		return transport.ErrClosed
	}
	peer := m.peers[id]
	m.mu.Unlock()
	if peer == nil {
		return transport.ErrUnknownPeer
	}
	peer.mu.Lock()
	active := peer.active
	peer.mu.Unlock()
	if active == nil {
		return transport.ErrNotRunning
	}
	active.startupClimbUntilNS.Store(0)
	select {
	case active.reprobe <- struct{}{}:
	default:
	}
	return nil
}

func newPeerCapsuleState(limits connectip.CapsuleLimits, spec config.ResolvedPeer) (*connectip.CapsuleState, error) {
	return connectip.NewCapsuleState(limits, connectip.CapsulePolicy{
		EnforceAssignedPrefixes:  true,
		AssignedPrefixCeiling:    spec.AssignedByPeer(),
		EnforceRequestedPrefixes: true,
		RequestedPrefixCeiling:   spec.AssignedToPeer(),
		EnforceRoutes:            true,
		RouteCeiling:             prefixesToRoutes(spec.RoutesByPeer()),
	})
}

func sendStaticCapsules(ctx context.Context, connected *session.Session, spec config.ResolvedPeer) error {
	if prefixes := spec.AssignedToPeer(); len(prefixes) != 0 {
		addresses := make([]connectip.Address, len(prefixes))
		for index, prefix := range prefixes {
			addresses[index] = connectip.Address{Prefix: prefix}
		}
		if err := connected.SendCapsule(ctx, &connectip.AddressAssign{Addresses: addresses}); err != nil {
			return fmt.Errorf("send static address assignment: %w", err)
		}
	}
	if routes := prefixesToRoutes(spec.RoutesToPeer()); len(routes) != 0 {
		if err := connected.SendCapsule(ctx, &connectip.RouteAdvertisement{Routes: routes}); err != nil {
			return fmt.Errorf("send static route advertisement: %w", err)
		}
	}
	return nil
}

func prefixesToRoutes(prefixes []netip.Prefix) []connectip.Route {
	routes := make([]connectip.Route, 0, len(prefixes))
	for _, prefix := range prefixes {
		start, end, ok := prefixRange(prefix)
		if ok {
			routes = append(routes, connectip.Route{Start: start, End: end})
		}
	}
	sort.Slice(routes, func(first, second int) bool {
		firstVersion, secondVersion := 6, 6
		if routes[first].Start.Is4() {
			firstVersion = 4
		}
		if routes[second].Start.Is4() {
			secondVersion = 4
		}
		if firstVersion != secondVersion {
			return firstVersion < secondVersion
		}
		return routes[first].Start.Compare(routes[second].Start) < 0
	})
	merged := routes[:0]
	for _, route := range routes {
		if len(merged) == 0 || merged[len(merged)-1].Start.BitLen() != route.Start.BitLen() {
			merged = append(merged, route)
			continue
		}
		last := &merged[len(merged)-1]
		overlaps := route.Start.Compare(last.End) <= 0
		adjacent := last.End.Next().IsValid() && last.End.Next() == route.Start
		if !overlaps && !adjacent {
			merged = append(merged, route)
			continue
		}
		if route.End.Compare(last.End) > 0 {
			last.End = route.End
		}
	}
	return merged
}

func prefixRange(prefix netip.Prefix) (netip.Addr, netip.Addr, bool) {
	if !prefix.IsValid() || prefix.Addr().Zone() != "" {
		return netip.Addr{}, netip.Addr{}, false
	}
	prefix = prefix.Masked()
	start := prefix.Addr()
	bytes := append([]byte(nil), start.AsSlice()...)
	for bit := prefix.Bits(); bit < len(bytes)*8; bit++ {
		bytes[bit/8] |= byte(1 << (7 - bit%8))
	}
	end, ok := netip.AddrFromSlice(bytes)
	return start, end, ok
}
