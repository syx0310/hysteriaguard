// SPDX-License-Identifier: MIT

package hysteria

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/apernet/quic-go"
	quiccongestion "github.com/apernet/quic-go/congestion"

	"golang.zx2c4.com/wireguard/config"
	"golang.zx2c4.com/wireguard/transport"
	"golang.zx2c4.com/wireguard/transport/hysteria/congestion"
	"golang.zx2c4.com/wireguard/transport/hysteria/congestion/bbr"
	"golang.zx2c4.com/wireguard/transport/hysteria/connectip"
	"golang.zx2c4.com/wireguard/transport/hysteria/fec"
	"golang.zx2c4.com/wireguard/transport/hysteria/pmtu"
	"golang.zx2c4.com/wireguard/transport/hysteria/session"
)

const (
	fecFlushDelay     = 2 * time.Millisecond
	fecSampleInterval = 40 * time.Millisecond
)

var (
	ErrDuplicateSessionRejected = errors.New("duplicate peer session rejected")
	ErrSessionNoLongerCurrent   = errors.New("session no longer belongs to the active manager run")
)

// The catalog-derived cap bounds allocator backing from QUIC admission through
// product queues. Per-session queue shares use the same complete backing charge.
const maximumAggregateSessionInboundQueueBytes = config.MaxPeers * (transport.PacketHeadroom + transport.MaxInnerPacketSize + transport.PacketReceiveFramingBytes)

// Capsule state can retain address and route metadata for every active peer.
// Divide a process-wide budget by the immutable run catalog so a maximally
// populated listener cannot multiply the per-session protocol ceiling.
const maximumAggregateSessionCapsuleStateBytes = 256 << 20

type packetBatchSession interface {
	SendPackets(context.Context, [][]byte) (int, error)
	ProbeInnerPacketCeiling(*quic.DatagramTooLargeError) int
	Close() error
}

type ownedPacketBatchSession interface {
	SendOwnedPackets(context.Context, []session.OwnedPacket) (int, error)
}

type extensionDatagramSender interface {
	SendExtensionDatagrams(context.Context, [][]byte) (int, error)
}

type packetBatchReceiver interface {
	ReceivePacketsBorrowedBatch(context.Context, [][]byte) (int, error)
	Close() error
}

type packetBorrowedReceiver interface {
	ReceivePacketBorrowed(context.Context) ([]byte, error)
}

type packetBatchSinkRegistrar interface {
	RegisterPacketBatchSink(int, func([][]byte)) (io.Closer, error)
}

type ownedPacketBatchSinkRegistrar interface {
	RegisterOwnedPacketBatchSink(int, func([]session.OwnedReceivedPacket)) (io.Closer, error)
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

	ctx           context.Context
	cancel        context.CancelFunc
	done          chan struct{}
	generation    uint64
	incarnation   uint64
	verifiedMTU   int
	innerMTU      atomic.Int64
	rxQueue       *transport.PacketQueue
	policer       *congestion.Policer
	capsules      *connectip.CapsuleState
	allocator     *addressAllocator
	controller    quiccongestion.CongestionControl
	observation   *connectionObservation
	reprobe       chan struct{}
	workers       sync.WaitGroup
	setupCtx      context.Context
	directSink    io.Closer
	ownedOff      bool
	receiveLeases *receiveLeaseMetricTracker
	fecController *fec.Controller
	fecEncoder    *fec.Encoder
	fecFeedbackCh chan []byte
	fecMaxInner   atomic.Int64
}

type receiveLeaseMetricTracker struct {
	boundOutstanding atomic.Uint64
	boundReleased    atomic.Uint64
}

func (t *receiveLeaseMetricTracker) bind(pool *transport.PacketPool, lease *transport.ReceiveBufferLease, metrics *PeerMetrics) bool {
	if t == nil || pool == nil || metrics == nil || !pool.OwnsReceiveBufferLease(lease) {
		return false
	}
	t.boundOutstanding.Add(1)
	globalOutstanding := metrics.receiveLeaseOutstanding.Add(1)
	updateAtomicHighWater(&metrics.receiveLeaseHighWater, globalOutstanding)
	if pool.BindReceiveBufferLease(lease, func() {
		t.boundReleased.Add(1)
		t.boundOutstanding.Add(^uint64(0))
		metrics.receiveLeaseOutstanding.Add(^uint64(0))
		metrics.quicDatagram.receiveAllocatorReleased.Add(1)
	}) {
		return true
	}
	t.boundOutstanding.Add(^uint64(0))
	metrics.receiveLeaseOutstanding.Add(^uint64(0))
	return false
}

func updateAtomicHighWater(destination *atomic.Uint64, current uint64) {
	for {
		highWater := destination.Load()
		if current <= highWater || destination.CompareAndSwap(highWater, current) {
			return
		}
	}
}

// ownedPacketReleaseBatch lets one callback serve a whole accepted batch.
// QUIC may invoke callbacks before SendOwnedPackets returns, so finalization
// publishes the accepted prefix only after the send result is known.
type ownedPacketReleaseBatch struct {
	manager         *Manager
	packets         []*transport.Packet
	released        atomic.Int32
	acceptedPlusOne atomic.Int32
	once            sync.Once
}

func newOwnedPacketReleaseBatch(manager *Manager, packets []*transport.Packet) *ownedPacketReleaseBatch {
	return &ownedPacketReleaseBatch{
		manager: manager,
		packets: append([]*transport.Packet(nil), packets...),
	}
}

func (b *ownedPacketReleaseBatch) releaseOne() {
	released := b.released.Add(1)
	acceptedPlusOne := b.acceptedPlusOne.Load()
	if acceptedPlusOne != 0 && released == acceptedPlusOne-1 {
		b.releaseAccepted(int(acceptedPlusOne - 1))
	}
}

func (b *ownedPacketReleaseBatch) finalize(accepted int) {
	clear(b.packets[accepted:])
	b.acceptedPlusOne.Store(int32(accepted + 1))
	if int(b.released.Load()) == accepted {
		b.releaseAccepted(accepted)
	}
}

func (b *ownedPacketReleaseBatch) releaseAccepted(accepted int) {
	b.once.Do(func() {
		var callbacks transport.PacketReleaseCallbacks
		for _, packet := range b.packets[:accepted] {
			deferred, _ := packet.ReleaseDeferred()
			callbacks.Append(deferred)
		}
		clear(b.packets[:accepted])
		b.manager.submitCallbacks(callbacks)
	})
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
		_ = connected.Close()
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
	probeConfig, err := m.pathMTUConfig(run, connected)
	if err != nil {
		return nil, err
	}
	result, probeErr := m.discoverPathMTU(ctx, connected, probeConfig)
	if probeErr != nil && !(errors.Is(probeErr, pmtu.ErrProbeBudgetExhausted) && result.InnerMTU >= pmtu.MinimumIPv6InnerMTU) {
		return nil, probeErr
	}
	if probeErr != nil {
		m.logger.Warn("using partial path MTU discovery result",
			"peer_id", encodeTransportPeerID(peer.id),
			"inner_mtu", result.InnerMTU,
			"probes", result.Probes,
			"error", probeErr,
		)
	}
	sizeError, err := connected.CurrentDatagramSizeError()
	if err != nil {
		return nil, fmt.Errorf("query QUIC datagram ceiling: %w", err)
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
	observation := connectionObservationFromContext(connected.QUICConn().Context())
	if controller == nil {
		if observation == nil {
			return nil, errors.New("default QUIC congestion control is missing its observation context")
		}
		if _, observed := observation.congestionWindow(); !observed {
			return nil, errors.New("default QUIC congestion window was not observed")
		}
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
	verifiedMTU := result.InnerMTU
	var fecCtrl *fec.Controller
	var fecEnc *fec.Encoder
	var fecFeedbackCh chan []byte
	fecMaxInner := 0
	if connected.FECNegotiated() {
		transportInnerCeiling := connected.TransportInnerCeiling(sizeError)
		fecSafe := transportInnerCeiling - fec.MaxDatagramOverhead
		if fecSafe >= pmtu.MinimumIPv6InnerMTU && verifiedMTU > fecSafe {
			verifiedMTU = fecSafe
		}
		fecMaxInner = connected.MaxDatagramBytes() - 1 - fec.MaxDatagramOverhead
		if fecSafe > 0 && fecSafe < fecMaxInner {
			fecMaxInner = fecSafe
		}
		fecCtrl = fec.NewController(fec.DefaultDataShards)
		// Initialize transport loss baseline at (0, 0) so losses during QUIC
		// handshake and PMTU discovery activate FEC immediately.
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
	policer, err := newPeerPolicer(policerRate, inboundQueueBytes, verifiedMTU, m.options.Clock())
	if err != nil {
		_, releases := rxQueue.CloseDeferred()
		m.submitCallbacks(releases.ReleaseDeferred())
		return nil, err
	}
	active := &activeSession{
		manager:       m,
		run:           run,
		peer:          peer,
		session:       connected,
		outbound:      connected,
		inbound:       connected,
		spec:          spec,
		server:        server,
		incarnation:   incarnation,
		done:          make(chan struct{}),
		rxQueue:       rxQueue,
		policer:       policer,
		capsules:      capsules,
		allocator:     newAddressAllocator(spec.AssignedToPeer()),
		controller:    controller,
		observation:   observation,
		receiveLeases: new(receiveLeaseMetricTracker),
		fecController: fecCtrl,
		fecEncoder:    fecEnc,
		fecFeedbackCh: fecFeedbackCh,
		verifiedMTU:   verifiedMTU,
		reprobe:       make(chan struct{}, 1),
		setupCtx:      ctx,
	}
	active.fecMaxInner.Store(int64(fecMaxInner))
	return active, nil
}

func sessionInboundQueueLimit(run *managerRun) (int, error) {
	if run == nil || run.spec == nil || len(run.spec.peers) == 0 {
		return 0, fmt.Errorf("%w: empty runtime peer catalog", ErrInvalidManagerConfig)
	}
	limit := run.spec.transport.InboundQueueBytes()
	minimum := transport.PacketHeadroom + run.device.MaxInnerPacketSize + transport.PacketReceiveFramingBytes
	if limit < minimum {
		// Config queue bytes describe inner payload capacity. Private receive
		// headroom and framing are added to retain one complete maximum backing.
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

func (m *Manager) pathMTUConfig(run *managerRun, connected *session.Session) (pmtu.Config, error) {
	maximum := run.device.MaxInnerPacketSize
	if probeMaximum := connected.MaximumProbeInnerPacketSize(); maximum > probeMaximum {
		maximum = probeMaximum
	}
	if maximum < pmtu.MinimumIPv6InnerMTU {
		return pmtu.Config{}, pmtu.ErrMinimumMTUUnavailable
	}
	probeConfig := m.options.PMTUConfig
	if probeConfig == (pmtu.Config{}) {
		probeConfig = pmtu.DefaultConfig()
		probeConfig.MaximumInnerMTU = maximum
	} else if probeConfig.MaximumInnerMTU > maximum {
		probeConfig.MaximumInnerMTU = maximum
	}
	if probeConfig.MinimumInnerMTU > probeConfig.MaximumInnerMTU {
		return pmtu.Config{}, pmtu.ErrMinimumMTUUnavailable
	}
	return probeConfig, probeConfig.Validate()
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

func peerMayUseDefaultReno(spec config.ResolvedPeer) bool {
	return spec.FallbackCongestion() == string(congestion.AlgorithmReno)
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
	active.innerMTU.Store(int64(active.verifiedMTU))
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
	directReceive, err := active.registerDirectReceive()
	if err != nil {
		active.cancel()
		_ = active.session.Close()
		_, releases := active.rxQueue.CloseDeferred()
		m.submitCallbacks(releases.ReleaseDeferred())
		m.clearActiveSession(active)
		return err
	}
	active.peer.metrics.sessionStarts.Add(1)
	window, observed := active.currentCongestionWindow()
	active.updateCongestionWindow(window, observed)
	active.peer.metrics.active.Store(true)
	active.peer.metrics.innerMTU.Store(int64(mtu))
	if !m.emitSessionUp(active.ctx, transport.Event{
		PeerID:        active.peer.id,
		RunGeneration: active.run.device.RunGeneration,
		Incarnation:   active.incarnation,
		Generation:    active.generation,
		Type:          transport.EventSessionUp,
		InnerMTU:      mtu,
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
	if !directReceive {
		active.startWorker(active.receivePackets)
	}
	active.startWorker(active.dispatchPackets)
	active.startWorker(active.receiveCapsules)
	active.startWorker(active.collectQUICStats)
	active.startWorker(active.reprobePathMTU)
	select {
	case <-active.session.Done():
	case <-active.ctx.Done():
	}
	active.cancel()
	_ = active.session.Close()
	if active.directSink != nil {
		_ = active.directSink.Close()
	}
	_, releases := active.rxQueue.CloseDeferred()
	callbacks := releases.ReleaseDeferred()
	active.workers.Wait()
	m.clearActiveSession(active)
	active.peer.metrics.active.Store(false)
	active.peer.metrics.innerMTU.Store(0)
	active.peer.metrics.rttNanos.Store(0)
	m.emitLifecycle(transport.Event{
		PeerID:        active.peer.id,
		RunGeneration: active.run.device.RunGeneration,
		Incarnation:   active.incarnation,
		Generation:    active.generation,
		Type:          transport.EventSessionDown,
		Err:           active.session.Err(),
		InnerMTU:      mtu,
	})
	m.submitCallbacks(callbacks)
	return active.session.Err()
}

func (a *activeSession) registerDirectReceive() (bool, error) {
	if err := a.ctx.Err(); err != nil {
		return false, err
	}
	receiver := any(a.inbound)
	if a.inbound == nil {
		receiver = a.session
	}
	registrar, ok := receiver.(packetBatchSinkRegistrar)
	if ownedRegistrar, ownedOK := receiver.(ownedPacketBatchSinkRegistrar); ownedOK {
		ownedBatchSize := min(a.receiveOwnedPacketBatchSize(), session.MaxDirectReceiveBatch)
		registration, err := ownedRegistrar.RegisterOwnedPacketBatchSink(ownedBatchSize, a.receiveDirectOwnedPacketBatch)
		if err == nil {
			if registration == nil {
				return false, errors.New("register owned direct packet receive: nil registration")
			}
			if a.session != nil {
				select {
				case <-a.session.Done():
					_ = registration.Close()
					return false, a.session.Err()
				default:
				}
			}
			a.directSink = registration
			return true, nil
		}
		if !errors.Is(err, session.ErrDirectReceiveUnsupported) {
			return false, fmt.Errorf("register owned direct packet receive: %w", err)
		}
	}
	if !ok {
		return false, nil
	}
	batchSize := min(a.receivePacketBatchSize(), session.MaxDirectReceiveBatch)
	registration, err := registrar.RegisterPacketBatchSink(batchSize, a.receiveDirectPacketBatch)
	if err != nil {
		if errors.Is(err, session.ErrDirectReceiveUnsupported) {
			return false, nil
		}
		return false, fmt.Errorf("register direct packet receive: %w", err)
	}
	if registration == nil {
		return false, errors.New("register direct packet receive: nil registration")
	}
	if a.session != nil {
		select {
		case <-a.session.Done():
			_ = registration.Close()
			return false, a.session.Err()
		default:
		}
	}
	a.directSink = registration
	return true, nil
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
	defer stopFlushTimer()

	for {
		if a.ctx.Err() != nil {
			return
		}
		if !a.drainFECFeedback() {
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

		// 1. Drain priority/control lane first (never CoDel-dropped).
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

		// 2. Drain bulk lane with RFC 8289 CoDel AQM + RFC 3168 ECN CE.
		if bulkCount := a.peer.queue.TryDequeueBatch(packets[:batchSize]); bulkCount > 0 {
			kept := bulkCount
			if a.session != nil && a.manager != nil {
				kept = 0
				var droppedCallbacks transport.PacketReleaseCallbacks
				var staleDropCount, staleDropBytes, ecnCount uint64
				for i := 0; i < bulkCount; i++ {
					pkt := packets[i]
					action := codel.decide(now, pkt.EnqueuedAt(), cachedRTT, pkt.Bytes())
					if action == codelDrop {
						staleDropCount++
						staleDropBytes += uint64(pkt.Len())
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
					a.peer.metrics.txQueueDrops.Add(staleDropCount)
					a.peer.metrics.txQueueDropBytes.Add(staleDropBytes)
					a.manager.submitCallbacks(droppedCallbacks)
				}
				if ecnCount > 0 {
					a.peer.metrics.ecnMarked.Add(ecnCount)
				}
			}
			if kept > 0 {
				if !a.sendOutboundLane(packets[:kept], payloads[:kept], false) {
					clear(packets[:bulkCount])
					return
				}
				samplePkts += kept
			}
			clear(packets[:bulkCount])
			if a.fecEncoder != nil && a.fecEncoder.Pending() {
				armFlushTimer()
			} else {
				stopFlushTimer()
			}
			continue
		}

		// 3. Both queues empty: check closed state and wait for work or flush timer.
		_, _, _, bulkClosed := a.peer.queue.Stats()
		if bulkClosed {
			return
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
	for {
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
}

func (a *activeSession) flushFECParity() bool {
	if a.fecEncoder == nil || !a.fecEncoder.Pending() {
		return true
	}
	if !a.fecEncoder.Active() {
		_, _, _ = a.fecEncoder.Flush()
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
	parities, nParity, err := a.fecEncoder.Flush()
	if err != nil || len(parities) == 0 {
		return true
	}
	if _, err := extSender.SendExtensionDatagrams(a.ctx, parities); err != nil {
		if a.handleFECSendError(sender, err) {
			return true
		}
		_ = sender.Close()
		return false
	}
	if nParity > 0 {
		a.peer.metrics.fecShardsSent.Add(uint64(nParity))
	}
	return true
}

func (a *activeSession) handleFECSendError(sender packetBatchSession, err error) bool {
	if errors.Is(err, session.ErrPacketValidation) {
		a.peer.metrics.quicDrops.Add(1)
		return true
	}
	var tooLarge *quic.DatagramTooLargeError
	if errors.As(err, &tooLarge) {
		a.peer.metrics.quicDrops.Add(1)
		rawCeiling := sender.ProbeInnerPacketCeiling(tooLarge)
		fecCeiling := rawCeiling - fec.MaxDatagramOverhead
		if fecCeiling >= pmtu.MinimumIPv6InnerMTU {
			a.fecMaxInner.Store(int64(fecCeiling))
			a.lowerMTU(fecCeiling)
			a.manager.emitContext(a.ctx, transport.Event{
				PeerID:        a.peer.id,
				RunGeneration: a.run.device.RunGeneration,
				Incarnation:   a.incarnation,
				Generation:    a.generation,
				Type:          transport.EventPathMTUChanged,
				InnerMTU:      fecCeiling,
			})
			return true
		}
		if rawCeiling >= pmtu.MinimumIPv6InnerMTU {
			if fecCeiling > 0 {
				a.fecMaxInner.Store(int64(fecCeiling))
			} else {
				a.fecMaxInner.Store(0)
			}
			a.lowerMTU(rawCeiling)
			return true
		}
	}
	return false
}

func (a *activeSession) sendOutboundLane(packets []*transport.Packet, payloads [][]byte, isPriority bool) bool {
	if len(packets) == 0 {
		return true
	}
	fecActive := a.fecEncoder != nil && a.fecEncoder.Active()
	if !fecActive {
		if a.fecEncoder != nil && a.fecEncoder.Pending() {
			_, _, _ = a.fecEncoder.Flush()
		}
		ok := a.sendOutboundBatchToQueue(packets, payloads, isPriority)
		if ok && isPriority {
			a.peer.metrics.priorityPacketsSent.Add(uint64(len(packets)))
		}
		return ok
	}

	sender := a.outbound
	if sender == nil {
		sender = a.session
	}
	extSender, hasExt := sender.(extensionDatagramSender)
	if sender == nil || !hasExt {
		return a.sendOutboundBatchToQueue(packets, payloads, isPriority)
	}

	var extBatch [][]byte
	var batchCallbacks transport.PacketReleaseCallbacks
	var batchTxPkts, batchTxBytes, batchParity, batchPrioSent, batchPrioDups uint64

	flushExt := func() bool {
		if len(extBatch) == 0 {
			return true
		}
		_, err := extSender.SendExtensionDatagrams(a.ctx, extBatch)
		extBatch = extBatch[:0]
		if err != nil {
			a.manager.submitCallbacks(batchCallbacks)
			batchCallbacks = transport.PacketReleaseCallbacks{}
			batchTxPkts, batchTxBytes, batchParity, batchPrioSent, batchPrioDups = 0, 0, 0, 0, 0
			if a.handleFECSendError(sender, err) {
				return true
			}
			return false
		}
		a.manager.submitCallbacks(batchCallbacks)
		batchCallbacks = transport.PacketReleaseCallbacks{}
		if batchTxPkts > 0 {
			a.peer.metrics.txPackets.Add(batchTxPkts)
			a.peer.metrics.txBytes.Add(batchTxBytes)
		}
		if batchParity > 0 {
			a.peer.metrics.fecShardsSent.Add(batchParity)
		}
		if batchPrioSent > 0 {
			a.peer.metrics.priorityPacketsSent.Add(batchPrioSent)
		}
		if batchPrioDups > 0 {
			a.peer.metrics.priorityDuplicatesSent.Add(batchPrioDups)
		}
		batchTxPkts, batchTxBytes, batchParity, batchPrioSent, batchPrioDups = 0, 0, 0, 0, 0
		return true
	}

	for index := 0; index < len(packets); index++ {
		if a.ctx.Err() != nil || !a.current() {
			_ = flushExt()
			a.requeueOutboundToQueue(packets[index:], isPriority)
			return false
		}
		pkt := packets[index]
		mtu := int(a.innerMTU.Load())
		if pkt.Len() > mtu {
			if !flushExt() {
				a.requeueOutboundToQueue(packets[index:], isPriority)
				_ = sender.Close()
				return false
			}
			a.emitOutboundTooLarge(pkt, mtu, false)
			continue
		}
		fecLimit := int(a.fecMaxInner.Load())
		if fecLimit <= 0 || pkt.Len() > fecLimit {
			if !flushExt() {
				a.requeueOutboundToQueue(packets[index:], isPriority)
				_ = sender.Close()
				return false
			}
			if !a.sendOutboundBatchToQueue(packets[index:index+1], payloads[:1], isPriority) {
				a.requeueOutboundToQueue(packets[index+1:], isPriority)
				return false
			}
			if isPriority {
				a.peer.metrics.priorityPacketsSent.Add(1)
			}
			continue
		}
		raw := pkt.Bytes()
		dgs, nParity, err := a.fecEncoder.Add(raw)
		if err != nil || len(dgs) == 0 {
			if !flushExt() {
				a.requeueOutboundToQueue(packets[index:], isPriority)
				_ = sender.Close()
				return false
			}
			if !a.sendOutboundBatchToQueue(packets[index:index+1], payloads[:1], isPriority) {
				a.requeueOutboundToQueue(packets[index+1:], isPriority)
				return false
			}
			if isPriority {
				a.peer.metrics.priorityPacketsSent.Add(1)
			}
			continue
		}
		extBatch = append(extBatch, dgs...)
		// Loss-adaptive redundant transmission for TCP SYN/SYN-ACK/FIN/RST using
		// the FEC Data Shard (automatically deduplicated by fec.Decoder).
		if isPriority && classifyL3Packet(raw) == l3ClassControl {
			loss := a.fecController.LossRate()
			dups := 0
			if loss >= 0.08 {
				dups = 2
			} else if loss >= 0.01 {
				dups = 1
			}
			for range dups {
				extBatch = append(extBatch, dgs[0])
				batchPrioDups++
			}
		}
		batchTxPkts++
		batchTxBytes += uint64(pkt.Len())
		batchParity += uint64(nParity)
		if isPriority {
			batchPrioSent++
		}
		deferred, _ := pkt.ReleaseDeferred()
		batchCallbacks.Append(deferred)
		if len(extBatch) >= 24 {
			if !flushExt() {
				a.requeueOutboundToQueue(packets[index+1:], isPriority)
				_ = sender.Close()
				return false
			}
		}
	}
	if !flushExt() {
		_ = sender.Close()
		return false
	}
	return true
}

func (a *activeSession) sendOutboundBatch(packets []*transport.Packet, payloads [][]byte) bool {
	return a.sendOutboundBatchToQueue(packets, payloads, false)
}

// sendOutboundBatchToQueue consumes ownership of packets. It returns false after
// restoring every unsent packet in FIFO order when the active session must end.
func (a *activeSession) sendOutboundBatchToQueue(packets []*transport.Packet, payloads [][]byte, isPriority bool) bool {
	if len(packets) == 0 {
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

	for first := 0; first < len(packets); {
		if a.ctx.Err() != nil || !a.current() {
			a.requeueOutboundToQueue(packets[first:], isPriority)
			return false
		}
		mtu := int(a.innerMTU.Load())
		if packets[first].Len() > mtu {
			a.emitOutboundTooLarge(packets[first], mtu, false)
			first++
			continue
		}

		last := first + 1
		for last < len(packets) && packets[last].Len() <= mtu {
			last++
		}
		attempted := last - first
		var sent int
		var err error
		ownedSender, owned := sender.(ownedPacketBatchSession)
		if owned && !a.ownedOff && packetsHaveOwnedHeadroom(packets[first:last]) {
			descriptors := make([]session.OwnedPacket, attempted)
			releases := newOwnedPacketReleaseBatch(a.manager, packets[first:last])
			releaseOne := releases.releaseOne
			for index, packet := range packets[first:last] {
				buffer, offset := packet.Buffer()
				descriptors[index] = session.OwnedPacket{
					Buffer:  buffer,
					Offset:  offset,
					Length:  packet.Len(),
					Release: releaseOne,
				}
			}
			sent, err = ownedSender.SendOwnedPackets(a.ctx, descriptors)
			clear(descriptors)
			releases.finalize(max(0, min(sent, attempted)))
			if sent == 0 && errors.Is(err, session.ErrOwnedDatagramsUnsupported) {
				a.ownedOff = true
				owned = false
			}
		} else {
			owned = false
		}
		if !owned {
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
		if owned {
			a.recordOutbound(packets[first : first+sent])
		} else {
			a.releaseOutbound(packets[first : first+sent])
		}
		first += sent

		if err == nil && sent == attempted {
			continue
		}
		if err == nil {
			err = errors.New("packet batch sender returned a partial success without an error")
		}
		if first < last && errors.Is(err, session.ErrPacketValidation) {
			// The sender validates one packet at a time, so first identifies the
			// permanently invalid packet after the accepted prefix. Consuming only
			// that packet prevents it from poisoning the front of a replacement
			// session while preserving the unsent tail's order.
			a.peer.metrics.quicDrops.Add(1)
			callbacks, _ := packets[first].ReleaseDeferred()
			a.manager.submitCallbacks(callbacks)
			first++
			continue
		}
		var tooLarge *quic.DatagramTooLargeError
		if errors.As(err, &tooLarge) && first < last {
			a.peer.metrics.quicDrops.Add(1)
			ceiling := sender.ProbeInnerPacketCeiling(tooLarge)
			if ceiling <= 0 || ceiling > mtu {
				ceiling = mtu
			}
			a.lowerMTU(ceiling)
			a.emitOutboundTooLarge(packets[first], ceiling, true)
			first++
			if ceiling >= pmtu.MinimumIPv6InnerMTU {
				continue
			}
		}
		a.requeueOutboundToQueue(packets[first:], isPriority)
		_ = sender.Close()
		return false
	}
	return true
}

func packetsHaveOwnedHeadroom(packets []*transport.Packet) bool {
	for _, packet := range packets {
		if packet == nil || packet.Headroom() < session.MinimumOwnedPacketHeadroom {
			return false
		}
	}
	return true
}

func (a *activeSession) releaseOutbound(packets []*transport.Packet) {
	if len(packets) == 0 {
		return
	}
	var callbacks transport.PacketReleaseCallbacks
	for _, packet := range packets {
		deferred, _ := packet.ReleaseDeferred()
		callbacks.Append(deferred)
	}
	a.recordOutbound(packets)
	a.manager.submitCallbacks(callbacks)
}

func (a *activeSession) recordOutbound(packets []*transport.Packet) {
	var bytes uint64
	for _, packet := range packets {
		bytes += uint64(packet.Len())
	}
	a.peer.metrics.txPackets.Add(uint64(len(packets)))
	a.peer.metrics.txBytes.Add(bytes)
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

func (a *activeSession) lowerMTU(ceiling int) {
	for {
		old := a.innerMTU.Load()
		if int64(ceiling) >= old || a.innerMTU.CompareAndSwap(old, int64(ceiling)) {
			break
		}
	}
	a.peer.metrics.innerMTU.Store(a.innerMTU.Load())
}

func (a *activeSession) emitOutboundTooLarge(packet *transport.Packet, mtu int, includePathEvent bool) {
	if includePathEvent {
		a.manager.emitContext(a.ctx, transport.Event{
			PeerID:        a.peer.id,
			RunGeneration: a.run.device.RunGeneration,
			Incarnation:   a.incarnation,
			Generation:    a.generation,
			Type:          transport.EventPathMTUChanged,
			InnerMTU:      mtu,
		})
	}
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
	return a.receivePacketBatchSizeForCost(a.run.pool.MaxPacketSize())
}

func (a *activeSession) receiveOwnedPacketBatchSize() int {
	if a.run == nil || a.run.pool == nil {
		return 1
	}
	return a.receivePacketBatchSizeForCost(a.run.pool.MaxReceiveAccountedSize())
}

func (a *activeSession) receivePacketBatchSizeForCost(packetCost int) int {
	batchSize := 1
	if a.run == nil || a.run.device.TUNBatchSize <= 1 || a.run.device.TUNBatchSize > transport.MaxTUNBatchSize ||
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
		if len(data) > a.maxInboundPacketSize() || !a.policer.Allow(a.manager.options.Clock(), len(data)) {
			data = nil
			a.peer.metrics.quicDrops.Add(1)
			continue
		}
		packet, err := a.run.pool.Copy(data)
		data = nil
		if err != nil {
			a.peer.metrics.quicDrops.Add(1)
			continue
		}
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

func (a *activeSession) receiveDirectPacketBatch(borrowed [][]byte) {
	if len(borrowed) == 0 {
		return
	}
	if a.ctx.Err() != nil || !a.current() {
		a.peer.metrics.quicDrops.Add(uint64(len(borrowed)))
		return
	}
	var packets [session.MaxDirectReceiveBatch]*transport.Packet
	if !a.admitReceivedPacketBatch(borrowed, packets[:len(borrowed)]) {
		a.cancel()
	}
}

func (a *activeSession) receiveDirectOwnedPacketBatch(owned []session.OwnedReceivedPacket) {
	if len(owned) == 0 {
		return
	}
	if len(owned) > transport.MaxTUNBatchSize || a.run == nil || a.run.pool == nil || a.rxQueue == nil {
		a.peer.metrics.quicDrops.Add(uint64(len(owned)))
		a.releaseOwnedReceivedPackets(owned, true)
		a.cancel()
		return
	}
	if a.ctx.Err() != nil || !a.current() {
		a.peer.metrics.quicDrops.Add(uint64(len(owned)))
		a.releaseOwnedReceivedPackets(owned, true)
		return
	}

	var sizes [transport.MaxTUNBatchSize]int
	var allowed [transport.MaxTUNBatchSize]bool
	eligible := false
	maxInbound := a.maxInboundPacketSize()
	for index := range owned {
		data := owned[index].Bytes()
		if len(data) <= maxInbound {
			sizes[index] = len(data)
			eligible = eligible || len(data) > 0
		}
	}
	if eligible {
		a.policer.AllowBatch(a.manager.options.Clock(), sizes[:len(owned)], allowed[:len(owned)])
	}

	var packets [transport.MaxTUNBatchSize]*transport.Packet
	accepted := 0
	quicDrops := 0
	for index := range owned {
		descriptor := &owned[index]
		data := descriptor.Bytes()
		releaseBacked := descriptor.Release != nil
		lease, allocatorOwned := a.bindOwnedReceiveLease(descriptor)
		if !allowed[index] || len(data) == 0 {
			quicDrops++
			a.releaseOwnedReceivedPacketBound(descriptor, releaseBacked)
			continue
		}

		var packet *transport.Packet
		var err error
		if allocatorOwned {
			packet, err = a.run.pool.AdoptReceiveBuffer(
				lease, descriptor.Buffer, descriptor.Offset, descriptor.Length, descriptor.Release,
			)
			if err == nil {
				descriptor.Release = nil
				*descriptor = session.OwnedReceivedPacket{}
				a.peer.metrics.receiveOwnedAdoptions.Add(1)
			}
		}
		if packet == nil {
			packet, err = a.run.pool.Copy(data)
			if err == nil {
				a.peer.metrics.receiveFallbackCopies.Add(1)
				a.peer.metrics.receiveFallbackCopyBytes.Add(uint64(len(data)))
			}
			a.releaseOwnedReceivedPacketBound(descriptor, false)
		}
		if err != nil {
			quicDrops++
			if releaseBacked {
				a.peer.metrics.receiveOwnedRejects.Add(1)
			}
			continue
		}
		packets[accepted] = packet
		accepted++
	}
	clear(owned)
	if quicDrops != 0 {
		a.peer.metrics.quicDrops.Add(uint64(quicDrops))
	}

	if accepted == 0 {
		return
	}
	result, releases := a.rxQueue.EnqueueBatchDeferred(packets[:accepted])
	callbacks := releases.ReleaseDeferred()
	clear(packets[:accepted])
	if result.Dropped.Packets != 0 {
		a.peer.metrics.rxQueueDrops.Add(uint64(result.Dropped.Packets))
		a.peer.metrics.rxQueueDropBytes.Add(uint64(result.Dropped.Bytes))
	}
	queueClosed := result.Closed.Packets != 0
	a.manager.submitCallbacks(callbacks)
	if queueClosed {
		a.cancel()
	}
}

func (a *activeSession) releaseOwnedReceivedPackets(packets []session.OwnedReceivedPacket, rejected bool) {
	for index := range packets {
		a.releaseOwnedReceivedPacket(&packets[index], rejected)
	}
	clear(packets)
}

func (a *activeSession) releaseOwnedReceivedPacket(packet *session.OwnedReceivedPacket, rejected bool) {
	_, _ = a.bindOwnedReceiveLease(packet)
	a.releaseOwnedReceivedPacketBound(packet, rejected)
}

func (a *activeSession) bindOwnedReceiveLease(packet *session.OwnedReceivedPacket) (*transport.ReceiveBufferLease, bool) {
	if a == nil || packet == nil || packet.Release == nil || a.run == nil || a.run.pool == nil || a.peer == nil {
		return nil, false
	}
	lease, ok := packet.Attachment.(*transport.ReceiveBufferLease)
	if !ok || a.receiveLeases == nil || !a.receiveLeases.bind(a.run.pool, lease, a.peer.metrics) {
		return nil, false
	}
	return lease, true
}

func (a *activeSession) releaseOwnedReceivedPacketBound(packet *session.OwnedReceivedPacket, rejected bool) {
	if packet == nil {
		return
	}
	release := packet.Release
	*packet = session.OwnedReceivedPacket{}
	if release != nil {
		if rejected {
			a.peer.metrics.receiveOwnedRejects.Add(1)
		}
		release()
	}
}

// admitReceivedPacketBatch consumes borrowed packet views before returning and
// transfers accepted pool copies to the active generation's bounded RX queue.
func (a *activeSession) admitReceivedPacketBatch(borrowed [][]byte, packets []*transport.Packet) bool {
	if len(borrowed) > transport.MaxTUNBatchSize || len(packets) < len(borrowed) {
		return false
	}
	var sizes [transport.MaxTUNBatchSize]int
	var allowed [transport.MaxTUNBatchSize]bool
	eligible := false
	maxInbound := a.maxInboundPacketSize()
	for index, data := range borrowed {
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
	for index, data := range borrowed {
		if !allowed[index] {
			quicDrops++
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

	queueClosed := false
	if accepted != 0 {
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
	outerTXBytes           uint64
	outerTXPackets         uint64
	outerRXBytes           uint64
	outerRXPackets         uint64
	packetsLost            uint64
	bytesLost              uint64
	udpSendCalls           uint64
	udpGSOSends            uint64
	udpGSOSegments         uint64
	udpGSOPayloadBytes     uint64
	udpGSOSegmentSizeBytes uint64

	quicDatagramSendSubmitted                  uint64
	quicDatagramSendQueueFullWaitEvents        uint64
	quicDatagramPacketsWithDatagrams           uint64
	quicDatagramFramesPacked                   uint64
	quicDatagramSendCopiedBytes                uint64
	quicDatagramSendCopyAllocations            uint64
	quicDatagramOwnedSubmitted                 uint64
	quicDatagramOwnedSerializationReleases     uint64
	quicDatagramOwnedAbandonmentReleases       uint64
	quicDatagramReceiveAccepted                uint64
	quicDatagramReceiveQueueOverflowDrops      uint64
	quicDatagramReceiveQueueOverflowDropBytes  uint64
	quicDatagramReceiveQueueClosedDrops        uint64
	quicDatagramReceiveQueueClosedDropBytes    uint64
	quicDatagramReceiveQueueCloseCopies        uint64
	quicDatagramReceiveQueueCloseCopyBytes     uint64
	quicDatagramReceiveCopiedBytes             uint64
	quicDatagramReceiveCopyOperations          uint64
	quicDatagramReceiveAllocatorAcquired       uint64
	quicDatagramReceiveAllocatorReleased       uint64
	quicDatagramReceiveAllocatorFallbacks      uint64
	quicDatagramReceiveAllocatorDiscards       uint64
	quicDatagramReceiveAllocatorDiscardBytes   uint64
	quicDatagramReceiveOwnedDelivered          uint64
	quicDatagramReceiveLegacyCopiedBytes       uint64
	quicDatagramReceiveLegacyCopyAllocations   uint64
	quicDatagramReceiveQueueOwnedReleases      uint64
	quicDatagramPackerFitDrops                 uint64
	quicDatagramPackerFitDropBytes             uint64
	quicDatagramPackerBatchLimitRetains        uint64
	quicDatagramPackerBatchLimitRetainBytes    uint64
	quicDatagramPackerPeekLimitDrops           uint64
	quicDatagramPackerPeekLimitDropBytes       uint64
	quicDatagramSendQueueCloseAbandoned        uint64
	quicDatagramSendQueueCloseAbandonedBytes   uint64
	http3DatagramReceiveAccepted               uint64
	http3DatagramReceiveQueueOverflowDrops     uint64
	http3DatagramReceiveQueueOverflowDropBytes uint64
	http3DatagramReceiveQueueClosedDrops       uint64
	http3DatagramReceiveQueueClosedDropBytes   uint64
	http3DatagramReceiveDirectBatches          uint64
	http3DatagramReceiveDirectDatagrams        uint64
	http3DatagramReceiveDirectBytes            uint64
	http3DatagramReceiveDirectClosedDrops      uint64
	http3DatagramReceiveDirectClosedDropBytes  uint64
	http3DatagramReceiveOwnedDirectBatches     uint64
	http3DatagramReceiveOwnedDirectDatagrams   uint64
	http3DatagramReceiveOwnedDirectBytes       uint64
	http3DatagramReceiveLegacyCopiedBytes      uint64
	http3DatagramReceiveLegacyCopyAllocations  uint64
	http3DatagramReceiveQueueCloseCopies       uint64
	http3DatagramReceiveQueueCloseCopyBytes    uint64
	connectIPMalformedPacketDrops              uint64
	connectIPMalformedPacketDropBytes          uint64
	connectIPUnknownContextDrops               uint64
	connectIPUnknownContextDropBytes           uint64
	connectIPMalformedPacketAbuseCloses        uint64
	connectIPProtocolViolationCloses           uint64
}

func (m *quicSessionMetricTracker) observeTransport(stats quic.ConnectionStats, metrics *PeerMetrics, gauges *datagramSessionGaugeBinding) {
	if metrics != nil {
		observeMetricDelta(stats.BytesSent, &m.outerTXBytes, &metrics.outerTXBytes)
		observeMetricDelta(stats.PacketsSent, &m.outerTXPackets, &metrics.outerTXPackets)
		observeMetricDelta(stats.BytesReceived, &m.outerRXBytes, &metrics.outerRXBytes)
		observeMetricDelta(stats.PacketsReceived, &m.outerRXPackets, &metrics.outerRXPackets)
		observeMetricDelta(stats.UDPSendCalls, &m.udpSendCalls, &metrics.udpSendCalls)
		observeMetricDelta(stats.UDPGSOSends, &m.udpGSOSends, &metrics.udpGSOSends)
		observeMetricDelta(stats.UDPGSOSegments, &m.udpGSOSegments, &metrics.udpGSOSegments)
		observeMetricDelta(stats.UDPGSOPayloadBytes, &m.udpGSOPayloadBytes, &metrics.udpGSOPayloadBytes)
		observeMetricDelta(stats.UDPGSOSegmentSizeBytes, &m.udpGSOSegmentSizeBytes, &metrics.udpGSOSegmentSizeBytes)
	}
	gauges.publishTransport(stats)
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

func (m *quicSessionMetricTracker) observeDatagrams(stats session.DatagramStats, metrics *PeerMetrics, gauges *datagramSessionGaugeBinding, leaseTrackers ...*receiveLeaseMetricTracker) {
	var boundReleased, boundOutstanding uint64
	if len(leaseTrackers) != 0 && leaseTrackers[0] != nil {
		boundReleased = leaseTrackers[0].boundReleased.Load()
		boundOutstanding = leaseTrackers[0].boundOutstanding.Load()
	}
	if metrics != nil {
		observeMetricDelta(stats.QUIC.SendSubmitted, &m.quicDatagramSendSubmitted, &metrics.quicDatagram.sendSubmitted)
		observeMetricDelta(stats.QUIC.SendQueueFullWaitEvents, &m.quicDatagramSendQueueFullWaitEvents, &metrics.quicDatagram.sendQueueFullWaitEvents)
		observeMetricDelta(stats.QUIC.PacketsWithDatagrams, &m.quicDatagramPacketsWithDatagrams, &metrics.quicDatagram.packetsWithDatagrams)
		observeMetricDelta(stats.QUIC.DatagramFramesPacked, &m.quicDatagramFramesPacked, &metrics.quicDatagram.datagramFramesPacked)
		observeMetricDelta(stats.QUIC.SendCopiedBytes, &m.quicDatagramSendCopiedBytes, &metrics.quicDatagram.sendCopiedBytes)
		observeMetricDelta(stats.QUIC.SendCopyAllocations, &m.quicDatagramSendCopyAllocations, &metrics.quicDatagram.sendCopyAllocations)
		observeMetricDelta(stats.QUIC.OwnedSubmitted, &m.quicDatagramOwnedSubmitted, &metrics.quicDatagram.ownedSubmitted)
		observeMetricDelta(stats.QUIC.OwnedSerializationReleases, &m.quicDatagramOwnedSerializationReleases, &metrics.quicDatagram.ownedSerializationReleases)
		observeMetricDelta(stats.QUIC.OwnedAbandonmentReleases, &m.quicDatagramOwnedAbandonmentReleases, &metrics.quicDatagram.ownedAbandonmentReleases)
		observeMetricDelta(stats.QUIC.ReceiveAccepted, &m.quicDatagramReceiveAccepted, &metrics.quicDatagram.receiveAccepted)
		observeMetricDelta(stats.QUIC.ReceiveQueueOverflowDrops, &m.quicDatagramReceiveQueueOverflowDrops, &metrics.quicDatagram.receiveQueueOverflowDrops)
		observeMetricDelta(stats.QUIC.ReceiveQueueOverflowDropBytes, &m.quicDatagramReceiveQueueOverflowDropBytes, &metrics.quicDatagram.receiveQueueOverflowDropBytes)
		observeMetricDelta(stats.QUIC.ReceiveQueueClosedDrops, &m.quicDatagramReceiveQueueClosedDrops, &metrics.quicDatagram.receiveQueueClosedDrops)
		observeMetricDelta(stats.QUIC.ReceiveQueueClosedDropBytes, &m.quicDatagramReceiveQueueClosedDropBytes, &metrics.quicDatagram.receiveQueueClosedDropBytes)
		observeMetricDelta(stats.QUIC.ReceiveQueueCloseCopies, &m.quicDatagramReceiveQueueCloseCopies, &metrics.quicDatagram.receiveQueueCloseCopies)
		observeMetricDelta(stats.QUIC.ReceiveQueueCloseCopyBytes, &m.quicDatagramReceiveQueueCloseCopyBytes, &metrics.quicDatagram.receiveQueueCloseCopyBytes)
		observeMetricDelta(stats.QUIC.ReceiveCopiedBytes, &m.quicDatagramReceiveCopiedBytes, &metrics.quicDatagram.receiveCopiedBytes)
		observeMetricDelta(stats.QUIC.ReceiveCopyOperations, &m.quicDatagramReceiveCopyOperations, &metrics.quicDatagram.receiveCopyOperations)
		observeMetricDelta(stats.QUIC.ReceiveAllocatorAcquired, &m.quicDatagramReceiveAllocatorAcquired, &metrics.quicDatagram.receiveAllocatorAcquired)
		effectiveReleased := saturatingMetricSubtract(stats.QUIC.ReceiveAllocatorReleased, boundReleased)
		observeMetricDelta(effectiveReleased, &m.quicDatagramReceiveAllocatorReleased, &metrics.quicDatagram.receiveAllocatorReleased)
		observeMetricDelta(stats.QUIC.ReceiveAllocatorFallbacks, &m.quicDatagramReceiveAllocatorFallbacks, &metrics.quicDatagram.receiveAllocatorFallbacks)
		observeMetricDelta(stats.QUIC.ReceiveAllocatorDiscards, &m.quicDatagramReceiveAllocatorDiscards, &metrics.quicDatagram.receiveAllocatorDiscards)
		observeMetricDelta(stats.QUIC.ReceiveAllocatorDiscardBytes, &m.quicDatagramReceiveAllocatorDiscardBytes, &metrics.quicDatagram.receiveAllocatorDiscardBytes)
		observeMetricDelta(stats.QUIC.ReceiveOwnedDelivered, &m.quicDatagramReceiveOwnedDelivered, &metrics.quicDatagram.receiveOwnedDelivered)
		observeMetricDelta(stats.QUIC.ReceiveLegacyCopiedBytes, &m.quicDatagramReceiveLegacyCopiedBytes, &metrics.quicDatagram.receiveLegacyCopiedBytes)
		observeMetricDelta(stats.QUIC.ReceiveLegacyCopyAllocations, &m.quicDatagramReceiveLegacyCopyAllocations, &metrics.quicDatagram.receiveLegacyCopyAllocations)
		observeMetricDelta(stats.QUIC.ReceiveQueueOwnedReleases, &m.quicDatagramReceiveQueueOwnedReleases, &metrics.quicDatagram.receiveQueueOwnedReleases)
		observeMetricDelta(stats.QUIC.PackerFitDrops, &m.quicDatagramPackerFitDrops, &metrics.quicDatagram.packerFitDrops)
		observeMetricDelta(stats.QUIC.PackerFitDropBytes, &m.quicDatagramPackerFitDropBytes, &metrics.quicDatagram.packerFitDropBytes)
		observeMetricDelta(stats.QUIC.PackerBatchLimitRetains, &m.quicDatagramPackerBatchLimitRetains, &metrics.quicDatagram.packerBatchLimitRetains)
		observeMetricDelta(stats.QUIC.PackerBatchLimitRetainBytes, &m.quicDatagramPackerBatchLimitRetainBytes, &metrics.quicDatagram.packerBatchLimitRetainBytes)
		observeMetricDelta(stats.QUIC.PackerPeekLimitDrops, &m.quicDatagramPackerPeekLimitDrops, &metrics.quicDatagram.packerPeekLimitDrops)
		observeMetricDelta(stats.QUIC.PackerPeekLimitDropBytes, &m.quicDatagramPackerPeekLimitDropBytes, &metrics.quicDatagram.packerPeekLimitDropBytes)
		observeMetricDelta(stats.QUIC.SendQueueCloseAbandoned, &m.quicDatagramSendQueueCloseAbandoned, &metrics.quicDatagram.sendQueueCloseAbandoned)
		observeMetricDelta(stats.QUIC.SendQueueCloseAbandonedBytes, &m.quicDatagramSendQueueCloseAbandonedBytes, &metrics.quicDatagram.sendQueueCloseAbandonedBytes)
		observeMetricDelta(stats.HTTP3.ReceiveAccepted, &m.http3DatagramReceiveAccepted, &metrics.http3Datagram.receiveAccepted)
		observeMetricDelta(stats.HTTP3.ReceiveQueueOverflowDrops, &m.http3DatagramReceiveQueueOverflowDrops, &metrics.http3Datagram.receiveQueueOverflowDrops)
		observeMetricDelta(stats.HTTP3.ReceiveQueueOverflowDropBytes, &m.http3DatagramReceiveQueueOverflowDropBytes, &metrics.http3Datagram.receiveQueueOverflowDropBytes)
		observeMetricDelta(stats.HTTP3.ReceiveQueueClosedDrops, &m.http3DatagramReceiveQueueClosedDrops, &metrics.http3Datagram.receiveQueueClosedDrops)
		observeMetricDelta(stats.HTTP3.ReceiveQueueClosedDropBytes, &m.http3DatagramReceiveQueueClosedDropBytes, &metrics.http3Datagram.receiveQueueClosedDropBytes)
		observeMetricDelta(stats.HTTP3.ReceiveDirectBatches, &m.http3DatagramReceiveDirectBatches, &metrics.http3Datagram.receiveDirectBatches)
		observeMetricDelta(stats.HTTP3.ReceiveDirectDatagrams, &m.http3DatagramReceiveDirectDatagrams, &metrics.http3Datagram.receiveDirectDatagrams)
		observeMetricDelta(stats.HTTP3.ReceiveDirectBytes, &m.http3DatagramReceiveDirectBytes, &metrics.http3Datagram.receiveDirectBytes)
		observeMetricDelta(stats.HTTP3.ReceiveDirectClosedDrops, &m.http3DatagramReceiveDirectClosedDrops, &metrics.http3Datagram.receiveDirectClosedDrops)
		observeMetricDelta(stats.HTTP3.ReceiveDirectClosedDropBytes, &m.http3DatagramReceiveDirectClosedDropBytes, &metrics.http3Datagram.receiveDirectClosedDropBytes)
		observeMetricDelta(stats.HTTP3.ReceiveOwnedDirectBatches, &m.http3DatagramReceiveOwnedDirectBatches, &metrics.http3Datagram.receiveOwnedDirectBatches)
		observeMetricDelta(stats.HTTP3.ReceiveOwnedDirectDatagrams, &m.http3DatagramReceiveOwnedDirectDatagrams, &metrics.http3Datagram.receiveOwnedDirectDatagrams)
		observeMetricDelta(stats.HTTP3.ReceiveOwnedDirectBytes, &m.http3DatagramReceiveOwnedDirectBytes, &metrics.http3Datagram.receiveOwnedDirectBytes)
		observeMetricDelta(stats.HTTP3.ReceiveLegacyCopiedBytes, &m.http3DatagramReceiveLegacyCopiedBytes, &metrics.http3Datagram.receiveLegacyCopiedBytes)
		observeMetricDelta(stats.HTTP3.ReceiveLegacyCopyAllocations, &m.http3DatagramReceiveLegacyCopyAllocations, &metrics.http3Datagram.receiveLegacyCopyAllocations)
		observeMetricDelta(stats.HTTP3.ReceiveQueueCloseCopies, &m.http3DatagramReceiveQueueCloseCopies, &metrics.http3Datagram.receiveQueueCloseCopies)
		observeMetricDelta(stats.HTTP3.ReceiveQueueCloseCopyBytes, &m.http3DatagramReceiveQueueCloseCopyBytes, &metrics.http3Datagram.receiveQueueCloseCopyBytes)
		observeMetricDelta(stats.CONNECTIP.MalformedPacketDrops, &m.connectIPMalformedPacketDrops, &metrics.connectIPDatagram.malformedPacketDrops)
		observeMetricDelta(stats.CONNECTIP.MalformedPacketDropBytes, &m.connectIPMalformedPacketDropBytes, &metrics.connectIPDatagram.malformedPacketDropBytes)
		observeMetricDelta(stats.CONNECTIP.UnknownContextDrops, &m.connectIPUnknownContextDrops, &metrics.connectIPDatagram.unknownContextDrops)
		observeMetricDelta(stats.CONNECTIP.UnknownContextDropBytes, &m.connectIPUnknownContextDropBytes, &metrics.connectIPDatagram.unknownContextDropBytes)
		observeMetricDelta(stats.CONNECTIP.MalformedPacketAbuseCloses, &m.connectIPMalformedPacketAbuseCloses, &metrics.connectIPDatagram.malformedPacketAbuseCloses)
		observeMetricDelta(stats.CONNECTIP.ProtocolViolationCloses, &m.connectIPProtocolViolationCloses, &metrics.connectIPDatagram.protocolViolationCloses)
	}
	gauges.publish(stats, boundOutstanding)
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

func saturatingMetricSubtract(value, delta uint64) uint64 {
	if delta >= value {
		return 0
	}
	return value - delta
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
	return a.observation.congestionWindow()
}

func (a *activeSession) collectQUICStats() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var tracker quicSessionMetricTracker
	datagramGauges := a.manager.metrics.bindPeerDatagramGauges(a.peer.id, a.peer.metrics)
	defer a.peer.metrics.datagramGauges.clear(datagramGauges)
	sample := func() {
		stats := a.session.QUICConn().ConnectionStats()
		tracker.observeTransport(stats, a.peer.metrics, datagramGauges)
		tracker.observeDatagrams(a.session.DatagramStats(), a.peer.metrics, datagramGauges, a.receiveLeases)
		a.peer.metrics.rttNanos.Store(stats.SmoothedRTT.Nanoseconds())
		if a.controller != nil {
			controllerStats, observed := congestion.Snapshot(a.controller)
			if observed {
				packetsLost, bytesLost := customControllerLoss(stats, controllerStats)
				tracker.observeLoss(packetsLost, bytesLost, a.peer.metrics)
				a.updateCongestionWindow(int64(controllerStats.CongestionWindow), controllerStats.CongestionWindow > 0)
			}
			return
		}
		tracker.observeLoss(stats.PacketsLost, stats.BytesLost, a.peer.metrics)
		window, observed := a.observation.congestionWindow()
		a.updateCongestionWindow(window, observed)
	}
	defer a.peer.metrics.cwndBytes.Store(0)
	runQUICMetricSampler(a.session.Done(), ticker.C, sample)
}

func runQUICMetricSampler(done <-chan struct{}, ticks <-chan time.Time, sample func()) {
	sample()
	defer sample()
	for {
		select {
		case _, ok := <-ticks:
			if !ok {
				return
			}
			sample()
		case <-done:
			return
		}
	}
}

func (a *activeSession) reprobePathMTU() {
	ticker := time.NewTicker(a.manager.options.ReprobeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
		case <-a.reprobe:
		case <-a.ctx.Done():
			return
		}
		a.performReprobe()
	}
}

func (a *activeSession) performReprobe() {
	probeConfig, err := a.manager.pathMTUConfig(a.run, a.session)
	if err != nil {
		return
	}
	result, err := a.manager.discoverPathMTU(a.ctx, a.session, probeConfig)
	if err != nil && !(errors.Is(err, pmtu.ErrProbeBudgetExhausted) && result.InnerMTU >= pmtu.MinimumIPv6InnerMTU) {
		if errors.Is(err, pmtu.ErrMinimumMTUUnavailable) {
			_ = a.session.Close()
		}
		return
	}
	if !a.current() {
		return
	}
	if a.session.FECNegotiated() {
		if sizeError, sizeErr := a.session.CurrentDatagramSizeError(); sizeErr == nil {
			fecSafe := a.session.TransportInnerCeiling(sizeError) - fec.MaxDatagramOverhead
			if fecSafe >= pmtu.MinimumIPv6InnerMTU && result.InnerMTU > fecSafe {
				result.InnerMTU = fecSafe
			}
			fecLimit := a.session.MaxDatagramBytes() - 1 - fec.MaxDatagramOverhead
			if fecSafe > 0 && fecSafe < fecLimit {
				fecLimit = fecSafe
			}
			if fecLimit > 0 {
				a.fecMaxInner.Store(int64(fecLimit))
			}
		}
	}
	for {
		old := a.innerMTU.Load()
		if int64(result.InnerMTU) <= old {
			return
		}
		if a.innerMTU.CompareAndSwap(old, int64(result.InnerMTU)) {
			break
		}
	}
	a.peer.metrics.innerMTU.Store(int64(result.InnerMTU))
	a.manager.emitContext(a.ctx, transport.Event{
		PeerID:        a.peer.id,
		RunGeneration: a.run.device.RunGeneration,
		Incarnation:   a.incarnation,
		Generation:    a.generation,
		Type:          transport.EventPathMTUChanged,
		InnerMTU:      result.InnerMTU,
	})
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
