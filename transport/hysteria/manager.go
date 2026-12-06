// SPDX-License-Identifier: MIT

package hysteria

import (
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/qlogwriter"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/pmtu"
	"github.com/syx0310/hysteriaguard/transport/hysteria/session"
)

const (
	defaultEventBuffer          = 1024
	defaultPerSourceAuthDivisor = 8
)

var (
	ErrManagerRunning          = errors.New("hysteriaguard manager is running")
	ErrInvalidManagerConfig    = errors.New("invalid hysteriaguard manager configuration")
	ErrPeerNotInCatalog        = errors.New("peer is not present in the resolved configuration catalog")
	ErrPeerSessionSetupBusy    = errors.New("peer already has a session setup in progress")
	ErrIncompatibleReload      = errors.New("configuration change requires reconstructing the raw device")
	ErrPeerQueueMismatch       = errors.New("peer queue limit does not match the resolved catalog")
	ErrPeerIncarnationMismatch = errors.New("peer incarnation does not match the active catalog membership")
	ErrGenerationExhausted     = errors.New("peer session generation exhausted")
)

// Resolver is the bounded DNS surface used by dial supervisors.
type Resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

// Options contains injectable process services and implementation limits.
// Zero values select production defaults.
type Options struct {
	Metrics       *Metrics
	Resolver      Resolver
	ListenPacket  func(context.Context, string, string) (net.PacketConn, error)
	Masquerade    http.Handler
	SessionLimits session.Limits
	PMTUConfig    pmtu.Config
	EventBuffer   int
	Clock         func() time.Time
	Rand          io.Reader
	// QUICTracer overrides file tracing when supplied.
	QUICTracer      func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace
	Logger          *slog.Logger
	ReprobeInterval time.Duration

	// Per-source authentication budgets default to one eighth of the
	// configured global budget, making the two admission layers independent.
	PerSourceAuthRate  int
	PerSourceAuthBurst int

	// Independent default-false experimental switches (Stages 4 & 5).
	ExperimentalEnableDatagramGSO      bool
	ExperimentalDatagramGSOMaxSegments int
	ExperimentalEnableFECWarmup        bool
}

type runtimeConfig struct {
	resolved         *config.ResolvedConfig
	interface_       config.ResolvedInterface
	transport        config.ResolvedTransport
	peers            map[transport.PeerID]config.ResolvedPeer
	masquerade       http.Handler
	masqueradeTarget *url.URL
}

type sendEpoch struct {
	inFlight sync.WaitGroup
}

type pendingLifecycle struct {
	sequence uint64
	events   [2]transport.Event
	count    int
}

type managerRun struct {
	id            uint64
	ctx           context.Context
	cancel        context.CancelFunc
	device        transport.DeviceConfig
	spec          *runtimeConfig
	pool          *transport.PacketPool
	limits        session.Limits
	epoch         *sendEpoch
	qlogDirectory string

	spawnMu  sync.Mutex
	stopping bool
	wg       sync.WaitGroup

	resourceMu sync.Mutex
	listener   *listenerRuntime
}

func (r *managerRun) spawn(worker func()) bool {
	if r == nil || worker == nil {
		return false
	}
	r.spawnMu.Lock()
	if r.stopping {
		r.spawnMu.Unlock()
		return false
	}
	r.wg.Add(1)
	r.spawnMu.Unlock()
	go func() {
		defer r.wg.Done()
		worker()
	}()
	return true
}

func (r *managerRun) beginStop() {
	if r == nil {
		return
	}
	r.spawnMu.Lock()
	if !r.stopping {
		r.stopping = true
		r.cancel()
	}
	r.spawnMu.Unlock()
}

type managedPeer struct {
	id            transport.PeerID
	queueBudget   *transport.QueueBudget
	queue         *transport.PacketQueue
	priorityQueue *transport.PacketQueue
	sendWake      chan struct{}
	wakeDial      chan struct{}
	ddnsWake      chan struct{}
	dormant       atomic.Bool
	metrics       *PeerMetrics
	markers       *connectip.SessionMarkerSet

	installMu          sync.Mutex
	mu                 sync.Mutex
	catalogFingerprint [32]byte
	config             transport.PeerConfig
	spec               config.ResolvedPeer
	ddns               peerDDNSState
	removed            bool
	active             *activeSession
	dialSeq            uint64
	lastHandshakeNano  atomic.Int64
	dialCancel         context.CancelFunc
	supervisorCancel   context.CancelFunc
	supervisorDone     chan struct{}
	supervisorRunID    uint64
	lifetime           context.Context
	lifetimeCancel     context.CancelFunc
	operations         sync.WaitGroup
	setup              chan struct{}
}

type peerSetupLease struct {
	peer *managedPeer
	once sync.Once
}

func (p *managedPeer) signalSend() {
	if p == nil {
		return
	}
	select {
	case p.sendWake <- struct{}{}:
	default:
	}
	select {
	case p.wakeDial <- struct{}{}:
	default:
	}
}

func (p *managedPeer) hasPendingOutbound() bool {
	return p.queue.Snapshot().Packets > 0 || p.priorityQueue.Snapshot().Packets > 0
}

// The caller holds p.mu. Canceling the attempt also wakes a supervisor between
// the idle close and the select that parks it, even if it drains the signal.
func (p *managedPeer) dialSettingsChanged() {
	if p.dialCancel != nil {
		p.dialCancel()
	}
	select {
	case p.wakeDial <- struct{}{}:
	default:
	}
}

func (p *managedPeer) tryAcquireSetup() *peerSetupLease {
	if p == nil || p.setup == nil {
		return nil
	}
	select {
	case p.setup <- struct{}{}:
		return &peerSetupLease{peer: p}
	default:
		return nil
	}
}

func (l *peerSetupLease) release() {
	if l == nil || l.peer == nil {
		return
	}
	l.once.Do(func() { <-l.peer.setup })
}

func (p *managedPeer) beginOperation(parent context.Context) (context.Context, func(), bool) {
	if p == nil {
		return nil, nil, false
	}
	if parent == nil {
		parent = context.Background()
	}
	p.mu.Lock()
	if p.removed || p.lifetime == nil {
		p.mu.Unlock()
		return nil, nil, false
	}
	p.operations.Add(1)
	lifetime := p.lifetime
	p.mu.Unlock()

	ctx, cancel := context.WithCancel(parent)
	stopLifetimeCancellation := context.AfterFunc(lifetime, cancel)
	var once sync.Once
	finish := func() {
		once.Do(func() {
			stopLifetimeCancellation()
			cancel()
			p.operations.Done()
		})
	}
	return ctx, finish, true
}

// Manager implements authenticated CONNECT-IP directly over QUIC DATAGRAM.
// Resolved peers form a catalog only; AddPeer explicitly activates one catalog
// entry so RawDevice can install routing policy and the transport queue as one
// transaction.
type Manager struct {
	opMu sync.Mutex
	mu   sync.Mutex

	options             Options
	metrics             *Metrics
	logger              *slog.Logger
	currentDatagramSize func(*session.Session) (*quic.DatagramTooLargeError, error)
	events              chan transport.Event
	closed              chan struct{}

	spec                       *runtimeConfig
	peers                      map[transport.PeerID]*managedPeer
	lastSessionGeneration      uint64
	sessionGenerationExhausted bool
	run                        *managerRun
	receivePool                *transport.PacketPool
	nextRunID                  uint64
	running                    bool
	closing                    bool
	terminal                   bool

	socketMu     sync.Mutex
	sockets      map[net.PacketConn]struct{}
	mark         uint32
	markExplicit bool
	randMu       sync.Mutex

	supervisors sync.WaitGroup
	closeOnce   sync.Once
	closeDone   chan struct{}
	closeErr    error

	callbackMu    sync.Mutex
	callbackQueue []transport.PacketReleaseCallbacks
	callbackWake  chan struct{}
	callbackStop  bool
	callbackDone  chan struct{}

	lifecycleMu       sync.Mutex
	lifecyclePending  map[transport.PeerID]pendingLifecycle
	lifecycleLastUp   map[transport.PeerID]transport.Event
	lifecycleSentUp   map[transport.PeerID]transport.Event
	lifecycleSequence uint64
	lifecycleWake     chan struct{}
	lifecycleDone     chan struct{}
}

var _ transport.Manager = (*Manager)(nil)
var _ transport.BatchSender = (*Manager)(nil)

func NewManager(resolved *config.ResolvedConfig, options Options) (*Manager, error) {
	preparedOptions, err := normalizeManagerOptions(options)
	if err != nil {
		return nil, err
	}
	spec, err := prepareRuntimeConfig(resolved, preparedOptions)
	if err != nil {
		return nil, err
	}
	metrics := preparedOptions.Metrics
	if metrics == nil {
		metrics = NewMetrics()
	}
	logger := preparedOptions.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	manager := &Manager{
		options:             preparedOptions,
		metrics:             metrics,
		logger:              logger,
		currentDatagramSize: (*session.Session).CurrentDatagramSizeError,
		events:              make(chan transport.Event, preparedOptions.EventBuffer),
		closed:              make(chan struct{}),
		spec:                spec,
		peers:               make(map[transport.PeerID]*managedPeer),
		sockets:             make(map[net.PacketConn]struct{}),
		mark:                spec.interface_.FwMark(),
		closeDone:           make(chan struct{}),
		callbackWake:        make(chan struct{}, 1),
		callbackDone:        make(chan struct{}),
		lifecyclePending:    make(map[transport.PeerID]pendingLifecycle),
		lifecycleLastUp:     make(map[transport.PeerID]transport.Event),
		lifecycleSentUp:     make(map[transport.PeerID]transport.Event),
		lifecycleWake:       make(chan struct{}, 1),
		lifecycleDone:       make(chan struct{}),
	}
	go manager.runReleaseCallbacks()
	go manager.runLifecycleEvents()
	return manager, nil
}

// ValidateConfig validates resolved and options using the exact rules of
// NewManager without allocating runtime channels or background goroutines.
func ValidateConfig(resolved *config.ResolvedConfig, options Options) error {
	preparedOptions, err := normalizeManagerOptions(options)
	if err != nil {
		return err
	}
	_, err = prepareRuntimeConfig(resolved, preparedOptions)
	return err
}

func normalizeManagerOptions(options Options) (Options, error) {
	if options.Resolver == nil {
		options.Resolver = net.DefaultResolver
	}
	if options.Clock == nil {
		options.Clock = time.Now
	}
	if options.Rand == nil {
		options.Rand = cryptorand.Reader
	}
	if options.ReprobeInterval == 0 {
		options.ReprobeInterval = time.Second
	}
	if options.ReprobeInterval < 10*time.Millisecond || options.ReprobeInterval > time.Hour {
		return Options{}, fmt.Errorf("%w: PMTU reprobe interval is outside its safe range", ErrInvalidManagerConfig)
	}
	if options.EventBuffer == 0 {
		options.EventBuffer = defaultEventBuffer
	}
	if options.EventBuffer < 0 || options.EventBuffer > 1<<20 {
		return Options{}, fmt.Errorf("%w: event buffer is outside its safe range", ErrInvalidManagerConfig)
	}
	if options.PerSourceAuthRate < 0 || options.PerSourceAuthRate > maximumAuthRate ||
		options.PerSourceAuthBurst < 0 || options.PerSourceAuthBurst > maximumAuthBurst {
		return Options{}, fmt.Errorf("%w: per-source authentication budget is outside its safe range", ErrInvalidManagerConfig)
	}
	if options.SessionLimits != (session.Limits{}) {
		if err := options.SessionLimits.Validate(); err != nil {
			return Options{}, fmt.Errorf("%w: %v", ErrInvalidManagerConfig, err)
		}
	}
	if options.PMTUConfig != (pmtu.Config{}) {
		if err := options.PMTUConfig.Validate(); err != nil {
			return Options{}, fmt.Errorf("%w: %v", ErrInvalidManagerConfig, err)
		}
	}
	return options, nil
}

func prepareRuntimeConfig(resolved *config.ResolvedConfig, options Options) (*runtimeConfig, error) {
	if resolved == nil {
		return nil, fmt.Errorf("%w: nil resolved configuration", ErrInvalidManagerConfig)
	}
	clone := resolved.Clone()
	interfaceConfig := clone.Interface()
	transportConfig := clone.Transport()
	peers := clone.Peers()
	if transportConfig.InboundQueueBytes() < interfaceConfig.MTU() {
		return nil, fmt.Errorf("%w: Transport.InboundQueueBytes cannot retain one maximum interface packet", ErrInvalidManagerConfig)
	}
	if len(peers) == 0 || len(peers) > config.MaxPeers {
		return nil, fmt.Errorf("%w: peer catalog size %d", ErrInvalidManagerConfig, len(peers))
	}
	catalog := make(map[transport.PeerID]config.ResolvedPeer, len(peers))
	capsuleLimits, err := configuredCapsuleLimits(options, transportConfig)
	if err != nil {
		return nil, err
	}
	hasAccept := false
	for index, peer := range peers {
		id := transport.PeerID(peer.PeerID())
		if _, exists := catalog[id]; exists {
			return nil, fmt.Errorf("%w: duplicate peer identity", ErrInvalidManagerConfig)
		}
		switch peer.Role() {
		case config.RoleDial:
			if peer.Endpoint().Port() == 0 {
				return nil, fmt.Errorf("%w: dial peer has no endpoint", ErrInvalidManagerConfig)
			}
			if _, ok := peer.ClientTLSConfig(); !ok {
				return nil, fmt.Errorf("%w: dial peer has no TLS configuration", ErrInvalidManagerConfig)
			}
		case config.RoleAccept:
			hasAccept = true
		default:
			return nil, fmt.Errorf("%w: invalid peer role %q", ErrInvalidManagerConfig, peer.Role())
		}
		if err := validateStaticPeerCapsules(index, peer, capsuleLimits); err != nil {
			return nil, err
		}
		catalog[id] = peer
	}
	if hasAccept {
		if interfaceConfig.ListenAddress().Port() == 0 {
			return nil, fmt.Errorf("%w: accept peers require a listener", ErrInvalidManagerConfig)
		}
		if _, ok := interfaceConfig.ServerTLSConfig(); !ok {
			return nil, fmt.Errorf("%w: listener has no TLS configuration", ErrInvalidManagerConfig)
		}
	}
	masquerade := options.Masquerade
	var masqueradeTarget *url.URL
	if masquerade == nil {
		masquerade = http.NotFoundHandler()
		if targetText := interfaceConfig.MasqueradeURL(); targetText != "" {
			target, err := url.Parse(targetText)
			if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" || target.User != nil {
				return nil, fmt.Errorf("%w: invalid masquerade URL", ErrInvalidManagerConfig)
			}
			masqueradeTarget = target
		}
	}
	return &runtimeConfig{
		resolved:         clone,
		interface_:       interfaceConfig,
		transport:        transportConfig,
		peers:            catalog,
		masquerade:       masquerade,
		masqueradeTarget: masqueradeTarget,
	}, nil
}

func configuredCapsuleLimits(options Options, transportConfig config.ResolvedTransport) (connectip.CapsuleLimits, error) {
	limits := options.SessionLimits
	if limits == (session.Limits{}) {
		limits = session.DefaultLimits()
	}
	capsule := limits.Capsule
	capsule.MaxPayloadBytes = transportConfig.MaxCapsuleBytes()
	capsule.MaxStateBytes = transportConfig.MaxCapsuleStateBytes()
	if capsule.MaxUnknownPayload > capsule.MaxPayloadBytes {
		capsule.MaxUnknownPayload = capsule.MaxPayloadBytes
	}
	capsule.MaxAssignedAddresses = config.MaxPrefixesPerPeer
	capsule.MaxRequestedAddresses = config.MaxPrefixesPerPeer
	capsule.MaxRoutes = config.MaxPrefixesPerPeer
	if err := capsule.Validate(); err != nil {
		return connectip.CapsuleLimits{}, fmt.Errorf("%w: %v", ErrInvalidManagerConfig, err)
	}
	return capsule, nil
}

func validateStaticPeerCapsules(index int, peer config.ResolvedPeer, limits connectip.CapsuleLimits) error {
	if prefixes := peer.AssignedToPeer(); len(prefixes) != 0 {
		addresses := make([]connectip.Address, len(prefixes))
		for prefixIndex, prefix := range prefixes {
			addresses[prefixIndex] = connectip.Address{Prefix: prefix}
		}
		if _, err := connectip.MarshalCapsule(&connectip.AddressAssign{Addresses: addresses}, limits); err != nil {
			return fmt.Errorf("%w: Peer[%d].AssignedToPeer: %v", ErrInvalidManagerConfig, index, err)
		}
	}
	if routes := prefixesToRoutes(peer.RoutesToPeer()); len(routes) != 0 {
		if _, err := connectip.MarshalCapsule(&connectip.RouteAdvertisement{Routes: routes}, limits); err != nil {
			return fmt.Errorf("%w: Peer[%d].RoutesToPeer: %v", ErrInvalidManagerConfig, index, err)
		}
	}
	return nil
}

func (m *Manager) Events() <-chan transport.Event { return m.events }
func (m *Manager) Metrics() *Metrics              { return m.metrics }

func (m *Manager) ConfigFingerprint() [32]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.spec == nil {
		return [32]byte{}
	}
	return m.spec.resolved.Fingerprint()
}

func (m *Manager) ListenerAddr() net.Addr {
	m.mu.Lock()
	run := m.run
	m.mu.Unlock()
	if run == nil {
		return nil
	}
	run.resourceMu.Lock()
	defer run.resourceMu.Unlock()
	if run.listener == nil || run.listener.server == nil {
		return nil
	}
	return run.listener.server.Addr()
}

// ReloadConfig transactionally replaces the immutable catalog. Runtime peers
// are intentionally unchanged; the daemon subsequently applies its peer diff
// through RawDevice AddPeer, UpdatePeer, and RemovePeer.
func (m *Manager) ReloadConfig(resolved *config.ResolvedConfig) error {
	prepared, err := prepareRuntimeConfig(resolved, m.options)
	if err != nil {
		return err
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing || m.terminal {
		return transport.ErrClosed
	}
	if m.spec.resolved.Fingerprint() == prepared.resolved.Fingerprint() {
		return nil
	}
	if m.running {
		// Keepalives belong to dial peers. Listener QUIC configurations stay
		// independent of these changes, including in mixed-role runs.
		if !m.spec.resolved.EqualExceptKeepAlive(prepared.resolved) {
			return ErrManagerRunning
		}
		m.spec = prepared
		for id, peer := range m.peers {
			next := prepared.peers[id]
			peer.mu.Lock()
			keepAliveChanged := peer.spec.PersistentKeepalive() != next.PersistentKeepalive()
			ddnsChanged := peer.spec.DDNSInterval() != next.DDNSInterval()
			if keepAliveChanged || ddnsChanged {
				peer.spec = next
				if keepAliveChanged {
					peer.dialSettingsChanged()
				}
			}
			peer.catalogFingerprint = prepared.resolved.Fingerprint()
			peer.mu.Unlock()
			if ddnsChanged && !keepAliveChanged {
				peer.notifyDDNSConfigChanged()
			}
		}
		return nil
	}
	if err := validateReloadCompatibility(m.spec, prepared); err != nil {
		return err
	}
	m.resetLifecycleBacklog()
	m.spec = prepared
	if !m.markExplicit {
		m.socketMu.Lock()
		m.mark = prepared.interface_.FwMark()
		m.socketMu.Unlock()
	}
	return nil
}

func validateReloadCompatibility(current, next *runtimeConfig) error {
	if current == nil || next == nil {
		return fmt.Errorf("%w: missing runtime configuration", ErrIncompatibleReload)
	}
	if current.interface_.Name() != next.interface_.Name() {
		return fmt.Errorf("%w: Interface.Name changed", ErrIncompatibleReload)
	}
	if current.interface_.Table() != next.interface_.Table() {
		return fmt.Errorf("%w: Interface.Table changed", ErrIncompatibleReload)
	}
	if current.interface_.MTU() != next.interface_.MTU() {
		return fmt.Errorf("%w: Interface.MTU changed", ErrIncompatibleReload)
	}
	if !samePrefixSet(current.interface_.Addresses(), next.interface_.Addresses()) {
		return fmt.Errorf("%w: Interface.Address changed", ErrIncompatibleReload)
	}
	if current.transport.InboundQueueBytes() != next.transport.InboundQueueBytes() {
		return fmt.Errorf("%w: Transport.InboundQueueBytes changed", ErrIncompatibleReload)
	}
	return nil
}

func samePrefixSet(first, second []netip.Prefix) bool {
	if len(first) != len(second) {
		return false
	}
	remaining := make(map[netip.Prefix]int, len(first))
	for _, prefix := range first {
		remaining[prefix]++
	}
	for _, prefix := range second {
		count := remaining[prefix]
		if count == 0 {
			return false
		}
		if count == 1 {
			delete(remaining, prefix)
		} else {
			remaining[prefix] = count - 1
		}
	}
	return len(remaining) == 0
}

func validateDeviceConfig(device transport.DeviceConfig) error {
	if device.RunGeneration == 0 || device.TUNBatchSize <= 0 || device.TUNBatchSize > transport.MaxTUNBatchSize ||
		device.MaxInnerPacketSize < pmtu.MinimumIPv6InnerMTU || device.MaxInnerPacketSize > transport.MaxInnerPacketSize {
		return fmt.Errorf("%w: invalid device run configuration", ErrInvalidManagerConfig)
	}
	return nil
}

func (m *Manager) Start(parent context.Context, device transport.DeviceConfig) error {
	if parent == nil {
		parent = context.Background()
	}
	if err := parent.Err(); err != nil {
		return err
	}
	if err := validateDeviceConfig(device); err != nil {
		return err
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	if m.closing || m.terminal {
		m.mu.Unlock()
		return transport.ErrClosed
	}
	if m.running {
		m.mu.Unlock()
		return nil
	}
	spec := m.spec
	peers := make([]*managedPeer, 0, len(m.peers))
	for _, peer := range m.peers {
		peers = append(peers, peer)
	}
	m.nextRunID++
	runID := m.nextRunID
	m.mu.Unlock()

	pool := m.receivePool
	if pool == nil {
		var err error
		pool, err = transport.NewPacketPool(device.MaxInnerPacketSize)
		if err != nil {
			return err
		}
		m.receivePool = pool
	} else if pool.MaxPacketSize() != device.MaxInnerPacketSize {
		return fmt.Errorf("%w: MaxInnerPacketSize changed across manager runs", ErrInvalidManagerConfig)
	}
	limits, err := m.sessionLimits(spec, device)
	if err != nil {
		return err
	}
	runContext, cancel := context.WithCancel(parent)
	run := &managerRun{
		id:     runID,
		ctx:    runContext,
		cancel: cancel,
		device: device,
		spec:   spec,
		pool:   pool,
		limits: limits,
		epoch:  new(sendEpoch),
	}
	if err := m.prepareRunObservability(run); err != nil {
		cancel()
		return err
	}
	if err := m.startRunNetwork(run); err != nil {
		cancel()
		m.stopRunNetwork(run)
		return err
	}

	m.mu.Lock()
	if m.closing || m.terminal {
		m.mu.Unlock()
		cancel()
		m.stopRunNetwork(run)
		return transport.ErrClosed
	}
	m.run = run
	m.running = true
	m.mu.Unlock()

	if !m.startRunNetworkWorkers(run) {
		callbacks := m.stopLocked()
		m.submitCallbacks(callbacks)
		return context.Canceled
	}
	for _, peer := range peers {
		m.startPeerSupervisor(run, peer)
	}
	m.supervisors.Add(1)
	go m.superviseRun(run)
	return nil
}

func (m *Manager) sessionLimits(spec *runtimeConfig, device transport.DeviceConfig) (session.Limits, error) {
	limits := m.options.SessionLimits
	if limits == (session.Limits{}) {
		limits = session.DefaultLimits()
	}
	maxPacket := device.MaxInnerPacketSize
	if maxPacket > session.AbsoluteMaxPacketBytes {
		maxPacket = session.AbsoluteMaxPacketBytes
	}
	limits.MaxPacketBytes = maxPacket
	limits.MaxDatagramBytes = maxPacket + 16 // Context ID, FEC header, and probe margin.
	if limits.MaxDatagramBytes > session.AbsoluteMaxDatagramBytes {
		limits.MaxDatagramBytes = session.AbsoluteMaxDatagramBytes
	}
	capsuleLimits, err := configuredCapsuleLimits(m.options, spec.transport)
	if err != nil {
		return session.Limits{}, err
	}
	capsuleLimits.MaxStateBytes, err = sessionCapsuleStateLimit(capsuleLimits.MaxStateBytes, len(spec.peers))
	if err != nil {
		return session.Limits{}, err
	}
	limits.Capsule = capsuleLimits
	if err := limits.Validate(); err != nil {
		return session.Limits{}, fmt.Errorf("%w: %v", ErrInvalidManagerConfig, err)
	}
	return limits, nil
}

func (m *Manager) superviseRun(run *managerRun) {
	defer m.supervisors.Done()
	<-run.ctx.Done()
	m.opMu.Lock()
	m.mu.Lock()
	current := m.running && m.run == run && !m.closing && !m.terminal
	m.mu.Unlock()
	var callbacks transport.PacketReleaseCallbacks
	if current {
		callbacks = m.stopLocked()
	}
	m.opMu.Unlock()
	m.submitCallbacks(callbacks)
}

func (m *Manager) Stop() error {
	m.opMu.Lock()
	callbacks := m.stopLocked()
	m.opMu.Unlock()
	m.submitCallbacks(callbacks)
	return nil
}

func (m *Manager) stopLocked() transport.PacketReleaseCallbacks {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return transport.PacketReleaseCallbacks{}
	}
	run := m.run
	m.running = false
	m.run = nil
	epoch := run.epoch
	peers := make([]*managedPeer, 0, len(m.peers))
	for _, peer := range m.peers {
		peers = append(peers, peer)
	}
	m.mu.Unlock()

	run.beginStop()
	m.stopRunNetwork(run)
	if epoch != nil {
		epoch.inFlight.Wait()
	}
	run.wg.Wait()

	var callbacks transport.PacketReleaseCallbacks
	for _, peer := range peers {
		result, releases := peer.queue.DrainDeferred()
		callbacks.Append(releases.ReleaseDeferred())
		m.recordTXQueueDrops(peer.metrics, result)
		if peer.priorityQueue != nil {
			prioResult, prioReleases := peer.priorityQueue.DrainDeferred()
			callbacks.Append(prioReleases.ReleaseDeferred())
			m.recordTXQueueDrops(peer.metrics, prioResult)
		}
	}
	return callbacks
}

// peerTXQueueLimits splits a peer's total TX queue budget across its bulk and
// priority lanes while both lanes share one QueueBudget ceiling of total bytes.
// When total is at least 512 KiB, bulk is capped below total so control traffic
// (TCP SYN/ACK, DNS, ICMP) always retains dedicated headroom under saturation.
func peerTXQueueLimits(total int) (bulkMax, priorityMax int) {
	priorityMax = min(total, 1<<20)
	if total >= 512<<10 {
		reserve := min(total/8, 256<<10)
		return total - reserve, priorityMax
	}
	return total, priorityMax
}

func (m *Manager) AddPeer(id transport.PeerID, peerConfig transport.PeerConfig) error {
	if peerConfig.Incarnation == 0 {
		return ErrPeerIncarnationMismatch
	}
	queueLimit := peerConfig.QueueBytes()
	if queueLimit <= 0 || queueLimit > config.MaxQueueBytes {
		return transport.ErrInvalidQueueLimit
	}
	queueBudget, err := transport.NewQueueBudget(queueLimit)
	if err != nil {
		return err
	}
	bulkLimit, priorityLimit := peerTXQueueLimits(queueLimit)
	queue, err := transport.NewPacketQueueWithBudget(bulkLimit, queueBudget)
	if err != nil {
		return err
	}
	priorityQueue, err := transport.NewPacketQueueWithBudget(priorityLimit, queueBudget)
	if err != nil {
		queue.Close()
		return err
	}
	closeQueues := func() {
		queue.Close()
		priorityQueue.Close()
	}

	m.opMu.Lock()
	m.mu.Lock()
	if m.closing || m.terminal {
		m.mu.Unlock()
		m.opMu.Unlock()
		closeQueues()
		return transport.ErrClosed
	}
	if _, exists := m.peers[id]; exists {
		m.mu.Unlock()
		m.opMu.Unlock()
		closeQueues()
		return transport.ErrPeerExists
	}
	spec, exists := m.spec.peers[id]
	if !exists {
		m.mu.Unlock()
		m.opMu.Unlock()
		closeQueues()
		return ErrPeerNotInCatalog
	}
	if peerConfig.TxQueueBytes != spec.QueueBytes() {
		m.mu.Unlock()
		m.opMu.Unlock()
		closeQueues()
		return ErrPeerQueueMismatch
	}
	markers, markerErr := connectip.NewSessionMarkerSet(m.sessionMarkerLimit())
	if markerErr != nil {
		m.mu.Unlock()
		m.opMu.Unlock()
		closeQueues()
		return markerErr
	}
	peerMetrics := m.metrics.peer(id)
	peer := &managedPeer{
		id:                 id,
		queueBudget:        queueBudget,
		queue:              queue,
		priorityQueue:      priorityQueue,
		sendWake:           make(chan struct{}, 1),
		wakeDial:           make(chan struct{}, 1),
		ddnsWake:           make(chan struct{}, 1),
		metrics:            peerMetrics,
		markers:            markers,
		catalogFingerprint: m.spec.resolved.Fingerprint(),
		config:             peerConfig,
		spec:               spec,
		setup:              make(chan struct{}, 1),
	}
	m.metrics.bindPeerTXQueueWithPriority(id, peerMetrics, queue, priorityQueue)
	peer.lifetime, peer.lifetimeCancel = context.WithCancel(context.Background())
	m.peers[id] = peer
	run := m.run
	running := m.running
	m.mu.Unlock()
	if running {
		m.startPeerSupervisor(run, peer)
	}
	m.opMu.Unlock()
	return nil
}

func (m *Manager) sessionMarkerLimit() int {
	limits := m.options.SessionLimits
	if limits == (session.Limits{}) {
		return connectip.DefaultMetadataLimits().MaxSessionMarkers
	}
	return limits.Metadata.MaxSessionMarkers
}

func (m *Manager) UpdatePeer(id transport.PeerID, peerConfig transport.PeerConfig) error {
	if peerConfig.Incarnation == 0 {
		return ErrPeerIncarnationMismatch
	}
	queueLimit := peerConfig.QueueBytes()
	if queueLimit <= 0 || queueLimit > config.MaxQueueBytes {
		return transport.ErrInvalidQueueLimit
	}
	m.opMu.Lock()
	m.mu.Lock()
	if m.closing || m.terminal {
		m.mu.Unlock()
		m.opMu.Unlock()
		return transport.ErrClosed
	}
	peer := m.peers[id]
	if peer == nil {
		m.mu.Unlock()
		m.opMu.Unlock()
		return transport.ErrUnknownPeer
	}
	spec, exists := m.spec.peers[id]
	if !exists {
		m.mu.Unlock()
		m.opMu.Unlock()
		return ErrPeerNotInCatalog
	}
	if peerConfig.TxQueueBytes != spec.QueueBytes() {
		m.mu.Unlock()
		m.opMu.Unlock()
		return ErrPeerQueueMismatch
	}
	peer.mu.Lock()
	incarnation := peer.config.Incarnation
	peer.mu.Unlock()
	if peerConfig.Incarnation != incarnation {
		m.mu.Unlock()
		m.opMu.Unlock()
		return ErrPeerIncarnationMismatch
	}
	fingerprint := m.spec.resolved.Fingerprint()
	m.mu.Unlock()

	bulkLimit, priorityLimit := peerTXQueueLimits(queueLimit)
	if peer.queueBudget != nil {
		if err := peer.queueBudget.SetLimit(queueLimit); err != nil {
			m.opMu.Unlock()
			return err
		}
	}
	result, releases, err := peer.queue.SetMaxBytesDeferred(bulkLimit)
	if err != nil {
		m.opMu.Unlock()
		return err
	}
	callbacks := releases.ReleaseDeferred()
	if peer.priorityQueue != nil {
		prioResult, prioReleases, prioErr := peer.priorityQueue.SetMaxBytesDeferred(priorityLimit)
		if prioErr == nil {
			callbacks.Append(prioReleases.ReleaseDeferred())
			m.recordTXQueueDrops(peer.metrics, prioResult)
		}
	}
	peer.mu.Lock()
	if peer.config != peerConfig || peer.catalogFingerprint != fingerprint {
		peer.config = peerConfig
		peer.spec = spec
		peer.catalogFingerprint = fingerprint
		peer.dialSettingsChanged()
	}
	peer.mu.Unlock()
	m.recordTXQueueDrops(peer.metrics, result)
	m.opMu.Unlock()
	m.submitCallbacks(callbacks)
	return nil
}

func (m *Manager) RemovePeer(id transport.PeerID) error {
	m.opMu.Lock()
	m.mu.Lock()
	if m.closing || m.terminal {
		m.mu.Unlock()
		m.opMu.Unlock()
		return transport.ErrClosed
	}
	peer := m.peers[id]
	if peer == nil {
		m.mu.Unlock()
		m.opMu.Unlock()
		return transport.ErrUnknownPeer
	}
	delete(m.peers, id)
	peer.mu.Lock()
	peer.removed = true
	active := peer.active
	supervisorCancel := peer.supervisorCancel
	supervisorDone := peer.supervisorDone
	lifetimeCancel := peer.lifetimeCancel
	peer.mu.Unlock()
	m.mu.Unlock()
	if lifetimeCancel != nil {
		lifetimeCancel()
	}
	if supervisorCancel != nil {
		supervisorCancel()
	}
	if active != nil {
		active.cancel()
		_ = active.session.Close()
		<-active.done
	}
	if supervisorDone != nil {
		<-supervisorDone
	}
	peer.operations.Wait()
	result, releases := peer.queue.CloseDeferred()
	callbacks := releases.ReleaseDeferred()
	m.recordTXQueueDrops(peer.metrics, result)
	if peer.priorityQueue != nil {
		prioResult, prioReleases := peer.priorityQueue.CloseDeferred()
		callbacks.Append(prioReleases.ReleaseDeferred())
		m.recordTXQueueDrops(peer.metrics, prioResult)
	}
	peer.signalSend()
	m.metrics.RetirePeer(id)
	m.opMu.Unlock()
	m.submitCallbacks(callbacks)
	return nil
}

func (m *Manager) Send(id transport.PeerID, identity transport.SendIdentity, packet *transport.Packet) transport.SendResult {
	if packet == nil {
		return transport.SendResult{Status: transport.SendDroppedQueueFull, Err: transport.ErrNilPacket}
	}
	packetBytes := packet.Len()
	if packet.Released() {
		return transport.SendResult{
			Status:         transport.SendDroppedReleased,
			DroppedPackets: 1,
			DroppedBytes:   packetBytes,
			Err:            transport.ErrPacketReleased,
		}
	}

	m.mu.Lock()
	if m.closing || m.terminal {
		callbacks, _ := packet.ReleaseDeferred()
		m.mu.Unlock()
		m.submitCallbacks(callbacks)
		return transport.SendResult{Status: transport.SendDroppedClosed, DroppedPackets: 1, DroppedBytes: packetBytes, Err: transport.ErrClosed}
	}
	if !m.running || m.run == nil {
		callbacks, _ := packet.ReleaseDeferred()
		m.mu.Unlock()
		m.submitCallbacks(callbacks)
		return transport.SendResult{Status: transport.SendDroppedNotRunning, DroppedPackets: 1, DroppedBytes: packetBytes, Err: transport.ErrNotRunning}
	}
	peer := m.peers[id]
	if peer == nil {
		callbacks, _ := packet.ReleaseDeferred()
		m.mu.Unlock()
		m.submitCallbacks(callbacks)
		return transport.SendResult{Status: transport.SendDroppedUnknownPeer, DroppedPackets: 1, DroppedBytes: packetBytes, Err: transport.ErrUnknownPeer}
	}
	peer.mu.Lock()
	incarnation := peer.config.Incarnation
	peer.mu.Unlock()
	if identity.RunGeneration != m.run.device.RunGeneration || identity.Incarnation != incarnation {
		callbacks, _ := packet.ReleaseDeferred()
		m.mu.Unlock()
		m.submitCallbacks(callbacks)
		return transport.SendResult{
			Status:         transport.SendDroppedStaleIdentity,
			DroppedPackets: 1,
			DroppedBytes:   packetBytes,
			Err:            transport.ErrStaleIdentity,
		}
	}
	epoch := m.run.epoch
	epoch.inFlight.Add(1)
	packet.SetEnqueuedAt(m.options.Clock())
	targetQueue := peer.queue
	if peer.priorityQueue != nil && classifyL3Packet(packet.Bytes()) != l3ClassBulk {
		targetQueue = peer.priorityQueue
	}
	result, releases := targetQueue.EnqueueDeferred(packet)
	callbacks := releases.ReleaseDeferred()
	m.recordTXQueueDrops(peer.metrics, result)
	if result.Accepted {
		peer.signalSend()
	}
	epoch.inFlight.Done()
	m.mu.Unlock()
	m.submitCallbacks(callbacks)

	if !result.Accepted {
		if result.Reason == transport.QueueDropAlreadyReleased {
			return transport.SendResult{Status: transport.SendDroppedReleased, DroppedPackets: result.DroppedPackets, DroppedBytes: result.DroppedBytes, Err: transport.ErrPacketReleased}
		}
		return transport.SendResult{Status: transport.SendDroppedQueueFull, DroppedPackets: result.DroppedPackets, DroppedBytes: result.DroppedBytes}
	}
	return transport.SendResult{Status: transport.SendAccepted, DroppedPackets: result.DroppedPackets, DroppedBytes: result.DroppedBytes}
}

func (m *Manager) SendBatch(id transport.PeerID, identity transport.SendIdentity, packets []*transport.Packet) transport.BatchSendResult {
	if len(packets) == 0 {
		return transport.BatchSendResult{Status: transport.SendAccepted}
	}
	livePackets := 0
	releasedPackets := 0
	releasedBytes := 0
	for _, packet := range packets {
		if packet == nil {
			continue
		}
		if packet.Released() {
			releasedPackets++
			releasedBytes += packet.Len()
			continue
		}
		livePackets++
	}
	if livePackets == 0 {
		if releasedPackets != 0 {
			return transport.BatchSendResult{Status: transport.SendDroppedReleased, DroppedPackets: releasedPackets, DroppedBytes: releasedBytes, Err: transport.ErrPacketReleased}
		}
		return transport.BatchSendResult{Status: transport.SendDroppedQueueFull, Err: transport.ErrNilPacket}
	}

	m.mu.Lock()
	if m.closing || m.terminal {
		callbacks, droppedPackets, droppedBytes := releaseBatchDeferred(packets)
		m.mu.Unlock()
		m.submitCallbacks(callbacks)
		return transport.BatchSendResult{Status: transport.SendDroppedClosed, DroppedPackets: droppedPackets, DroppedBytes: droppedBytes, Err: transport.ErrClosed}
	}
	if !m.running || m.run == nil {
		callbacks, droppedPackets, droppedBytes := releaseBatchDeferred(packets)
		m.mu.Unlock()
		m.submitCallbacks(callbacks)
		return transport.BatchSendResult{Status: transport.SendDroppedNotRunning, DroppedPackets: droppedPackets, DroppedBytes: droppedBytes, Err: transport.ErrNotRunning}
	}
	peer := m.peers[id]
	if peer == nil {
		callbacks, droppedPackets, droppedBytes := releaseBatchDeferred(packets)
		m.mu.Unlock()
		m.submitCallbacks(callbacks)
		return transport.BatchSendResult{Status: transport.SendDroppedUnknownPeer, DroppedPackets: droppedPackets, DroppedBytes: droppedBytes, Err: transport.ErrUnknownPeer}
	}
	peer.mu.Lock()
	incarnation := peer.config.Incarnation
	peer.mu.Unlock()
	if identity.RunGeneration != m.run.device.RunGeneration || identity.Incarnation != incarnation {
		callbacks, droppedPackets, droppedBytes := releaseBatchDeferred(packets)
		m.mu.Unlock()
		m.submitCallbacks(callbacks)
		return transport.BatchSendResult{Status: transport.SendDroppedStaleIdentity, DroppedPackets: droppedPackets, DroppedBytes: droppedBytes, Err: transport.ErrStaleIdentity}
	}

	epoch := m.run.epoch
	epoch.inFlight.Add(1)
	now := m.options.Clock()
	hasPriority := false
	if peer.priorityQueue != nil {
		for _, packet := range packets {
			if packet != nil && !packet.Released() {
				packet.SetEnqueuedAt(now)
				if !hasPriority && classifyL3Packet(packet.Bytes()) != l3ClassBulk {
					hasPriority = true
				}
			}
		}
	} else {
		for _, packet := range packets {
			if packet != nil && !packet.Released() {
				packet.SetEnqueuedAt(now)
			}
		}
	}
	var queueResult transport.BatchEnqueueResult
	var callbacks transport.PacketReleaseCallbacks
	if !hasPriority {
		var releases transport.PacketReleases
		queueResult, releases = peer.queue.EnqueueBatchDeferred(packets)
		callbacks = releases.ReleaseDeferred()
	} else {
		var prioArr [transport.MaxTUNBatchSize]*transport.Packet
		var bulkArr [transport.MaxTUNBatchSize]*transport.Packet
		var prioSlice, bulkSlice []*transport.Packet
		if len(packets) <= len(prioArr) {
			prioSlice = prioArr[:0]
			bulkSlice = bulkArr[:0]
		} else {
			prioSlice = make([]*transport.Packet, 0, len(packets))
			bulkSlice = make([]*transport.Packet, 0, len(packets))
		}
		for _, packet := range packets {
			if packet != nil && !packet.Released() && classifyL3Packet(packet.Bytes()) != l3ClassBulk {
				prioSlice = append(prioSlice, packet)
			} else {
				bulkSlice = append(bulkSlice, packet)
			}
		}
		if len(prioSlice) > 0 {
			pr, pRel := peer.priorityQueue.EnqueueBatchDeferred(prioSlice)
			mergeBatchEnqueueResult(&queueResult, pr)
			callbacks.Append(pRel.ReleaseDeferred())
		}
		if len(bulkSlice) > 0 {
			br, bRel := peer.queue.EnqueueBatchDeferred(bulkSlice)
			mergeBatchEnqueueResult(&queueResult, br)
			callbacks.Append(bRel.ReleaseDeferred())
		}
	}
	m.recordTXBatchQueueDrops(peer.metrics, queueResult)
	if queueResult.AcceptedPackets != 0 {
		peer.signalSend()
	}
	epoch.inFlight.Done()
	m.mu.Unlock()
	m.submitCallbacks(callbacks)

	result := transport.BatchSendResult{
		AcceptedPackets: queueResult.AcceptedPackets,
		DroppedPackets:  queueResult.Dropped.Packets,
		DroppedBytes:    queueResult.Dropped.Bytes,
	}
	switch {
	case queueResult.AcceptedPackets != 0:
		result.Status = transport.SendAccepted
	case queueResult.AlreadyReleased.Packets != 0 && queueResult.AlreadyReleased.Packets == queueResult.Dropped.Packets:
		result.Status = transport.SendDroppedReleased
		result.Err = transport.ErrPacketReleased
	case queueResult.NilPackets == len(packets):
		result.Status = transport.SendDroppedQueueFull
		result.Err = transport.ErrNilPacket
	default:
		result.Status = transport.SendDroppedQueueFull
	}
	return result
}

func mergeBatchEnqueueResult(dst *transport.BatchEnqueueResult, src transport.BatchEnqueueResult) {
	dst.AcceptedPackets += src.AcceptedPackets
	dst.NilPackets += src.NilPackets
	dst.Dropped.Packets += src.Dropped.Packets
	dst.Dropped.Bytes += src.Dropped.Bytes
	dst.Oldest.Packets += src.Oldest.Packets
	dst.Oldest.Bytes += src.Oldest.Bytes
	dst.Tail.Packets += src.Tail.Packets
	dst.Tail.Bytes += src.Tail.Bytes
	dst.PacketTooLarge.Packets += src.PacketTooLarge.Packets
	dst.PacketTooLarge.Bytes += src.PacketTooLarge.Bytes
	dst.Closed.Packets += src.Closed.Packets
	dst.Closed.Bytes += src.Closed.Bytes
	dst.AlreadyReleased.Packets += src.AlreadyReleased.Packets
	dst.AlreadyReleased.Bytes += src.AlreadyReleased.Bytes
}

func releaseBatchDeferred(packets []*transport.Packet) (callbacks transport.PacketReleaseCallbacks, droppedPackets, droppedBytes int) {
	for _, packet := range packets {
		if packet == nil {
			continue
		}
		droppedPackets++
		droppedBytes += packet.Len()
		deferred, _ := packet.ReleaseDeferred()
		callbacks.Append(deferred)
	}
	return callbacks, droppedPackets, droppedBytes
}

func (m *Manager) recordTXQueueDrops(metrics *PeerMetrics, result transport.EnqueueResult) {
	if metrics == nil || result.DroppedPackets == 0 {
		return
	}
	metrics.txQueueDrops.Add(uint64(result.DroppedPackets))
	metrics.txQueueDropBytes.Add(uint64(result.DroppedBytes))
	if result.Reason == transport.QueueDropOldest || result.Reason == transport.QueueDropTail {
		metrics.txEnqueueOverflowDrops.Add(uint64(result.DroppedPackets))
	}
}

func (m *Manager) recordTXBatchQueueDrops(metrics *PeerMetrics, result transport.BatchEnqueueResult) {
	if metrics == nil {
		return
	}
	overflowPackets := result.Oldest.Packets + result.Tail.Packets
	if overflowPackets > 0 {
		metrics.txEnqueueOverflowDrops.Add(uint64(overflowPackets))
	}
	droppedPackets := overflowPackets + result.PacketTooLarge.Packets + result.Closed.Packets
	if droppedPackets == 0 {
		return
	}
	droppedBytes := result.Oldest.Bytes + result.Tail.Bytes + result.PacketTooLarge.Bytes + result.Closed.Bytes
	metrics.txQueueDrops.Add(uint64(droppedPackets))
	metrics.txQueueDropBytes.Add(uint64(droppedBytes))
}

func (m *Manager) emitContext(ctx context.Context, event transport.Event) bool {
	select {
	case m.events <- event:
		return true
	case <-ctx.Done():
	case <-m.closed:
	}
	m.submitCallbacks(event.ReleaseDeferred())
	return false
}

// emitSessionUp is the publication barrier for a new generation. Packet
// workers are started only after this event enters the public FIFO, so a
// consumer can never observe that generation's data before its Up transition.
func (m *Manager) emitSessionUp(ctx context.Context, event transport.Event) bool {
	if event.Type != transport.EventSessionUp || event.Incarnation == 0 {
		return false
	}
	select {
	case m.events <- event:
		m.lifecycleMu.Lock()
		m.lifecycleLastUp[event.PeerID] = event
		m.lifecycleSentUp[event.PeerID] = event
		m.lifecycleMu.Unlock()
		return true
	case <-ctx.Done():
	case <-m.closed:
	}
	return false
}

// emitLifecycle coalesces transitions by peer so lifecycle completion never
// depends on a public Events consumer. A pending Down is represented as an
// idempotent Up+Down pair, allowing it to clear any older delivered generation.
func (m *Manager) emitLifecycle(event transport.Event) bool {
	if event.Incarnation == 0 {
		return false
	}
	select {
	case <-m.closed:
		return false
	default:
	}
	m.lifecycleMu.Lock()
	select {
	case <-m.closed:
		m.lifecycleMu.Unlock()
		return false
	default:
	}
	m.lifecycleSequence++
	pending := pendingLifecycle{sequence: m.lifecycleSequence}
	switch event.Type {
	case transport.EventSessionUp:
		m.lifecycleLastUp[event.PeerID] = event
		pending.events[0] = event
		pending.count = 1
	case transport.EventSessionDown:
		up, ok := m.lifecycleLastUp[event.PeerID]
		if !ok || !sameLifecycleSession(up, event) {
			up = transport.Event{
				PeerID:        event.PeerID,
				RunGeneration: event.RunGeneration,
				Incarnation:   event.Incarnation,
				Generation:    event.Generation,
				Type:          transport.EventSessionUp,
				InnerMTU:      event.InnerMTU,
			}
		} else {
			delete(m.lifecycleLastUp, event.PeerID)
		}
		pending.events[0] = up
		pending.events[1] = event
		pending.count = 2
	default:
		m.lifecycleMu.Unlock()
		return false
	}
	m.lifecyclePending[event.PeerID] = pending
	m.lifecycleMu.Unlock()
	m.signalLifecycleRunner()
	return true
}

func (m *Manager) signalLifecycleRunner() {
	select {
	case m.lifecycleWake <- struct{}{}:
	default:
	}
}

func sameLifecycleSession(first, second transport.Event) bool {
	return first.PeerID == second.PeerID &&
		first.RunGeneration == second.RunGeneration &&
		first.Incarnation == second.Incarnation && first.Incarnation != 0 &&
		first.Generation == second.Generation && first.Generation != 0
}

func (m *Manager) runLifecycleEvents() {
	defer close(m.lifecycleDone)
	for {
		m.lifecycleMu.Lock()
		var id transport.PeerID
		var pending pendingLifecycle
		found := false
		for candidate, candidatePending := range m.lifecyclePending {
			id, pending, found = candidate, candidatePending, true
			break
		}
		m.lifecycleMu.Unlock()
		if !found {
			select {
			case <-m.lifecycleWake:
				continue
			case <-m.closed:
				return
			}
		}
		start := 0
		if pending.count == 2 {
			m.lifecycleMu.Lock()
			sent := m.lifecycleSentUp[id]
			m.lifecycleMu.Unlock()
			if sameLifecycleSession(sent, pending.events[0]) {
				start = 1
			}
		}
		for index := start; index < pending.count; index++ {
			select {
			case m.events <- pending.events[index]:
			case <-m.closed:
				return
			}
			m.lifecycleMu.Lock()
			switch pending.events[index].Type {
			case transport.EventSessionUp:
				m.lifecycleSentUp[id] = pending.events[index]
			case transport.EventSessionDown:
				sent := m.lifecycleSentUp[id]
				if sameLifecycleSession(sent, pending.events[index]) {
					delete(m.lifecycleSentUp, id)
				}
			}
			m.lifecycleMu.Unlock()
		}
		m.lifecycleMu.Lock()
		if current, ok := m.lifecyclePending[id]; ok && current.sequence == pending.sequence {
			delete(m.lifecyclePending, id)
		}
		m.lifecycleMu.Unlock()
	}
}

func (m *Manager) resetLifecycleBacklog() {
	m.lifecycleMu.Lock()
	clear(m.lifecyclePending)
	clear(m.lifecycleLastUp)
	clear(m.lifecycleSentUp)
	m.lifecycleMu.Unlock()
}

func (m *Manager) nextGeneration() (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessionGenerationExhausted {
		return 0, ErrGenerationExhausted
	}
	if m.lastSessionGeneration == ^uint64(0) {
		m.sessionGenerationExhausted = true
		return 0, ErrGenerationExhausted
	}
	m.lastSessionGeneration++
	return m.lastSessionGeneration, nil
}

func (m *Manager) newMasqueradeHandler(spec *runtimeConfig) (http.Handler, func()) {
	if spec == nil {
		return http.NotFoundHandler(), nil
	}
	if spec.masqueradeTarget == nil {
		return spec.masquerade, nil
	}
	target := *spec.masqueradeTarget
	bindInterface := spec.interface_.BindInterface()
	baseTransport, ok := http.DefaultTransport.(*http.Transport)
	var httpTransport *http.Transport
	if ok {
		httpTransport = baseTransport.Clone()
	} else {
		httpTransport = &http.Transport{
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
		}
	}
	httpTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mark := m.currentSocketMark()
		dialer := net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		if mark != 0 || bindInterface != "" {
			dialer.Control = func(_, _ string, raw syscall.RawConn) error {
				return applyStreamSocketOptions(raw, socketSettings{
					mark:          mark,
					bindInterface: bindInterface,
				})
			}
		}
		return dialer.DialContext(ctx, network, addr)
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&target)
		},
		Transport: httpTransport,
	}
	return proxy, httpTransport.CloseIdleConnections
}

// RecordPeerICMPPacketTooBig increments the per-peer synthetic ICMP PTB counter
// when RawDevice emits a Packet Too Big / Fragmentation Needed response.
func (m *Manager) RecordPeerICMPPacketTooBig(id transport.PeerID) {
	if m == nil {
		return
	}
	m.mu.Lock()
	peer := m.peers[id]
	m.mu.Unlock()
	if peer != nil && peer.metrics != nil {
		peer.metrics.icmpPacketTooBig.Add(1)
	}
}

// RecordPeerIPv4TxFragments increments the per-peer outbound IPv4 software
// fragmentation counter when RawDevice splits an oversized DF=0 datagram.
func (m *Manager) RecordPeerIPv4TxFragments(id transport.PeerID, count int) {
	if m == nil || count <= 0 {
		return
	}
	m.mu.Lock()
	peer := m.peers[id]
	m.mu.Unlock()
	if peer != nil && peer.metrics != nil {
		peer.metrics.ipv4TxFragments.Add(uint64(count))
	}
}

func (m *Manager) Close() error {
	m.closeOnce.Do(func() {
		m.closeErr = m.closeStructural()
		close(m.closeDone)
	})
	<-m.closeDone
	return m.closeErr
}

func (m *Manager) closeStructural() error {
	m.mu.Lock()
	m.closing = true
	close(m.closed)
	m.mu.Unlock()

	m.opMu.Lock()
	callbacks := m.stopLocked()
	m.mu.Lock()
	if m.terminal {
		m.mu.Unlock()
		m.opMu.Unlock()
		m.submitCallbacks(callbacks)
		return nil
	}
	m.terminal = true
	peers := make([]*managedPeer, 0, len(m.peers))
	for _, peer := range m.peers {
		peers = append(peers, peer)
	}
	m.peers = make(map[transport.PeerID]*managedPeer)
	m.mu.Unlock()
	for _, peer := range peers {
		peer.mu.Lock()
		peer.removed = true
		lifetimeCancel := peer.lifetimeCancel
		peer.mu.Unlock()
		if lifetimeCancel != nil {
			lifetimeCancel()
		}
		_, releases := peer.queue.CloseDeferred()
		callbacks.Append(releases.ReleaseDeferred())
		if peer.priorityQueue != nil {
			_, prioReleases := peer.priorityQueue.CloseDeferred()
			callbacks.Append(prioReleases.ReleaseDeferred())
		}
		peer.signalSend()
		m.metrics.RetirePeer(peer.id)
	}
	m.opMu.Unlock()
	m.supervisors.Wait()
	<-m.lifecycleDone
	close(m.events)
	m.submitCallbacks(callbacks)
	m.callbackMu.Lock()
	m.callbackStop = true
	m.callbackMu.Unlock()
	m.signalCallbackRunner()
	return nil
}

func (m *Manager) submitCallbacks(callbacks transport.PacketReleaseCallbacks) {
	if callbacks.Len() == 0 {
		return
	}
	m.callbackMu.Lock()
	if m.callbackStop {
		m.callbackMu.Unlock()
		callbacks.Run()
		return
	}
	m.callbackQueue = append(m.callbackQueue, callbacks)
	m.callbackMu.Unlock()
	m.signalCallbackRunner()
}

func (m *Manager) signalCallbackRunner() {
	select {
	case m.callbackWake <- struct{}{}:
	default:
	}
}

func (m *Manager) runReleaseCallbacks() {
	defer close(m.callbackDone)
	for {
		m.callbackMu.Lock()
		if len(m.callbackQueue) != 0 {
			callbacks := m.callbackQueue[0]
			m.callbackQueue[0] = transport.PacketReleaseCallbacks{}
			if len(m.callbackQueue) == 1 {
				m.callbackQueue = nil
			} else {
				m.callbackQueue = m.callbackQueue[1:]
			}
			m.callbackMu.Unlock()
			callbacks.Run()
			continue
		}
		stopped := m.callbackStop
		m.callbackMu.Unlock()
		if stopped {
			return
		}
		<-m.callbackWake
	}
}
