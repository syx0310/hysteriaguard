/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 HysteriaGuard Authors. All Rights Reserved.
 */

package device

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/icmp"
	"github.com/syx0310/hysteriaguard/transport/hysteria/ipv4frag"
	"github.com/syx0310/hysteriaguard/tun"
)

const (
	DefaultRawInboundQueueBytes = 4 << 20
	defaultICMPRatePerSecond    = 10
	defaultICMPBurst            = 20
	defaultICMPMaxPeers         = 4096
	defaultICMPMaxEntries       = 16_384
	maxRawPeers                 = 4096
	rawCallbackQueueLimit       = 4096
)

var (
	ErrRawDeviceClosed = errors.New("raw device is closed")
	ErrRawPeerExists   = errors.New("raw device peer already exists")
	ErrRawUnknownPeer  = errors.New("unknown raw device peer")
	ErrRawPeerLimit    = errors.New("raw device peer limit reached")
	ErrRawRunExhausted = errors.New("raw device run generation exhausted")
	ErrMalformedIP     = errors.New("malformed IP packet")
)

type RawDeviceConfig struct {
	// ManagedStart holds link-up events until an explicit Up, including after
	// an administrative Down while the daemon reconciles routes on reload.
	ManagedStart       bool
	MaxInnerPacketSize int
	InboundQueueBytes  int
	InterfaceAddresses []netip.Prefix
	ICMPLimiter        icmp.LimiterConfig
}

type rawLocalAddrs struct {
	ipv4, ipv6 netip.Addr
	all        []netip.Addr
}

type peerICMPMetricRecorder interface {
	RecordPeerICMPPacketTooBig(transport.PeerID)
}

type peerIPv4FragmentMetricRecorder interface {
	RecordPeerIPv4TxFragments(transport.PeerID, int)
}

type RawPeerConfig struct {
	// RequireSourceRoute checks inbound source ownership in the outbound routing table.
	RequireSourceRoute          bool
	Transport                   transport.PeerConfig
	OutboundRoutes              []netip.Prefix
	InboundSources              []netip.Prefix
	InboundRoutes               []RawInboundRoute
	AllowLinkLocal              bool
	AllowUninspectableFragments bool
}

type rawDeviceState uint32

const (
	rawDeviceDown rawDeviceState = iota
	rawDeviceUp
	rawDeviceClosed
)

type rawClimbTarget struct {
	mtu       int
	untilNano int64
}

type rawPeerCatalogEntry struct {
	incarnation uint64
	highWater   uint64
}

type rawWorker struct {
	device     *RawDevice
	registered bool
}

type rawOutboundSnapshot struct {
	peerID            transport.PeerID
	identity          transport.SendIdentity
	generation        uint64
	activeIncarnation uint64
	innerMTU          int
}

type rawOutboundPacketBatch struct {
	sender   transport.BatchSender
	peerID   transport.PeerID
	identity transport.SendIdentity
	packets  []*transport.Packet
}

func newRawOutboundPacketBatch(manager transport.Manager, capacity int) rawOutboundPacketBatch {
	sender, _ := manager.(transport.BatchSender)
	return rawOutboundPacketBatch{sender: sender, packets: make([]*transport.Packet, 0, capacity)}
}

func (b *rawOutboundPacketBatch) send(peerID transport.PeerID, identity transport.SendIdentity, packet *transport.Packet) {
	if b.sender == nil {
		return
	}
	if len(b.packets) != 0 && (b.peerID != peerID || b.identity != identity || (cap(b.packets) > 0 && len(b.packets) >= cap(b.packets))) {
		b.flush()
	}
	if len(b.packets) == 0 {
		b.peerID = peerID
		b.identity = identity
	}
	b.packets = append(b.packets, packet)
}

func (b *rawOutboundPacketBatch) flush() {
	if b.sender == nil || len(b.packets) == 0 {
		return
	}
	b.sender.SendBatch(b.peerID, b.identity, b.packets)
	clear(b.packets)
	b.packets = b.packets[:0]
}

// RawDevice routes complete IP packets between TUN and a transport.Manager.
// It starts no Noise, handshake, encryption, or decryption workers.
type RawDevice struct {
	tun        tun.Device
	transport  transport.Manager
	log        *Logger
	config     RawDeviceConfig
	pool       *transport.PacketPool
	tunAcquire rawTUNPacketAcquire
	inbound    *rawInboundQueue
	metrics    rawDeviceMetrics
	icmp       *icmp.Limiter
	localAddrs atomic.Pointer[rawLocalAddrs]
	policies   rawPolicies

	state struct {
		sync.Mutex
		value        atomic.Uint32
		permitLinkUp bool
	}
	writeGate sync.Mutex
	closing   atomic.Bool
	configMu  sync.RWMutex
	peers     map[transport.PeerID]RawPeerConfig
	catalogMu sync.Mutex
	catalog   map[transport.PeerID]*rawPeerCatalogEntry

	generationMu           sync.RWMutex
	generations            map[transport.PeerID]uint64
	activeIncarnations     map[transport.PeerID]uint64
	innerMTUs              map[transport.PeerID]int
	climbTargets           map[transport.PeerID]rawClimbTarget
	nextPeerIncarnation    atomic.Uint64
	incarnationExhausted   bool
	nextRunGeneration      atomic.Uint64
	runGenerationExhausted bool
	activeRunGeneration    atomic.Uint64

	ctx               context.Context
	cancel            context.CancelFunc
	workerMu          sync.Mutex
	wg                sync.WaitGroup
	callbackMu        sync.Mutex
	callbackCond      *sync.Cond
	callbackQueue     []transport.PacketReleaseCallbacks
	callbackQueued    int
	callbackClosing   bool
	callbackPublished bool
	closeOnce         sync.Once
	closeErr          error
	closeCallbacks    transport.PacketReleaseCallbacks
	closed            chan struct{}
}

func NewRawDevice(tunDevice tun.Device, manager transport.Manager, logger *Logger, config RawDeviceConfig) (*RawDevice, error) {
	return newRawDevice(tunDevice, manager, logger, config, nil)
}

func newRawDevice(tunDevice tun.Device, manager transport.Manager, logger *Logger, config RawDeviceConfig, tunAcquire rawTUNPacketAcquire) (*RawDevice, error) {
	if tunDevice == nil {
		return nil, errors.New("nil TUN device")
	}
	if manager == nil {
		return nil, errors.New("nil transport manager")
	}
	if logger == nil {
		logger = NewLogger(LogLevelSilent, "")
	}
	if config.MaxInnerPacketSize == 0 {
		config.MaxInnerPacketSize = transport.MaxInnerPacketSize
	}
	if config.MaxInnerPacketSize < 1280 {
		return nil, fmt.Errorf("raw device maximum inner packet size must be at least 1280")
	}
	if config.InboundQueueBytes == 0 {
		config.InboundQueueBytes = DefaultRawInboundQueueBytes
	}
	config.InterfaceAddresses = append([]netip.Prefix(nil), config.InterfaceAddresses...)
	pool, err := transport.NewPacketPool(config.MaxInnerPacketSize)
	if err != nil {
		return nil, err
	}
	if tunAcquire == nil {
		tunAcquire = pool.Acquire
	}
	inbound, err := newRawInboundQueue(config.InboundQueueBytes)
	if err != nil {
		return nil, err
	}
	localAddrs, err := buildRawLocalAddrs(config.InterfaceAddresses)
	if err != nil {
		return nil, err
	}
	limiterConfig := config.ICMPLimiter
	if limiterConfig.RatePerSecond == 0 && limiterConfig.Burst == 0 && limiterConfig.MaxPeers == 0 && limiterConfig.MaxEntries == 0 && limiterConfig.Clock == nil {
		limiterConfig = icmp.LimiterConfig{
			RatePerSecond: defaultICMPRatePerSecond,
			Burst:         defaultICMPBurst,
			MaxPeers:      defaultICMPMaxPeers,
			MaxEntries:    defaultICMPMaxEntries,
		}
	}
	icmpLimiter, err := icmp.NewLimiter(limiterConfig)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	device := &RawDevice{
		tun:                tunDevice,
		transport:          manager,
		log:                logger,
		config:             config,
		pool:               pool,
		tunAcquire:         tunAcquire,
		inbound:            inbound,
		icmp:               icmpLimiter,
		peers:              make(map[transport.PeerID]RawPeerConfig),
		catalog:            make(map[transport.PeerID]*rawPeerCatalogEntry),
		generations:        make(map[transport.PeerID]uint64),
		activeIncarnations: make(map[transport.PeerID]uint64),
		innerMTUs:          make(map[transport.PeerID]int),
		climbTargets:       make(map[transport.PeerID]rawClimbTarget),
		ctx:                ctx,
		cancel:             cancel,
		closed:             make(chan struct{}),
	}
	device.localAddrs.Store(localAddrs)
	device.state.permitLinkUp = !config.ManagedStart
	device.callbackCond = sync.NewCond(&device.callbackMu)
	device.state.value.Store(uint32(rawDeviceDown))

	device.wg.Add(4)
	go device.readTUN(&rawWorker{device: device, registered: true})
	go device.readTUNEvents(&rawWorker{device: device, registered: true})
	go device.readTransportEvents(&rawWorker{device: device, registered: true})
	go device.writeTUN(&rawWorker{device: device, registered: true})
	go device.runCallbackExecutor()
	return device, nil
}

func (w *rawWorker) unregister() {
	w.device.workerMu.Lock()
	if w.registered {
		w.registered = false
		w.device.wg.Done()
	}
	w.device.workerMu.Unlock()
}

func (w *rawWorker) registerIfOpen() bool {
	w.device.workerMu.Lock()
	if !w.device.closing.Load() && !w.registered {
		w.device.wg.Add(1)
		w.registered = true
	}
	registered := w.registered
	w.device.workerMu.Unlock()
	return registered
}

func (w *rawWorker) finish() {
	w.unregister()
}

func (w *rawWorker) submitCallbacks(callbacks transport.PacketReleaseCallbacks) bool {
	accepted, initiateClose := w.device.submitCallbacks(callbacks)
	return w.finishCallbackSubmission(accepted, initiateClose)
}

// submitTUNCallbacks releases resident read slots before a callback-overflow
// self-close can unregister this worker and publish RawDevice completion.
func (w *rawWorker) submitTUNCallbacks(callbacks transport.PacketReleaseCallbacks, batch *rawTUNReadBatch) bool {
	accepted, initiateClose := w.device.submitCallbacks(callbacks)
	if initiateClose {
		residentCallbacks := batch.releaseDeferred()
		_, _ = w.device.submitCallbacks(residentCallbacks)
	}
	return w.finishCallbackSubmission(accepted, initiateClose)
}

func (w *rawWorker) finishCallbackSubmission(accepted, initiateClose bool) bool {
	if initiateClose {
		w.unregister()
		_ = w.device.Close()
		return false
	}
	return accepted && !w.device.closing.Load()
}

func (w *rawWorker) runLifecycle(operation func() error) (error, bool) {
	w.unregister()
	err := operation()
	return err, w.registerIfOpen()
}

func (d *RawDevice) submitCallbacks(callbacks transport.PacketReleaseCallbacks) (accepted, initiateClose bool) {
	if callbacks.Len() == 0 {
		return true, false
	}
	d.callbackMu.Lock()
	if d.callbackClosing {
		if d.callbackPublished {
			d.callbackMu.Unlock()
			callbacks.Run()
			return false, false
		}
		d.closeCallbacks.Append(callbacks)
		d.callbackMu.Unlock()
		return false, false
	}
	if callbacks.Len() > rawCallbackQueueLimit-d.callbackQueued {
		d.callbackClosing = true
		for _, queued := range d.callbackQueue {
			d.closeCallbacks.Append(queued)
		}
		d.closeCallbacks.Append(callbacks)
		d.callbackQueue = nil
		d.callbackQueued = 0
		d.callbackCond.Broadcast()
		d.callbackMu.Unlock()
		return false, true
	}
	d.callbackQueue = append(d.callbackQueue, callbacks)
	d.callbackQueued += callbacks.Len()
	d.callbackCond.Signal()
	d.callbackMu.Unlock()
	return true, false
}

func (d *RawDevice) runCallbackExecutor() {
	for {
		d.callbackMu.Lock()
		for len(d.callbackQueue) == 0 && !d.callbackClosing {
			d.callbackCond.Wait()
		}
		if d.callbackClosing {
			d.callbackMu.Unlock()
			return
		}
		callbacks := d.callbackQueue[0]
		copy(d.callbackQueue, d.callbackQueue[1:])
		d.callbackQueue[len(d.callbackQueue)-1] = transport.PacketReleaseCallbacks{}
		d.callbackQueue = d.callbackQueue[:len(d.callbackQueue)-1]
		d.callbackQueued -= callbacks.Len()
		d.callbackMu.Unlock()
		callbacks.Run()
	}
}

func (d *RawDevice) stopCallbackExecutor() {
	d.callbackMu.Lock()
	if !d.callbackClosing {
		d.callbackClosing = true
		for _, callbacks := range d.callbackQueue {
			d.closeCallbacks.Append(callbacks)
		}
		d.callbackQueue = nil
		d.callbackQueued = 0
		d.callbackCond.Broadcast()
	}
	d.callbackMu.Unlock()
}

func (d *RawDevice) takeCloseCallbacks() transport.PacketReleaseCallbacks {
	d.callbackMu.Lock()
	callbacks := d.closeCallbacks
	d.closeCallbacks = transport.PacketReleaseCallbacks{}
	d.callbackPublished = true
	d.callbackMu.Unlock()
	return callbacks
}

// SetLocalAddresses atomically replaces the source addresses for synthetic ICMP
// and inbound local-interface source spoofing checks.
func (d *RawDevice) SetLocalAddresses(prefixes []netip.Prefix) error {
	localAddrs, err := buildRawLocalAddrs(prefixes)
	if err != nil {
		return err
	}
	d.localAddrs.Store(localAddrs)
	return nil
}

func buildRawLocalAddrs(prefixes []netip.Prefix) (*rawLocalAddrs, error) {
	var ipv4, ipv6 netip.Addr
	all := make([]netip.Addr, 0, len(prefixes))
	for _, prefix := range prefixes {
		if !prefix.IsValid() || prefix.Addr().Zone() != "" || prefix.Addr().Is4In6() || !connectip.IsValidUnicastSource(prefix.Addr()) {
			return nil, fmt.Errorf("invalid raw interface address %s", prefix)
		}
		addr := prefix.Addr()
		if !slices.Contains(all, addr) {
			all = append(all, addr)
		}
		if addr.Is4() && !ipv4.IsValid() {
			ipv4 = addr
		}
		if addr.Is6() && !ipv6.IsValid() {
			ipv6 = addr
		}
	}
	return &rawLocalAddrs{ipv4: ipv4, ipv6: ipv6, all: all}, nil
}

func rawLocalAddresses(prefixes []netip.Prefix) (netip.Addr, netip.Addr, error) {
	local, err := buildRawLocalAddrs(prefixes)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	return local.ipv4, local.ipv6, nil
}

func (d *RawDevice) isLocalInterfaceAddress(addr netip.Addr) bool {
	local := d.localAddrs.Load()
	return local != nil && slices.Contains(local.all, addr)
}

// BatchSize is deliberately a TUN-only capability. Raw packets never pass
// through conn.Bind, and each Manager owns its own network batching policy.
func (d *RawDevice) BatchSize() int {
	batch := d.tun.BatchSize()
	if batch < 1 {
		return 1
	}
	if batch > transport.MaxTUNBatchSize {
		return transport.MaxTUNBatchSize
	}
	return batch
}

func (d *RawDevice) deviceState() rawDeviceState {
	return rawDeviceState(d.state.value.Load())
}

func (d *RawDevice) isClosing() bool {
	return d.closing.Load() || d.deviceState() == rawDeviceClosed
}

func (d *RawDevice) Up() error { return d.up(false) }

func (d *RawDevice) up(linkEvent bool) error {
	d.state.Lock()
	defer d.state.Unlock()
	if d.closing.Load() {
		return ErrRawDeviceClosed
	}
	if linkEvent && !d.state.permitLinkUp {
		return nil
	}
	switch d.deviceState() {
	case rawDeviceClosed:
		return ErrRawDeviceClosed
	case rawDeviceUp:
		return nil
	}
	if d.runGenerationExhausted {
		return ErrRawRunExhausted
	}
	d.writeGate.Lock()
	runGeneration := d.nextRunGeneration.Add(1)
	if runGeneration == 0 {
		d.runGenerationExhausted = true
		d.writeGate.Unlock()
		return ErrRawRunExhausted
	}
	d.activeRunGeneration.Store(runGeneration)
	d.state.value.Store(uint32(rawDeviceUp))
	d.writeGate.Unlock()
	err := d.transport.Start(d.ctx, transport.DeviceConfig{
		MaxInnerPacketSize: d.config.MaxInnerPacketSize,
		TUNBatchSize:       d.BatchSize(),
		RunGeneration:      runGeneration,
	})
	if err != nil {
		d.writeGate.Lock()
		d.state.value.Store(uint32(rawDeviceDown))
		d.activeRunGeneration.Store(0)
		d.clearGenerationsLocked()
		d.writeGate.Unlock()
		_ = d.transport.Stop()
		return err
	}
	d.state.permitLinkUp = true
	return nil
}

func (d *RawDevice) Down() error { return d.down(false) }

func (d *RawDevice) down(linkEvent bool) error {
	callbacks, err := d.downDeferred(linkEvent)
	callbacks.Run()
	return err
}

func (d *RawDevice) downDeferred(linkEvent bool) (transport.PacketReleaseCallbacks, error) {
	d.state.Lock()
	if !linkEvent && d.config.ManagedStart {
		d.state.permitLinkUp = false
	}
	if d.isClosing() {
		d.state.Unlock()
		return transport.PacketReleaseCallbacks{}, nil
	}
	if d.deviceState() == rawDeviceDown {
		d.state.Unlock()
		return transport.PacketReleaseCallbacks{}, nil
	}
	d.writeGate.Lock()
	d.state.value.Store(uint32(rawDeviceDown))
	d.activeRunGeneration.Store(0)
	d.clearGenerationsLocked()
	d.writeGate.Unlock()
	err := d.transport.Stop()
	mutation, callbacks := d.inbound.drainDeferred()
	d.metrics.observeInboundQueue(mutation)
	d.state.Unlock()
	return callbacks, err
}

func (d *RawDevice) SetMark(mark uint32) error {
	if d.isClosing() {
		return ErrRawDeviceClosed
	}
	return d.transport.SetMark(mark)
}

func (d *RawDevice) AddPeer(id transport.PeerID, config RawPeerConfig) error {
	d.configMu.Lock()
	defer d.configMu.Unlock()
	if d.isClosing() {
		return ErrRawDeviceClosed
	}
	if _, exists := d.peers[id]; exists {
		return ErrRawPeerExists
	}
	prepared, err := prepareRawPolicy(config)
	if err != nil {
		return err
	}
	if prefix, conflict := d.policies.outboundConflict(id, prepared); conflict {
		return fmt.Errorf("%w: %s", ErrRawRouteConflict, prefix)
	}
	if d.incarnationExhausted {
		return ErrRawPeerLimit
	}
	d.catalogMu.Lock()
	if len(d.catalog) >= maxRawPeers {
		d.catalogMu.Unlock()
		return ErrRawPeerLimit
	}
	incarnation := d.nextPeerIncarnation.Add(1)
	if incarnation == 0 {
		d.incarnationExhausted = true
		d.catalogMu.Unlock()
		return ErrRawPeerLimit
	}
	config.Transport.Incarnation = incarnation
	d.catalog[id] = &rawPeerCatalogEntry{incarnation: incarnation}
	// A running Manager may publish SessionUp and Packet before AddPeer returns.
	// Publish inbound policy first; outbound sends in this window safely hit an
	// unknown Manager peer and are dropped with normal ownership transfer.
	d.policies.installPreparedPeer(id, prepared)
	d.catalogMu.Unlock()
	if err := d.transport.AddPeer(id, config.Transport); err != nil {
		d.catalogMu.Lock()
		entry := d.catalog[id]
		if entry != nil && entry.incarnation == incarnation {
			d.policies.removePeer(id)
			d.writeGate.Lock()
			d.generationMu.Lock()
			if d.activeIncarnations[id] == incarnation {
				delete(d.generations, id)
				delete(d.activeIncarnations, id)
				delete(d.innerMTUs, id)
			}
			d.generationMu.Unlock()
			d.writeGate.Unlock()
			delete(d.catalog, id)
		}
		d.catalogMu.Unlock()
		return err
	}
	d.peers[id] = cloneRawPeerConfig(config)
	return nil
}

func (d *RawDevice) UpdatePeer(id transport.PeerID, config RawPeerConfig) error {
	d.configMu.Lock()
	defer d.configMu.Unlock()
	if d.isClosing() {
		return ErrRawDeviceClosed
	}
	_, exists := d.peers[id]
	if !exists {
		return ErrRawUnknownPeer
	}
	prepared, err := prepareRawPolicy(config)
	if err != nil {
		return err
	}
	if prefix, conflict := d.policies.outboundConflict(id, prepared); conflict {
		return fmt.Errorf("%w: %s", ErrRawRouteConflict, prefix)
	}
	d.catalogMu.Lock()
	entry := d.catalog[id]
	if entry == nil {
		d.catalogMu.Unlock()
		return ErrRawUnknownPeer
	}
	config.Transport.Incarnation = entry.incarnation
	d.catalogMu.Unlock()
	if err := d.transport.UpdatePeer(id, config.Transport); err != nil {
		return err
	}
	d.policies.installPreparedPeer(id, prepared)
	d.peers[id] = cloneRawPeerConfig(config)
	return nil
}

func (d *RawDevice) RemovePeer(id transport.PeerID) error {
	d.configMu.Lock()
	defer d.configMu.Unlock()
	if d.isClosing() {
		return ErrRawDeviceClosed
	}
	if _, exists := d.peers[id]; !exists {
		return ErrRawUnknownPeer
	}
	if err := d.transport.RemovePeer(id); err != nil {
		return err
	}
	d.policies.removePeer(id)
	d.icmp.ResetPeer(id)
	d.catalogMu.Lock()
	delete(d.catalog, id)
	d.writeGate.Lock()
	d.generationMu.Lock()
	delete(d.generations, id)
	delete(d.activeIncarnations, id)
	delete(d.innerMTUs, id)
	delete(d.climbTargets, id)
	d.generationMu.Unlock()
	d.writeGate.Unlock()
	d.catalogMu.Unlock()
	delete(d.peers, id)
	return nil
}

func (d *RawDevice) SetPeerRoutes(id transport.PeerID, prefixes []netip.Prefix) error {
	d.configMu.Lock()
	defer d.configMu.Unlock()
	config, exists := d.peers[id]
	if !exists {
		return ErrRawUnknownPeer
	}
	if d.isClosing() {
		return ErrRawDeviceClosed
	}
	config.OutboundRoutes = append([]netip.Prefix(nil), prefixes...)
	prepared, err := prepareRawPolicy(config)
	if err != nil {
		return err
	}
	if prefix, conflict := d.policies.outboundConflict(id, prepared); conflict {
		return fmt.Errorf("%w: %s", ErrRawRouteConflict, prefix)
	}
	d.policies.installPreparedPeer(id, prepared)
	d.peers[id] = config
	return nil
}

func (d *RawDevice) SetInboundSourcePolicy(id transport.PeerID, prefixes []netip.Prefix) error {
	d.configMu.Lock()
	defer d.configMu.Unlock()
	config, exists := d.peers[id]
	if !exists {
		return ErrRawUnknownPeer
	}
	if d.isClosing() {
		return ErrRawDeviceClosed
	}
	config.InboundSources = append([]netip.Prefix(nil), prefixes...)
	prepared, err := prepareRawPolicy(config)
	if err != nil {
		return err
	}
	d.policies.installPreparedPeer(id, prepared)
	d.peers[id] = config
	return nil
}

func cloneRawPeerConfig(config RawPeerConfig) RawPeerConfig {
	config.OutboundRoutes = append([]netip.Prefix(nil), config.OutboundRoutes...)
	config.InboundSources = append([]netip.Prefix(nil), config.InboundSources...)
	config.InboundRoutes = append([]RawInboundRoute(nil), config.InboundRoutes...)
	return config
}

func appendPacketRelease(callbacks *transport.PacketReleaseCallbacks, packet *transport.Packet) {
	deferred, _ := packet.ReleaseDeferred()
	callbacks.Append(deferred)
}

type rawTUNPacketAcquire func(int) (*transport.Packet, error)

type rawTUNReadBatch struct {
	packets []*transport.Packet
	bufs    [][]byte
	sizes   []int
}

func newRawTUNReadBatch(batchSize int) *rawTUNReadBatch {
	return &rawTUNReadBatch{
		packets: make([]*transport.Packet, batchSize),
		bufs:    make([][]byte, batchSize),
		sizes:   make([]int, batchSize),
	}
}

func (b *rawTUNReadBatch) refill(packetSize int, acquire rawTUNPacketAcquire) error {
	for i, packet := range b.packets {
		if packet != nil {
			// TUN consumes a prefix of the batch, so vacant slots are always a
			// prefix as well. The remaining resident slots need no inspection.
			return nil
		}
		packet, err := acquire(packetSize)
		if err != nil {
			return err
		}
		b.packets[i] = packet
		b.bufs[i], _ = packet.Buffer()
	}
	return nil
}

// take transfers one TUN-populated slot to the caller. Every slot before the
// count returned by TUN is consumed even when later packet validation fails.
func (b *rawTUNReadBatch) take(index int) (*transport.Packet, int) {
	packet := b.packets[index]
	size := b.sizes[index]
	b.packets[index] = nil
	b.bufs[index] = nil
	b.sizes[index] = 0
	return packet, size
}

func (b *rawTUNReadBatch) releaseDeferred() (callbacks transport.PacketReleaseCallbacks) {
	for i, packet := range b.packets {
		if packet != nil {
			appendPacketRelease(&callbacks, packet)
		}
		b.packets[i] = nil
		b.bufs[i] = nil
		b.sizes[i] = 0
	}
	return callbacks
}

func (d *RawDevice) captureOutbound(destination netip.Addr, betweenRunReads func()) (rawOutboundSnapshot, bool) {
	runBefore := d.activeRunGeneration.Load()
	if runBefore == 0 {
		return rawOutboundSnapshot{}, false
	}
	if betweenRunReads != nil {
		betweenRunReads()
	}
	d.configMu.RLock()
	defer d.configMu.RUnlock()
	peerID, ok := d.policies.route(destination)
	if !ok {
		return rawOutboundSnapshot{}, false
	}
	peerConfig, ok := d.peers[peerID]
	if !ok {
		return rawOutboundSnapshot{}, false
	}
	generation, activeIncarnation, innerMTU := d.activeSession(peerID)
	runAfter := d.activeRunGeneration.Load()
	if runBefore != runAfter {
		return rawOutboundSnapshot{}, false
	}
	return rawOutboundSnapshot{
		peerID: peerID,
		identity: transport.SendIdentity{
			RunGeneration: runBefore,
			Incarnation:   peerConfig.Transport.Incarnation,
		},
		generation:        generation,
		activeIncarnation: activeIncarnation,
		innerMTU:          innerMTU,
	}, true
}

func (d *RawDevice) readTUN(worker *rawWorker) {
	defer worker.finish()
	batchSize := d.BatchSize()
	batch := newRawTUNReadBatch(batchSize)
	outbound := newRawOutboundPacketBatch(d.transport, batchSize)
	defer func() {
		worker.submitCallbacks(batch.releaseDeferred())
	}()

	for {
		var callbacks transport.PacketReleaseCallbacks
		if err := batch.refill(d.config.MaxInnerPacketSize, d.tunAcquire); err != nil {
			d.log.Errorf("Failed to allocate TUN packet: %v", err)
			return
		}
		count, readErr := d.tun.Read(batch.bufs, batch.sizes, transport.PacketHeadroom)
		if count < 0 || count > batchSize {
			readErr = fmt.Errorf("TUN returned invalid packet count %d", count)
			count = 0
		}
		for i := 0; i < count; i++ {
			packet, size := batch.take(i)
			if size <= 0 || size > d.config.MaxInnerPacketSize {
				appendPacketRelease(&callbacks, packet)
				continue
			}
			if err := packet.Truncate(size); err != nil {
				appendPacketRelease(&callbacks, packet)
				continue
			}
			_, destination, declaredLength, err := parseRawIPPacket(packet.Bytes())
			if err != nil {
				appendPacketRelease(&callbacks, packet)
				continue
			}
			if err := packet.Truncate(declaredLength); err != nil {
				appendPacketRelease(&callbacks, packet)
				continue
			}
			if _, err := connectip.ParseIPPacket(packet.Bytes(), connectip.IPParseLimits{
				MaxPacketBytes:      d.config.MaxInnerPacketSize,
				MaxExtensionHeaders: 16,
			}); err != nil {
				appendPacketRelease(&callbacks, packet)
				continue
			}
			packet.SetValidatedIP(true)
			snapshot, ok := d.captureOutbound(destination, nil)
			if !ok {
				appendPacketRelease(&callbacks, packet)
				continue
			}
			if snapshot.innerMTU > 0 && packet.Len() > snapshot.innerMTU {
				if ipv4frag.CanFragment(packet.Bytes(), snapshot.innerMTU) {
					if fragCallbacks, ok := d.sendFragmentedOutbound(snapshot.peerID, snapshot.identity, snapshot.innerMTU, packet.Bytes(), &outbound); ok {
						callbacks.Append(fragCallbacks)
						appendPacketRelease(&callbacks, packet)
						continue
					}
				}
				callbacks.Append(d.handleOutboundPacketTooLarge(
					snapshot.peerID,
					snapshot.identity.RunGeneration,
					snapshot.activeIncarnation,
					snapshot.generation,
					snapshot.innerMTU,
					packet,
				))
				continue
			}
			if outbound.sender != nil {
				outbound.send(snapshot.peerID, snapshot.identity, packet)
			} else {
				d.transport.Send(snapshot.peerID, snapshot.identity, packet)
			}
		}
		outbound.flush()
		if !worker.submitTUNCallbacks(callbacks, batch) {
			return
		}
		if readErr != nil {
			if errors.Is(readErr, tun.ErrTooManySegments) || errors.Is(readErr, tun.ErrPacketDrop) {
				continue
			}
			if !d.isClosing() && !errors.Is(readErr, os.ErrClosed) {
				d.log.Errorf("Failed to read packet from TUN device: %v", readErr)
				// This worker unregisters before recursively closing the device, so
				// release its resident slots before Close publishes completion.
				worker.submitCallbacks(batch.releaseDeferred())
				worker.unregister()
				_ = d.Close()
			}
			return
		}
	}
}

func (d *RawDevice) readTUNEvents(worker *rawWorker) {
	defer worker.finish()
	for event := range d.tun.Events() {
		if event&tun.EventUp != 0 {
			err, keepRunning := worker.runLifecycle(func() error { return d.up(true) })
			if err != nil && !errors.Is(err, ErrRawDeviceClosed) {
				d.log.Errorf("Failed to start raw device: %v", err)
			}
			if !keepRunning {
				return
			}
		}
		if event&tun.EventDown != 0 {
			err, keepRunning := worker.runLifecycle(func() error { return d.down(true) })
			if err != nil {
				d.log.Errorf("Failed to stop raw device: %v", err)
			}
			if !keepRunning {
				return
			}
		}
	}
}

func (d *RawDevice) readTransportEvents(worker *rawWorker) {
	defer worker.finish()
	for event := range d.transport.Events() {
		if !worker.submitCallbacks(d.handleTransportEvent(event)) {
			return
		}
	}
}

func (d *RawDevice) handleTransportEvent(event transport.Event) transport.PacketReleaseCallbacks {
	var callbacks transport.PacketReleaseCallbacks
	if event.RunGeneration == 0 || event.RunGeneration != d.activeRunGeneration.Load() {
		return event.ReleaseDeferred()
	}
	switch event.Type {
	case transport.EventSessionUp:
		callbacks.Append(event.ReleaseDeferred())
		d.acceptSessionUp(event)
	case transport.EventSessionDown:
		callbacks.Append(event.ReleaseDeferred())
		d.acceptSessionDown(event)
	case transport.EventPacket:
		if len(event.Packets) != 0 {
			callbacks.Append(event.ReleaseDeferred())
		} else {
			callbacks.Append(d.acceptTransportPacket(event))
		}
	case transport.EventPacketBatch:
		if event.Packet != nil {
			callbacks.Append(event.ReleaseDeferred())
		} else {
			callbacks.Append(d.acceptTransportPacketBatch(event))
		}
	case transport.EventPathMTUChanged:
		callbacks.Append(d.acceptPathMTU(event))
	case transport.EventOutboundPacketTooLarge:
		if len(event.Packets) != 0 {
			callbacks.Append(event.ReleaseDeferred())
		} else {
			callbacks.Append(d.acceptOutboundPacketTooLarge(event))
		}
	default:
		callbacks.Append(event.ReleaseDeferred())
	}
	return callbacks
}

func (d *RawDevice) acceptSessionUp(event transport.Event) {
	if event.Incarnation == 0 || event.Generation == 0 {
		return
	}
	d.catalogMu.Lock()
	entry := d.catalog[event.PeerID]
	if entry == nil || entry.incarnation != event.Incarnation || event.Generation <= entry.highWater {
		d.catalogMu.Unlock()
		return
	}
	entry.highWater = event.Generation
	d.writeGate.Lock()
	if event.RunGeneration == d.activeRunGeneration.Load() && d.deviceState() == rawDeviceUp {
		d.generationMu.Lock()
		d.generations[event.PeerID] = event.Generation
		d.activeIncarnations[event.PeerID] = event.Incarnation
		if validInnerMTU(event.InnerMTU, d.config.MaxInnerPacketSize) {
			d.innerMTUs[event.PeerID] = event.InnerMTU
			if event.TargetInnerMTU > event.InnerMTU && validInnerMTU(event.TargetInnerMTU, d.config.MaxInnerPacketSize) {
				d.climbTargets[event.PeerID] = rawClimbTarget{
					mtu:       event.TargetInnerMTU,
					untilNano: d.clockNow().Add(650 * time.Millisecond).UnixNano(),
				}
			} else {
				delete(d.climbTargets, event.PeerID)
			}
		} else {
			delete(d.innerMTUs, event.PeerID)
			delete(d.climbTargets, event.PeerID)
		}
		d.generationMu.Unlock()
	}
	d.writeGate.Unlock()
	d.catalogMu.Unlock()
}

func (d *RawDevice) acceptSessionDown(event transport.Event) {
	if event.Incarnation == 0 || event.Generation == 0 {
		return
	}
	d.catalogMu.Lock()
	entry := d.catalog[event.PeerID]
	if entry == nil || entry.incarnation != event.Incarnation {
		d.catalogMu.Unlock()
		return
	}
	if event.Generation > entry.highWater {
		entry.highWater = event.Generation
	}
	d.writeGate.Lock()
	d.generationMu.Lock()
	if d.activeIncarnations[event.PeerID] == event.Incarnation && d.generations[event.PeerID] == event.Generation {
		delete(d.generations, event.PeerID)
		delete(d.activeIncarnations, event.PeerID)
		delete(d.innerMTUs, event.PeerID)
		delete(d.climbTargets, event.PeerID)
	}
	d.generationMu.Unlock()
	d.writeGate.Unlock()
	d.catalogMu.Unlock()
}

func validInnerMTU(innerMTU, maximum int) bool {
	return innerMTU >= 1280 && innerMTU <= maximum
}

func (d *RawDevice) acceptPathMTU(event transport.Event) transport.PacketReleaseCallbacks {
	callbacks := event.ReleaseDeferred()
	d.updatePathMTU(event)
	return callbacks
}

func (d *RawDevice) updatePathMTU(event transport.Event) {
	if !validInnerMTU(event.InnerMTU, d.config.MaxInnerPacketSize) {
		return
	}
	d.generationMu.Lock()
	if d.activeIncarnations[event.PeerID] == event.Incarnation && event.Incarnation != 0 && d.generations[event.PeerID] == event.Generation && event.Generation != 0 {
		prev := d.innerMTUs[event.PeerID]
		d.innerMTUs[event.PeerID] = event.InnerMTU
		if climb, hasClimb := d.climbTargets[event.PeerID]; hasClimb {
			if event.InnerMTU >= climb.mtu || event.InnerMTU < prev || event.Type == transport.EventOutboundPacketTooLarge {
				delete(d.climbTargets, event.PeerID)
			}
		}
	}
	d.generationMu.Unlock()
}

func (d *RawDevice) acceptOutboundPacketTooLarge(event transport.Event) transport.PacketReleaseCallbacks {
	packet := event.Packet
	if packet == nil {
		return transport.PacketReleaseCallbacks{}
	}
	if !validInnerMTU(event.InnerMTU, d.config.MaxInnerPacketSize) || !d.sessionActive(event.PeerID, event.Incarnation, event.Generation) {
		callbacks, _ := packet.ReleaseDeferred()
		return callbacks
	}
	d.updatePathMTU(event)
	return d.handleOutboundPacketTooLarge(event.PeerID, event.RunGeneration, event.Incarnation, event.Generation, event.InnerMTU, packet)
}

func (d *RawDevice) handleOutboundPacketTooLarge(id transport.PeerID, runGeneration, incarnation, generation uint64, innerMTU int, packet *transport.Packet) (callbacks transport.PacketReleaseCallbacks) {
	defer appendPacketRelease(&callbacks, packet)
	if packet.Released() || runGeneration == 0 || runGeneration != d.activeRunGeneration.Load() || !d.sessionActive(id, incarnation, generation) || packet.Len() <= innerMTU {
		return callbacks
	}
	bytes := packet.Bytes()
	if len(bytes) == 0 {
		return callbacks
	}
	if ipv4frag.CanFragment(bytes, innerMTU) {
		identity := transport.SendIdentity{
			RunGeneration: runGeneration,
			Incarnation:   incarnation,
		}
		if fragCallbacks, sent := d.sendFragmentedOutbound(id, identity, innerMTU, bytes, nil); sent {
			callbacks.Append(fragCallbacks)
			return callbacks
		}
	}
	local := d.localAddrs.Load()
	localSource := local.ipv6
	if bytes[0]>>4 == 4 {
		localSource = local.ipv4
	}
	if !localSource.IsValid() {
		return callbacks
	}
	response, err := icmp.LimitedPacketTooBig(d.icmp, id, bytes, innerMTU, localSource)
	if err != nil {
		return callbacks
	}
	control, err := d.pool.Copy(response)
	if err != nil {
		return callbacks
	}
	mutation, queueCallbacks := d.inbound.enqueueDeferred(rawInboundPacket{
		peerID:        id,
		runGeneration: runGeneration,
		incarnation:   incarnation,
		generation:    generation,
		packet:        control,
	})
	d.metrics.observeInboundQueue(mutation)
	if mutation.AcceptedPackets > 0 {
		if recorder, ok := d.transport.(peerICMPMetricRecorder); ok {
			recorder.RecordPeerICMPPacketTooBig(id)
		}
	}
	callbacks.Append(queueCallbacks)
	return callbacks
}

func (d *RawDevice) sendFragmentedOutbound(
	id transport.PeerID,
	identity transport.SendIdentity,
	innerMTU int,
	ipPacket []byte,
	outbound *rawOutboundPacketBatch,
) (callbacks transport.PacketReleaseCallbacks, ok bool) {
	frags, err := ipv4frag.Fragment(ipPacket, innerMTU)
	if err != nil || len(frags) == 0 {
		return callbacks, false
	}
	useRightSized := d.pool == nil || d.pool.MaxPacketSize() > 2*innerMTU
	pooled := make([]*transport.Packet, 0, len(frags))
	for _, f := range frags {
		var pkt *transport.Packet
		if useRightSized {
			pkt = transport.NewPacketCopy(f)
		} else {
			var copyErr error
			pkt, copyErr = d.pool.Copy(f)
			if copyErr != nil {
				for _, p := range pooled {
					appendPacketRelease(&callbacks, p)
				}
				return callbacks, false
			}
		}
		pooled = append(pooled, pkt)
	}
	if outbound != nil && outbound.sender != nil {
		for _, pkt := range pooled {
			outbound.send(id, identity, pkt)
		}
	} else if batchSender, hasBatch := d.transport.(transport.BatchSender); hasBatch {
		batchSender.SendBatch(id, identity, pooled)
	} else {
		for _, pkt := range pooled {
			d.transport.Send(id, identity, pkt)
		}
	}
	if rec, hasRec := d.transport.(peerIPv4FragmentMetricRecorder); hasRec {
		rec.RecordPeerIPv4TxFragments(id, len(pooled))
	}
	return callbacks, true
}

func (d *RawDevice) acceptTransportPacket(event transport.Event) (callbacks transport.PacketReleaseCallbacks) {
	var packets [1]*transport.Packet
	packets[0] = event.Packet
	callbacks.Append(d.acceptTransportPackets(event, packets[:]))
	return callbacks
}

func (d *RawDevice) acceptTransportPacketBatch(event transport.Event) (callbacks transport.PacketReleaseCallbacks) {
	if len(event.Packets) == 0 || len(event.Packets) > transport.MaxTUNBatchSize {
		for _, packet := range event.Packets {
			appendPacketRelease(&callbacks, packet)
		}
		return callbacks
	}
	callbacks.Append(d.acceptTransportPackets(event, event.Packets))
	return callbacks
}

// acceptTransportPackets validates the shared session identity once, then
// consumes every packet independently before one raw queue admission.
func (d *RawDevice) acceptTransportPackets(event transport.Event, packets []*transport.Packet) (callbacks transport.PacketReleaseCallbacks) {
	if event.RunGeneration == 0 || event.RunGeneration != d.activeRunGeneration.Load() || d.isClosing() || d.deviceState() != rawDeviceUp || !d.sessionActive(event.PeerID, event.Incarnation, event.Generation) {
		for _, packet := range packets {
			appendPacketRelease(&callbacks, packet)
		}
		return callbacks
	}
	var accepted [transport.MaxTUNBatchSize]rawInboundPacket
	acceptedCount := 0
	if len(packets) > len(accepted) {
		for _, packet := range packets {
			appendPacketRelease(&callbacks, packet)
		}
		return callbacks
	}
	for _, packet := range packets {
		if packet == nil || packet.Released() {
			continue
		}
		info, err := connectip.ParseIPPacket(packet.Bytes(), connectip.IPParseLimits{
			MaxPacketBytes:      d.config.MaxInnerPacketSize,
			MaxExtensionHeaders: 16,
		})
		if err != nil || d.isLocalInterfaceAddress(info.Source) || !d.policies.permitsPacket(event.PeerID, info) {
			appendPacketRelease(&callbacks, packet)
			continue
		}
		if err := packet.Truncate(info.TotalLength); err != nil {
			appendPacketRelease(&callbacks, packet)
			continue
		}
		if packet.Headroom() != transport.PacketHeadroom {
			copyPacket, err := d.pool.Copy(packet.Bytes())
			appendPacketRelease(&callbacks, packet)
			if err != nil {
				continue
			}
			packet = copyPacket
		}
		accepted[acceptedCount] = rawInboundPacket{
			peerID:        event.PeerID,
			runGeneration: event.RunGeneration,
			incarnation:   event.Incarnation,
			generation:    event.Generation,
			packet:        packet,
		}
		acceptedCount++
	}
	if acceptedCount == 0 {
		return callbacks
	}
	mutation, queueCallbacks := d.inbound.enqueueBatchDeferred(accepted[:acceptedCount])
	d.metrics.observeInboundQueue(mutation)
	callbacks.Append(queueCallbacks)
	return callbacks
}

func (d *RawDevice) sessionActive(id transport.PeerID, incarnation, generation uint64) bool {
	d.generationMu.RLock()
	active := d.activeIncarnations[id] == incarnation && incarnation != 0 && d.generations[id] == generation && generation != 0
	d.generationMu.RUnlock()
	return active
}

func (d *RawDevice) generationActive(id transport.PeerID, generation uint64) bool {
	d.generationMu.RLock()
	active := d.activeIncarnations[id] != 0 && d.generations[id] == generation && generation != 0
	d.generationMu.RUnlock()
	return active
}

func (d *RawDevice) clockNow() time.Time {
	if d.config.ICMPLimiter.Clock != nil {
		return d.config.ICMPLimiter.Clock()
	}
	return time.Now()
}

func (d *RawDevice) activeSession(id transport.PeerID) (uint64, uint64, int) {
	d.generationMu.RLock()
	generation := d.generations[id]
	incarnation := d.activeIncarnations[id]
	innerMTU := d.innerMTUs[id]
	climb, hasClimb := d.climbTargets[id]
	d.generationMu.RUnlock()
	if hasClimb && climb.mtu > innerMTU && d.clockNow().UnixNano() < climb.untilNano {
		innerMTU = climb.mtu
	}
	return generation, incarnation, innerMTU
}

// clearGenerationsLocked invalidates packets already dequeued by the writer.
// The caller must hold writeGate.
func (d *RawDevice) clearGenerationsLocked() {
	d.generationMu.Lock()
	clear(d.generations)
	clear(d.activeIncarnations)
	clear(d.innerMTUs)
	clear(d.climbTargets)
	d.generationMu.Unlock()
}

func (d *RawDevice) writeTUN(worker *rawWorker) {
	defer worker.finish()
	batchSize := d.BatchSize()
	items := make([]rawInboundPacket, batchSize)
	bufs := make([][]byte, 0, batchSize)
	for {
		count := d.inbound.dequeueBatch(d.ctx, items)
		if count == 0 {
			return
		}

		var writeItems []rawInboundPacket
		var callbacks transport.PacketReleaseCallbacks
		writeItems, bufs, callbacks = d.beginTUNWrite(items[:count], bufs)
		written := 0
		var err error
		if len(bufs) != 0 {
			written, err = d.tun.Write(bufs, transport.PacketHeadroom)
		}
		callbacks = d.completeTUNWrite(writeItems, written, err, callbacks)
		if err != nil && !d.isClosing() && !errors.Is(err, os.ErrClosed) {
			d.log.Errorf("Failed to write raw packet to TUN device: %v", err)
		}
		clear(items[:count])
		bufs = bufs[:0]
		if !worker.submitCallbacks(callbacks) {
			return
		}
	}
}

// beginTUNWrite is the TUN-write linearization point. Packets returned from
// this method were committed while the device and generation were current.
// Down and session replacement prevent later commits, but do not wait for or
// attempt to revoke a tun.Write that was already committed.
func (d *RawDevice) beginTUNWrite(items []rawInboundPacket, bufs [][]byte) ([]rawInboundPacket, [][]byte, transport.PacketReleaseCallbacks) {
	d.writeGate.Lock()
	d.generationMu.RLock()
	var callbacks transport.PacketReleaseCallbacks
	var stalePackets, staleBytes, notRunningPackets, notRunningBytes int
	writeItems := items[:0]
	if !d.closing.Load() && d.deviceState() == rawDeviceUp {
		for _, item := range items {
			if item.runGeneration == d.activeRunGeneration.Load() && item.runGeneration != 0 &&
				d.activeIncarnations[item.peerID] == item.incarnation && item.incarnation != 0 &&
				d.generations[item.peerID] == item.generation && item.generation != 0 {
				writeItems = append(writeItems, item)
			} else {
				stalePackets++
				staleBytes += item.packet.Len()
				appendPacketRelease(&callbacks, item.packet)
			}
		}
	} else {
		for _, item := range items {
			notRunningPackets++
			notRunningBytes += item.packet.Len()
			appendPacketRelease(&callbacks, item.packet)
		}
	}
	for _, item := range writeItems {
		buffer, offset := item.packet.Buffer()
		if offset != transport.PacketHeadroom {
			panic("raw packet reached TUN writer without required headroom")
		}
		bufs = append(bufs, buffer)
	}
	d.generationMu.RUnlock()
	d.writeGate.Unlock()
	d.metrics.observeTUNRejected(stalePackets, staleBytes, notRunningPackets, notRunningBytes)
	return writeItems, bufs, callbacks
}

type rawTUNWriteAccounting struct {
	consumed  int
	dropped   int
	ambiguous int
}

// completeTUNWrite accounts only results proven by the Device API, then
// releases every submitted Packet exactly once. Consumed means accepted by the
// platform Device implementation; it does not claim delivery into the kernel.
func (d *RawDevice) completeTUNWrite(items []rawInboundPacket, written int, writeErr error, callbacks transport.PacketReleaseCallbacks) transport.PacketReleaseCallbacks {
	accounting := classifyTUNWriteResult(written, len(items), writeErr)
	consumedPackets, consumedBytes := rawInboundPacketStats(items[:accounting.consumed])
	droppedPackets, droppedBytes := rawInboundPacketStats(items[accounting.consumed : accounting.consumed+accounting.dropped])
	ambiguousPackets, ambiguousBytes := rawInboundPacketStats(items[len(items)-accounting.ambiguous:])
	d.metrics.observeTUNWrite(consumedPackets, consumedBytes, droppedPackets, droppedBytes, ambiguousPackets, ambiguousBytes)
	for _, item := range items {
		appendPacketRelease(&callbacks, item.packet)
	}
	return callbacks
}

func classifyTUNWriteResult(written, submitted int, writeErr error) rawTUNWriteAccounting {
	if writeErr != nil || written < 0 {
		return rawTUNWriteAccounting{ambiguous: submitted}
	}
	if written > submitted {
		// Upstream tun_linux returns a successful byte count rather than a
		// packet count. A nil error proves the entire submitted batch was
		// consumed, but says nothing about subsequent kernel delivery.
		return rawTUNWriteAccounting{consumed: submitted}
	}
	return rawTUNWriteAccounting{consumed: written, dropped: submitted - written}
}

func rawInboundPacketStats(items []rawInboundPacket) (packets, bytes int) {
	for _, item := range items {
		if item.packet == nil {
			continue
		}
		packets++
		bytes += item.packet.Len()
	}
	return packets, bytes
}

func parseRawIPPacket(packet []byte) (source, destination netip.Addr, length int, err error) {
	if len(packet) == 0 {
		return source, destination, 0, ErrMalformedIP
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return source, destination, 0, ErrMalformedIP
		}
		headerLength := int(packet[0]&0xf) * 4
		length = int(binary.BigEndian.Uint16(packet[2:4]))
		if headerLength < 20 || length < headerLength || length > len(packet) {
			return source, destination, 0, ErrMalformedIP
		}
		source = netip.AddrFrom4([4]byte(packet[12:16]))
		destination = netip.AddrFrom4([4]byte(packet[16:20]))
		return source, destination, length, nil
	case 6:
		if len(packet) < 40 {
			return source, destination, 0, ErrMalformedIP
		}
		payloadLength := int(binary.BigEndian.Uint16(packet[4:6]))
		// IPv6 jumbograms use a zero payload length with a Jumbo Payload
		// option. This transport intentionally supports only regular IPv6
		// packets, so trailing bytes with a zero length must not be truncated
		// and accepted as an empty packet.
		if payloadLength == 0 && len(packet) > 40 {
			return source, destination, 0, ErrMalformedIP
		}
		length = 40 + payloadLength
		if length < 40 || length > len(packet) {
			return source, destination, 0, ErrMalformedIP
		}
		source = netip.AddrFrom16([16]byte(packet[8:24]))
		destination = netip.AddrFrom16([16]byte(packet[24:40]))
		return source, destination, length, nil
	default:
		return source, destination, 0, ErrMalformedIP
	}
}

func (d *RawDevice) Close() error {
	owner := false
	d.closeOnce.Do(func() {
		owner = true
		// A committed TUN write may still be blocked. Close TUN first so the
		// writer can return without coupling lifecycle locks to kernel I/O.
		d.workerMu.Lock()
		d.closing.Store(true)
		d.workerMu.Unlock()
		d.stopCallbackExecutor()
		if err := d.tun.Close(); err != nil {
			d.closeErr = errors.Join(d.closeErr, err)
		}
		if err := d.transport.Stop(); err != nil {
			d.closeErr = errors.Join(d.closeErr, err)
		}
		if err := d.transport.Close(); err != nil {
			d.closeErr = errors.Join(d.closeErr, err)
		}
		d.cancel()
		mutation, callbacks := d.inbound.closeDeferred()
		d.metrics.observeInboundQueue(mutation)
		_, _ = d.submitCallbacks(callbacks)
		d.configMu.Lock()
		d.catalogMu.Lock()
		d.state.Lock()
		d.writeGate.Lock()
		d.activeRunGeneration.Store(0)
		d.clearGenerationsLocked()
		d.state.value.Store(uint32(rawDeviceClosed))
		d.writeGate.Unlock()
		d.state.Unlock()
		clear(d.catalog)
		d.catalogMu.Unlock()
		d.configMu.Unlock()
		d.wg.Wait()
		close(d.closed)
	})
	<-d.closed
	if owner {
		d.takeCloseCallbacks().Run()
	}
	return d.closeErr
}

func (d *RawDevice) Wait() <-chan struct{} { return d.closed }

// MetricsSnapshot returns a lock-free snapshot of final inbound queue
// admission, drop reasons, occupancy, and lifetime high-water marks.
func (d *RawDevice) MetricsSnapshot() RawDeviceMetricsSnapshot {
	if d == nil {
		return RawDeviceMetricsSnapshot{}
	}
	return d.metrics.snapshot(d.inbound)
}
