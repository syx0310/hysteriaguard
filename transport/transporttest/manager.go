/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 HysteriaGuard Authors. All Rights Reserved.
 */

// Package transporttest provides an in-memory authenticated raw packet
// transport. It exercises the same ownership and generation rules as a network
// Manager without adding a private wire format.
package transporttest

import (
	"context"
	"errors"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/transport"
)

type Options struct {
	EventBuffer      int
	UnbufferedEvents bool
}

type peerLink struct {
	remote       *Manager
	remotePeerID transport.PeerID
}

type peer struct {
	config     transport.PeerConfig
	queue      *transport.PacketQueue
	generation uint64
	active     bool
	link       peerLink
	delay      time.Duration
	cancel     context.CancelFunc
	quiesced   chan struct{}
	done       chan struct{}
}

// lifecycleCompletion separates ownership completion from user callbacks. A
// peer closes quiesced only after its held packet is marked released, while
// queue releases are marked by prepare before opMu is dropped. Lifecycle
// events are then published before any deferred callbacks run.
type lifecycleCompletion struct {
	releases  []transport.PacketReleases
	callbacks transport.PacketReleaseCallbacks
	workers   []<-chan struct{}
	events    []transport.Event
}

func (c *lifecycleCompletion) append(other lifecycleCompletion) {
	c.releases = append(c.releases, other.releases...)
	c.callbacks.Append(other.callbacks)
	c.workers = append(c.workers, other.workers...)
	c.events = append(c.events, other.events...)
}

func (c *lifecycleCompletion) prepare(manager *Manager) {
	for _, packets := range c.releases {
		c.callbacks.Append(packets.ReleaseDeferred())
	}
	c.releases = nil
	for _, event := range c.events {
		_, callbacks := manager.emitBestEffort(event, true)
		c.callbacks.Append(callbacks)
	}
	c.events = nil
}

func (c lifecycleCompletion) finish() {
	c.callbacks.Run()
	for _, done := range c.workers {
		if done != nil {
			<-done
		}
	}
}

// sendEpoch is created for exactly one Start / Stop run. Add is serialized by
// Manager.mu before Stop makes the run non-running, so Wait can never race with
// an Add that started from zero.
type sendEpoch struct {
	inFlight sync.WaitGroup
}

// Manager is safe for concurrent use.
type Manager struct {
	opMu    sync.Mutex
	eventMu sync.Mutex
	mu      sync.Mutex

	peers          map[transport.PeerID]*peer
	lastGeneration map[transport.PeerID]uint64
	events         chan transport.Event
	closed         chan struct{}

	running           bool
	closing           bool
	terminal          bool
	runCtx            context.Context
	runStop           context.CancelFunc
	runID             uint64
	runGeneration     uint64
	nextRunGeneration uint64
	sendEpoch         *sendEpoch
	mark              uint32

	producers      sync.WaitGroup
	supervisors    sync.WaitGroup
	closeOnce      sync.Once
	closeDone      chan struct{}
	closeErr       error
	closeCallbacks transport.PacketReleaseCallbacks

	beforeSendEnqueue   func()
	beforePeerDequeue   func()
	afterPeerDequeue    func()
	beforeSuperviseStop func()
}

var _ transport.Manager = (*Manager)(nil)

func NewManager(options Options) *Manager {
	eventBuffer := options.EventBuffer
	if eventBuffer <= 0 && !options.UnbufferedEvents {
		eventBuffer = 1024
	}
	return &Manager{
		peers:          make(map[transport.PeerID]*peer),
		lastGeneration: make(map[transport.PeerID]uint64),
		events:         make(chan transport.Event, eventBuffer),
		closed:         make(chan struct{}),
		closeDone:      make(chan struct{}),
	}
}

func (m *Manager) Events() <-chan transport.Event { return m.events }

func (m *Manager) acquireProducer() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing || m.terminal {
		return false
	}
	m.producers.Add(1)
	return true
}

func (m *Manager) emitAcquired(event transport.Event) bool {
	m.eventMu.Lock()
	emitted := m.emitAcquiredLocked(context.Background(), event)
	var callbacks transport.PacketReleaseCallbacks
	if !emitted && event.Packet != nil {
		callbacks, _ = event.Packet.ReleaseDeferred()
	}
	m.producers.Done()
	m.eventMu.Unlock()
	callbacks.Run()
	return emitted
}

func (m *Manager) emitAcquiredContext(ctx context.Context, event transport.Event) bool {
	m.eventMu.Lock()
	emitted := m.emitAcquiredLocked(ctx, event)
	m.producers.Done()
	m.eventMu.Unlock()
	return emitted
}

func (m *Manager) emitAcquiredLocked(ctx context.Context, event transport.Event) bool {
	select {
	case m.events <- event:
		return true
	case <-m.closed:
		return false
	case <-ctx.Done():
		return false
	}
}

func (m *Manager) emit(event transport.Event) bool {
	if !m.acquireProducer() {
		if event.Packet != nil {
			event.Packet.Release()
		}
		return false
	}
	return m.emitAcquired(event)
}

func (m *Manager) Start(parent context.Context, config transport.DeviceConfig) error {
	if parent == nil {
		parent = context.Background()
	}
	if err := parent.Err(); err != nil {
		return err
	}
	m.opMu.Lock()
	var completion lifecycleCompletion
	defer func() {
		completion.prepare(m)
		m.opMu.Unlock()
		completion.finish()
	}()
	if err := parent.Err(); err != nil {
		return err
	}
	// Once running becomes visible, packet events must not overtake the
	// SessionUp events and a consumer must be able to Send immediately.
	m.eventMu.Lock()

	m.mu.Lock()
	if m.closing || m.terminal {
		m.mu.Unlock()
		m.eventMu.Unlock()
		return transport.ErrClosed
	}
	if m.running {
		m.mu.Unlock()
		m.eventMu.Unlock()
		return nil
	}
	runCtx, runStop := context.WithCancel(parent)
	m.runCtx = runCtx
	m.runStop = runStop
	m.sendEpoch = new(sendEpoch)
	m.runID++
	runID := m.runID
	runGeneration := config.RunGeneration
	if runGeneration == 0 {
		m.nextRunGeneration++
		runGeneration = m.nextRunGeneration
	} else if runGeneration > m.nextRunGeneration {
		m.nextRunGeneration = runGeneration
	}
	m.runGeneration = runGeneration
	upEvents := make([]transport.Event, 0, len(m.peers))
	for id, peer := range m.peers {
		m.lastGeneration[id]++
		peer.generation = m.lastGeneration[id]
		peer.active = true
		upEvents = append(upEvents, transport.Event{
			PeerID:        id,
			RunGeneration: runGeneration,
			Incarnation:   peer.config.Incarnation,
			Generation:    peer.generation,
			Type:          transport.EventSessionUp,
		})
	}
	m.running = true
	for id, peer := range m.peers {
		m.startPeerLocked(id, peer, runCtx)
	}
	m.mu.Unlock()

	for _, event := range upEvents {
		if !m.acquireProducer() {
			runStop()
			m.eventMu.Unlock()
			completion.append(m.stopLocked(false))
			return transport.ErrClosed
		}
		emitted := m.emitAcquiredLocked(runCtx, event)
		m.producers.Done()
		if !emitted {
			m.eventMu.Unlock()
			completion.append(m.stopLocked(false))
			if err := runCtx.Err(); err != nil {
				return err
			}
			return transport.ErrClosed
		}
	}
	m.eventMu.Unlock()
	m.supervisors.Add(1)
	go m.superviseRun(runCtx, runID)
	return nil
}

func (m *Manager) superviseRun(ctx context.Context, runID uint64) {
	<-ctx.Done()

	m.mu.Lock()
	shouldStop := !m.closing && !m.terminal && m.running && m.runID == runID
	m.mu.Unlock()
	if !shouldStop {
		m.supervisors.Done()
		return
	}
	m.mu.Lock()
	beforeStop := m.beforeSuperviseStop
	m.mu.Unlock()
	if beforeStop != nil {
		beforeStop()
	}

	m.opMu.Lock()
	m.mu.Lock()
	shouldStop = !m.closing && !m.terminal && m.running && m.runID == runID
	m.mu.Unlock()
	var completion lifecycleCompletion
	if shouldStop {
		completion = m.stopLocked(true)
	}
	completion.prepare(m)
	m.opMu.Unlock()
	// A deferred packet callback may synchronously Close the Manager. Retire the
	// supervisor before invoking it so Close cannot wait on this goroutine.
	m.supervisors.Done()
	completion.finish()
}

func (m *Manager) startPeerLocked(id transport.PeerID, peer *peer, runCtx context.Context) {
	m.startPeerAfterLocked(id, peer, runCtx, nil)
}

func (m *Manager) startPeerAfterLocked(id transport.PeerID, peer *peer, runCtx context.Context, predecessorDone <-chan struct{}) {
	ctx, cancel := context.WithCancel(runCtx)
	quiesced := make(chan struct{})
	done := make(chan struct{})
	peer.cancel = cancel
	peer.quiesced = quiesced
	peer.done = done
	generation := peer.generation
	go m.runPeer(ctx, id, generation, peer, predecessorDone, quiesced, done)
}

func (m *Manager) runPeer(ctx context.Context, id transport.PeerID, generation uint64, peer *peer, predecessorDone <-chan struct{}, quiesced, done chan struct{}) {
	isQuiesced := false
	quiesce := func() {
		if !isQuiesced {
			close(quiesced)
			isQuiesced = true
		}
	}
	defer func() {
		quiesce()
		close(done)
	}()
	if predecessorDone != nil {
		select {
		case <-predecessorDone:
		case <-ctx.Done():
			return
		}
	}
	for {
		m.mu.Lock()
		beforeDequeue := m.beforePeerDequeue
		m.mu.Unlock()
		if beforeDequeue != nil {
			beforeDequeue()
		}
		packet, ok := peer.queue.Dequeue(ctx)
		if !ok {
			return
		}
		m.mu.Lock()
		afterDequeue := m.afterPeerDequeue
		m.mu.Unlock()
		if afterDequeue != nil {
			afterDequeue()
		}

		m.mu.Lock()
		active := m.running && peer.active && peer.generation == generation
		link := peer.link
		delay := peer.delay
		m.mu.Unlock()
		if !active || link.remote == nil {
			m.releasePeerPacket(id, generation, peer, done, quiesced, quiesce, packet)
			return
		}
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				m.releasePeerPacket(id, generation, peer, done, quiesced, quiesce, packet)
				return
			case <-timer.C:
			}
		}
		if !link.remote.deliver(ctx, link.remotePeerID, packet) {
			m.releasePeerPacket(id, generation, peer, done, quiesced, quiesce, packet)
			return
		}
	}
}

func (m *Manager) releasePeerPacket(id transport.PeerID, generation uint64, peer *peer, done, quiesced chan struct{}, quiesce func(), packet *transport.Packet) {
	callbacks, _ := packet.ReleaseDeferred()
	m.mu.Lock()
	if m.running && !m.closing && !m.terminal && peer.active && peer.generation == generation && peer.quiesced == quiesced {
		// The successor waits for this callback to finish during normal operation,
		// while an already-canceled run retires it immediately. The latter keeps a
		// callback-owned lifecycle call from waiting on its own done channel.
		m.startPeerAfterLocked(id, peer, m.runCtx, done)
	}
	m.mu.Unlock()

	// No Manager or queue state is touched after this barrier. The packet is
	// already released, so lifecycle callers can publish completion before this
	// potentially reentrant callback returns.
	quiesce()
	callbacks.Run()
}

// deliver transfers packet ownership to the event consumer only on true.
func (m *Manager) deliver(ctx context.Context, id transport.PeerID, packet *transport.Packet) bool {
	m.mu.Lock()
	peer, ok := m.peers[id]
	if !ok || !m.running || !peer.active || m.closing || m.terminal {
		m.mu.Unlock()
		return false
	}
	generation := peer.generation
	incarnation := peer.config.Incarnation
	runGeneration := m.runGeneration
	m.producers.Add(1)
	m.mu.Unlock()
	return m.emitAcquiredContext(ctx, transport.Event{
		PeerID:        id,
		RunGeneration: runGeneration,
		Incarnation:   incarnation,
		Generation:    generation,
		Type:          transport.EventPacket,
		Packet:        packet,
	})
}

func (m *Manager) Stop() error {
	m.opMu.Lock()
	completion := m.stopLocked(true)
	completion.prepare(m)
	m.opMu.Unlock()
	completion.finish()
	return nil
}

func (m *Manager) stopLocked(emitDown bool) lifecycleCompletion {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return lifecycleCompletion{}
	}
	m.running = false
	epoch := m.sendEpoch
	m.sendEpoch = nil
	if m.runStop != nil {
		m.runStop()
	}
	type stoppedPeer struct {
		id            transport.PeerID
		runGeneration uint64
		incarnation   uint64
		generation    uint64
		queue         *transport.PacketQueue
		quiesced      chan struct{}
		done          chan struct{}
	}
	stopped := make([]stoppedPeer, 0, len(m.peers))
	for id, peer := range m.peers {
		peer.active = false
		if peer.cancel != nil {
			peer.cancel()
		}
		stopped = append(stopped, stoppedPeer{
			id:            id,
			runGeneration: m.runGeneration,
			incarnation:   peer.config.Incarnation,
			generation:    peer.generation,
			queue:         peer.queue,
			quiesced:      peer.quiesced,
			done:          peer.done,
		})
	}
	m.mu.Unlock()
	if epoch != nil {
		epoch.inFlight.Wait()
	}

	completion := lifecycleCompletion{
		releases: make([]transport.PacketReleases, 0, len(stopped)),
		workers:  make([]<-chan struct{}, 0, len(stopped)),
	}
	for _, peer := range stopped {
		if peer.quiesced != nil {
			<-peer.quiesced
		}
		_, packets := peer.queue.DrainDeferred()
		completion.releases = append(completion.releases, packets)
		completion.workers = append(completion.workers, peer.done)
	}
	if emitDown {
		for _, peer := range stopped {
			completion.events = append(completion.events, transport.Event{
				PeerID:        peer.id,
				RunGeneration: peer.runGeneration,
				Incarnation:   peer.incarnation,
				Generation:    peer.generation,
				Type:          transport.EventSessionDown,
			})
		}
	}
	return completion
}

// emitBestEffort publishes lifecycle notifications without allowing an
// unconsumed/full Events channel to hold lifecycle locks or block Close.
func (m *Manager) emitBestEffort(event transport.Event, allowDuringClose bool) (bool, transport.PacketReleaseCallbacks) {
	m.mu.Lock()
	if m.terminal || m.closing && !allowDuringClose {
		var callbacks transport.PacketReleaseCallbacks
		if event.Packet != nil {
			callbacks, _ = event.Packet.ReleaseDeferred()
		}
		m.mu.Unlock()
		return false, callbacks
	}
	m.producers.Add(1)
	m.mu.Unlock()
	emitted := false
	if allowDuringClose {
		select {
		case m.events <- event:
			emitted = true
		default:
		}
	} else {
		select {
		case m.events <- event:
			emitted = true
		case <-m.closed:
		default:
		}
	}
	var callbacks transport.PacketReleaseCallbacks
	if !emitted && event.Packet != nil {
		callbacks, _ = event.Packet.ReleaseDeferred()
	}
	m.producers.Done()
	return emitted, callbacks
}

func (m *Manager) AddPeer(id transport.PeerID, config transport.PeerConfig) error {
	m.opMu.Lock()
	var completion lifecycleCompletion
	defer func() {
		completion.prepare(m)
		m.opMu.Unlock()
		completion.finish()
	}()
	queue, err := transport.NewPacketQueue(config.QueueBytes())
	if err != nil {
		return err
	}

	m.eventMu.Lock()
	m.mu.Lock()
	if m.closing || m.terminal {
		m.mu.Unlock()
		m.eventMu.Unlock()
		_, packets := queue.CloseDeferred()
		completion.releases = append(completion.releases, packets)
		return transport.ErrClosed
	}
	if _, ok := m.peers[id]; ok {
		m.mu.Unlock()
		m.eventMu.Unlock()
		_, packets := queue.CloseDeferred()
		completion.releases = append(completion.releases, packets)
		return transport.ErrPeerExists
	}
	peer := &peer{config: config, queue: queue}
	m.peers[id] = peer
	running := m.running
	if running {
		m.lastGeneration[id]++
		peer.generation = m.lastGeneration[id]
		peer.active = true
		m.startPeerLocked(id, peer, m.runCtx)
	}
	m.mu.Unlock()

	if running {
		if !m.acquireProducer() {
			m.eventMu.Unlock()
			completion.append(m.rollbackPeerAdd(id, peer))
			return transport.ErrClosed
		}
		emitted := m.emitAcquiredLocked(m.runCtx, transport.Event{PeerID: id, RunGeneration: m.runGeneration, Incarnation: peer.config.Incarnation, Generation: peer.generation, Type: transport.EventSessionUp})
		m.producers.Done()
		if !emitted {
			m.eventMu.Unlock()
			completion.append(m.rollbackPeerAdd(id, peer))
			if err := m.runCtx.Err(); err != nil {
				return err
			}
			return transport.ErrClosed
		}
	}
	m.eventMu.Unlock()
	return nil
}

func (m *Manager) rollbackPeerAdd(id transport.PeerID, peer *peer) lifecycleCompletion {
	m.mu.Lock()
	if m.peers[id] == peer {
		delete(m.peers, id)
	}
	peer.active = false
	if peer.cancel != nil {
		peer.cancel()
	}
	quiesced := peer.quiesced
	done := peer.done
	m.mu.Unlock()
	if quiesced != nil {
		<-quiesced
	}
	_, releases := peer.queue.CloseDeferred()
	return lifecycleCompletion{releases: []transport.PacketReleases{releases}, workers: []<-chan struct{}{done}}
}

func (m *Manager) UpdatePeer(id transport.PeerID, config transport.PeerConfig) error {
	m.opMu.Lock()
	m.mu.Lock()
	if m.closing || m.terminal {
		m.mu.Unlock()
		m.opMu.Unlock()
		return transport.ErrClosed
	}
	peer, ok := m.peers[id]
	if !ok {
		m.mu.Unlock()
		m.opMu.Unlock()
		return transport.ErrUnknownPeer
	}
	peer.config = config
	m.mu.Unlock()
	_, releases, err := peer.queue.SetMaxBytesDeferred(config.QueueBytes())
	callbacks := releases.ReleaseDeferred()
	m.opMu.Unlock()
	callbacks.Run()
	return err
}

func (m *Manager) RemovePeer(id transport.PeerID) error {
	m.opMu.Lock()
	m.mu.Lock()
	if m.closing || m.terminal {
		m.mu.Unlock()
		m.opMu.Unlock()
		return transport.ErrClosed
	}
	peer, ok := m.peers[id]
	if !ok {
		m.mu.Unlock()
		m.opMu.Unlock()
		return transport.ErrUnknownPeer
	}
	delete(m.peers, id)
	wasActive := peer.active
	peer.active = false
	if peer.cancel != nil {
		peer.cancel()
	}
	generation := peer.generation
	incarnation := peer.config.Incarnation
	quiesced := peer.quiesced
	done := peer.done
	m.mu.Unlock()
	if quiesced != nil {
		<-quiesced
	}
	_, releases := peer.queue.CloseDeferred()
	callbacks := releases.ReleaseDeferred()
	if wasActive {
		_, eventCallbacks := m.emitBestEffort(transport.Event{PeerID: id, RunGeneration: m.runGeneration, Incarnation: incarnation, Generation: generation, Type: transport.EventSessionDown}, true)
		callbacks.Append(eventCallbacks)
	}
	m.opMu.Unlock()
	callbacks.Run()
	if done != nil {
		<-done
	}
	return nil
}

func (m *Manager) Send(id transport.PeerID, identity transport.SendIdentity, packet *transport.Packet) transport.SendResult {
	if packet == nil {
		return transport.SendResult{Status: transport.SendDroppedQueueFull, Err: transport.ErrNilPacket}
	}
	if packet.Released() {
		return transport.SendResult{
			Status:         transport.SendDroppedReleased,
			DroppedPackets: 1,
			DroppedBytes:   packet.Len(),
			Err:            transport.ErrPacketReleased,
		}
	}
	m.mu.Lock()
	if m.closing || m.terminal {
		callbacks, _ := packet.ReleaseDeferred()
		m.mu.Unlock()
		callbacks.Run()
		return transport.SendResult{Status: transport.SendDroppedClosed, DroppedPackets: 1, DroppedBytes: packet.Len(), Err: transport.ErrClosed}
	}
	if !m.running {
		callbacks, _ := packet.ReleaseDeferred()
		m.mu.Unlock()
		callbacks.Run()
		return transport.SendResult{Status: transport.SendDroppedNotRunning, DroppedPackets: 1, DroppedBytes: packet.Len(), Err: transport.ErrNotRunning}
	}
	peer, ok := m.peers[id]
	if !ok || !peer.active {
		callbacks, _ := packet.ReleaseDeferred()
		m.mu.Unlock()
		callbacks.Run()
		return transport.SendResult{Status: transport.SendDroppedUnknownPeer, DroppedPackets: 1, DroppedBytes: packet.Len(), Err: transport.ErrUnknownPeer}
	}
	if identity.RunGeneration != m.runGeneration || identity.Incarnation != peer.config.Incarnation {
		droppedBytes := packet.Len()
		callbacks, _ := packet.ReleaseDeferred()
		m.mu.Unlock()
		callbacks.Run()
		return transport.SendResult{
			Status:         transport.SendDroppedStaleIdentity,
			DroppedPackets: 1,
			DroppedBytes:   droppedBytes,
			Err:            transport.ErrStaleIdentity,
		}
	}
	queue := peer.queue
	epoch := m.sendEpoch
	beforeEnqueue := m.beforeSendEnqueue
	epoch.inFlight.Add(1)
	m.mu.Unlock()
	if beforeEnqueue != nil {
		beforeEnqueue()
	}
	result, releases := queue.EnqueueDeferred(packet)
	callbacks := releases.ReleaseDeferred()
	// Stop is allowed to drain only after this queue mutation is visible. Drop
	// ownership is released before the in-flight registration ends; callbacks
	// run later so they can synchronously call Stop or Close.
	epoch.inFlight.Done()
	callbacks.Run()
	if !result.Accepted {
		if result.Reason == transport.QueueDropAlreadyReleased {
			return transport.SendResult{
				Status:         transport.SendDroppedReleased,
				DroppedPackets: result.DroppedPackets,
				DroppedBytes:   result.DroppedBytes,
				Err:            transport.ErrPacketReleased,
			}
		}
		return transport.SendResult{
			Status:         transport.SendDroppedQueueFull,
			DroppedPackets: result.DroppedPackets,
			DroppedBytes:   result.DroppedBytes,
		}
	}
	return transport.SendResult{
		Status:         transport.SendAccepted,
		DroppedPackets: result.DroppedPackets,
		DroppedBytes:   result.DroppedBytes,
	}
}

func (m *Manager) SetMark(mark uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing || m.terminal {
		return transport.ErrClosed
	}
	m.mark = mark
	return nil
}

func (m *Manager) Close() error {
	owner := false
	m.closeOnce.Do(func() {
		owner = true
		m.mu.Lock()
		m.closing = true
		close(m.closed)
		m.mu.Unlock()
		m.closeErr, m.closeCallbacks = m.close()
		close(m.closeDone)
	})
	<-m.closeDone
	if owner {
		// closeDone means all Manager-owned packets are already marked released.
		// The owner then runs callbacks; recursive Close calls can return from the
		// completed structural close without waiting on their own callback frame.
		callbacks := m.closeCallbacks
		m.closeCallbacks = transport.PacketReleaseCallbacks{}
		callbacks.Run()
	}
	return m.closeErr
}

func (m *Manager) close() (error, transport.PacketReleaseCallbacks) {
	m.opMu.Lock()
	m.mu.Lock()
	if m.terminal {
		m.mu.Unlock()
		m.opMu.Unlock()
		return nil, transport.PacketReleaseCallbacks{}
	}
	m.mu.Unlock()
	completion := m.stopLocked(false)
	completion.prepare(m)
	m.mu.Lock()
	m.terminal = true
	peers := make([]*peer, 0, len(m.peers))
	for _, peer := range m.peers {
		peers = append(peers, peer)
	}
	m.mu.Unlock()
	for _, peer := range peers {
		_, packets := peer.queue.CloseDeferred()
		completion.callbacks.Append(packets.ReleaseDeferred())
	}
	m.opMu.Unlock()

	m.supervisors.Wait()
	m.producers.Wait()
	close(m.events)
	return nil, completion.callbacks
}

// LinkPeer connects one local peer queue to a peer identity configured on the
// remote Manager.
func (m *Manager) LinkPeer(id transport.PeerID, remote *Manager, remotePeerID transport.PeerID) error {
	if remote == nil {
		return errors.New("nil remote manager")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing || m.terminal {
		return transport.ErrClosed
	}
	peer, ok := m.peers[id]
	if !ok {
		return transport.ErrUnknownPeer
	}
	peer.link = peerLink{remote: remote, remotePeerID: remotePeerID}
	return nil
}

func (m *Manager) SetPeerDelay(id transport.PeerID, delay time.Duration) error {
	if delay < 0 {
		return errors.New("negative peer delay")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing || m.terminal {
		return transport.ErrClosed
	}
	peer, ok := m.peers[id]
	if !ok {
		return transport.ErrUnknownPeer
	}
	peer.delay = delay
	return nil
}

func (m *Manager) Generation(id transport.PeerID) (uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	peer, ok := m.peers[id]
	if !ok || !peer.active {
		return 0, false
	}
	return peer.generation, true
}

// InjectEvent is a test hook. It obeys normal EventPacket ownership rules.
func (m *Manager) InjectEvent(event transport.Event) bool { return m.emit(event) }
