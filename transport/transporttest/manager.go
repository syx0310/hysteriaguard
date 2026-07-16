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
	done       chan struct{}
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

	producers    sync.WaitGroup
	supervisors  sync.WaitGroup
	closeOnce    sync.Once
	closeDone    chan struct{}
	closeErr     error
	closePackets []transport.PacketReleases

	beforeSendEnqueue func()
	beforePeerDequeue func()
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

func releasePackets(releases []transport.PacketReleases) {
	for _, packets := range releases {
		packets.Release()
	}
}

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
	defer m.eventMu.Unlock()
	return m.emitAcquiredLocked(context.Background(), event)
}

func (m *Manager) emitAcquiredContext(ctx context.Context, event transport.Event) bool {
	m.eventMu.Lock()
	defer m.eventMu.Unlock()
	return m.emitAcquiredLocked(ctx, event)
}

func (m *Manager) emitAcquiredLocked(ctx context.Context, event transport.Event) bool {
	defer m.producers.Done()
	select {
	case m.events <- event:
		return true
	case <-m.closed:
		if event.Packet != nil {
			event.Packet.Release()
		}
		return false
	case <-ctx.Done():
		if event.Packet != nil {
			event.Packet.Release()
		}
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
	m.opMu.Lock()
	var releases []transport.PacketReleases
	defer func() {
		m.opMu.Unlock()
		releasePackets(releases)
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
			releases = append(releases, m.stopLocked(false)...)
			return transport.ErrClosed
		}
		if !m.emitAcquiredLocked(runCtx, event) {
			m.eventMu.Unlock()
			releases = append(releases, m.stopLocked(false)...)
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

	m.opMu.Lock()
	m.mu.Lock()
	shouldStop = !m.closing && !m.terminal && m.running && m.runID == runID
	m.mu.Unlock()
	var releases []transport.PacketReleases
	if shouldStop {
		releases = m.stopLocked(true)
	}
	m.opMu.Unlock()
	// A deferred packet callback may synchronously Close the Manager. Retire the
	// supervisor before invoking it so Close cannot wait on this goroutine.
	m.supervisors.Done()
	releasePackets(releases)
}

func (m *Manager) startPeerLocked(id transport.PeerID, peer *peer, runCtx context.Context) {
	ctx, cancel := context.WithCancel(runCtx)
	peer.cancel = cancel
	peer.done = make(chan struct{})
	generation := peer.generation
	go m.runPeer(ctx, id, generation, peer)
}

func (m *Manager) runPeer(ctx context.Context, id transport.PeerID, generation uint64, peer *peer) {
	defer close(peer.done)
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
		active := m.running && peer.active && peer.generation == generation
		link := peer.link
		delay := peer.delay
		m.mu.Unlock()
		if !active || link.remote == nil {
			packet.Release()
			continue
		}
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				packet.Release()
				return
			case <-timer.C:
			}
		}
		link.remote.deliver(ctx, link.remotePeerID, packet)
	}
}

func (m *Manager) deliver(ctx context.Context, id transport.PeerID, packet *transport.Packet) {
	m.mu.Lock()
	peer, ok := m.peers[id]
	if !ok || !m.running || !peer.active || m.closing || m.terminal {
		m.mu.Unlock()
		packet.Release()
		return
	}
	generation := peer.generation
	runGeneration := m.runGeneration
	m.producers.Add(1)
	m.mu.Unlock()
	m.emitAcquiredContext(ctx, transport.Event{
		PeerID:        id,
		RunGeneration: runGeneration,
		Generation:    generation,
		Type:          transport.EventPacket,
		Packet:        packet,
	})
}

func (m *Manager) Stop() error {
	m.opMu.Lock()
	releases := m.stopLocked(true)
	m.opMu.Unlock()
	releasePackets(releases)
	return nil
}

func (m *Manager) stopLocked(emitDown bool) []transport.PacketReleases {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return nil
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
		generation    uint64
		queue         *transport.PacketQueue
		done          chan struct{}
	}
	stopped := make([]stoppedPeer, 0, len(m.peers))
	for id, peer := range m.peers {
		peer.active = false
		if peer.cancel != nil {
			peer.cancel()
		}
		stopped = append(stopped, stoppedPeer{id, m.runGeneration, peer.generation, peer.queue, peer.done})
	}
	m.mu.Unlock()
	if epoch != nil {
		epoch.inFlight.Wait()
	}

	releases := make([]transport.PacketReleases, 0, len(stopped))
	for _, peer := range stopped {
		if peer.done != nil {
			<-peer.done
		}
		_, packets := peer.queue.DrainDeferred()
		releases = append(releases, packets)
	}
	if emitDown {
		for _, peer := range stopped {
			m.emitBestEffort(transport.Event{
				PeerID:        peer.id,
				RunGeneration: peer.runGeneration,
				Generation:    peer.generation,
				Type:          transport.EventSessionDown,
			})
		}
	}
	return releases
}

// emitBestEffort publishes lifecycle notifications without allowing an
// unconsumed/full Events channel to hold lifecycle locks or block Close.
func (m *Manager) emitBestEffort(event transport.Event) bool {
	m.mu.Lock()
	if m.closing || m.terminal {
		m.mu.Unlock()
		if event.Packet != nil {
			event.Packet.Release()
		}
		return false
	}
	m.producers.Add(1)
	m.mu.Unlock()
	defer m.producers.Done()
	select {
	case m.events <- event:
		return true
	case <-m.closed:
		if event.Packet != nil {
			event.Packet.Release()
		}
		return false
	default:
		if event.Packet != nil {
			event.Packet.Release()
		}
		return false
	}
}

func (m *Manager) AddPeer(id transport.PeerID, config transport.PeerConfig) error {
	m.opMu.Lock()
	var releases []transport.PacketReleases
	defer func() {
		m.opMu.Unlock()
		releasePackets(releases)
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
		releases = append(releases, packets)
		return transport.ErrClosed
	}
	if _, ok := m.peers[id]; ok {
		m.mu.Unlock()
		m.eventMu.Unlock()
		_, packets := queue.CloseDeferred()
		releases = append(releases, packets)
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
			releases = append(releases, m.rollbackPeerAdd(id, peer))
			return transport.ErrClosed
		}
		if !m.emitAcquiredLocked(m.runCtx, transport.Event{PeerID: id, RunGeneration: m.runGeneration, Generation: peer.generation, Type: transport.EventSessionUp}) {
			m.eventMu.Unlock()
			releases = append(releases, m.rollbackPeerAdd(id, peer))
			if err := m.runCtx.Err(); err != nil {
				return err
			}
			return transport.ErrClosed
		}
	}
	m.eventMu.Unlock()
	return nil
}

func (m *Manager) rollbackPeerAdd(id transport.PeerID, peer *peer) transport.PacketReleases {
	m.mu.Lock()
	if m.peers[id] == peer {
		delete(m.peers, id)
	}
	peer.active = false
	if peer.cancel != nil {
		peer.cancel()
	}
	done := peer.done
	m.mu.Unlock()
	if done != nil {
		<-done
	}
	_, releases := peer.queue.CloseDeferred()
	return releases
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
	m.opMu.Unlock()
	releases.Release()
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
	done := peer.done
	m.mu.Unlock()
	if done != nil {
		<-done
	}
	_, releases := peer.queue.CloseDeferred()
	if wasActive {
		m.emitBestEffort(transport.Event{PeerID: id, RunGeneration: m.runGeneration, Generation: generation, Type: transport.EventSessionDown})
	}
	m.opMu.Unlock()
	releases.Release()
	return nil
}

func (m *Manager) Send(id transport.PeerID, packet *transport.Packet) transport.SendResult {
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
		m.mu.Unlock()
		packet.Release()
		return transport.SendResult{Status: transport.SendDroppedClosed, DroppedPackets: 1, DroppedBytes: packet.Len(), Err: transport.ErrClosed}
	}
	if !m.running {
		m.mu.Unlock()
		packet.Release()
		return transport.SendResult{Status: transport.SendDroppedNotRunning, DroppedPackets: 1, DroppedBytes: packet.Len(), Err: transport.ErrNotRunning}
	}
	peer, ok := m.peers[id]
	if !ok || !peer.active {
		m.mu.Unlock()
		packet.Release()
		return transport.SendResult{Status: transport.SendDroppedUnknownPeer, DroppedPackets: 1, DroppedBytes: packet.Len(), Err: transport.ErrUnknownPeer}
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
	// Stop is allowed to drain only after this queue mutation is visible. Drop
	// callbacks run later so a callback can synchronously call Stop or Close
	// without waiting for the Send that invoked it.
	epoch.inFlight.Done()
	releases.Release()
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
		m.closeErr, m.closePackets = m.close()
		close(m.closeDone)
	})
	<-m.closeDone
	if owner {
		// closeOnce has completed before callbacks run, so a callback may safely
		// call Close again. Recursive and concurrent callers observe the finished
		// structural close and don't duplicate packet ownership.
		packets := m.closePackets
		m.closePackets = nil
		releasePackets(packets)
	}
	return m.closeErr
}

func (m *Manager) close() (error, []transport.PacketReleases) {
	m.opMu.Lock()
	m.mu.Lock()
	if m.terminal {
		m.mu.Unlock()
		m.opMu.Unlock()
		return nil, nil
	}
	m.mu.Unlock()
	releases := m.stopLocked(false)
	m.mu.Lock()
	m.terminal = true
	peers := make([]*peer, 0, len(m.peers))
	for _, peer := range m.peers {
		peers = append(peers, peer)
	}
	m.mu.Unlock()
	m.opMu.Unlock()

	m.supervisors.Wait()
	for _, peer := range peers {
		_, packets := peer.queue.CloseDeferred()
		releases = append(releases, packets)
	}
	m.producers.Wait()
	close(m.events)
	return nil, releases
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
