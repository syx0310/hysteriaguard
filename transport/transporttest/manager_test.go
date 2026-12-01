/* SPDX-License-Identifier: MIT */

package transporttest

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/transport"
)

func testPeerID(value byte) (id transport.PeerID) {
	id[0] = value
	return id
}

func currentSendIdentity(manager *Manager, id transport.PeerID) transport.SendIdentity {
	manager.mu.Lock()
	identity := transport.SendIdentity{RunGeneration: manager.runGeneration}
	if peer := manager.peers[id]; peer != nil {
		identity.Incarnation = peer.config.Incarnation
	}
	manager.mu.Unlock()
	return identity
}

func sendCurrent(manager *Manager, id transport.PeerID, packet *transport.Packet) transport.SendResult {
	return manager.Send(id, currentSendIdentity(manager, id), packet)
}

func nextEvent(t *testing.T, manager *Manager) transport.Event {
	t.Helper()
	select {
	case event := <-manager.Events():
		return event
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for transport event")
		return transport.Event{}
	}
}

func holdNextPeerPacket(t *testing.T, manager *Manager) (<-chan struct{}, func()) {
	t.Helper()
	dequeued := make(chan struct{})
	resume := make(chan struct{})
	var dequeueOnce sync.Once
	var resumeOnce sync.Once
	manager.mu.Lock()
	manager.afterPeerDequeue = func() {
		dequeueOnce.Do(func() { close(dequeued) })
		<-resume
	}
	manager.mu.Unlock()
	release := func() { resumeOnce.Do(func() { close(resume) }) }
	t.Cleanup(release)
	return dequeued, release
}

func closeCallbackPacket(t *testing.T, manager *Manager, callbackResult chan<- error, releases *atomic.Int32) *transport.Packet {
	t.Helper()
	buffer := make([]byte, transport.PacketHeadroom+1)
	packet, err := transport.NewPacket(buffer, transport.PacketHeadroom, 1, func() {
		releases.Add(1)
		callbackResult <- manager.Close()
	})
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func blockingCallbackPacket(t *testing.T) (*transport.Packet, <-chan struct{}, func()) {
	t.Helper()
	started := make(chan struct{})
	resume := make(chan struct{})
	var resumeOnce sync.Once
	packet, err := transport.NewPacket(make([]byte, transport.PacketHeadroom+1), transport.PacketHeadroom, 1, func() {
		close(started)
		<-resume
	})
	if err != nil {
		t.Fatal(err)
	}
	release := func() { resumeOnce.Do(func() { close(resume) }) }
	t.Cleanup(release)
	return packet, started, release
}

func waitForManagerCondition(t *testing.T, description string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", description)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestManagerSendOwnershipOnEveryResult(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	var releases atomic.Int32
	packet := func() *transport.Packet {
		buffer := make([]byte, transport.PacketHeadroom+1)
		p, _ := transport.NewPacket(buffer, transport.PacketHeadroom, 1, func() { releases.Add(1) })
		return p
	}

	result := sendCurrent(manager, id, packet())
	if result.Status != transport.SendDroppedNotRunning {
		t.Fatalf("not-running status = %v", result.Status)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	result = sendCurrent(manager, id, packet())
	if result.Status != transport.SendDroppedUnknownPeer {
		t.Fatalf("unknown-peer status = %v", result.Status)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	result = sendCurrent(manager, id, packet())
	if result.Status != transport.SendDroppedClosed {
		t.Fatalf("closed status = %v", result.Status)
	}
	if got := releases.Load(); got != 3 {
		t.Fatalf("release callback ran %d times, want 3", got)
	}
}

func TestManagerRejectsReleasedPacket(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)
	packet := transport.NewPacketCopy([]byte{1})
	packet.Release()
	result := sendCurrent(manager, id, packet)
	if result.Status != transport.SendDroppedReleased || result.Err != transport.ErrPacketReleased {
		t.Fatalf("released Send result = %+v", result)
	}
	manager.Close()
}

func TestManagerRejectsStaleSendIdentity(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	const incarnation = 11
	if err := manager.AddPeer(id, transport.PeerConfig{Incarnation: incarnation}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{RunGeneration: 7}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)
	var releases atomic.Int32
	for _, identity := range []transport.SendIdentity{
		{RunGeneration: 6, Incarnation: incarnation},
		{RunGeneration: 7, Incarnation: incarnation + 1},
	} {
		packet, err := transport.NewPacket(make([]byte, 1), 0, 1, func() { releases.Add(1) })
		if err != nil {
			t.Fatal(err)
		}
		result := manager.Send(id, identity, packet)
		if result.Status != transport.SendDroppedStaleIdentity || !errors.Is(result.Err, transport.ErrStaleIdentity) || result.DroppedPackets != 1 || result.DroppedBytes != 1 {
			t.Fatalf("stale identity %+v result = %+v", identity, result)
		}
		if !packet.Released() {
			t.Fatal("stale identity packet ownership was not released")
		}
	}
	if releases.Load() != 2 {
		t.Fatalf("stale identity callbacks = %d, want 2", releases.Load())
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestManagerSessionUpIsImmediatelySendable(t *testing.T) {
	manager := NewManager(Options{UnbufferedEvents: true})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	startResult := make(chan error, 1)
	go func() {
		startResult <- manager.Start(context.Background(), transport.DeviceConfig{})
	}()
	event := nextEvent(t, manager)
	if event.Type != transport.EventSessionUp {
		t.Fatalf("first event = %v, want SessionUp", event.Type)
	}
	result := sendCurrent(manager, id, transport.NewPacketCopy([]byte{1}))
	if !result.Accepted() {
		t.Fatalf("Send immediately after SessionUp = %+v, want accepted", result)
	}
	if err := <-startResult; err != nil {
		t.Fatal(err)
	}
	manager.Close()
}

func TestManagerStartEventFailureRollsBackAndReleases(t *testing.T) {
	manager := NewManager(Options{UnbufferedEvents: true})
	first, second := testPeerID(1), testPeerID(2)
	if err := manager.AddPeer(first, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.AddPeer(second, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	startResult := make(chan error, 1)
	go func() {
		startResult <- manager.Start(ctx, transport.DeviceConfig{})
	}()
	up := nextEvent(t, manager)
	var releases atomic.Int32
	buffer := make([]byte, transport.PacketHeadroom+1)
	packet, _ := transport.NewPacket(buffer, transport.PacketHeadroom, 1, func() { releases.Add(1) })
	if result := sendCurrent(manager, up.PeerID, packet); !result.Accepted() {
		t.Fatalf("Send after first SessionUp = %+v, want accepted", result)
	}
	cancel() // The second unbuffered SessionUp must fail and roll back the run.
	if err := <-startResult; err != context.Canceled {
		t.Fatalf("Start error = %v, want context.Canceled", err)
	}
	if _, active := manager.Generation(first); active {
		t.Fatal("first peer remained active after Start rollback")
	}
	if _, active := manager.Generation(second); active {
		t.Fatal("second peer remained active after Start rollback")
	}
	packet = transport.NewPacketCopy([]byte{2})
	if result := sendCurrent(manager, first, packet); result.Status != transport.SendDroppedNotRunning {
		t.Fatalf("Send after rollback = %+v, want not running", result)
	}
	deadline := time.Now().Add(time.Second)
	for releases.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := releases.Load(); got != 1 {
		t.Fatalf("accepted packet released %d times, want 1", got)
	}
	manager.Close()
}

func TestManagerSlowPeerDoesNotBlockFastPeer(t *testing.T) {
	source := NewManager(Options{})
	destination := NewManager(Options{})
	slowID, fastID := testPeerID(1), testPeerID(2)
	remoteSlowID, remoteFastID := testPeerID(3), testPeerID(4)
	for _, item := range []struct {
		manager *Manager
		id      transport.PeerID
	}{{source, slowID}, {source, fastID}, {destination, remoteSlowID}, {destination, remoteFastID}} {
		if err := item.manager.AddPeer(item.id, transport.PeerConfig{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := source.LinkPeer(slowID, destination, remoteSlowID); err != nil {
		t.Fatal(err)
	}
	if err := source.LinkPeer(fastID, destination, remoteFastID); err != nil {
		t.Fatal(err)
	}
	if err := source.SetPeerDelay(slowID, 250*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := destination.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := source.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { source.Close(); destination.Close() })
	// Drain destination SessionUp events.
	nextEvent(t, destination)
	nextEvent(t, destination)

	sendCurrent(source, slowID, transport.NewPacketCopy([]byte{1}))
	sendCurrent(source, fastID, transport.NewPacketCopy([]byte{2}))
	event := nextEvent(t, destination)
	if event.PeerID != remoteFastID || event.Packet.Bytes()[0] != 2 {
		t.Fatalf("slow peer blocked fast peer: peer=%x packet=%v", event.PeerID[0], event.Packet.Bytes())
	}
	event.Packet.Release()
	event = nextEvent(t, destination)
	if event.PeerID != remoteSlowID {
		t.Fatalf("unexpected second peer: %x", event.PeerID[0])
	}
	event.Packet.Release()
}

func TestManagerStartStopGenerationsAndRelease(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	for wantGeneration := uint64(1); wantGeneration <= 50; wantGeneration++ {
		if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
			t.Fatal(err)
		}
		up := nextEvent(t, manager)
		if up.Type != transport.EventSessionUp || up.Generation != wantGeneration {
			t.Fatalf("up event = %+v, want generation %d", up, wantGeneration)
		}
		if err := manager.Stop(); err != nil {
			t.Fatal(err)
		}
		down := nextEvent(t, manager)
		if down.Type != transport.EventSessionDown || down.Generation != wantGeneration {
			t.Fatalf("down event = %+v, want generation %d", down, wantGeneration)
		}
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestManagerParentContextCancellationStopsAndDrains(t *testing.T) {
	source := NewManager(Options{})
	destination := NewManager(Options{})
	sourcePeer, destinationPeer := testPeerID(1), testPeerID(2)
	if err := source.AddPeer(sourcePeer, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := destination.AddPeer(destinationPeer, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := source.LinkPeer(sourcePeer, destination, destinationPeer); err != nil {
		t.Fatal(err)
	}
	if err := source.SetPeerDelay(sourcePeer, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := destination.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, destination)
	ctx, cancel := context.WithCancel(context.Background())
	if err := source.Start(ctx, transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, source)

	var releases atomic.Int32
	buffer := make([]byte, transport.PacketHeadroom+1)
	packet, _ := transport.NewPacket(buffer, transport.PacketHeadroom, 1, func() { releases.Add(1) })
	if result := sendCurrent(source, sourcePeer, packet); !result.Accepted() {
		t.Fatalf("Send before cancellation = %+v", result)
	}
	cancel()
	down := nextEvent(t, source)
	if down.Type != transport.EventSessionDown || down.Generation != 1 {
		t.Fatalf("cancellation event = %+v, want SessionDown generation 1", down)
	}
	if _, active := source.Generation(sourcePeer); active {
		t.Fatal("peer remained active after parent context cancellation")
	}
	if !packet.Released() {
		t.Fatal("SessionDown was published before packet ownership was released")
	}
	deadline := time.Now().Add(time.Second)
	for releases.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := releases.Load(); got != 1 {
		t.Fatalf("release callback ran %d times, want 1", got)
	}
	packet = transport.NewPacketCopy([]byte{2})
	if result := sendCurrent(source, sourcePeer, packet); result.Status != transport.SendDroppedNotRunning {
		t.Fatalf("Send after cancellation = %+v, want not running", result)
	}
	source.Close()
	destination.Close()
}

func TestManagerParentCancellationThenCloseDoesNotDeadlock(t *testing.T) {
	manager := NewManager(Options{UnbufferedEvents: true})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan error, 1)
	go func() { started <- manager.Start(ctx, transport.DeviceConfig{}) }()
	nextEvent(t, manager)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	cancel()
	deadline := time.Now().Add(time.Second)
	for {
		manager.mu.Lock()
		running := manager.running
		manager.mu.Unlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("parent cancellation did not begin stopping the manager")
		}
		time.Sleep(time.Millisecond)
	}
	closed := make(chan error, 1)
	go func() { closed <- manager.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close deadlocked behind an unconsumed SessionDown")
	}
}

func TestManagerCloseFromFirstOfMultipleSessionDowns(t *testing.T) {
	manager := NewManager(Options{EventBuffer: 1})
	for _, id := range []transport.PeerID{testPeerID(1), testPeerID(2)} {
		if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan error, 1)
	go func() { started <- manager.Start(ctx, transport.DeviceConfig{}) }()
	nextEvent(t, manager)
	nextEvent(t, manager)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	cancel()
	down := nextEvent(t, manager)
	if down.Type != transport.EventSessionDown {
		t.Fatalf("event after cancellation = %v, want SessionDown", down.Type)
	}
	closed := make(chan error, 1)
	go func() { closed <- manager.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close deadlocked after the first SessionDown")
	}
}

func TestManagerStopReleasesQueuedPacketOnce(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)
	if err := manager.SetPeerDelay(id, time.Hour); err != nil {
		t.Fatal(err)
	}
	var releases atomic.Int32
	buffer := make([]byte, transport.PacketHeadroom+1)
	packet, _ := transport.NewPacket(buffer, transport.PacketHeadroom, 1, func() { releases.Add(1) })
	sendCurrent(manager, id, packet)
	if err := manager.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := releases.Load(); got != 1 {
		t.Fatalf("release callback ran %d times, want 1", got)
	}
	packet.Release()
	if got := releases.Load(); got != 1 {
		t.Fatalf("release callback ran %d times after stale release, want 1", got)
	}
	manager.Close()
}

func TestManagerSendCannotEnqueueAfterStopDrain(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)

	reachedEnqueue := make(chan struct{})
	allowEnqueue := make(chan struct{})
	manager.beforeSendEnqueue = func() {
		close(reachedEnqueue)
		<-allowEnqueue
	}
	var releases atomic.Int32
	buffer := make([]byte, transport.PacketHeadroom+1)
	packet, _ := transport.NewPacket(buffer, transport.PacketHeadroom, 1, func() { releases.Add(1) })
	sendResult := make(chan transport.SendResult, 1)
	go func() { sendResult <- sendCurrent(manager, id, packet) }()
	<-reachedEnqueue

	stopped := make(chan error, 1)
	go func() { stopped <- manager.Stop() }()
	select {
	case err := <-stopped:
		t.Fatalf("Stop crossed the send linearization point early: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(allowEnqueue)
	if result := <-sendResult; !result.Accepted() {
		t.Fatalf("Send result = %+v, want accepted before Stop", result)
	}
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	if got := releases.Load(); got != 1 {
		t.Fatalf("packet released %d times after Stop, want 1", got)
	}
	manager.beforeSendEnqueue = nil
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)
	if got := releases.Load(); got != 1 {
		t.Fatalf("old-run packet survived into restart; releases=%d", got)
	}
	manager.Close()
}

func TestManagerCloseUnblocksStartWithFullEvents(t *testing.T) {
	manager := NewManager(Options{EventBuffer: 1})
	for _, id := range []transport.PeerID{testPeerID(1), testPeerID(2)} {
		if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
			t.Fatal(err)
		}
	}
	started := make(chan error, 1)
	go func() { started <- manager.Start(context.Background(), transport.DeviceConfig{}) }()
	deadline := time.Now().Add(time.Second)
	for {
		manager.mu.Lock()
		running := manager.running
		manager.mu.Unlock()
		if running && len(manager.events) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Start did not block on the full Events channel")
		}
		time.Sleep(time.Millisecond)
	}
	closed := make(chan error, 1)
	go func() { closed <- manager.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock SessionUp publication")
	}
	if err := <-started; !errors.Is(err, transport.ErrClosed) && !errors.Is(err, context.Canceled) {
		t.Fatalf("Start error = %v, want ErrClosed or context.Canceled", err)
	}
}

func TestManagerCloseUnblocksRunningAddPeer(t *testing.T) {
	manager := NewManager(Options{UnbufferedEvents: true})
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	id := testPeerID(1)
	added := make(chan error, 1)
	go func() { added <- manager.AddPeer(id, transport.PeerConfig{}) }()
	deadline := time.Now().Add(time.Second)
	for {
		manager.mu.Lock()
		peer := manager.peers[id]
		active := peer != nil && peer.active
		manager.mu.Unlock()
		if active {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("AddPeer did not reach SessionUp publication")
		}
		time.Sleep(time.Millisecond)
	}
	closed := make(chan error, 1)
	go func() { closed <- manager.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock AddPeer SessionUp publication")
	}
	if err := <-added; !errors.Is(err, transport.ErrClosed) && !errors.Is(err, context.Canceled) {
		t.Fatalf("AddPeer error = %v, want ErrClosed or context.Canceled", err)
	}
}

func TestManagerWorkerReleaseCallbackCanClose(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)

	callbackResult := make(chan error, 1)
	var releases atomic.Int32
	if result := sendCurrent(manager, id, closeCallbackPacket(t, manager, callbackResult, &releases)); !result.Accepted() {
		t.Fatalf("Send result = %+v", result)
	}
	select {
	case err := <-callbackResult:
		if err != nil {
			t.Fatalf("Close from worker release callback: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("worker release callback recursively deadlocked Close")
	}
	if got := releases.Load(); got != 1 {
		t.Fatalf("release callback ran %d times, want 1", got)
	}
}

func TestManagerStopWorkerReleaseCallbackCanClose(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)
	dequeued, resume := holdNextPeerPacket(t, manager)
	callbackResult := make(chan error, 1)
	var releases atomic.Int32
	if result := sendCurrent(manager, id, closeCallbackPacket(t, manager, callbackResult, &releases)); !result.Accepted() {
		t.Fatalf("Send result = %+v", result)
	}
	<-dequeued

	stopped := make(chan error, 1)
	go func() { stopped <- manager.Stop() }()
	waitForManagerCondition(t, "Stop structural phase", func() bool {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		return !manager.running
	})
	resume()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Stop deadlocked on worker release callback Close")
	}
	if err := <-callbackResult; err != nil {
		t.Fatalf("Close from worker release callback: %v", err)
	}
	if got := releases.Load(); got != 1 {
		t.Fatalf("release callback ran %d times, want 1", got)
	}
}

func TestManagerStopWorkerReleaseCallbackCanStart(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)
	dequeued, resume := holdNextPeerPacket(t, manager)
	callbackResult := make(chan error, 1)
	packet, err := transport.NewPacket(make([]byte, transport.PacketHeadroom+1), transport.PacketHeadroom, 1, func() {
		callbackResult <- manager.Start(context.Background(), transport.DeviceConfig{})
	})
	if err != nil {
		t.Fatal(err)
	}
	if result := sendCurrent(manager, id, packet); !result.Accepted() {
		t.Fatalf("Send result = %+v", result)
	}
	<-dequeued
	stopped := make(chan error, 1)
	go func() { stopped <- manager.Stop() }()
	waitForManagerCondition(t, "Stop structural phase", func() bool {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		return !manager.running
	})
	resume()
	select {
	case err := <-callbackResult:
		if err != nil {
			t.Fatalf("Start from worker release callback: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("worker release callback Start deadlocked on stop transition")
	}
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	if event := nextEvent(t, manager); event.Type != transport.EventSessionDown || event.Generation != 1 {
		t.Fatalf("first transition event = %+v", event)
	}
	if event := nextEvent(t, manager); event.Type != transport.EventSessionUp || event.Generation != 2 {
		t.Fatalf("second transition event = %+v", event)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestManagerStopAfterSuccessorWaitsForOwnershipNotCallback(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)
	packet, callbackStarted, allowCallback := blockingCallbackPacket(t)
	if result := sendCurrent(manager, id, packet); !result.Accepted() {
		t.Fatalf("Send result = %+v", result)
	}
	<-callbackStarted
	if !packet.Released() {
		t.Fatal("worker installed successor before releasing packet ownership")
	}
	stopped := make(chan error, 1)
	go func() { stopped <- manager.Stop() }()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Stop waited for an already-released predecessor callback")
	}
	if event := nextEvent(t, manager); event.Type != transport.EventSessionDown {
		t.Fatalf("event = %+v, want SessionDown", event)
	}
	allowCallback()
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestManagerConcurrentStopsJoinOwnershipCompletion(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)
	dequeued, resumeWorker := holdNextPeerPacket(t, manager)
	packet, callbackStarted, allowCallback := blockingCallbackPacket(t)
	if result := sendCurrent(manager, id, packet); !result.Accepted() {
		t.Fatalf("Send result = %+v", result)
	}
	<-dequeued
	first := make(chan error, 1)
	go func() { first <- manager.Stop() }()
	waitForManagerCondition(t, "first Stop structural phase", func() bool {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		return !manager.running
	})
	second := make(chan error, 1)
	go func() { second <- manager.Stop() }()
	resumeWorker()
	<-callbackStarted
	select {
	case err := <-second:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("second Stop did not join ownership completion")
	}
	if !packet.Released() {
		t.Fatal("second Stop returned before worker packet ownership was released")
	}
	select {
	case err := <-first:
		t.Fatalf("owning Stop returned before callback completed: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	allowCallback()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestManagerCloseJoinsStructuralStopOwnership(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)
	dequeued, resumeWorker := holdNextPeerPacket(t, manager)
	packet, callbackStarted, allowCallback := blockingCallbackPacket(t)
	if result := sendCurrent(manager, id, packet); !result.Accepted() {
		t.Fatalf("Send result = %+v", result)
	}
	<-dequeued
	stopped := make(chan error, 1)
	go func() { stopped <- manager.Stop() }()
	waitForManagerCondition(t, "Stop structural phase", func() bool {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		return !manager.running
	})
	closed := make(chan error, 1)
	go func() { closed <- manager.Close() }()
	resumeWorker()
	<-callbackStarted
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close failed to join structural Stop ownership")
	}
	if !packet.Released() {
		t.Fatal("Close returned before Stop released worker packet ownership")
	}
	select {
	case err := <-stopped:
		t.Fatalf("Stop returned before its callback completed: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	allowCallback()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
}

func TestManagerStartWaitsForPriorReleaseAndSessionDown(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)
	dequeued, resumeWorker := holdNextPeerPacket(t, manager)
	callbackStarted := make(chan struct{})
	allowCallback := make(chan struct{})
	var allowOnce sync.Once
	t.Cleanup(func() { allowOnce.Do(func() { close(allowCallback) }) })
	buffer := make([]byte, transport.PacketHeadroom+1)
	packet, err := transport.NewPacket(buffer, transport.PacketHeadroom, 1, func() {
		close(callbackStarted)
		<-allowCallback
	})
	if err != nil {
		t.Fatal(err)
	}
	if result := sendCurrent(manager, id, packet); !result.Accepted() {
		t.Fatalf("Send result = %+v", result)
	}
	<-dequeued

	stopped := make(chan error, 1)
	go func() { stopped <- manager.Stop() }()
	waitForManagerCondition(t, "Stop structural phase", func() bool {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		return !manager.running
	})
	resumeWorker()
	<-callbackStarted
	if !packet.Released() {
		t.Fatal("worker callback began before packet ownership was released")
	}
	started := make(chan error, 1)
	go func() { started <- manager.Start(context.Background(), transport.DeviceConfig{}) }()
	if event := nextEvent(t, manager); event.Type != transport.EventSessionDown || event.Generation != 1 {
		t.Fatalf("first transition event = %+v, want prior SessionDown", event)
	}
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	if event := nextEvent(t, manager); event.Type != transport.EventSessionUp || event.Generation != 2 {
		t.Fatalf("second transition event = %+v, want next SessionUp", event)
	}
	select {
	case err := <-stopped:
		t.Fatalf("Stop returned before its worker callback completed: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	allowOnce.Do(func() { close(allowCallback) })
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestManagerRemovePeerWorkerReleaseCallbackCanClose(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)
	dequeued, resume := holdNextPeerPacket(t, manager)
	callbackResult := make(chan error, 1)
	var releases atomic.Int32
	if result := sendCurrent(manager, id, closeCallbackPacket(t, manager, callbackResult, &releases)); !result.Accepted() {
		t.Fatalf("Send result = %+v", result)
	}
	<-dequeued

	removed := make(chan error, 1)
	go func() { removed <- manager.RemovePeer(id) }()
	waitForManagerCondition(t, "peer removal structural phase", func() bool {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		_, ok := manager.peers[id]
		return !ok
	})
	resume()
	select {
	case err := <-removed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("RemovePeer deadlocked on worker release callback Close")
	}
	if err := <-callbackResult; err != nil {
		t.Fatalf("Close from worker release callback: %v", err)
	}
	if got := releases.Load(); got != 1 {
		t.Fatalf("release callback ran %d times, want 1", got)
	}
}

func TestManagerAddPeerRollbackWorkerReleaseCallbackCanClose(t *testing.T) {
	manager := NewManager(Options{UnbufferedEvents: true})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := manager.Start(ctx, transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	id := testPeerID(1)
	dequeued, resume := holdNextPeerPacket(t, manager)
	added := make(chan error, 1)
	go func() { added <- manager.AddPeer(id, transport.PeerConfig{}) }()
	waitForManagerCondition(t, "peer add structural phase", func() bool {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		peer := manager.peers[id]
		return peer != nil && peer.active
	})

	callbackResult := make(chan error, 1)
	var releases atomic.Int32
	if result := sendCurrent(manager, id, closeCallbackPacket(t, manager, callbackResult, &releases)); !result.Accepted() {
		t.Fatalf("Send result = %+v", result)
	}
	<-dequeued
	cancel()
	waitForManagerCondition(t, "peer add rollback", func() bool {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		_, ok := manager.peers[id]
		return !ok
	})
	resume()
	select {
	case err := <-added:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("AddPeer error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("AddPeer rollback deadlocked on worker release callback Close")
	}
	if err := <-callbackResult; err != nil {
		t.Fatalf("Close from worker release callback: %v", err)
	}
	if got := releases.Load(); got != 1 {
		t.Fatalf("release callback ran %d times, want 1", got)
	}
}

func TestManagerCloseWorkerReleaseCallbackCanClose(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)
	dequeued, resume := holdNextPeerPacket(t, manager)
	callbackResult := make(chan error, 1)
	var releases atomic.Int32
	if result := sendCurrent(manager, id, closeCallbackPacket(t, manager, callbackResult, &releases)); !result.Accepted() {
		t.Fatalf("Send result = %+v", result)
	}
	<-dequeued

	closed := make(chan error, 1)
	go func() { closed <- manager.Close() }()
	waitForManagerCondition(t, "Close structural phase", func() bool {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		return manager.closing
	})
	resume()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close deadlocked on recursive worker release callback Close")
	}
	if err := <-callbackResult; err != nil {
		t.Fatalf("recursive Close from worker release callback: %v", err)
	}
	if got := releases.Load(); got != 1 {
		t.Fatalf("release callback ran %d times, want 1", got)
	}
}

func TestManagerConcurrentCloseWaitsForWorkerOwnership(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)
	dequeued, resumeWorker := holdNextPeerPacket(t, manager)
	packet, callbackStarted, allowCallback := blockingCallbackPacket(t)
	if result := sendCurrent(manager, id, packet); !result.Accepted() {
		t.Fatalf("Send result = %+v", result)
	}
	<-dequeued
	first := make(chan error, 1)
	second := make(chan error, 1)
	go func() { first <- manager.Close() }()
	waitForManagerCondition(t, "Close structural phase", func() bool {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		return manager.closing
	})
	go func() { second <- manager.Close() }()
	select {
	case err := <-second:
		t.Fatalf("concurrent Close returned before worker ownership: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	resumeWorker()
	<-callbackStarted
	for name, result := range map[string]<-chan error{"owner": first, "concurrent": second} {
		select {
		case err := <-result:
			if err != nil {
				t.Fatalf("%s Close: %v", name, err)
			}
		case <-time.After(time.Second):
			t.Fatalf("%s Close waited for released packet callback", name)
		}
	}
	if !packet.Released() {
		t.Fatal("Close returned before worker packet ownership was released")
	}
	allowCallback()
}

func TestManagerParentCancellationWorkerReleaseCallbackCanOwnClose(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := manager.Start(ctx, transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)
	dequeued, resumeWorker := holdNextPeerPacket(t, manager)
	supervisorReached := make(chan struct{})
	allowSupervisor := make(chan struct{})
	var supervisorOnce sync.Once
	var allowOnce sync.Once
	manager.mu.Lock()
	manager.beforeSuperviseStop = func() {
		supervisorOnce.Do(func() { close(supervisorReached) })
		<-allowSupervisor
	}
	manager.mu.Unlock()
	t.Cleanup(func() { allowOnce.Do(func() { close(allowSupervisor) }) })
	callbackResult := make(chan error, 1)
	var releases atomic.Int32
	packet := closeCallbackPacket(t, manager, callbackResult, &releases)
	if result := sendCurrent(manager, id, packet); !result.Accepted() {
		t.Fatalf("Send result = %+v", result)
	}
	<-dequeued
	cancel()
	<-supervisorReached
	resumeWorker()
	waitForManagerCondition(t, "callback-owned Close", func() bool {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		return manager.closing
	})
	allowOnce.Do(func() { close(allowSupervisor) })
	select {
	case err := <-callbackResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("parent-canceled worker callback deadlocked while owning Close")
	}
	if !packet.Released() || releases.Load() != 1 {
		t.Fatalf("release state: released=%v callbacks=%d", packet.Released(), releases.Load())
	}
}

func TestManagerOversizeReleaseCallbackCanReenterSetMark(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{TxQueueBytes: 1}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)

	callbackResult := make(chan error, 1)
	buffer := make([]byte, transport.PacketHeadroom+2)
	packet, _ := transport.NewPacket(buffer, transport.PacketHeadroom, 2, func() {
		callbackResult <- manager.SetMark(7)
	})
	sent := make(chan transport.SendResult, 1)
	go func() { sent <- sendCurrent(manager, id, packet) }()
	select {
	case result := <-sent:
		if result.Accepted() || result.Status != transport.SendDroppedQueueFull {
			t.Fatalf("oversize Send result = %+v", result)
		}
	case <-time.After(time.Second):
		t.Fatal("oversize release callback deadlocked while reentering SetMark")
	}
	if err := <-callbackResult; err != nil {
		t.Fatalf("SetMark from release callback: %v", err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestManagerQueueFullTailReleaseCallbackCanReenterSetMark(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{TxQueueBytes: 1}); err != nil {
		t.Fatal(err)
	}
	dequeueBlocked := make(chan struct{})
	allowDequeue := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-allowDequeue:
		default:
			close(allowDequeue)
		}
		_ = manager.Close()
	})
	var hookCalls atomic.Int32
	manager.beforePeerDequeue = func() {
		if hookCalls.Add(1) == 1 {
			close(dequeueBlocked)
			<-allowDequeue
		}
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)
	<-dequeueBlocked

	packet := transport.NewPacketCopy([]byte{1})
	if result := sendCurrent(manager, id, packet); !result.Accepted() {
		t.Fatalf("initial Send result = %+v", result)
	}

	callbackResult := make(chan error, 1)
	buffer := make([]byte, transport.PacketHeadroom+1)
	tail, _ := transport.NewPacket(buffer, transport.PacketHeadroom, 1, func() {
		callbackResult <- manager.SetMark(9)
	})
	sent := make(chan transport.SendResult, 1)
	go func() { sent <- sendCurrent(manager, id, tail) }()
	select {
	case result := <-sent:
		if result.Accepted() || result.Status != transport.SendDroppedQueueFull || result.DroppedPackets != 1 || result.DroppedBytes != 1 {
			t.Fatalf("tail-dropped Send result = %+v", result)
		}
	case <-time.After(time.Second):
		t.Fatal("tail release callback deadlocked while reentering SetMark")
	}
	if err := <-callbackResult; err != nil {
		t.Fatalf("SetMark from tail callback: %v", err)
	}
	close(allowDequeue)
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestManagerOversizeReleaseCallbackCanClose(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{TxQueueBytes: 1}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{}); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, manager)

	callbackResult := make(chan error, 1)
	buffer := make([]byte, transport.PacketHeadroom+2)
	packet, _ := transport.NewPacket(buffer, transport.PacketHeadroom, 2, func() {
		callbackResult <- manager.Close()
	})
	sent := make(chan transport.SendResult, 1)
	go func() { sent <- sendCurrent(manager, id, packet) }()
	select {
	case result := <-sent:
		if result.Accepted() || result.Status != transport.SendDroppedQueueFull {
			t.Fatalf("oversize Send result = %+v", result)
		}
	case <-time.After(time.Second):
		t.Fatal("release callback Close waited on its own in-flight Send")
	}
	if err := <-callbackResult; err != nil {
		t.Fatalf("Close from release callback: %v", err)
	}
	select {
	case _, ok := <-manager.Events():
		if ok {
			t.Fatal("Events remained open after callback Close")
		}
	case <-time.After(time.Second):
		t.Fatal("callback Close did not close Events")
	}
}

func TestManagerQueuedReleaseCallbackCanClose(t *testing.T) {
	manager := NewManager(Options{})
	id := testPeerID(1)
	if err := manager.AddPeer(id, transport.PeerConfig{TxQueueBytes: 1}); err != nil {
		t.Fatal(err)
	}
	callbackResult := make(chan error, 1)
	buffer := make([]byte, transport.PacketHeadroom+1)
	packet, _ := transport.NewPacket(buffer, transport.PacketHeadroom, 1, func() {
		callbackResult <- manager.Close()
	})
	manager.mu.Lock()
	queue := manager.peers[id].queue
	manager.mu.Unlock()
	if result := queue.Enqueue(packet); !result.Accepted {
		t.Fatalf("queued packet result = %+v", result)
	}

	closed := make(chan error, 1)
	go func() { closed <- manager.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("queued release callback recursively deadlocked Close")
	}
	if err := <-callbackResult; err != nil {
		t.Fatalf("recursive Close from queued callback: %v", err)
	}
}

func TestManagerInjectEventFailureReleasesWholePacketBatch(t *testing.T) {
	manager := NewManager(Options{})
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	var releases [3]atomic.Int32
	packets := make([]*transport.Packet, len(releases))
	for index := range packets {
		callbackIndex := index
		buffer := make([]byte, transport.PacketHeadroom+1)
		packet, err := transport.NewPacket(buffer, transport.PacketHeadroom, 1, func() { releases[callbackIndex].Add(1) })
		if err != nil {
			t.Fatal(err)
		}
		packets[index] = packet
	}
	if manager.InjectEvent(transport.Event{
		Type: transport.EventPacketBatch, Packet: packets[0], Packets: []*transport.Packet{packets[0], packets[1], packets[2]},
	}) {
		t.Fatal("closed manager accepted packet batch event")
	}
	for index := range packets {
		if !packets[index].Released() {
			t.Fatalf("packet %d retained ownership", index)
		}
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("packet %d release callback ran %d times, want 1", index, got)
		}
	}
}
