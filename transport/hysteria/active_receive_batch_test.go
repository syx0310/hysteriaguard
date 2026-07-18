// SPDX-License-Identifier: MIT

package hysteria

import (
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/transport"
	"golang.zx2c4.com/wireguard/transport/hysteria/session"
)

type activeReceiveStep struct {
	packets [][]byte
	err     error
	before  func()
}

type activeBatchReceiver struct {
	mu          sync.Mutex
	steps       []activeReceiveStep
	next        int
	requestLens []int
	lastDst     [][]byte
	closeCalls  atomic.Int32
}

type activeDirectReceiver struct {
	*activeBatchReceiver
	sink              func([][]byte)
	requestedBatch    int
	registrationClose atomic.Int32
}

type activeOwnedDirectReceiver struct {
	*activeBatchReceiver
	sink              func([]session.OwnedReceivedPacket)
	requestedBatch    int
	registrationClose atomic.Int32
}

func (r *activeOwnedDirectReceiver) RegisterOwnedPacketBatchSink(maxBatch int, sink func([]session.OwnedReceivedPacket)) (io.Closer, error) {
	r.requestedBatch = maxBatch
	r.sink = sink
	return activeDirectRegistration{closed: &r.registrationClose}, nil
}

func (r *activeDirectReceiver) RegisterPacketBatchSink(maxBatch int, sink func([][]byte)) (io.Closer, error) {
	r.requestedBatch = maxBatch
	r.sink = sink
	return activeDirectRegistration{closed: &r.registrationClose}, nil
}

type activeDirectRegistration struct {
	closed *atomic.Int32
}

func (r activeDirectRegistration) Close() error {
	r.closed.Add(1)
	return nil
}

func (r *activeBatchReceiver) ReceivePacketsBorrowedBatch(_ context.Context, dst [][]byte) (int, error) {
	r.mu.Lock()
	requestIndex := r.next
	r.next++
	r.requestLens = append(r.requestLens, len(dst))
	r.lastDst = dst
	var step activeReceiveStep
	if requestIndex < len(r.steps) {
		step = r.steps[requestIndex]
	} else {
		step.err = io.EOF
	}
	r.mu.Unlock()
	if step.before != nil {
		step.before()
	}
	count := min(len(step.packets), len(dst))
	copy(dst[:count], step.packets[:count])
	return count, step.err
}

func (r *activeBatchReceiver) Close() error {
	r.closeCalls.Add(1)
	return nil
}

func (r *activeBatchReceiver) snapshot() ([]int, [][]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int(nil), r.requestLens...), r.lastDst
}

type activeDualReceiver struct {
	packets     [][]byte
	next        int
	singleCalls int
	batchCalls  int
	closeCalls  int
}

func (r *activeDualReceiver) ReceivePacketBorrowed(context.Context) ([]byte, error) {
	r.singleCalls++
	if r.next == len(r.packets) {
		return nil, io.EOF
	}
	packet := r.packets[r.next]
	r.next++
	return packet, nil
}

func (r *activeDualReceiver) ReceivePacketsBorrowedBatch(_ context.Context, dst [][]byte) (int, error) {
	r.batchCalls++
	if r.next == len(r.packets) {
		return 0, io.EOF
	}
	count := min(len(dst), len(r.packets)-r.next)
	copy(dst[:count], r.packets[r.next:r.next+count])
	r.next += count
	return count, nil
}

func (r *activeDualReceiver) Close() error {
	r.closeCalls++
	return nil
}

func newActiveReceiveBatchFixture(
	t testing.TB,
	receiver packetBatchReceiver,
	batchSize, queueBytes, innerMTU, poolMTU int,
	rxRate uint64,
) (*activeSession, context.CancelFunc) {
	t.Helper()
	pool, err := transport.NewPacketPool(poolMTU)
	if err != nil {
		t.Fatal(err)
	}
	queue, err := transport.NewPacketQueue(queueBytes)
	if err != nil {
		t.Fatal(err)
	}
	policer, err := newPeerPolicer(rxRate, queueBytes, innerMTU, time.Now())
	if err != nil {
		queue.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	manager := &Manager{
		options:      Options{Clock: time.Now},
		events:       make(chan transport.Event, 1),
		callbackStop: true,
	}
	peer := &managedPeer{metrics: new(PeerMetrics)}
	active := &activeSession{
		manager: manager,
		run: &managerRun{
			device: transport.DeviceConfig{TUNBatchSize: batchSize, RunGeneration: 1},
			pool:   pool,
		},
		peer:          peer,
		inbound:       receiver,
		ctx:           ctx,
		cancel:        cancel,
		rxQueue:       queue,
		policer:       policer,
		receiveLeases: new(receiveLeaseMetricTracker),
		generation:    1,
		incarnation:   1,
	}
	active.innerMTU.Store(int64(innerMTU))
	peer.active = active
	return active, cancel
}

func activeReceivePacket(identity byte, size int) []byte {
	packet := make([]byte, size)
	packet[0] = identity
	packet[len(packet)-1] = identity
	return packet
}

func dequeueActiveReceivePackets(t testing.TB, queue *transport.PacketQueue, count int) []*transport.Packet {
	t.Helper()
	packets := make([]*transport.Packet, count)
	if got := queue.TryDequeueBatch(packets); got != count {
		t.Fatalf("dequeued %d packets, want %d", got, count)
	}
	return packets
}

func releaseActiveReceivePackets(packets []*transport.Packet) {
	for _, packet := range packets {
		packet.Release()
	}
}

func TestActiveSessionReceivePacketsUsesConfiguredBatchAndCopiesBeforeNextReceive(t *testing.T) {
	first := [][]byte{
		activeReceivePacket(1, 64),
		activeReceivePacket(2, 64),
		activeReceivePacket(3, 64),
	}
	receiver := &activeBatchReceiver{steps: []activeReceiveStep{
		{packets: first},
		{
			packets: [][]byte{activeReceivePacket(4, 64)},
			err:     io.EOF,
			before: func() {
				for _, packet := range first {
					packet[len(packet)-1] = 0xff
				}
			},
		},
	}}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 16, 16*128, 128, 128, 0)
	defer cancel()
	defer active.rxQueue.Close()

	active.receivePackets()
	if got := receiver.closeCalls.Load(); got != 1 {
		t.Fatalf("receiver close calls = %d, want 1", got)
	}
	requestLens, lastDst := receiver.snapshot()
	if fmt.Sprint(requestLens) != "[16 16]" {
		t.Fatalf("receive request lengths = %v, want [16 16]", requestLens)
	}
	for index, packet := range lastDst {
		if packet != nil {
			t.Fatalf("borrowed destination %d retained a transport buffer", index)
		}
	}

	packets := dequeueActiveReceivePackets(t, active.rxQueue, 4)
	defer releaseActiveReceivePackets(packets)
	for index, packet := range packets {
		want := byte(index + 1)
		if got := packet.Bytes()[packet.Len()-1]; got != want {
			t.Fatalf("queued packet %d identity = %d, want %d", index, got, want)
		}
	}
}

func TestActiveSessionDirectReceiveBypassesPullAndPreservesL3Packet(t *testing.T) {
	receiver := &activeDirectReceiver{activeBatchReceiver: new(activeBatchReceiver)}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 8, 64<<10, 1280, 1280, 0)
	defer cancel()

	direct, err := active.registerDirectReceive()
	if err != nil || !direct {
		t.Fatalf("registerDirectReceive = (%t, %v), want enabled", direct, err)
	}
	if receiver.requestedBatch != 8 || receiver.sink == nil {
		t.Fatalf("direct registration batch = %d sink nil = %t", receiver.requestedBatch, receiver.sink == nil)
	}
	packet := managerIPv4Packet([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, []byte("l3-protocol-253"))
	packet[9] = 253
	packet[10], packet[11] = 0, 0
	checksum := managerChecksum(packet[:20])
	packet[10], packet[11] = byte(checksum>>8), byte(checksum)
	want := append([]byte(nil), packet...)
	borrowed := [][]byte{packet}
	receiver.sink(borrowed)
	if receiver.next != 0 {
		t.Fatal("direct receive invoked the pull receiver")
	}

	received := dequeueActiveReceivePackets(t, active.rxQueue, 1)
	if got := received[0].Bytes(); string(got) != string(want) {
		t.Fatalf("direct L3 packet = %x, want %x", got, want)
	}
	releaseActiveReceivePackets(received)
	if err := active.directSink.Close(); err != nil {
		t.Fatal(err)
	}
	if receiver.registrationClose.Load() != 1 {
		t.Fatalf("registration closes = %d, want 1", receiver.registrationClose.Load())
	}
	active.rxQueue.Close()
}

func TestActiveSessionOwnedDirectReceiveAdoptsWithoutCopy(t *testing.T) {
	receiver := &activeOwnedDirectReceiver{activeBatchReceiver: new(activeBatchReceiver)}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 8, 64<<10, 1280, 1280, 0)
	defer cancel()
	defer active.rxQueue.Close()

	direct, err := active.registerDirectReceive()
	if err != nil || !direct {
		t.Fatalf("registerDirectReceive = (%t, %v), want owned enabled", direct, err)
	}
	if receiver.requestedBatch != 8 || receiver.sink == nil {
		t.Fatalf("owned registration batch = %d sink nil = %t", receiver.requestedBatch, receiver.sink == nil)
	}
	want := activeReceivePacket(7, 1200)
	lease, err := active.run.pool.AcquireReceiveBuffer(len(want))
	if err != nil {
		t.Fatal(err)
	}
	buffer, offset, ok := lease.Buffer()
	if !ok {
		t.Fatal("receive lease has no buffer")
	}
	copy(buffer[offset:], want)
	end := offset + len(want)
	buffer = buffer[:end:end]
	var releases atomic.Int32
	receiver.sink([]session.OwnedReceivedPacket{{
		Buffer: buffer, Offset: offset, Length: len(want),
		Release: func() {
			releases.Add(1)
			lease.Release()
		},
		Attachment: lease,
	}})
	if releases.Load() != 0 {
		t.Fatal("owned receive released before queue ownership completed")
	}
	queued := dequeueActiveReceivePackets(t, active.rxQueue, 1)
	if got := queued[0].Bytes(); string(got) != string(want) {
		t.Fatalf("owned queued packet = %x, want %x", got, want)
	}
	queued[0].Bytes()[0] = 9
	if buffer[offset] != 9 {
		t.Fatal("owned direct receive copied the packet")
	}
	releaseActiveReceivePackets(queued)
	if releases.Load() != 1 {
		t.Fatalf("owned receive releases = %d, want 1", releases.Load())
	}
	if active.peer.metrics.receiveOwnedAdoptions.Load() != 1 || active.peer.metrics.receiveFallbackCopies.Load() != 0 || active.peer.metrics.receiveOwnedRejects.Load() != 0 {
		t.Fatalf("owned receive metrics adopt=%d fallback=%d reject=%d", active.peer.metrics.receiveOwnedAdoptions.Load(), active.peer.metrics.receiveFallbackCopies.Load(), active.peer.metrics.receiveOwnedRejects.Load())
	}
	if err := active.directSink.Close(); err != nil {
		t.Fatal(err)
	}
	if receiver.registrationClose.Load() != 1 {
		t.Fatalf("owned registration closes = %d, want 1", receiver.registrationClose.Load())
	}
}

func TestActiveSessionOwnedDirectReceiveCopiesGCCompatibilityDescriptor(t *testing.T) {
	receiver := &activeOwnedDirectReceiver{activeBatchReceiver: new(activeBatchReceiver)}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 4, 8*128, 128, 128, 0)
	defer cancel()
	defer active.rxQueue.Close()
	if direct, err := active.registerDirectReceive(); err != nil || !direct {
		t.Fatalf("registerDirectReceive = (%t, %v)", direct, err)
	}
	want := activeReceivePacket(3, 64)
	compatibility := append([]byte(nil), want...)
	receiver.sink([]session.OwnedReceivedPacket{{Buffer: compatibility, Length: len(compatibility)}})
	for index := range compatibility {
		compatibility[index] = 0xff
	}
	queued := dequeueActiveReceivePackets(t, active.rxQueue, 1)
	defer releaseActiveReceivePackets(queued)
	if got := queued[0].Bytes(); string(got) != string(want) {
		t.Fatalf("compatibility copy = %x, want %x", got, want)
	}
	if active.peer.metrics.receiveOwnedAdoptions.Load() != 0 || active.peer.metrics.receiveFallbackCopies.Load() != 1 || active.peer.metrics.receiveFallbackCopyBytes.Load() != uint64(len(want)) {
		t.Fatalf("compatibility metrics adopt=%d fallback=%d bytes=%d", active.peer.metrics.receiveOwnedAdoptions.Load(), active.peer.metrics.receiveFallbackCopies.Load(), active.peer.metrics.receiveFallbackCopyBytes.Load())
	}
}

func TestActiveSessionOwnedDirectReceiveReleasesRejectedAndQueueDroppedPackets(t *testing.T) {
	receiver := &activeOwnedDirectReceiver{activeBatchReceiver: new(activeBatchReceiver)}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 3, transport.PacketHeadroom+128, 128, 128, 0)
	defer cancel()
	defer active.rxQueue.Close()
	if direct, err := active.registerDirectReceive(); err != nil || !direct {
		t.Fatalf("registerDirectReceive = (%t, %v)", direct, err)
	}
	var releases [3]atomic.Int32
	descriptors := make([]session.OwnedReceivedPacket, 3)
	for index, size := range []int{64, 129, 64} {
		lease, err := active.run.pool.AcquireReceiveBuffer(min(size, 128))
		if err != nil {
			t.Fatal(err)
		}
		buffer, offset, ok := lease.Buffer()
		if !ok {
			t.Fatal("receive lease has no buffer")
		}
		visible := min(size, 128)
		copy(buffer[offset:], activeReceivePacket(byte(index+1), visible))
		end := offset + visible
		buffer = buffer[:end:end]
		releaseIndex := index
		releaseLease := lease
		descriptors[index] = session.OwnedReceivedPacket{
			Buffer: buffer, Offset: offset, Length: visible,
			Release: func() {
				releases[releaseIndex].Add(1)
				releaseLease.Release()
			},
			Attachment: lease,
		}
		if size > 128 {
			descriptors[index].Length = size
		}
	}
	receiver.sink(descriptors)
	queued := dequeueActiveReceivePackets(t, active.rxQueue, 1)
	if got := queued[0].Bytes()[0]; got != 1 {
		t.Fatalf("FIFO resident identity = %d, want 1", got)
	}
	releaseActiveReceivePackets(queued)
	if got := [3]int32{releases[0].Load(), releases[1].Load(), releases[2].Load()}; got != [3]int32{1, 1, 1} {
		t.Fatalf("owned release counts = %v, want [1 1 1]", got)
	}
	if active.peer.metrics.receiveOwnedAdoptions.Load() != 2 || active.peer.metrics.receiveOwnedRejects.Load() != 1 || active.peer.metrics.rxQueueDrops.Load() != 1 {
		t.Fatalf("owned drop metrics adopt=%d reject=%d queue=%d", active.peer.metrics.receiveOwnedAdoptions.Load(), active.peer.metrics.receiveOwnedRejects.Load(), active.peer.metrics.rxQueueDrops.Load())
	}
}

func TestActiveSessionReceivePacketsPreservesSingleBorrowedPath(t *testing.T) {
	receiver := &activeDualReceiver{packets: [][]byte{activeReceivePacket(1, 64)}}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 1, 128, 128, 128, 0)
	defer cancel()
	defer active.rxQueue.Close()

	active.receivePackets()
	if receiver.singleCalls != 2 || receiver.batchCalls != 0 || receiver.closeCalls != 1 {
		t.Fatalf("receiver single=%d batch=%d close=%d, want 2/0/1", receiver.singleCalls, receiver.batchCalls, receiver.closeCalls)
	}
	packets := dequeueActiveReceivePackets(t, active.rxQueue, 1)
	defer releaseActiveReceivePackets(packets)
	if got := packets[0].Bytes()[0]; got != 1 {
		t.Fatalf("single-path packet identity = %d, want 1", got)
	}
}

func TestActiveSessionSingleReceiveContinuesAfterQueueFull(t *testing.T) {
	receiver := &activeDualReceiver{packets: [][]byte{
		activeReceivePacket(1, 64),
		activeReceivePacket(2, 64),
		activeReceivePacket(3, 64),
	}}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 1, 64, 64, 64, 0)
	defer cancel()
	defer active.rxQueue.Close()

	active.receivePackets()
	if receiver.singleCalls != 4 || receiver.batchCalls != 0 || receiver.closeCalls != 1 {
		t.Fatalf("receiver single=%d batch=%d close=%d, want 4/0/1", receiver.singleCalls, receiver.batchCalls, receiver.closeCalls)
	}
	if got := active.peer.metrics.rxQueueDrops.Load(); got != 2 {
		t.Fatalf("RX queue drops = %d, want 2", got)
	}
	packets := dequeueActiveReceivePackets(t, active.rxQueue, 1)
	defer releaseActiveReceivePackets(packets)
	if got := packets[0].Bytes()[0]; got != 1 {
		t.Fatalf("single-path resident identity = %d, want 1", got)
	}
}

func TestActiveSessionReceivePacketsBatchOnlyInjectionFallsBackAtSizeOne(t *testing.T) {
	receiver := &activeBatchReceiver{steps: []activeReceiveStep{{
		packets: [][]byte{activeReceivePacket(1, 64)},
		err:     io.EOF,
	}}}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 1, 128, 128, 128, 0)
	defer cancel()
	defer active.rxQueue.Close()

	active.receivePackets()
	requestLens, _ := receiver.snapshot()
	if fmt.Sprint(requestLens) != "[1]" || receiver.closeCalls.Load() != 1 {
		t.Fatalf("batch-only requests=%v close=%d, want [1]/1", requestLens, receiver.closeCalls.Load())
	}
	packets := dequeueActiveReceivePackets(t, active.rxQueue, 1)
	releaseActiveReceivePackets(packets)
}

func TestActiveSessionReceiveBatchBoundedByQueueBackingCapacity(t *testing.T) {
	receiver := new(activeBatchReceiver)
	active, cancel := newActiveReceiveBatchFixture(
		t,
		receiver,
		transport.MaxTUNBatchSize,
		transport.PacketHeadroom+transport.MaxInnerPacketSize+transport.PacketReceiveFramingBytes,
		transport.MaxInnerPacketSize,
		transport.MaxInnerPacketSize,
		0,
	)
	defer cancel()
	defer active.rxQueue.Close()

	if got := active.receivePacketBatchSize(); got != 1 {
		t.Fatalf("maximum-peer receive batch = %d, want 1", got)
	}
	if got := active.receiveOwnedPacketBatchSize(); got != 1 {
		t.Fatalf("maximum-peer owned receive batch = %d, want 1", got)
	}
	if err := active.run.pool.SetReceiveBufferBudget(maximumAggregateSessionInboundQueueBytes); err != nil {
		t.Fatal(err)
	}
	lease, err := active.run.pool.AcquireReceiveBuffer(active.run.pool.MaxReceivePayloadSize())
	if err != nil {
		t.Fatal(err)
	}
	stats := active.run.pool.ReceiveBufferStats()
	if stats.BudgetBytes != maximumAggregateSessionInboundQueueBytes || stats.LiveBytes != active.run.pool.MaxReceiveAccountedSize() ||
		stats.RetainedBytes > stats.BudgetBytes {
		t.Fatalf("unified lower-layer receive budget = %+v", stats)
	}
	lease.Release()
	if got := active.rxQueue.MaxBytes(); got != transport.PacketHeadroom+transport.MaxInnerPacketSize+transport.PacketReceiveFramingBytes {
		t.Fatalf("RX queue capacity = %d, want %d", got, transport.PacketHeadroom+transport.MaxInnerPacketSize+transport.PacketReceiveFramingBytes)
	}

	// A mismatched synthetic queue is still allowed one receive so the worker
	// can make progress and account the queue's packet-too-large rejection.
	tooSmall, err := transport.NewPacketQueue(transport.PacketHeadroom + transport.MaxInnerPacketSize + transport.PacketReceiveFramingBytes - 1)
	if err != nil {
		t.Fatal(err)
	}
	active.rxQueue.Close()
	active.rxQueue = tooSmall
	defer tooSmall.Close()
	if got := active.receivePacketBatchSize(); got != 1 {
		t.Fatalf("sub-backing queue receive batch = %d, want 1", got)
	}
}

func TestActiveSessionReceiveBatchTransfersValidPrefixBeforeTerminalError(t *testing.T) {
	receiver := &activeBatchReceiver{steps: []activeReceiveStep{{
		packets: [][]byte{
			activeReceivePacket(1, 64),
			activeReceivePacket(2, 64),
			activeReceivePacket(3, 64),
		},
		err: io.ErrUnexpectedEOF,
	}}}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 8, 8*128, 128, 128, 0)
	defer cancel()
	defer active.rxQueue.Close()
	var borrowed [transport.MaxTUNBatchSize][]byte
	var scratch [transport.MaxTUNBatchSize]*transport.Packet

	if active.receivePacketBatch(receiver, borrowed[:8], scratch[:8]) {
		t.Fatal("terminal receive error kept the worker active")
	}
	if got := receiver.closeCalls.Load(); got != 1 {
		t.Fatalf("receiver close calls = %d, want 1", got)
	}
	packets := dequeueActiveReceivePackets(t, active.rxQueue, 3)
	defer releaseActiveReceivePackets(packets)
	for index, packet := range packets {
		if got := packet.Bytes()[0]; got != byte(index+1) {
			t.Fatalf("valid prefix packet %d identity = %d", index, got)
		}
	}
}

func TestActiveSessionReceiveBatchAggregatesQueueOverflow(t *testing.T) {
	receiver := &activeBatchReceiver{steps: []activeReceiveStep{{packets: [][]byte{
		activeReceivePacket(1, 1200),
		activeReceivePacket(2, 1200),
		activeReceivePacket(3, 1200),
		activeReceivePacket(4, 1200),
	}}}}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 4, 2*1280, 1280, 1280, 0)
	defer cancel()
	defer active.rxQueue.Close()
	var borrowed [4][]byte
	var scratch [4]*transport.Packet

	if !active.receivePacketBatch(receiver, borrowed[:], scratch[:]) {
		t.Fatal("queue overflow stopped the receive worker")
	}
	if got := active.peer.metrics.rxQueueDrops.Load(); got != 2 {
		t.Fatalf("RX queue drops = %d, want 2", got)
	}
	if got := active.peer.metrics.rxQueueDropBytes.Load(); got != 2400 {
		t.Fatalf("RX queue drop bytes = %d, want 2400", got)
	}
	if got := active.peer.metrics.quicDrops.Load(); got != 0 {
		t.Fatalf("QUIC drops = %d, want 0", got)
	}
	packets := dequeueActiveReceivePackets(t, active.rxQueue, 2)
	defer releaseActiveReceivePackets(packets)
	for index, packet := range packets {
		if got := packet.Bytes()[0]; got != byte(index+1) {
			t.Fatalf("retained packet %d identity = %d, want %d", index, got, index+1)
		}
	}
}

func TestActiveSessionReceiveBatchAggregatesValidationAndCopyDrops(t *testing.T) {
	receiver := &activeBatchReceiver{steps: []activeReceiveStep{{packets: [][]byte{
		activeReceivePacket(1, 201),
		activeReceivePacket(2, 150),
		activeReceivePacket(3, 64),
	}}}}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 3, 4*100, 200, 100, 0)
	defer cancel()
	defer active.rxQueue.Close()
	var borrowed [3][]byte
	var scratch [3]*transport.Packet

	if !active.receivePacketBatch(receiver, borrowed[:], scratch[:]) {
		t.Fatal("packet-local drops stopped the receive worker")
	}
	if got := active.peer.metrics.quicDrops.Load(); got != 2 {
		t.Fatalf("QUIC drops = %d, want 2", got)
	}
	packets := dequeueActiveReceivePackets(t, active.rxQueue, 1)
	defer releaseActiveReceivePackets(packets)
	if got := packets[0].Bytes()[0]; got != 3 {
		t.Fatalf("accepted identity = %d, want 3", got)
	}
}

func TestActiveSessionReceiveBatchAggregatesPolicerDrops(t *testing.T) {
	receiver := &activeBatchReceiver{steps: []activeReceiveStep{{packets: [][]byte{
		activeReceivePacket(1, 800),
		activeReceivePacket(2, 800),
	}}}}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 2, 2*1280, 1280, 1280, 1)
	defer cancel()
	defer active.rxQueue.Close()
	var borrowed [2][]byte
	var scratch [2]*transport.Packet

	if !active.receivePacketBatch(receiver, borrowed[:], scratch[:]) {
		t.Fatal("policer drop stopped the receive worker")
	}
	if got := active.peer.metrics.quicDrops.Load(); got != 1 {
		t.Fatalf("QUIC drops = %d, want 1", got)
	}
	packets := dequeueActiveReceivePackets(t, active.rxQueue, 1)
	defer releaseActiveReceivePackets(packets)
	if got := packets[0].Bytes()[0]; got != 1 {
		t.Fatalf("policer retained identity = %d, want 1", got)
	}
}

func TestActiveSessionReceiveBatchUsesOnePolicerTimestamp(t *testing.T) {
	receiver := &activeBatchReceiver{steps: []activeReceiveStep{{packets: [][]byte{
		activeReceivePacket(1, 64),
		activeReceivePacket(2, 64),
		activeReceivePacket(3, 129),
	}}}}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 3, 3*128, 128, 128, 0)
	defer cancel()
	defer active.rxQueue.Close()
	var clockCalls atomic.Int32
	active.manager.options.Clock = func() time.Time {
		clockCalls.Add(1)
		return time.Unix(600, 0)
	}
	var borrowed [3][]byte
	var scratch [3]*transport.Packet

	if !active.receivePacketBatch(receiver, borrowed[:], scratch[:]) {
		t.Fatal("batched policer timestamp stopped the receive worker")
	}
	if got := clockCalls.Load(); got != 1 {
		t.Fatalf("policer clock calls = %d, want 1", got)
	}
	if got := active.peer.metrics.quicDrops.Load(); got != 1 {
		t.Fatalf("QUIC drops = %d, want one oversize packet", got)
	}
	packets := dequeueActiveReceivePackets(t, active.rxQueue, 2)
	releaseActiveReceivePackets(packets)
}

func TestActiveSessionReceiveBatchClosedQueueReleasesBatchWithoutClosingTransport(t *testing.T) {
	receiver := &activeBatchReceiver{steps: []activeReceiveStep{{packets: [][]byte{
		activeReceivePacket(1, 64),
		activeReceivePacket(2, 64),
	}}}}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 2, 2*128, 128, 128, 0)
	defer cancel()
	active.rxQueue.Close()
	var borrowed [2][]byte
	var scratch [2]*transport.Packet

	if active.receivePacketBatch(receiver, borrowed[:], scratch[:]) {
		t.Fatal("closed queue kept the receive worker active")
	}
	if got := receiver.closeCalls.Load(); got != 0 {
		t.Fatalf("receiver close calls = %d, want 0", got)
	}
	if got := active.peer.metrics.rxQueueDrops.Load(); got != 2 {
		t.Fatalf("RX queue drops = %d, want 2", got)
	}
	if got := active.peer.metrics.rxQueueDropBytes.Load(); got != 128 {
		t.Fatalf("RX queue drop bytes = %d, want 128", got)
	}
	for index, packet := range scratch {
		if packet != nil {
			t.Fatalf("scratch packet %d retained ownership", index)
		}
	}
}

func TestActiveSessionReceiveBatchCancellationTransfersPrefixWithoutClosingAgain(t *testing.T) {
	var cancel context.CancelFunc
	receiver := &activeBatchReceiver{steps: []activeReceiveStep{{
		packets: [][]byte{activeReceivePacket(1, 64)},
		err:     context.Canceled,
		before:  func() { cancel() },
	}}}
	active, stop := newActiveReceiveBatchFixture(t, receiver, 1, 2*128, 128, 128, 0)
	cancel = stop
	defer active.rxQueue.Close()
	var borrowed [1][]byte
	var scratch [1]*transport.Packet

	if active.receivePacketBatch(receiver, borrowed[:], scratch[:]) {
		t.Fatal("canceled receive kept the worker active")
	}
	if got := receiver.closeCalls.Load(); got != 0 {
		t.Fatalf("receiver close calls = %d, want 0", got)
	}
	packets := dequeueActiveReceivePackets(t, active.rxQueue, 1)
	releaseActiveReceivePackets(packets)
}

func TestActiveSessionReceiveBatchReplacementReleasesCopiedOwnership(t *testing.T) {
	receiver := &activeBatchReceiver{steps: []activeReceiveStep{{packets: [][]byte{
		activeReceivePacket(1, 64),
		activeReceivePacket(2, 64),
		activeReceivePacket(3, 64),
	}}}}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 3, 3*128, 128, 128, 0)
	defer cancel()
	defer active.rxQueue.Close()
	var borrowed [3][]byte
	var scratch [3]*transport.Packet
	if !active.receivePacketBatch(receiver, borrowed[:], scratch[:]) {
		t.Fatal("receive batch unexpectedly stopped")
	}
	packets := dequeueActiveReceivePackets(t, active.rxQueue, 3)
	active.peer.mu.Lock()
	active.peer.active = new(activeSession)
	active.peer.mu.Unlock()
	if !active.dispatchPacketBatch(packets) {
		t.Fatal("replacement cleanup stopped the dispatcher")
	}
	for index, packet := range packets {
		if !packet.Released() {
			t.Fatalf("replacement retained packet %d", index)
		}
	}
	if active.peer.metrics.rxPackets.Load() != 0 || active.peer.metrics.rxBytes.Load() != 0 {
		t.Fatal("replacement cleanup changed delivered RX metrics")
	}
}

func TestActiveSessionReceiveBatchQueueFullPreservesResidentAndContinues(t *testing.T) {
	receiver := &activeBatchReceiver{steps: []activeReceiveStep{{packets: [][]byte{
		activeReceivePacket(2, 64),
	}}}}
	active, cancel := newActiveReceiveBatchFixture(t, receiver, 1, 64, 64, 64, 0)
	defer cancel()
	defer active.rxQueue.Close()
	callbackDone := make(chan struct{})
	resident, err := transport.NewPacket(make([]byte, 64), 0, 64, func() {
		active.rxQueue.Stats()
		close(callbackDone)
	})
	if err != nil {
		t.Fatal(err)
	}
	if result := active.rxQueue.Enqueue(resident); !result.Accepted {
		t.Fatalf("resident enqueue = %+v", result)
	}
	var borrowed [1][]byte
	var scratch [1]*transport.Packet
	iterationDone := make(chan bool, 1)
	go func() {
		iterationDone <- active.receivePacketBatch(receiver, borrowed[:], scratch[:])
	}()
	select {
	case keepGoing := <-iterationDone:
		if !keepGoing {
			t.Fatal("queue full stopped the receive worker")
		}
	case <-time.After(time.Second):
		t.Fatal("receive iteration deadlocked on queue full")
	}
	select {
	case <-callbackDone:
		t.Fatal("queue full released the resident packet")
	default:
	}
	packets := dequeueActiveReceivePackets(t, active.rxQueue, 1)
	if packets[0] != resident {
		t.Fatal("queue full replaced the resident packet")
	}
	releaseActiveReceivePackets(packets)
	select {
	case <-callbackDone:
	case <-time.After(time.Second):
		t.Fatal("resident release callback did not run")
	}
}

type activeReceiveBenchmarkSource struct {
	packet      []byte
	remaining   int
	batchSize   int
	singleCalls int
	batchCalls  int
	closeCalls  int
}

func (r *activeReceiveBenchmarkSource) ReceivePacketBorrowed(context.Context) ([]byte, error) {
	r.singleCalls++
	if r.remaining == 0 {
		return nil, io.EOF
	}
	r.remaining--
	return r.packet, nil
}

func (r *activeReceiveBenchmarkSource) ReceivePacketsBorrowedBatch(_ context.Context, dst [][]byte) (int, error) {
	r.batchCalls++
	if r.remaining == 0 {
		return 0, io.EOF
	}
	count := min(r.remaining, r.batchSize, len(dst))
	for index := range dst[:count] {
		dst[index] = r.packet
	}
	r.remaining -= count
	return count, nil
}

func (r *activeReceiveBenchmarkSource) Close() error {
	r.closeCalls++
	return nil
}

type activeReceiveBenchmarkBatchOnly struct {
	source *activeReceiveBenchmarkSource
}

func (r activeReceiveBenchmarkBatchOnly) ReceivePacketsBorrowedBatch(ctx context.Context, dst [][]byte) (int, error) {
	return r.source.ReceivePacketsBorrowedBatch(ctx, dst)
}

func (r activeReceiveBenchmarkBatchOnly) Close() error { return r.source.Close() }

func benchmarkActiveSessionReceivePackets(b *testing.B, batchSize int, single bool) {
	source := &activeReceiveBenchmarkSource{
		packet:    activeReceivePacket(1, 1200),
		remaining: b.N,
		batchSize: batchSize,
	}
	var receiver packetBatchReceiver = source
	if !single {
		receiver = activeReceiveBenchmarkBatchOnly{source: source}
	}
	active, cancel := newActiveReceiveBatchFixture(b, receiver, batchSize, batchSize*1280, 1280, 1280, 0)
	b.ReportAllocs()
	b.SetBytes(1200)
	b.ReportMetric(float64(batchSize), "configured_batch")
	b.ResetTimer()
	active.receivePackets()
	b.StopTimer()
	cancel()
	active.rxQueue.Close()
	if source.remaining != 0 || source.closeCalls != 1 {
		b.Fatalf("receiver remaining=%d close=%d", source.remaining, source.closeCalls)
	}
	if single && (source.singleCalls != b.N+1 || source.batchCalls != 0) {
		b.Fatalf("single calls=%d batch calls=%d, want %d/0", source.singleCalls, source.batchCalls, b.N+1)
	}
	if !single && (source.singleCalls != 0 || source.batchCalls == 0) {
		b.Fatalf("batch single calls=%d batch calls=%d", source.singleCalls, source.batchCalls)
	}
}

func BenchmarkActiveSessionReceivePackets(b *testing.B) {
	b.Run("single", func(b *testing.B) {
		benchmarkActiveSessionReceivePackets(b, 1, true)
	})
	for _, batchSize := range []int{1, 16, 32} {
		b.Run(fmt.Sprintf("batch-%d", batchSize), func(b *testing.B) {
			benchmarkActiveSessionReceivePackets(b, batchSize, false)
		})
	}
}

var _ packetBatchReceiver = (*activeBatchReceiver)(nil)
var _ packetBatchReceiver = (*activeDualReceiver)(nil)
var _ packetBorrowedReceiver = (*activeDualReceiver)(nil)
var _ packetBatchReceiver = (*activeReceiveBenchmarkSource)(nil)
var _ packetBorrowedReceiver = (*activeReceiveBenchmarkSource)(nil)
var _ packetBatchReceiver = activeReceiveBenchmarkBatchOnly{}
