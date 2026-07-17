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
		peer:        peer,
		inbound:     receiver,
		ctx:         ctx,
		cancel:      cancel,
		rxQueue:     queue,
		policer:     policer,
		generation:  1,
		incarnation: 1,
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
		if got := packet.Bytes()[0]; got != byte(index+3) {
			t.Fatalf("retained packet %d identity = %d, want %d", index, got, index+3)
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

func TestActiveSessionReceiveBatchRunsEvictionCallbackOutsideQueueLock(t *testing.T) {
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
			t.Fatal("eviction stopped the receive worker")
		}
	case <-time.After(time.Second):
		t.Fatal("receive iteration deadlocked in an eviction callback")
	}
	select {
	case <-callbackDone:
	case <-time.After(time.Second):
		t.Fatal("eviction callback did not run")
	}
	packets := dequeueActiveReceivePackets(t, active.rxQueue, 1)
	releaseActiveReceivePackets(packets)
}

type activeReceiveBenchmarkReceiver struct {
	packet []byte
	count  int
}

func (r *activeReceiveBenchmarkReceiver) ReceivePacketsBorrowedBatch(_ context.Context, dst [][]byte) (int, error) {
	count := min(r.count, len(dst))
	for index := range dst[:count] {
		dst[index] = r.packet
	}
	return count, nil
}

func (*activeReceiveBenchmarkReceiver) Close() error { return nil }

func benchmarkActiveSessionReceivePackets(b *testing.B, packetCount int, nativeBatch bool) {
	receiver := &activeReceiveBenchmarkReceiver{packet: activeReceivePacket(1, 1200), count: packetCount}
	active, cancel := newActiveReceiveBatchFixture(b, receiver, packetCount, transport.MaxTUNBatchSize*1280, 1280, 1280, 0)
	b.Cleanup(func() {
		cancel()
		active.rxQueue.Close()
	})
	var borrowed [transport.MaxTUNBatchSize][]byte
	var scratch [transport.MaxTUNBatchSize]*transport.Packet
	var dequeued [transport.MaxTUNBatchSize]*transport.Packet
	b.ReportAllocs()
	b.SetBytes(int64(packetCount * 1200))
	b.ReportMetric(float64(packetCount), "packets/op")
	b.ResetTimer()
	for range b.N {
		if nativeBatch {
			if !active.receivePacketBatch(receiver, borrowed[:packetCount], scratch[:packetCount]) {
				b.Fatal("native batch receive stopped")
			}
		} else {
			for range packetCount {
				if !active.receivePacketBatch(receiver, borrowed[:1], scratch[:1]) {
					b.Fatal("sequential receive stopped")
				}
			}
		}
		if got := active.rxQueue.TryDequeueBatch(dequeued[:packetCount]); got != packetCount {
			b.Fatalf("dequeued %d packets, want %d", got, packetCount)
		}
		for index, packet := range dequeued[:packetCount] {
			packet.Release()
			dequeued[index] = nil
		}
	}
}

func BenchmarkActiveSessionReceivePackets(b *testing.B) {
	for _, packetCount := range []int{1, 16, 32} {
		b.Run(fmt.Sprintf("sequential/packets-%d", packetCount), func(b *testing.B) {
			benchmarkActiveSessionReceivePackets(b, packetCount, false)
		})
		b.Run(fmt.Sprintf("batch/packets-%d", packetCount), func(b *testing.B) {
			benchmarkActiveSessionReceivePackets(b, packetCount, true)
		})
	}
}

var _ packetBatchReceiver = (*activeBatchReceiver)(nil)
var _ packetBatchReceiver = (*activeReceiveBenchmarkReceiver)(nil)
