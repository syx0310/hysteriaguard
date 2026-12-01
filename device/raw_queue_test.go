/* SPDX-License-Identifier: MIT */

package device

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/syx0310/hysteriaguard/transport"
)

func TestRawInboundQueueAccountsFullPoolBackingForTinyPackets(t *testing.T) {
	pool, err := transport.NewPacketPool(1500)
	if err != nil {
		t.Fatal(err)
	}
	queue, err := newRawInboundQueue(1500)
	if err != nil {
		t.Fatal(err)
	}
	first, err := pool.Acquire(1)
	if err != nil {
		t.Fatal(err)
	}
	second, err := pool.Acquire(1)
	if err != nil {
		t.Fatal(err)
	}
	if first.Len() != 1 || first.AccountedSize() != 1500 {
		t.Fatalf("tiny pool packet length=%d accounted=%d", first.Len(), first.AccountedSize())
	}
	if mutation, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: first}); mutation.AcceptedPackets != 1 {
		t.Fatal("first tiny packet was rejected")
	} else {
		callbacks.Run()
	}
	if mutation, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: second}); mutation.AcceptedPackets != 0 || mutation.TailDropped.Packets != 1 {
		t.Fatalf("second tiny packet mutation = %+v", mutation)
	} else {
		callbacks.Run()
	}
	if first.Released() || !second.Released() {
		t.Fatal("queue full did not preserve the resident and release the new tail")
	}
	queuedPackets, queuedBytes, _, _, _ := queue.stats()
	if queuedBytes != 1500 || queuedPackets != 1 {
		t.Fatalf("queue retains %d bytes in %d packets, want 1500 bytes in 1 packet", queuedBytes, queuedPackets)
	}
	item, ok := queue.tryDequeue()
	if !ok || item.packet != first {
		t.Fatal("queue did not retain the first packet")
	}
	first.Release()

	tooSmall, err := newRawInboundQueue(1499)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pool.Acquire(1)
	if err != nil {
		t.Fatal(err)
	}
	if mutation, callbacks := tooSmall.enqueueDeferred(rawInboundPacket{packet: packet}); mutation.AcceptedPackets != 0 {
		t.Fatal("queue accepted a packet whose backing exceeds its limit")
	} else {
		if mutation.Oversize.Packets != 1 || mutation.Oversize.Bytes != 1 {
			t.Fatalf("oversize mutation = %+v", mutation)
		}
		callbacks.Run()
	}
	if !packet.Released() {
		t.Fatal("oversized-backing packet was not released")
	}
}

func TestRawInboundQueueMixedAccountingTruncateDrainAndClose(t *testing.T) {
	pool, err := transport.NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	queue, err := newRawInboundQueue(1300)
	if err != nil {
		t.Fatal(err)
	}
	var releases atomic.Int32
	custom, err := transport.NewPacket(make([]byte, 20), 0, 20, func() { releases.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	if err := custom.Truncate(5); err != nil {
		t.Fatal(err)
	}
	if custom.Len() != 5 || custom.AccountedSize() != 20 {
		t.Fatalf("truncated custom packet length=%d accounted=%d", custom.Len(), custom.AccountedSize())
	}
	pooled, err := pool.Acquire(1)
	if err != nil {
		t.Fatal(err)
	}
	if mutation, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: custom}); mutation.AcceptedPackets != 1 || callbacks.Len() != 0 {
		t.Fatalf("custom enqueue mutation=%+v callbacks=%d", mutation, callbacks.Len())
	}
	if mutation, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: pooled}); mutation.AcceptedPackets != 1 || callbacks.Len() != 0 {
		t.Fatalf("pooled enqueue mutation=%+v callbacks=%d", mutation, callbacks.Len())
	}
	queuedPackets, queuedBytes, _, _, _ := queue.stats()
	if queuedBytes != 1300 || queuedPackets != 2 {
		t.Fatalf("mixed queue retains %d bytes in %d packets, want 1300 in 2", queuedBytes, queuedPackets)
	}

	mutation, callbacks := queue.drainDeferred()
	if mutation.NotRunning.Packets != 2 || mutation.NotRunning.Bytes != 6 {
		t.Fatalf("drain mutation = %+v", mutation)
	}
	if !custom.Released() || !pooled.Released() || callbacks.Len() != 1 || releases.Load() != 0 {
		t.Fatalf("deferred drain: custom=%v pooled=%v callbacks=%d releases=%d", custom.Released(), pooled.Released(), callbacks.Len(), releases.Load())
	}
	queuedPackets, queuedBytes, _, _, _ = queue.stats()
	if queuedBytes != 0 || queuedPackets != 0 {
		t.Fatalf("queue after drain retains %d bytes in %d packets", queuedBytes, queuedPackets)
	}
	callbacks.Run()
	if releases.Load() != 1 {
		t.Fatalf("drain callback count = %d, want 1", releases.Load())
	}

	final, err := transport.NewPacket(make([]byte, 3), 0, 3, func() { releases.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	if mutation, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: final}); mutation.AcceptedPackets != 1 || callbacks.Len() != 0 {
		t.Fatalf("post-drain enqueue mutation=%+v callbacks=%d", mutation, callbacks.Len())
	}
	mutation, callbacks = queue.closeDeferred()
	if mutation.Lifecycle.Packets != 1 || mutation.Lifecycle.Bytes != 3 {
		t.Fatalf("close mutation = %+v", mutation)
	}
	if !final.Released() || callbacks.Len() != 1 || releases.Load() != 1 {
		t.Fatalf("deferred close: released=%v callbacks=%d releases=%d", final.Released(), callbacks.Len(), releases.Load())
	}
	queuedPackets, queuedBytes, _, _, closed := queue.stats()
	if queuedBytes != 0 || queuedPackets != 0 || !closed {
		t.Fatalf("queue after close: bytes=%d packets=%d closed=%v", queuedBytes, queuedPackets, closed)
	}
	callbacks.Run()
	if releases.Load() != 2 {
		t.Fatalf("close callback count = %d, want 2 total", releases.Load())
	}
}

func TestRawInboundQueueBoundsPacketCount(t *testing.T) {
	queue, err := newRawInboundQueue(transport.MaxQueuedPackets + 1)
	if err != nil {
		t.Fatal(err)
	}
	var releases atomic.Int32
	for i := 0; i < transport.MaxQueuedPackets; i++ {
		packet, err := transport.NewPacket(nil, 0, 0, func() { releases.Add(1) })
		if err != nil {
			t.Fatal(err)
		}
		if mutation, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: packet}); mutation.AcceptedPackets != 1 || callbacks.Len() != 0 {
			t.Fatalf("enqueue %d mutation=%+v callbacks=%d", i, mutation, callbacks.Len())
		}
	}
	newest, err := transport.NewPacket(nil, 0, 0, func() { releases.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	mutation, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: newest})
	if mutation.AcceptedPackets != 0 || mutation.TailDropped.Packets != 1 || mutation.TailDropped.Bytes != 0 || callbacks.Len() != 1 {
		t.Fatalf("count-bound enqueue mutation=%+v callbacks=%d", mutation, callbacks.Len())
	}
	callbacks.Run()
	if releases.Load() != 1 {
		t.Fatalf("count-bound tail callbacks=%d, want 1", releases.Load())
	}
	queuedPackets, queuedBytes, highWaterPackets, _, _ := queue.stats()
	if queuedBytes != transport.MaxQueuedPackets || queuedPackets != transport.MaxQueuedPackets {
		t.Fatalf("count-bound queue retains %d bytes in %d packets", queuedBytes, queuedPackets)
	}
	if highWaterPackets != transport.MaxQueuedPackets {
		t.Fatalf("count-bound high water = %d, want %d", highWaterPackets, transport.MaxQueuedPackets)
	}
	_, callbacks = queue.drainDeferred()
	callbacks.Run()
	if releases.Load() != transport.MaxQueuedPackets+1 {
		t.Fatalf("release callbacks after drain=%d, want %d", releases.Load(), transport.MaxQueuedPackets+1)
	}
}

func TestRawInboundQueueBatchMutationFIFOAndSignal(t *testing.T) {
	queue, err := newRawInboundQueue(4)
	if err != nil {
		t.Fatal(err)
	}
	var releases [6]atomic.Int32
	packet := func(index, size int) *transport.Packet {
		return newRawReleasePacket(t, make([]byte, size), 0, func() { releases[index].Add(1) })
	}
	first := packet(0, 2)
	second := packet(1, 2)
	if mutation, callbacks := queue.enqueueBatchDeferred([]rawInboundPacket{{packet: first}, {packet: second}}); mutation.AcceptedPackets != 2 || mutation.AcceptedBytes != 4 || callbacks.Len() != 0 {
		t.Fatalf("initial batch mutation=%+v callbacks=%d", mutation, callbacks.Len())
	}
	if got := len(queue.notify); got != 1 {
		t.Fatalf("initial notification count = %d, want 1", got)
	}

	third := packet(2, 3)
	rejected := packet(3, 1)
	rejected.Release()
	oversize := packet(4, 5)
	fourth := packet(5, 1)
	mutation, callbacks := queue.enqueueBatchDeferred([]rawInboundPacket{
		{packet: third},
		{},
		{packet: rejected},
		{packet: oversize},
		{packet: fourth},
	})
	if mutation.AcceptedPackets != 0 || mutation.AcceptedBytes != 0 ||
		mutation.DroppedPackets != 3 || mutation.DroppedBytes != 9 ||
		mutation.TailDropped != (RawQueueDropStats{Packets: 3, Bytes: 9}) ||
		mutation.Oversize.Packets != 0 ||
		mutation.Rejected != (RawQueueDropStats{Packets: 1, Bytes: 1}) ||
		mutation.CurrentPackets != 2 || mutation.CurrentBytes != 4 ||
		mutation.HighWaterPackets != 2 || mutation.HighWaterBytes != 4 || callbacks.Len() != 3 {
		t.Fatalf("batch mutation=%+v callbacks=%d", mutation, callbacks.Len())
	}
	callbacks.Run()
	for index, want := range []int32{0, 0, 1, 1, 1, 1} {
		if got := releases[index].Load(); got != want {
			t.Fatalf("release %d = %d, want %d", index, got, want)
		}
	}

	dequeued := make([]rawInboundPacket, 2)
	if got := queue.tryDequeueBatch(dequeued[:1]); got != 1 || dequeued[0].packet != first {
		t.Fatalf("first batch dequeue = %d, packet=%p", got, dequeued[0].packet)
	}
	if got := len(queue.notify); got != 1 {
		t.Fatalf("non-empty dequeue changed notification count to %d", got)
	}
	if got := queue.tryDequeueBatch(dequeued[1:]); got != 1 || dequeued[1].packet != second {
		t.Fatalf("second batch dequeue = %d, packet=%p", got, dequeued[1].packet)
	}
	if got := len(queue.notify); got != 0 {
		t.Fatalf("empty dequeue retained notification count %d", got)
	}
	first.Release()
	second.Release()
	if releases[0].Load() != 1 || releases[1].Load() != 1 {
		t.Fatalf("dequeued packet releases = %d, %d", releases[0].Load(), releases[1].Load())
	}

	if mutation := queue.close(); mutation.DroppedPackets != 0 {
		t.Fatalf("empty close mutation = %+v", mutation)
	}
	closedPacket := packet(0, 1)
	mutation, callbacks = queue.enqueueDeferred(rawInboundPacket{packet: closedPacket})
	if mutation.AcceptedPackets != 0 || mutation.Closed != (RawQueueDropStats{Packets: 1, Bytes: 1}) || callbacks.Len() != 1 {
		t.Fatalf("closed enqueue mutation=%+v callbacks=%d", mutation, callbacks.Len())
	}
	callbacks.Run()
	if got := releases[0].Load(); got != 2 {
		t.Fatalf("closed input release count = %d, want 2", got)
	}
}

func TestRawInboundQueueBatchCapacityFailureRejectsOtherwiseFittingSuffix(t *testing.T) {
	queue, err := newRawInboundQueue(6)
	if err != nil {
		t.Fatal(err)
	}
	var releases [3]atomic.Int32
	items := []rawInboundPacket{
		{packet: newRawReleasePacket(t, make([]byte, 2), 0, func() { releases[0].Add(1) })},
		{packet: newRawReleasePacket(t, make([]byte, 5), 0, func() { releases[1].Add(1) })},
		{packet: newRawReleasePacket(t, make([]byte, 1), 0, func() { releases[2].Add(1) })},
	}
	mutation, callbacks := queue.enqueueBatchDeferred(items)
	if mutation.AcceptedPackets != 1 || mutation.AcceptedBytes != 2 ||
		mutation.TailDropped != (RawQueueDropStats{Packets: 2, Bytes: 6}) ||
		mutation.CurrentPackets != 1 || mutation.CurrentBytes != 2 || callbacks.Len() != 2 {
		t.Fatalf("suffix mutation = %+v, callbacks=%d", mutation, callbacks.Len())
	}
	callbacks.Run()
	resident, ok := queue.tryDequeue()
	if !ok || resident.packet != items[0].packet {
		t.Fatal("accepted raw prefix was not retained")
	}
	resident.packet.Release()
	queue.close()
	for index := range releases {
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("packet %d released %d times", index, got)
		}
	}
}

func TestRawInboundQueueRingWrapGrowthPreservesFIFO(t *testing.T) {
	queue, err := newRawInboundQueue(64)
	if err != nil {
		t.Fatal(err)
	}
	items := make([]rawInboundPacket, 32)
	for index := range items {
		items[index].packet = transport.NewPacketCopy([]byte{byte(index)})
	}
	if mutation, callbacks := queue.enqueueBatchDeferred(items[:16]); mutation.AcceptedPackets != 16 || callbacks.Len() != 0 {
		t.Fatalf("initial mutation=%+v callbacks=%d", mutation, callbacks.Len())
	}
	dequeued := make([]rawInboundPacket, 24)
	if count := queue.tryDequeueBatch(dequeued[:8]); count != 8 {
		t.Fatalf("initial dequeue count = %d", count)
	}
	if mutation, callbacks := queue.enqueueBatchDeferred(items[16:]); mutation.AcceptedPackets != 16 || callbacks.Len() != 0 {
		t.Fatalf("wrapped mutation=%+v callbacks=%d", mutation, callbacks.Len())
	}
	if count := queue.tryDequeueBatch(dequeued); count != 24 {
		t.Fatalf("wrapped dequeue count = %d", count)
	}
	for index, item := range dequeued {
		want := byte(index + 8)
		if got := item.packet.Bytes()[0]; got != want {
			t.Fatalf("dequeued[%d] = %d, want %d", index, got, want)
		}
	}
	for _, item := range items {
		item.packet.Release()
	}
}

func TestRawQueuePackedStateBoundaries(t *testing.T) {
	for _, test := range []struct {
		packets int
		bytes   int
	}{
		{},
		{packets: transport.MaxQueuedPackets, bytes: 64 << 20},
	} {
		state := packRawQueueState(test.packets, test.bytes)
		packets, bytes := unpackRawQueueState(state)
		if packets != uint64(test.packets) || bytes != uint64(test.bytes) {
			t.Fatalf("packed state packets=%d bytes=%d, want packets=%d bytes=%d", packets, bytes, test.packets, test.bytes)
		}
	}
	if rawQueuePacketMask < transport.MaxQueuedPackets {
		t.Fatalf("packet mask %d cannot represent queue limit %d", rawQueuePacketMask, transport.MaxQueuedPackets)
	}
	if strconv.IntSize == 64 {
		maximum := int(maxRawQueuePublishedBytes)
		state := packRawQueueState(transport.MaxQueuedPackets, maximum)
		packets, bytes := unpackRawQueueState(state)
		if packets != transport.MaxQueuedPackets || bytes != maxRawQueuePublishedBytes {
			t.Fatalf("maximum packed state packets=%d bytes=%d", packets, bytes)
		}
		if _, err := newRawInboundQueue(maximum); err != nil {
			t.Fatalf("maximum packed byte limit rejected: %v", err)
		}
		if _, err := newRawInboundQueue(maximum + 1); err == nil {
			t.Fatal("queue accepted a byte limit that cannot be published")
		}
	}
}

func TestRawDeviceMetricsSeparateQueueLifecycleReasons(t *testing.T) {
	queue, err := newRawInboundQueue(8)
	if err != nil {
		t.Fatal(err)
	}
	device := &RawDevice{inbound: queue}
	var releases atomic.Int32
	newPacket := func() *transport.Packet {
		return newRawReleasePacket(t, []byte{1}, 0, func() { releases.Add(1) })
	}

	first := newPacket()
	mutation, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: first})
	device.metrics.observeInboundQueue(mutation)
	callbacks.Run()
	mutation, callbacks = queue.drainDeferred()
	device.metrics.observeInboundQueue(mutation)
	callbacks.Run()

	second := newPacket()
	mutation, callbacks = queue.enqueueDeferred(rawInboundPacket{packet: second})
	device.metrics.observeInboundQueue(mutation)
	callbacks.Run()
	mutation, callbacks = queue.closeDeferred()
	device.metrics.observeInboundQueue(mutation)
	callbacks.Run()

	third := newPacket()
	mutation, callbacks = queue.enqueueDeferred(rawInboundPacket{packet: third})
	device.metrics.observeInboundQueue(mutation)
	callbacks.Run()

	snapshot := device.MetricsSnapshot()
	if snapshot.InboundQueueDroppedPackets != 3 || snapshot.InboundQueueDroppedBytes != 3 ||
		snapshot.InboundQueueNotRunningPackets != 1 || snapshot.InboundQueueNotRunningBytes != 1 ||
		snapshot.InboundQueueLifecyclePackets != 1 || snapshot.InboundQueueLifecycleBytes != 1 ||
		snapshot.InboundQueueClosedPackets != 1 || snapshot.InboundQueueClosedBytes != 1 {
		t.Fatalf("queue lifecycle metrics = %+v", snapshot)
	}
	if got := releases.Load(); got != 3 {
		t.Fatalf("queue lifecycle releases = %d, want 3", got)
	}
}

func TestRawDeviceMetricsSnapshotKeepsLegacyEvictionFieldsZero(t *testing.T) {
	queue, err := newRawInboundQueue(1)
	if err != nil {
		t.Fatal(err)
	}
	device := &RawDevice{inbound: queue}
	var releases atomic.Int32
	newPacket := func() *transport.Packet {
		return newRawReleasePacket(t, []byte{1}, 0, func() { releases.Add(1) })
	}

	mutation, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: newPacket()})
	device.metrics.observeInboundQueue(mutation)
	callbacks.Run()
	mutation, callbacks = queue.enqueueDeferred(rawInboundPacket{packet: newPacket()})
	device.metrics.observeInboundQueue(mutation)
	callbacks.Run()

	snapshot := device.MetricsSnapshot()
	if snapshot.InboundQueueTailDroppedPackets != 1 || snapshot.InboundQueueTailDroppedBytes != 1 {
		t.Fatalf("tail-drop snapshot = %+v", snapshot)
	}
	if snapshot.InboundQueueEvictedPackets != 0 || snapshot.InboundQueueEvictedBytes != 0 {
		t.Fatalf("deprecated eviction fields must remain zero: %+v", snapshot)
	}
	queue.close()
	if got := releases.Load(); got != 2 {
		t.Fatalf("release count = %d, want 2", got)
	}
}

func TestRawInboundQueueConcurrentBatchOwnershipAndMetrics(t *testing.T) {
	const (
		batchSize = 16
		batches   = 256
	)
	queue, err := newRawInboundQueue(batchSize * 4)
	if err != nil {
		t.Fatal(err)
	}
	device := &RawDevice{inbound: queue}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var released atomic.Int64
	var produced atomic.Int64
	var consumed atomic.Int64
	producerDone := make(chan struct{})
	consumerDone := make(chan struct{})
	go func() {
		defer close(producerDone)
		items := make([]rawInboundPacket, batchSize)
		for range batches {
			for index := range items {
				packet, packetErr := transport.NewPacket([]byte{1}, 0, 1, func() { released.Add(1) })
				if packetErr != nil {
					panic(packetErr)
				}
				items[index].packet = packet
			}
			mutation, callbacks := queue.enqueueBatchDeferred(items)
			device.metrics.observeInboundQueue(mutation)
			callbacks.Run()
			produced.Add(batchSize)
		}
	}()
	go func() {
		defer close(consumerDone)
		items := make([]rawInboundPacket, batchSize)
		for {
			count := queue.dequeueBatch(ctx, items)
			if count == 0 {
				return
			}
			for index := range count {
				items[index].packet.Release()
				items[index] = rawInboundPacket{}
				consumed.Add(1)
			}
		}
	}()

	var snapshots sync.WaitGroup
	for range 4 {
		snapshots.Add(1)
		go func() {
			defer snapshots.Done()
			for {
				snapshot := device.MetricsSnapshot()
				if snapshot.InboundQueuePackets > snapshot.InboundQueueHighWaterPackets || snapshot.InboundQueueBytes > snapshot.InboundQueueHighWaterBytes {
					t.Errorf("queue gauge exceeds high water: %+v", snapshot)
					return
				}
				select {
				case <-producerDone:
					return
				default:
				}
			}
		}()
	}

	<-producerDone
	mutation, callbacks := queue.closeDeferred()
	device.metrics.observeInboundQueue(mutation)
	callbacks.Run()
	<-consumerDone
	snapshots.Wait()
	snapshot := device.MetricsSnapshot()
	want := int64(batchSize * batches)
	if produced.Load() != want || released.Load() != want {
		t.Fatalf("ownership produced=%d released=%d consumed=%d want=%d metrics=%+v", produced.Load(), released.Load(), consumed.Load(), want, snapshot)
	}
	if snapshot.InboundQueueAcceptedPackets+snapshot.InboundQueueTailDroppedPackets != uint64(want) ||
		snapshot.InboundQueueAcceptedPackets != uint64(consumed.Load())+snapshot.InboundQueueLifecyclePackets {
		t.Fatalf("final accounting = %+v consumed=%d want=%d", snapshot, consumed.Load(), want)
	}
	if snapshot.InboundQueueDroppedPackets != snapshot.InboundQueueTailDroppedPackets+snapshot.InboundQueueOversizePackets+
		snapshot.InboundQueueClosedPackets+snapshot.InboundQueueNotRunningPackets+snapshot.InboundQueueLifecyclePackets {
		t.Fatalf("final reason accounting = %+v", snapshot)
	}
}

func BenchmarkRawInboundQueueBatch(b *testing.B) {
	for _, size := range []int{1, 16, 128} {
		b.Run(fmt.Sprintf("%d", size), func(b *testing.B) {
			queue, err := newRawInboundQueue(transport.MaxQueuedPackets)
			if err != nil {
				b.Fatal(err)
			}
			items := make([]rawInboundPacket, size)
			dequeued := make([]rawInboundPacket, size)
			for index := range items {
				items[index].packet = transport.NewPacketCopy([]byte{byte(index)})
			}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				mutation, callbacks := queue.enqueueBatchDeferred(items)
				if mutation.AcceptedPackets != size || callbacks.Len() != 0 {
					b.Fatalf("enqueue mutation=%+v callbacks=%d", mutation, callbacks.Len())
				}
				if count := queue.tryDequeueBatch(dequeued); count != size {
					b.Fatalf("dequeue count=%d want=%d", count, size)
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(size), "packets/op")
			for _, item := range items {
				item.packet.Release()
			}
		})
	}
}
