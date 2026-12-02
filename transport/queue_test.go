/* SPDX-License-Identifier: MIT */

package transport

import (
	"context"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func countedPacket(size int, releases *atomic.Int32, fill byte) *Packet {
	buffer := make([]byte, PacketHeadroom+size)
	for i := PacketHeadroom; i < len(buffer); i++ {
		buffer[i] = fill
	}
	packet, _ := NewPacket(buffer, PacketHeadroom, size, func() { releases.Add(1) })
	return packet
}

func TestPacketQueueDropsNewTailByBytes(t *testing.T) {
	queue, err := NewPacketQueue(10)
	if err != nil {
		t.Fatal(err)
	}
	var releases [3]atomic.Int32
	first := countedPacket(4, &releases[0], 1)
	second := countedPacket(4, &releases[1], 2)
	third := countedPacket(6, &releases[2], 3)
	queue.Enqueue(first)
	queue.Enqueue(second)
	result := queue.Enqueue(third)
	if result.Accepted || result.Reason != QueueDropTail || result.DroppedPackets != 1 || result.DroppedBytes != 6 {
		t.Fatalf("unexpected enqueue result: %+v", result)
	}
	if got := releases[2].Load(); got != 1 {
		t.Fatalf("new tail release count = %d, want 1", got)
	}
	packet, ok := queue.Dequeue(context.Background())
	if !ok || packet.Bytes()[0] != 1 {
		t.Fatalf("first resident packet was not retained")
	}
	packet.Release()
	packet, ok = queue.Dequeue(context.Background())
	if !ok || packet.Bytes()[0] != 2 {
		t.Fatalf("second resident packet was not retained")
	}
	packet.Release()
	queue.Close()
	for i := range releases {
		if got := releases[i].Load(); got != 1 {
			t.Fatalf("packet %d released %d times, want 1", i, got)
		}
	}
}

func TestPacketQueueChargesFullPoolBackingCapacity(t *testing.T) {
	pool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	queue, err := NewPacketQueue(1280)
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
	if result := queue.Enqueue(first); !result.Accepted {
		t.Fatalf("first enqueue = %+v", result)
	}
	result := queue.Enqueue(second)
	if result.Accepted || result.Reason != QueueDropTail || result.DroppedPackets != 1 || result.DroppedBytes != 1 {
		t.Fatalf("second enqueue = %+v", result)
	}
	packets, bytes, maximum, _ := queue.Stats()
	if packets != 1 || bytes != 1280 || maximum != 1280 {
		t.Fatalf("queue stats = packets %d, storage %d/%d", packets, bytes, maximum)
	}
	queue.Close()

	tooSmall, err := NewPacketQueue(1279)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pool.Acquire(1)
	if err != nil {
		t.Fatal(err)
	}
	result = tooSmall.Enqueue(packet)
	if result.Accepted || result.Reason != QueueDropPacketTooLarge || result.DroppedBytes != 1 {
		t.Fatalf("storage-oversize enqueue = %+v", result)
	}
	tooSmall.Close()
}

func TestPacketQueueMixedStorageAccountingAndPayloadDrops(t *testing.T) {
	pool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	queue, err := NewPacketQueue(1300)
	if err != nil {
		t.Fatal(err)
	}
	var exactReleases atomic.Int32
	exact := countedPacket(20, &exactReleases, 1)
	pooled, err := pool.Acquire(1)
	if err != nil {
		t.Fatal(err)
	}
	queue.Enqueue(exact)
	queue.Enqueue(pooled)
	if packets, storage, _, _ := queue.Stats(); packets != 2 || storage != 1300 {
		t.Fatalf("mixed stats = packets %d, storage %d; want 2, 1300", packets, storage)
	}
	if snapshot := queue.Snapshot(); snapshot.Packets != 2 || snapshot.Bytes != 1300 {
		t.Fatalf("mixed snapshot = %+v", snapshot)
	}
	result, err := queue.SetMaxBytes(1280)
	if err != nil {
		t.Fatal(err)
	}
	if result.Reason != QueueDropTail || result.DroppedPackets != 1 || result.DroppedBytes != 1 || exactReleases.Load() != 0 {
		t.Fatalf("set max result = %+v, releases=%d", result, exactReleases.Load())
	}
	if snapshot := queue.Snapshot(); snapshot.Packets != 1 || snapshot.Bytes != 20 {
		t.Fatalf("snapshot after set max = %+v", snapshot)
	}
	result = queue.Drain()
	if result.DroppedPackets != 1 || result.DroppedBytes != 20 || exactReleases.Load() != 1 {
		t.Fatalf("drain result = %+v", result)
	}
	if packets, storage, _, _ := queue.Stats(); packets != 0 || storage != 0 {
		t.Fatalf("stats after drain = packets %d, storage %d", packets, storage)
	}
	if snapshot := queue.Snapshot(); snapshot != (PacketQueueSnapshot{}) {
		t.Fatalf("snapshot after drain = %+v", snapshot)
	}
	queue.Enqueue(countedPacket(3, &exactReleases, 3))
	result = queue.Close()
	if result.DroppedPackets != 1 || result.DroppedBytes != 3 || exactReleases.Load() != 2 {
		t.Fatalf("close result = %+v, releases=%d", result, exactReleases.Load())
	}
	if snapshot := queue.Snapshot(); snapshot != (PacketQueueSnapshot{}) {
		t.Fatalf("snapshot after close = %+v", snapshot)
	}
}

func TestPacketQueueSetMaxBytesDropsTailAndPreservesFIFO(t *testing.T) {
	queue, err := NewPacketQueue(6)
	if err != nil {
		t.Fatal(err)
	}
	var releases [3]atomic.Int32
	packets := make([]*Packet, len(releases))
	for index := range packets {
		packets[index] = countedPacket(2, &releases[index], byte(index+1))
	}
	if result, deferred := queue.EnqueueBatchDeferred(packets); result.AcceptedPackets != len(packets) || deferred.Len() != 0 {
		t.Fatalf("initial batch = %+v, releases=%d", result, deferred.Len())
	}
	result, deferred, err := queue.SetMaxBytesDeferred(4)
	if err != nil {
		t.Fatal(err)
	}
	if result.Reason != QueueDropTail || result.DroppedPackets != 1 || result.DroppedBytes != 2 || deferred.Len() != 1 {
		t.Fatalf("resize result = %+v, releases=%d", result, deferred.Len())
	}
	deferred.Release()
	if releases[2].Load() != 1 {
		t.Fatal("resize did not release the queue tail")
	}
	retained := make([]*Packet, 2)
	if count := queue.TryDequeueBatch(retained); count != len(retained) || retained[0] != packets[0] || retained[1] != packets[1] {
		t.Fatalf("resize retained count=%d packets=%p/%p", count, retained[0], retained[1])
	}
	for _, packet := range retained {
		packet.Release()
	}
	queue.Close()
	for index := range releases {
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("packet %d released %d times", index, got)
		}
	}
}

func TestPacketQueueBoundsPacketCountIndependently(t *testing.T) {
	queue, err := NewPacketQueue(MaxQueuedPackets + 1)
	if err != nil {
		t.Fatal(err)
	}
	var releases atomic.Int32
	for range MaxQueuedPackets {
		if result := queue.Enqueue(countedPacket(1, &releases, 1)); !result.Accepted || result.DroppedPackets != 0 {
			t.Fatalf("enqueue before count limit = %+v", result)
		}
	}
	result := queue.Enqueue(countedPacket(1, &releases, 2))
	if result.Accepted || result.Reason != QueueDropTail || result.DroppedPackets != 1 || result.DroppedBytes != 1 {
		t.Fatalf("enqueue at count limit = %+v", result)
	}
	if packets, _, _, _ := queue.Stats(); packets != MaxQueuedPackets {
		t.Fatalf("queued packets = %d, want %d", packets, MaxQueuedPackets)
	}
	if snapshot := queue.Snapshot(); snapshot.Packets != MaxQueuedPackets || snapshot.Bytes != MaxQueuedPackets {
		t.Fatalf("count-bounded snapshot = %+v", snapshot)
	}
	queue.Close()
	if releases.Load() != MaxQueuedPackets+1 {
		t.Fatalf("release count = %d, want %d", releases.Load(), MaxQueuedPackets+1)
	}
}

func TestPacketQueueOversizeAndCloseOwnPackets(t *testing.T) {
	queue, _ := NewPacketQueue(4)
	var releases atomic.Int32
	packet := countedPacket(5, &releases, 0)
	result := queue.Enqueue(packet)
	if result.Accepted || result.Reason != QueueDropPacketTooLarge {
		t.Fatalf("unexpected oversize result: %+v", result)
	}
	queue.Close()
	packet = countedPacket(1, &releases, 0)
	result = queue.Enqueue(packet)
	if result.Accepted || result.Reason != QueueDropClosed {
		t.Fatalf("unexpected closed result: %+v", result)
	}
	if got := releases.Load(); got != 2 {
		t.Fatalf("release count = %d, want 2", got)
	}
}

func TestPacketQueueConcurrentEnqueueAndClose(t *testing.T) {
	queue, _ := NewPacketQueue(1024)
	var created atomic.Int32
	var released atomic.Int32
	var producers sync.WaitGroup
	for range 8 {
		producers.Add(1)
		go func() {
			defer producers.Done()
			for range 1000 {
				created.Add(1)
				queue.Enqueue(countedPacket(8, &released, 0))
			}
		}()
	}
	producers.Wait()
	queue.Close()
	if got, want := released.Load(), created.Load(); got != want {
		t.Fatalf("released %d packets, created %d", got, want)
	}
}

func TestPacketQueueRejectsReleasedPacketAfterPoolReuse(t *testing.T) {
	oldProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(oldProcs)
	oldGCPercent := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(oldGCPercent)

	pool, err := NewPacketPool(64)
	if err != nil {
		t.Fatal(err)
	}
	var stale, current *Packet
	for range 100 {
		stale, err = pool.Acquire(4)
		if err != nil {
			t.Fatal(err)
		}
		staleBuffer, _ := stale.Buffer()
		staleAddress := &staleBuffer[0]
		copy(stale.Bytes(), []byte("old!"))
		stale.Release()

		current, err = pool.Acquire(4)
		if err != nil {
			t.Fatal(err)
		}
		currentBuffer, _ := current.Buffer()
		if &currentBuffer[0] == staleAddress {
			break
		}
		current.Release()
		current = nil
	}
	if current == nil {
		t.Fatal("PacketPool did not reuse a backing buffer in 100 attempts")
	}
	copy(current.Bytes(), []byte("new!"))

	queue, _ := NewPacketQueue(64)
	result := queue.Enqueue(stale)
	if result.Accepted || result.Reason != QueueDropAlreadyReleased {
		t.Fatalf("stale enqueue result = %+v", result)
	}
	if current.Released() || string(current.Bytes()) != "new!" {
		t.Fatalf("stale enqueue affected current owner: released=%v data=%q", current.Released(), current.Bytes())
	}
	if packets, _, _, _ := queue.Stats(); packets != 0 {
		t.Fatalf("queue contains %d packets after stale enqueue", packets)
	}
	current.Release()
	queue.Close()
}

func TestPacketQueueDeferredReleasePaths(t *testing.T) {
	t.Run("oversize", func(t *testing.T) {
		queue, _ := NewPacketQueue(1)
		var releases atomic.Int32
		result, deferred := queue.EnqueueDeferred(countedPacket(2, &releases, 1))
		if result.Accepted || result.Reason != QueueDropPacketTooLarge || deferred.Len() != 1 {
			t.Fatalf("oversize result = %+v, deferred=%d", result, deferred.Len())
		}
		if got := releases.Load(); got != 0 {
			t.Fatalf("release callback ran before deferred Release: %d", got)
		}
		deferred.Release()
		if got := releases.Load(); got != 1 {
			t.Fatalf("release callback count = %d, want 1", got)
		}
		queue.Close()
	})

	t.Run("drop-tail", func(t *testing.T) {
		queue, _ := NewPacketQueue(1)
		var oldReleases, newReleases atomic.Int32
		if result := queue.Enqueue(countedPacket(1, &oldReleases, 1)); !result.Accepted {
			t.Fatalf("initial Enqueue result = %+v", result)
		}
		result, deferred := queue.EnqueueDeferred(countedPacket(1, &newReleases, 2))
		if result.Accepted || result.Reason != QueueDropTail || deferred.Len() != 1 {
			t.Fatalf("drop-tail result = %+v, deferred=%d", result, deferred.Len())
		}
		if got := newReleases.Load(); got != 0 {
			t.Fatalf("tail callback ran before deferred Release: %d", got)
		}
		deferred.Release()
		if got := newReleases.Load(); got != 1 {
			t.Fatalf("tail callback count = %d, want 1", got)
		}
		queue.Close()
		if got := oldReleases.Load(); got != 1 {
			t.Fatalf("resident packet callback count = %d, want 1", got)
		}
	})

	t.Run("closed", func(t *testing.T) {
		queue, _ := NewPacketQueue(1)
		queue.Close()
		var releases atomic.Int32
		result, deferred := queue.EnqueueDeferred(countedPacket(1, &releases, 1))
		if result.Accepted || result.Reason != QueueDropClosed || deferred.Len() != 1 {
			t.Fatalf("closed result = %+v, deferred=%d", result, deferred.Len())
		}
		if got := releases.Load(); got != 0 {
			t.Fatalf("closed callback ran before deferred Release: %d", got)
		}
		deferred.Release()
		if got := releases.Load(); got != 1 {
			t.Fatalf("closed callback count = %d, want 1", got)
		}
	})
}

func TestPacketQueueRingGrowsAcrossWraparoundPreservesFIFO(t *testing.T) {
	queue, err := NewPacketQueue(512)
	if err != nil {
		t.Fatal(err)
	}
	if got := cap(queue.items); got != initialPacketQueueCapacity {
		t.Fatalf("initial ring capacity = %d, want %d", got, initialPacketQueueCapacity)
	}
	var releases atomic.Int32
	enqueueRange := func(start, end int) {
		t.Helper()
		packets := make([]*Packet, end-start)
		for index := range packets {
			packets[index] = countedPacket(1, &releases, byte(start+index))
		}
		result, deferred := queue.EnqueueBatchDeferred(packets)
		if result.AcceptedPackets != len(packets) || result.Dropped.Packets != 0 || deferred.Len() != 0 {
			t.Fatalf("enqueue [%d,%d) = %+v, releases=%d", start, end, result, deferred.Len())
		}
	}
	dequeueRange := func(start, count int) {
		t.Helper()
		packets := make([]*Packet, count)
		if got := queue.TryDequeueBatch(packets); got != count {
			t.Fatalf("dequeue [%d,%d) count = %d", start, start+count, got)
		}
		for index, packet := range packets {
			if got := packet.Bytes()[0]; got != byte(start+index) {
				t.Fatalf("dequeue packet %d = %d, want %d", index, got, byte(start+index))
			}
			packet.Release()
		}
	}

	enqueueRange(0, 12)
	dequeueRange(0, 10)
	// The ring is wrapped when it grows through 32 and 64 slots.
	enqueueRange(12, 50)
	if got := cap(queue.items); got != 64 {
		t.Fatalf("first high-water capacity = %d, want 64", got)
	}
	dequeueRange(10, 25)
	// Wrap again, then cross the next growth boundary.
	enqueueRange(50, 150)
	if got := cap(queue.items); got != 128 {
		t.Fatalf("second high-water capacity = %d, want 128", got)
	}
	dequeueRange(35, 115)
	if packets, bytes, _, _ := queue.Stats(); packets != 0 || bytes != 0 {
		t.Fatalf("empty queue stats = packets %d, bytes %d", packets, bytes)
	}
	if got := cap(queue.items); got != 128 {
		t.Fatalf("empty queue discarded high-water capacity: %d", got)
	}
	enqueueRange(150, 151)
	dequeueRange(150, 1)
	queue.Close()
	if got := releases.Load(); got != 151 {
		t.Fatalf("released %d packets, want 151", got)
	}
}

func TestPacketQueueGrowthKeepsPublishedSnapshotAvailable(t *testing.T) {
	queue, err := NewPacketQueue(64)
	if err != nil {
		t.Fatal(err)
	}
	var releases atomic.Int32
	for value := range initialPacketQueueCapacity {
		if result := queue.Enqueue(countedPacket(1, &releases, byte(value))); !result.Accepted {
			t.Fatalf("enqueue %d = %+v", value, result)
		}
	}
	if cap(queue.items) != initialPacketQueueCapacity || queue.count != initialPacketQueueCapacity {
		t.Fatalf("full initial ring = capacity %d, count %d", cap(queue.items), queue.count)
	}

	queue.mu.Lock()
	observerStarted := make(chan struct{})
	observed := make(chan struct {
		packets int
		bytes   int
	}, 1)
	go func() {
		close(observerStarted)
		snapshot := queue.Snapshot()
		observed <- struct {
			packets int
			bytes   int
		}{packets: snapshot.Packets, bytes: snapshot.Bytes}
	}()
	<-observerStarted
	select {
	case got := <-observed:
		if got.packets != initialPacketQueueCapacity || got.bytes != initialPacketQueueCapacity {
			queue.mu.Unlock()
			t.Fatalf("observer stats = %+v", got)
		}
	case <-time.After(time.Second):
		queue.mu.Unlock()
		t.Fatal("observer waited for queue mutation lock")
	}
	queue.growLocked()
	if cap(queue.items) != 2*initialPacketQueueCapacity || queue.head != 0 || queue.count != initialPacketQueueCapacity || queue.bytes != initialPacketQueueCapacity {
		queue.mu.Unlock()
		t.Fatalf("grown ring = capacity %d, head %d, count %d, bytes %d", cap(queue.items), queue.head, queue.count, queue.bytes)
	}
	for index, packet := range queue.items[:queue.count] {
		if packet == nil || packet.Bytes()[0] != byte(index) {
			queue.mu.Unlock()
			t.Fatalf("grown ring packet %d = %v", index, packet)
		}
	}
	queue.mu.Unlock()
	queue.Close()
	if got := releases.Load(); got != initialPacketQueueCapacity {
		t.Fatalf("released %d packets, want %d", got, initialPacketQueueCapacity)
	}
}

func TestPacketQueueBatchMixedInputs(t *testing.T) {
	queue, err := NewPacketQueue(4)
	if err != nil {
		t.Fatal(err)
	}
	var releases [4]atomic.Int32
	first := countedPacket(2, &releases[0], 1)
	released := countedPacket(1, &releases[1], 2)
	released.Release()
	oversize := countedPacket(5, &releases[2], 3)
	second := countedPacket(2, &releases[3], 4)

	result, deferred := queue.EnqueueBatchDeferred([]*Packet{first, released, nil, oversize, second})
	if result.AcceptedPackets != 2 || result.NilPackets != 1 ||
		result.Dropped != (QueueDropStats{Packets: 2, Bytes: 6}) ||
		result.PacketTooLarge != (QueueDropStats{Packets: 1, Bytes: 5}) ||
		result.AlreadyReleased != (QueueDropStats{Packets: 1, Bytes: 1}) ||
		result.Oldest.Packets != 0 || result.Closed.Packets != 0 {
		t.Fatalf("mixed batch result = %+v", result)
	}
	if deferred.Len() != 1 {
		t.Fatalf("mixed batch deferred releases = %d, want 1", deferred.Len())
	}
	if releases[2].Load() != 0 {
		t.Fatal("oversize callback ran before deferred release")
	}
	deferred.Release()

	dequeued := make([]*Packet, 4)
	if count := queue.TryDequeueBatch(dequeued); count != 2 {
		t.Fatalf("dequeue count = %d, want 2", count)
	}
	if dequeued[0] != first || dequeued[1] != second {
		t.Fatal("accepted packets lost input order")
	}
	dequeued[0].Release()
	dequeued[1].Release()
	queue.Close()
	for index := range releases {
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("packet %d released %d times, want 1", index, got)
		}
	}
}

func TestPacketQueueClosedBatchClassifiesEveryInput(t *testing.T) {
	queue, err := NewPacketQueue(4)
	if err != nil {
		t.Fatal(err)
	}
	queue.Close()
	var releases [2]atomic.Int32
	live := countedPacket(1, &releases[0], 1)
	released := countedPacket(1, &releases[1], 2)
	released.Release()
	result, deferred := queue.EnqueueBatchDeferred([]*Packet{live, released, nil})
	if result.AcceptedPackets != 0 || result.NilPackets != 1 ||
		result.Dropped != (QueueDropStats{Packets: 2, Bytes: 2}) ||
		result.Closed != (QueueDropStats{Packets: 1, Bytes: 1}) ||
		result.AlreadyReleased != (QueueDropStats{Packets: 1, Bytes: 1}) || deferred.Len() != 1 {
		t.Fatalf("closed batch = %+v, releases=%d", result, deferred.Len())
	}
	deferred.Release()
	for index := range releases {
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("packet %d released %d times, want 1", index, got)
		}
	}
}

func TestPacketQueueBatchFullDropsNewSuffix(t *testing.T) {
	queue, err := NewPacketQueue(6)
	if err != nil {
		t.Fatal(err)
	}
	var releases [5]atomic.Int32
	old := []*Packet{
		countedPacket(2, &releases[0], 1),
		countedPacket(2, &releases[1], 2),
		countedPacket(2, &releases[2], 3),
	}
	if result, deferred := queue.EnqueueBatchDeferred(old); result.AcceptedPackets != 3 || deferred.Len() != 0 {
		t.Fatalf("initial batch = %+v, releases=%d", result, deferred.Len())
	}
	newest := []*Packet{
		countedPacket(3, &releases[3], 4),
		countedPacket(4, &releases[4], 5),
	}
	result, deferred := queue.EnqueueBatchDeferred(newest)
	if result.AcceptedPackets != 0 ||
		result.Dropped != (QueueDropStats{Packets: 2, Bytes: 7}) ||
		result.Tail != result.Dropped || deferred.Len() != 2 {
		t.Fatalf("tail-dropped batch = %+v, releases=%d", result, deferred.Len())
	}
	if packets, bytes, _, _ := queue.Stats(); packets != 3 || bytes != 6 {
		t.Fatalf("post-tail-drop stats = packets %d, bytes %d", packets, bytes)
	}
	deferred.Release()
	for index := 3; index < len(releases); index++ {
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("tail packet %d released %d times", index, got)
		}
	}
	resident := make([]*Packet, len(old))
	if count := queue.TryDequeueBatch(resident); count != len(resident) {
		t.Fatalf("resident dequeue count = %d", count)
	}
	for index, packet := range resident {
		if packet != old[index] {
			t.Fatalf("resident packet %d changed", index)
		}
		packet.Release()
	}
	queue.Close()
	for index := range releases {
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("packet %d released %d times", index, got)
		}
	}
}

func TestPacketQueueBatchCapacityFailureRejectsOtherwiseFittingSuffix(t *testing.T) {
	queue, err := NewPacketQueue(6)
	if err != nil {
		t.Fatal(err)
	}
	var releases [3]atomic.Int32
	packets := []*Packet{
		countedPacket(2, &releases[0], 1),
		countedPacket(5, &releases[1], 2),
		countedPacket(1, &releases[2], 3),
	}
	result, deferred := queue.EnqueueBatchDeferred(packets)
	if result.AcceptedPackets != 1 || result.Tail != (QueueDropStats{Packets: 2, Bytes: 6}) || deferred.Len() != 2 {
		t.Fatalf("suffix result = %+v, releases=%d", result, deferred.Len())
	}
	deferred.Release()
	resident, ok := queue.TryDequeue()
	if !ok || resident != packets[0] {
		t.Fatal("accepted prefix was not retained")
	}
	resident.Release()
	queue.Close()
	for index := range releases {
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("packet %d released %d times", index, got)
		}
	}
}

func TestPacketQueuePrependBatchRestoresFIFO(t *testing.T) {
	queue, err := NewPacketQueue(8)
	if err != nil {
		t.Fatal(err)
	}
	var releases [5]atomic.Int32
	packets := make([]*Packet, len(releases))
	for index := range packets {
		packets[index] = countedPacket(1, &releases[index], byte(index+1))
	}
	if result, deferred := queue.EnqueueBatchDeferred(packets[:3]); result.AcceptedPackets != 3 || deferred.Len() != 0 {
		t.Fatalf("initial enqueue = %+v, releases=%d", result, deferred.Len())
	}
	restore := make([]*Packet, 2)
	if count := queue.TryDequeueBatch(restore); count != len(restore) {
		t.Fatalf("dequeued = %d, want %d", count, len(restore))
	}
	if result, deferred := queue.EnqueueBatchDeferred(packets[3:]); result.AcceptedPackets != 2 || deferred.Len() != 0 {
		t.Fatalf("newer enqueue = %+v, releases=%d", result, deferred.Len())
	}
	result, deferred := queue.PrependBatchDeferred(restore)
	if result.AcceptedPackets != 2 || result.Dropped.Packets != 0 || deferred.Len() != 0 {
		t.Fatalf("prepend = %+v, releases=%d", result, deferred.Len())
	}

	dequeued := make([]*Packet, len(packets))
	if count := queue.TryDequeueBatch(dequeued); count != len(dequeued) {
		t.Fatalf("final dequeue = %d, want %d", count, len(dequeued))
	}
	for index, packet := range dequeued {
		if packet != packets[index] {
			t.Fatalf("packet %d changed FIFO order", index)
		}
		packet.Release()
	}
	queue.Close()
	for index := range releases {
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("packet %d released %d times", index, got)
		}
	}
}

func TestPacketQueuePrependDropsCombinedTailAfterRestoredPrefix(t *testing.T) {
	queue, err := NewPacketQueue(4)
	if err != nil {
		t.Fatal(err)
	}
	var releases [5]atomic.Int32
	packets := make([]*Packet, len(releases))
	for index := range packets {
		packets[index] = countedPacket(1, &releases[index], byte(index+1))
	}
	queue.EnqueueBatchDeferred(packets[:3])
	restore := make([]*Packet, 2)
	if count := queue.TryDequeueBatch(restore); count != 2 {
		t.Fatalf("dequeued = %d, want 2", count)
	}
	queue.EnqueueBatchDeferred(packets[3:])

	result, deferred := queue.PrependBatchDeferred(restore)
	if result.AcceptedPackets != 2 || result.Tail != (QueueDropStats{Packets: 1, Bytes: 1}) || deferred.Len() != 1 {
		t.Fatalf("bounded prepend = %+v, releases=%d", result, deferred.Len())
	}
	deferred.Release()
	if got := releases[4].Load(); got != 1 {
		t.Fatalf("combined tail release count = %d", got)
	}

	dequeued := make([]*Packet, 4)
	if count := queue.TryDequeueBatch(dequeued); count != len(dequeued) {
		t.Fatalf("final dequeue = %d, want %d", count, len(dequeued))
	}
	want := []*Packet{packets[0], packets[1], packets[2], packets[3]}
	for index, packet := range dequeued {
		if packet != want[index] {
			t.Fatalf("packet %d = %p, want %p", index, packet, want[index])
		}
		packet.Release()
	}
	queue.Close()
	for index := range releases {
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("packet %d released %d times", index, got)
		}
	}
}

func TestPacketQueuePrependDropsResidentThenRestoredSuffix(t *testing.T) {
	queue, err := NewPacketQueue(3)
	if err != nil {
		t.Fatal(err)
	}
	var releases [5]atomic.Int32
	packets := make([]*Packet, len(releases))
	for index := range packets {
		packets[index] = countedPacket(1, &releases[index], byte(index+1))
	}
	if result := queue.Enqueue(packets[4]); !result.Accepted {
		t.Fatalf("resident enqueue = %+v", result)
	}
	result, deferred := queue.PrependBatchDeferred(packets[:4])
	if result.AcceptedPackets != 3 || result.Tail != (QueueDropStats{Packets: 2, Bytes: 2}) || deferred.Len() != 2 {
		t.Fatalf("prepend suffix result = %+v, releases=%d", result, deferred.Len())
	}
	deferred.Release()
	if releases[3].Load() != 1 || releases[4].Load() != 1 {
		t.Fatalf("combined tail releases = restored %d resident %d", releases[3].Load(), releases[4].Load())
	}
	retained := make([]*Packet, 3)
	if count := queue.TryDequeueBatch(retained); count != len(retained) {
		t.Fatalf("retained count = %d", count)
	}
	for index, packet := range retained {
		if packet != packets[index] {
			t.Fatalf("retained packet %d changed", index)
		}
		packet.Release()
	}
	queue.Close()
	for index := range releases {
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("packet %d released %d times", index, got)
		}
	}
}

func TestPacketQueuePrependConcurrentEnqueueKeepsRestoredFirst(t *testing.T) {
	for range 100 {
		queue, err := NewPacketQueue(8)
		if err != nil {
			t.Fatal(err)
		}
		packets := []*Packet{
			NewPacketCopy([]byte{1}),
			NewPacketCopy([]byte{2}),
			NewPacketCopy([]byte{3}),
			NewPacketCopy([]byte{4}),
		}
		queue.EnqueueBatchDeferred(packets[:2])
		restore := make([]*Packet, 2)
		queue.TryDequeueBatch(restore)
		start := make(chan struct{})
		var wait sync.WaitGroup
		wait.Add(2)
		go func() {
			defer wait.Done()
			<-start
			result, deferred := queue.PrependBatchDeferred(restore)
			if result.AcceptedPackets != 2 || deferred.Len() != 0 {
				t.Errorf("prepend = %+v, releases=%d", result, deferred.Len())
			}
		}()
		go func() {
			defer wait.Done()
			<-start
			result, deferred := queue.EnqueueBatchDeferred(packets[2:])
			if result.AcceptedPackets != 2 || deferred.Len() != 0 {
				t.Errorf("enqueue = %+v, releases=%d", result, deferred.Len())
			}
		}()
		close(start)
		wait.Wait()
		dequeued := make([]*Packet, len(packets))
		if count := queue.TryDequeueBatch(dequeued); count != len(dequeued) {
			t.Fatalf("dequeued = %d, want %d", count, len(dequeued))
		}
		for index, packet := range dequeued {
			if packet != packets[index] {
				t.Fatalf("packet %d changed order", index)
			}
			packet.Release()
		}
		queue.Close()
	}
}

func TestPacketQueuePrependAcrossWrappedGrowth(t *testing.T) {
	queue, err := NewPacketQueue(64)
	if err != nil {
		t.Fatal(err)
	}
	packets := make([]*Packet, 26)
	for index := range packets {
		packets[index] = NewPacketCopy([]byte{byte(index)})
	}
	if result, deferred := queue.EnqueueBatchDeferred(packets[:16]); result.AcceptedPackets != 16 || deferred.Len() != 0 {
		t.Fatalf("initial enqueue = %+v, releases=%d", result, deferred.Len())
	}
	restore := make([]*Packet, 10)
	if count := queue.TryDequeueBatch(restore); count != len(restore) {
		t.Fatalf("dequeued = %d, want %d", count, len(restore))
	}
	if result, deferred := queue.EnqueueBatchDeferred(packets[16:]); result.AcceptedPackets != 10 || deferred.Len() != 0 {
		t.Fatalf("wrapped enqueue = %+v, releases=%d", result, deferred.Len())
	}
	if result, deferred := queue.PrependBatchDeferred(restore); result.AcceptedPackets != 10 || deferred.Len() != 0 {
		t.Fatalf("growing prepend = %+v, releases=%d", result, deferred.Len())
	}
	dequeued := make([]*Packet, len(packets))
	if count := queue.TryDequeueBatch(dequeued); count != len(dequeued) {
		t.Fatalf("final dequeue = %d, want %d", count, len(dequeued))
	}
	for index, packet := range dequeued {
		if packet != packets[index] {
			t.Fatalf("packet %d changed wrapped FIFO order", index)
		}
		packet.Release()
	}
	queue.Close()
}

func TestPacketQueuePrependClosedClassifiesOwnership(t *testing.T) {
	queue, err := NewPacketQueue(4)
	if err != nil {
		t.Fatal(err)
	}
	queue.Close()
	var releases [2]atomic.Int32
	live := countedPacket(1, &releases[0], 1)
	released := countedPacket(1, &releases[1], 2)
	released.Release()
	result, deferred := queue.PrependBatchDeferred([]*Packet{live, released, nil})
	if result.AcceptedPackets != 0 || result.NilPackets != 1 ||
		result.Dropped != (QueueDropStats{Packets: 2, Bytes: 2}) ||
		result.Closed != (QueueDropStats{Packets: 1, Bytes: 1}) ||
		result.AlreadyReleased != (QueueDropStats{Packets: 1, Bytes: 1}) || deferred.Len() != 1 {
		t.Fatalf("closed prepend = %+v, releases=%d", result, deferred.Len())
	}
	deferred.Release()
	for index := range releases {
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("packet %d released %d times", index, got)
		}
	}
}

func TestPacketQueueBatchBoundsPacketCount(t *testing.T) {
	queue, err := NewPacketQueue(MaxQueuedPackets + 1)
	if err != nil {
		t.Fatal(err)
	}
	var releases atomic.Int32
	packets := make([]*Packet, MaxQueuedPackets+1)
	for index := range packets {
		packets[index] = countedPacket(1, &releases, byte(index))
	}
	result, deferred := queue.EnqueueBatchDeferred(packets)
	if result.AcceptedPackets != MaxQueuedPackets ||
		result.Tail != (QueueDropStats{Packets: 1, Bytes: 1}) || deferred.Len() != 1 {
		t.Fatalf("count-bounded batch = %+v, releases=%d", result, deferred.Len())
	}
	deferred.Release()
	if queued, bytes, _, _ := queue.Stats(); queued != MaxQueuedPackets || bytes != MaxQueuedPackets {
		t.Fatalf("count-bounded stats = packets %d, bytes %d", queued, bytes)
	}
	dequeued := make([]*Packet, MaxQueuedPackets)
	if count := queue.TryDequeueBatch(dequeued); count != MaxQueuedPackets {
		t.Fatalf("count-bounded dequeue = %d", count)
	}
	for _, packet := range dequeued {
		packet.Release()
	}
	queue.Close()
	if got := releases.Load(); got != MaxQueuedPackets+1 {
		t.Fatalf("released %d packets, want %d", got, MaxQueuedPackets+1)
	}
}

func TestPacketQueueSharedBudget(t *testing.T) {
	budget, err := NewQueueBudget(100)
	if err != nil {
		t.Fatal(err)
	}
	bulk, err := NewPacketQueueWithBudget(80, budget)
	if err != nil {
		t.Fatal(err)
	}
	prio, err := NewPacketQueueWithBudget(60, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer bulk.Close()
	defer prio.Close()

	// Fill bulk to its 80-byte lane cap; 20 bytes remain reserved in shared budget.
	if res := bulk.Enqueue(NewPacketCopy(make([]byte, 80))); !res.Accepted {
		t.Fatalf("bulk enqueue 80 = %+v", res)
	}
	if res := bulk.Enqueue(NewPacketCopy(make([]byte, 1))); res.Accepted || res.Reason != QueueDropTail {
		t.Fatalf("bulk overflow = %+v", res)
	}
	// Priority lane can use the reserved 20 bytes, but cannot push combined total > 100.
	if res := prio.Enqueue(NewPacketCopy(make([]byte, 20))); !res.Accepted {
		t.Fatalf("prio enqueue 20 = %+v", res)
	}
	if res := prio.Enqueue(NewPacketCopy(make([]byte, 1))); res.Accepted || res.Reason != QueueDropTail {
		t.Fatalf("combined budget overflow = %+v", res)
	}
	if got := budget.Used(); got != 100 {
		t.Fatalf("budget.Used() = %d, want 100", got)
	}

	// Dequeue bulk packet and prepend two packets (one must drop on shared budget).
	p, ok := bulk.TryDequeue()
	if !ok {
		t.Fatal("expected bulk packet")
	}
	if got := budget.Used(); got != 20 {
		t.Fatalf("budget.Used() after dequeue = %d, want 20", got)
	}
	prepRes, prepRel := bulk.PrependBatchDeferred([]*Packet{p, NewPacketCopy(make([]byte, 10))})
	prepRel.Release()
	if prepRes.AcceptedPackets != 1 || prepRes.Tail.Packets != 1 || budget.Used() != 100 {
		t.Fatalf("prepend with shared budget = %+v, used=%d", prepRes, budget.Used())
	}

	// Shrinking shared budget trims bulk first, then priority if needed.
	if err := budget.SetLimit(50); err != nil {
		t.Fatal(err)
	}
	trimBulk, err := bulk.SetMaxBytes(40)
	if err != nil {
		t.Fatal(err)
	}
	if trimBulk.DroppedPackets != 1 || budget.Used() != 20 {
		t.Fatalf("trim bulk = %+v, used=%d", trimBulk, budget.Used())
	}
	if _, err := prio.SetMaxBytes(50); err != nil {
		t.Fatal(err)
	}
	prio.Drain()
	if budget.Used() != 0 {
		t.Fatalf("budget.Used() after drain = %d, want 0", budget.Used())
	}
}

func TestPacketQueueDequeueBatchWaitsAndStops(t *testing.T) {
	queue, err := NewPacketQueue(16)
	if err != nil {
		t.Fatal(err)
	}
	type dequeueResult struct {
		packets []*Packet
		count   int
	}
	result := make(chan dequeueResult, 1)
	go func() {
		packets := make([]*Packet, 4)
		result <- dequeueResult{packets: packets, count: queue.DequeueBatch(context.Background(), packets)}
	}()
	select {
	case <-result:
		t.Fatal("empty batch dequeue returned before enqueue")
	default:
	}

	var releases [3]atomic.Int32
	batch := make([]*Packet, len(releases))
	for index := range batch {
		batch[index] = countedPacket(1, &releases[index], byte(index+1))
	}
	if enqueue, deferred := queue.EnqueueBatchDeferred(batch); enqueue.AcceptedPackets != 3 || deferred.Len() != 0 {
		t.Fatalf("enqueue result = %+v, releases=%d", enqueue, deferred.Len())
	}
	got := <-result
	if got.count != 3 {
		t.Fatalf("blocking dequeue count = %d, want 3", got.count)
	}
	for index := range got.count {
		if got.packets[index] != batch[index] {
			t.Fatalf("blocking dequeue packet %d changed order", index)
		}
		got.packets[index].Release()
	}
	queue.Close()
	if count := queue.DequeueBatch(context.Background(), make([]*Packet, 1)); count != 0 {
		t.Fatalf("closed dequeue count = %d", count)
	}
	if count := queue.DequeueBatch(context.Background(), nil); count != 0 {
		t.Fatalf("empty destination dequeue count = %d", count)
	}
}

func TestPacketQueueBatchConcurrentCloseReleasesExactlyOnce(t *testing.T) {
	queue, err := NewPacketQueue(128)
	if err != nil {
		t.Fatal(err)
	}
	var created atomic.Int32
	var released atomic.Int32
	start := make(chan struct{})
	var producers sync.WaitGroup
	for range 8 {
		producers.Add(1)
		go func() {
			defer producers.Done()
			<-start
			for range 100 {
				packets := make([]*Packet, 8)
				for index := range packets {
					created.Add(1)
					packets[index] = countedPacket(1, &released, 1)
				}
				_, deferred := queue.EnqueueBatchDeferred(packets)
				deferred.Release()
			}
		}()
	}
	closed := make(chan struct{})
	go func() {
		<-start
		queue.Close()
		close(closed)
	}()
	close(start)
	producers.Wait()
	<-closed
	queue.Close()
	if got, want := released.Load(), created.Load(); got != want {
		t.Fatalf("released %d packets, created %d", got, want)
	}
	if packets, bytes, _, isClosed := queue.Stats(); packets != 0 || bytes != 0 || !isClosed {
		t.Fatalf("closed stats = packets %d, bytes %d, closed %v", packets, bytes, isClosed)
	}
}

func TestPacketQueueBatchDeferredCopiesReleaseExactlyOnce(t *testing.T) {
	queue, err := NewPacketQueue(1)
	if err != nil {
		t.Fatal(err)
	}
	var releases [3]atomic.Int32
	first := countedPacket(1, &releases[0], 1)
	second := countedPacket(1, &releases[1], 2)
	oversize := countedPacket(2, &releases[2], 3)
	queue.Enqueue(first)
	result, deferred := queue.EnqueueBatchDeferred([]*Packet{second, oversize})
	if result.AcceptedPackets != 0 || result.Tail != (QueueDropStats{Packets: 2, Bytes: 3}) || result.PacketTooLarge.Packets != 0 || deferred.Len() != 2 {
		t.Fatalf("batch result = %+v, releases=%d", result, deferred.Len())
	}

	copyOfDeferred := deferred
	var callbacks [2]PacketReleaseCallbacks
	var wait sync.WaitGroup
	wait.Add(2)
	go func() {
		defer wait.Done()
		callbacks[0] = deferred.ReleaseDeferred()
	}()
	go func() {
		defer wait.Done()
		callbacks[1] = copyOfDeferred.ReleaseDeferred()
	}()
	wait.Wait()
	wait.Add(2)
	for index := range callbacks {
		go func(index int) {
			defer wait.Done()
			callbacks[index].Run()
		}(index)
	}
	wait.Wait()
	deferred.Release()
	queue.Close()
	second.Release()
	for index := range releases {
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("packet %d released %d times, want 1", index, got)
		}
	}
}

func TestPacketQueueSnapshotTracksLifecycle(t *testing.T) {
	queue, err := NewPacketQueue(8)
	if err != nil {
		t.Fatal(err)
	}
	initial := queue.Snapshot()
	if initial != (PacketQueueSnapshot{}) {
		t.Fatalf("initial snapshot = %+v", initial)
	}
	packet := NewPacketCopy([]byte{1, 2, 3})
	if result := queue.Enqueue(packet); !result.Accepted {
		t.Fatalf("enqueue = %+v", result)
	}
	enqueued := queue.Snapshot()
	if enqueued.Packets != 1 || enqueued.Bytes != 3 {
		t.Fatalf("enqueued snapshot = %+v", enqueued)
	}
	if _, _, err := queue.SetMaxBytesDeferred(4); err != nil {
		t.Fatal(err)
	}
	resized := queue.Snapshot()
	if resized != enqueued {
		t.Fatalf("resized snapshot = %+v", resized)
	}
	if _, _, maximum, closed := queue.Stats(); maximum != 4 || closed {
		t.Fatalf("resized lifecycle stats = maximum %d, closed %t", maximum, closed)
	}
	dequeued, ok := queue.TryDequeue()
	if !ok || dequeued != packet {
		t.Fatal("dequeue did not return packet")
	}
	empty := queue.Snapshot()
	if empty.Packets != 0 || empty.Bytes != 0 {
		t.Fatalf("empty snapshot = %+v", empty)
	}
	dequeued.Release()
	queue.Close()
	closedSnapshot := queue.Snapshot()
	if closedSnapshot != empty {
		t.Fatalf("closed snapshot = %+v", closedSnapshot)
	}
	if _, _, _, closed := queue.Stats(); !closed {
		t.Fatal("closed lifecycle stats remained open")
	}
}

func TestPacketQueueMaxBytesConcurrentResize(t *testing.T) {
	const iterations = 20_000
	capacities := [...]int{1, 17, 4096, 1 << 20}
	queue, err := NewPacketQueue(capacities[0])
	if err != nil {
		t.Fatal(err)
	}
	defer queue.Close()

	valid := func(capacity int) bool {
		for _, allowed := range capacities {
			if capacity == allowed {
				return true
			}
		}
		return false
	}
	start := make(chan struct{})
	done := make(chan struct{})
	writerErr := make(chan error, 1)
	go func() {
		<-start
		for index := range iterations {
			if _, err := queue.SetMaxBytes(capacities[index%len(capacities)]); err != nil {
				writerErr <- err
				close(done)
				return
			}
		}
		close(done)
	}()

	var readers sync.WaitGroup
	var reads atomic.Int64
	var invalidSeen atomic.Bool
	var invalidValue atomic.Int64
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			<-start
			for {
				capacity := queue.MaxBytes()
				reads.Add(1)
				if !valid(capacity) {
					if invalidSeen.CompareAndSwap(false, true) {
						invalidValue.Store(int64(capacity))
					}
					return
				}
				select {
				case <-done:
					return
				default:
				}
			}
		}()
	}
	close(start)
	readers.Wait()
	<-done
	select {
	case err := <-writerErr:
		t.Fatal(err)
	default:
	}
	if invalidSeen.Load() {
		t.Fatalf("MaxBytes returned invalid concurrent capacity %d", invalidValue.Load())
	}
	if reads.Load() == 0 {
		t.Fatal("concurrent readers made no progress")
	}
	if got := queue.MaxBytes(); !valid(got) {
		t.Fatalf("final MaxBytes = %d, want one configured capacity", got)
	}
}

func TestPacketQueueSnapshotConcurrentMutationIsCoherent(t *testing.T) {
	queue, err := NewPacketQueue(1)
	if err != nil {
		t.Fatal(err)
	}
	packet := NewPacketCopy([]byte{1})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 20_000 {
			if result, releases := queue.EnqueueDeferred(packet); !result.Accepted || releases.Len() != 0 {
				panic("test packet was not enqueued")
			}
			if dequeued, ok := queue.TryDequeue(); !ok || dequeued != packet {
				panic("test packet was not dequeued")
			}
		}
	}()
	for {
		snapshot := queue.Snapshot()
		if snapshot.Packets < 0 || snapshot.Packets > 1 || snapshot.Bytes != snapshot.Packets {
			t.Fatalf("incoherent snapshot = %+v", snapshot)
		}
		select {
		case <-done:
			packet.Release()
			queue.Close()
			return
		default:
		}
	}
}

func BenchmarkPacketQueueSingle(b *testing.B) {
	queue, err := NewPacketQueue(MaxQueuedPackets)
	if err != nil {
		b.Fatal(err)
	}
	packet := NewPacketCopy([]byte{1})
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		result, deferred := queue.EnqueueDeferred(packet)
		if !result.Accepted || deferred.Len() != 0 {
			b.Fatalf("enqueue = %+v, releases=%d", result, deferred.Len())
		}
		dequeued, ok := queue.TryDequeue()
		if !ok || dequeued != packet {
			b.Fatal("dequeue did not return the packet")
		}
	}
	b.StopTimer()
	packet.Release()
	queue.Close()
}

func BenchmarkPacketQueueSnapshot(b *testing.B) {
	queue, err := NewPacketQueue(MaxQueuedPackets)
	if err != nil {
		b.Fatal(err)
	}
	packet := NewPacketCopy([]byte{1})
	if result := queue.Enqueue(packet); !result.Accepted {
		b.Fatalf("enqueue = %+v", result)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		snapshot := queue.Snapshot()
		if snapshot.Packets != 1 || snapshot.Bytes != 1 {
			b.Fatalf("snapshot = %+v", snapshot)
		}
	}
	b.StopTimer()
	queue.Close()
}

func BenchmarkNewPacketQueue(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		queue, err := NewPacketQueue(MaxQueuedPackets)
		if err != nil {
			b.Fatal(err)
		}
		runtime.KeepAlive(queue)
	}
}

func BenchmarkPacketQueueBatch(b *testing.B) {
	for _, size := range []int{1, 16, 128} {
		name := map[int]string{1: "1", 16: "16", 128: "128"}[size]
		b.Run(name, func(b *testing.B) {
			queue, err := NewPacketQueue(MaxQueuedPackets)
			if err != nil {
				b.Fatal(err)
			}
			packets := make([]*Packet, size)
			dequeued := make([]*Packet, size)
			for index := range packets {
				packets[index] = NewPacketCopy([]byte{byte(index)})
			}
			warmup, deferred := queue.EnqueueBatchDeferred(packets)
			if warmup.AcceptedPackets != size || deferred.Len() != 0 || queue.TryDequeueBatch(dequeued) != size {
				b.Fatalf("warmup = %+v, releases=%d", warmup, deferred.Len())
			}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				result, deferred := queue.EnqueueBatchDeferred(packets)
				if result.AcceptedPackets != size || deferred.Len() != 0 {
					b.Fatalf("enqueue = %+v, releases=%d", result, deferred.Len())
				}
				if count := queue.TryDequeueBatch(dequeued); count != size {
					b.Fatalf("dequeue count = %d, want %d", count, size)
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(size), "packets/op")
			for _, packet := range packets {
				packet.Release()
			}
			queue.Close()
		})
	}
}
