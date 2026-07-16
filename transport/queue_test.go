/* SPDX-License-Identifier: MIT */

package transport

import (
	"context"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"testing"
)

func countedPacket(size int, releases *atomic.Int32, fill byte) *Packet {
	buffer := make([]byte, PacketHeadroom+size)
	for i := PacketHeadroom; i < len(buffer); i++ {
		buffer[i] = fill
	}
	packet, _ := NewPacket(buffer, PacketHeadroom, size, func() { releases.Add(1) })
	return packet
}

func TestPacketQueueDropsOldestByBytes(t *testing.T) {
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
	if !result.Accepted || result.Reason != QueueDropOldest || result.DroppedPackets != 1 || result.DroppedBytes != 4 {
		t.Fatalf("unexpected enqueue result: %+v", result)
	}
	if got := releases[0].Load(); got != 1 {
		t.Fatalf("oldest release count = %d, want 1", got)
	}
	packet, ok := queue.Dequeue(context.Background())
	if !ok || packet.Bytes()[0] != 2 {
		t.Fatalf("first retained packet is not the second packet")
	}
	packet.Release()
	packet, ok = queue.Dequeue(context.Background())
	if !ok || packet.Bytes()[0] != 3 {
		t.Fatalf("second retained packet is not the newest packet")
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
	if !result.Accepted || result.Reason != QueueDropOldest || result.DroppedPackets != 1 || result.DroppedBytes != 1 {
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
	result, err := queue.SetMaxBytes(1280)
	if err != nil {
		t.Fatal(err)
	}
	if result.DroppedPackets != 1 || result.DroppedBytes != 20 || exactReleases.Load() != 1 {
		t.Fatalf("set max result = %+v, releases=%d", result, exactReleases.Load())
	}
	result = queue.Drain()
	if result.DroppedPackets != 1 || result.DroppedBytes != 1 {
		t.Fatalf("drain result = %+v", result)
	}
	if packets, storage, _, _ := queue.Stats(); packets != 0 || storage != 0 {
		t.Fatalf("stats after drain = packets %d, storage %d", packets, storage)
	}
	queue.Enqueue(countedPacket(3, &exactReleases, 3))
	result = queue.Close()
	if result.DroppedPackets != 1 || result.DroppedBytes != 3 || exactReleases.Load() != 2 {
		t.Fatalf("close result = %+v, releases=%d", result, exactReleases.Load())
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
	if !result.Accepted || result.Reason != QueueDropOldest || result.DroppedPackets != 1 || result.DroppedBytes != 1 {
		t.Fatalf("enqueue at count limit = %+v", result)
	}
	if packets, _, _, _ := queue.Stats(); packets != MaxQueuedPackets {
		t.Fatalf("queued packets = %d, want %d", packets, MaxQueuedPackets)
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

	t.Run("drop-oldest", func(t *testing.T) {
		queue, _ := NewPacketQueue(1)
		var oldReleases, newReleases atomic.Int32
		if result := queue.Enqueue(countedPacket(1, &oldReleases, 1)); !result.Accepted {
			t.Fatalf("initial Enqueue result = %+v", result)
		}
		result, deferred := queue.EnqueueDeferred(countedPacket(1, &newReleases, 2))
		if !result.Accepted || result.Reason != QueueDropOldest || deferred.Len() != 1 {
			t.Fatalf("drop-oldest result = %+v, deferred=%d", result, deferred.Len())
		}
		if got := oldReleases.Load(); got != 0 {
			t.Fatalf("oldest callback ran before deferred Release: %d", got)
		}
		deferred.Release()
		if got := oldReleases.Load(); got != 1 {
			t.Fatalf("oldest callback count = %d, want 1", got)
		}
		queue.Close()
		if got := newReleases.Load(); got != 1 {
			t.Fatalf("new packet callback count = %d, want 1", got)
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
