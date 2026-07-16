/* SPDX-License-Identifier: MIT */

package transport

import (
	"context"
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
