// SPDX-License-Identifier: MIT

package hysteria

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/transport"
)

func newActiveEventBatchFixture(t testing.TB, batchSize int, eventBuffer int) (*activeSession, *transport.PacketQueue, context.CancelFunc) {
	t.Helper()
	active, cancel := newActiveBatchFixture(t, nil, 1500, transport.MaxTUNBatchSize*1500)
	rxQueue, err := transport.NewPacketQueue(transport.MaxTUNBatchSize * 1500)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	active.rxQueue = rxQueue
	active.run.device.TUNBatchSize = batchSize
	active.incarnation = 7
	active.generation = 11
	active.manager.events = make(chan transport.Event, eventBuffer)
	return active, rxQueue, cancel
}

func TestActiveSessionDispatchesStableOrderedMaximumPacketBatch(t *testing.T) {
	active, rxQueue, cancel := newActiveEventBatchFixture(t, transport.MaxTUNBatchSize, 1)
	defer cancel()
	var releases [transport.MaxTUNBatchSize]atomic.Int32
	packets := activeBatchPackets(t, len(releases), 64, releases[:])
	result, deferred := rxQueue.EnqueueBatchDeferred(packets)
	if result.AcceptedPackets != len(packets) || deferred.Len() != 0 {
		t.Fatalf("enqueue = %+v, deferred=%d", result, deferred.Len())
	}

	done := make(chan struct{})
	go func() {
		active.dispatchPackets()
		close(done)
	}()
	var event transport.Event
	select {
	case event = <-active.manager.events:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for packet batch event")
	}
	if event.Type != transport.EventPacketBatch || event.Packet != nil || len(event.Packets) != transport.MaxTUNBatchSize {
		t.Fatalf("packet batch event = %+v", event)
	}
	if event.PeerID != active.peer.id || event.RunGeneration != 1 || event.Incarnation != 7 || event.Generation != 11 {
		t.Fatalf("packet batch identity = %+v", event)
	}
	for index, packet := range event.Packets {
		if packet != packets[index] || packet.Bytes()[0] != byte(index+1) {
			t.Fatalf("packet %d lost FIFO identity", index)
		}
	}
	if got := active.peer.metrics.rxPackets.Load(); got != transport.MaxTUNBatchSize {
		t.Fatalf("rx packets = %d, want %d", got, transport.MaxTUNBatchSize)
	}
	if got := active.peer.metrics.rxBytes.Load(); got != transport.MaxTUNBatchSize*64 {
		t.Fatalf("rx bytes = %d, want %d", got, transport.MaxTUNBatchSize*64)
	}

	// The dispatcher clears its reusable array before blocking for more work.
	time.Sleep(10 * time.Millisecond)
	for index, packet := range event.Packets {
		if packet != packets[index] {
			t.Fatalf("stable event slice changed at %d", index)
		}
	}
	cancel()
	rxQueue.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("packet dispatcher did not stop")
	}
	event.Release()
	requireActiveBatchReleaseCounts(t, releases[:])
}

func TestActiveSessionDispatchPacketBatchCancelReleasesWithoutMetrics(t *testing.T) {
	active, rxQueue, cancel := newActiveEventBatchFixture(t, 16, 0)
	var releases [16]atomic.Int32
	packets := activeBatchPackets(t, len(releases), 64, releases[:])
	result, deferred := rxQueue.EnqueueBatchDeferred(packets)
	if result.AcceptedPackets != len(packets) || deferred.Len() != 0 {
		t.Fatalf("enqueue = %+v, deferred=%d", result, deferred.Len())
	}

	done := make(chan struct{})
	go func() {
		active.dispatchPackets()
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("canceled packet dispatcher did not stop")
	}
	if got := active.peer.metrics.rxPackets.Load(); got != 0 {
		t.Fatalf("failed event counted %d rx packets", got)
	}
	if got := active.peer.metrics.rxBytes.Load(); got != 0 {
		t.Fatalf("failed event counted %d rx bytes", got)
	}
	requireActiveBatchReleaseCounts(t, releases[:])
	rxQueue.Close()
}

func TestActiveSessionDispatchesSinglePacketWithoutBatchSlice(t *testing.T) {
	active, rxQueue, cancel := newActiveEventBatchFixture(t, transport.MaxTUNBatchSize, 1)
	defer cancel()
	var releases atomic.Int32
	packet := activeBatchPacket(t, 1, 64, &releases)
	if !active.dispatchPacketBatch([]*transport.Packet{packet}) {
		t.Fatal("single packet event was not dispatched")
	}
	event := <-active.manager.events
	if event.Type != transport.EventPacket || event.Packet != packet || event.Packets != nil {
		event.Release()
		t.Fatalf("single packet event = %+v", event)
	}
	if active.peer.metrics.rxPackets.Load() != 1 || active.peer.metrics.rxBytes.Load() != 64 {
		t.Fatal("single packet event metrics were not recorded")
	}
	event.Release()
	if releases.Load() != 1 {
		t.Fatalf("single packet released %d times, want 1", releases.Load())
	}
	rxQueue.Close()
}

func TestActiveSessionDispatchPacketBatchDropsReplacedSessionAndContinues(t *testing.T) {
	active, rxQueue, cancel := newActiveEventBatchFixture(t, 4, 1)
	defer cancel()
	var releases [4]atomic.Int32
	packets := activeBatchPackets(t, len(releases), 64, releases[:])
	active.peer.mu.Lock()
	active.peer.active = nil
	active.peer.mu.Unlock()
	if !active.dispatchPacketBatch(packets) {
		t.Fatal("replaced session stopped before draining its receive queue")
	}
	select {
	case event := <-active.manager.events:
		event.Release()
		t.Fatalf("replaced session emitted event %+v", event)
	default:
	}
	if active.peer.metrics.rxPackets.Load() != 0 || active.peer.metrics.rxBytes.Load() != 0 {
		t.Fatal("replaced session changed rx metrics")
	}
	requireActiveBatchReleaseCounts(t, releases[:])
	rxQueue.Close()
}

func BenchmarkActiveSessionDispatchPacketBatch(b *testing.B) {
	for _, size := range []int{1, 16, transport.MaxTUNBatchSize} {
		b.Run(fmt.Sprintf("packets-%d", size), func(b *testing.B) {
			b.StopTimer()
			active, rxQueue, cancel := newActiveEventBatchFixture(b, size, 1)
			b.ReportAllocs()
			b.ReportMetric(float64(size), "packets/op")
			b.ResetTimer()
			const preparedPackets = 4096
			completed := 0
			for completed < b.N {
				iterations := min(b.N-completed, max(1, preparedPackets/size))
				packetBatches := make([][]*transport.Packet, iterations)
				for iteration := range packetBatches {
					packets := make([]*transport.Packet, size)
					for index := range packets {
						packets[index] = transport.NewPacketCopy(make([]byte, 64))
					}
					packetBatches[iteration] = packets
				}
				b.StartTimer()
				for _, packets := range packetBatches {
					if !active.dispatchPacketBatch(packets) {
						b.Fatal("packet batch dispatch failed")
					}
					event := <-active.manager.events
					if size == 1 {
						if event.Type != transport.EventPacket || event.Packet != packets[0] || event.Packets != nil {
							event.Release()
							b.Fatalf("single event = %+v", event)
						}
					} else if event.Type != transport.EventPacketBatch || len(event.Packets) != size {
						event.Release()
						b.Fatalf("batch event = %+v, want %d packets", event, size)
					}
					event.Release()
				}
				b.StopTimer()
				completed += iterations
			}
			cancel()
			rxQueue.Close()
		})
	}
}
