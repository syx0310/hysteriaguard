/* SPDX-License-Identifier: MIT */

package device

import (
	"sync/atomic"
	"testing"

	"golang.zx2c4.com/wireguard/transport"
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
	if accepted, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: first}); !accepted {
		t.Fatal("first tiny packet was rejected")
	} else {
		callbacks.Run()
	}
	if accepted, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: second}); !accepted {
		t.Fatal("second tiny packet was rejected")
	} else {
		callbacks.Run()
	}
	if !first.Released() {
		t.Fatal("second full-backing packet did not evict the first")
	}
	queue.mu.Lock()
	queuedBytes := queue.bytes
	queuedPackets := queue.items.Len()
	queue.mu.Unlock()
	if queuedBytes != 1500 || queuedPackets != 1 {
		t.Fatalf("queue retains %d bytes in %d packets, want 1500 bytes in 1 packet", queuedBytes, queuedPackets)
	}
	item, ok := queue.tryDequeue()
	if !ok || item.packet != second {
		t.Fatal("queue did not retain the second packet")
	}
	second.Release()

	tooSmall, err := newRawInboundQueue(1499)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pool.Acquire(1)
	if err != nil {
		t.Fatal(err)
	}
	if accepted, callbacks := tooSmall.enqueueDeferred(rawInboundPacket{packet: packet}); accepted {
		t.Fatal("queue accepted a packet whose backing exceeds its limit")
	} else {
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
	if accepted, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: custom}); !accepted || callbacks.Len() != 0 {
		t.Fatalf("custom enqueue accepted=%v callbacks=%d", accepted, callbacks.Len())
	}
	if accepted, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: pooled}); !accepted || callbacks.Len() != 0 {
		t.Fatalf("pooled enqueue accepted=%v callbacks=%d", accepted, callbacks.Len())
	}
	queue.mu.Lock()
	queuedBytes := queue.bytes
	queuedPackets := queue.items.Len()
	queue.mu.Unlock()
	if queuedBytes != 1300 || queuedPackets != 2 {
		t.Fatalf("mixed queue retains %d bytes in %d packets, want 1300 in 2", queuedBytes, queuedPackets)
	}

	callbacks := queue.drainDeferred()
	if !custom.Released() || !pooled.Released() || callbacks.Len() != 1 || releases.Load() != 0 {
		t.Fatalf("deferred drain: custom=%v pooled=%v callbacks=%d releases=%d", custom.Released(), pooled.Released(), callbacks.Len(), releases.Load())
	}
	queue.mu.Lock()
	queuedBytes = queue.bytes
	queuedPackets = queue.items.Len()
	queue.mu.Unlock()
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
	if accepted, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: final}); !accepted || callbacks.Len() != 0 {
		t.Fatalf("post-drain enqueue accepted=%v callbacks=%d", accepted, callbacks.Len())
	}
	callbacks = queue.closeDeferred()
	if !final.Released() || callbacks.Len() != 1 || releases.Load() != 1 {
		t.Fatalf("deferred close: released=%v callbacks=%d releases=%d", final.Released(), callbacks.Len(), releases.Load())
	}
	queue.mu.Lock()
	queuedBytes = queue.bytes
	queuedPackets = queue.items.Len()
	closed := queue.closed
	queue.mu.Unlock()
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
		if accepted, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: packet}); !accepted || callbacks.Len() != 0 {
			t.Fatalf("enqueue %d accepted=%v callbacks=%d", i, accepted, callbacks.Len())
		}
	}
	newest, err := transport.NewPacket(nil, 0, 0, func() { releases.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	accepted, callbacks := queue.enqueueDeferred(rawInboundPacket{packet: newest})
	if !accepted || callbacks.Len() != 1 {
		t.Fatalf("count-bound enqueue accepted=%v callbacks=%d", accepted, callbacks.Len())
	}
	callbacks.Run()
	if releases.Load() != 1 {
		t.Fatalf("count-bound eviction callbacks=%d, want 1", releases.Load())
	}
	queue.mu.Lock()
	queuedBytes := queue.bytes
	queuedPackets := queue.items.Len()
	queue.mu.Unlock()
	if queuedBytes != transport.MaxQueuedPackets || queuedPackets != transport.MaxQueuedPackets {
		t.Fatalf("count-bound queue retains %d bytes in %d packets", queuedBytes, queuedPackets)
	}
	queue.drainDeferred().Run()
	if releases.Load() != transport.MaxQueuedPackets+1 {
		t.Fatalf("release callbacks after drain=%d, want %d", releases.Load(), transport.MaxQueuedPackets+1)
	}
}
