// SPDX-License-Identifier: MIT

package hysteria

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"golang.zx2c4.com/wireguard/transport"
	"golang.zx2c4.com/wireguard/transport/hysteria/session"
)

type activeOwnedSender struct {
	activeBatchSender
	ownedCalls atomic.Int32
	sendOwned  func(context.Context, []session.OwnedPacket) (int, error)
}

func (s *activeOwnedSender) SendOwnedPackets(ctx context.Context, packets []session.OwnedPacket) (int, error) {
	s.ownedCalls.Add(1)
	if s.sendOwned != nil {
		return s.sendOwned(ctx, packets)
	}
	for _, packet := range packets {
		packet.Release()
	}
	return len(packets), nil
}

func activeOwnedPacket(t *testing.T, identity byte, releases *atomic.Int32) *transport.Packet {
	t.Helper()
	buffer := make([]byte, transport.PacketHeadroom+64)
	buffer[transport.PacketHeadroom] = identity
	packet, err := transport.NewPacket(buffer, transport.PacketHeadroom, 64, func() { releases.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func TestActiveSessionOwnedSendReleasesAcceptedPacketsFromQUIC(t *testing.T) {
	sender := new(activeOwnedSender)
	sender.send = func(context.Context, int, [][]byte) (int, error) {
		t.Fatal("copy send path was used for owned packets")
		return 0, nil
	}
	sender.sendOwned = func(_ context.Context, packets []session.OwnedPacket) (int, error) {
		for index, packet := range packets {
			payload := packet.Buffer[packet.Offset : packet.Offset+packet.Length]
			if payload[0] != byte(index+1) {
				t.Fatalf("owned packet %d identity = %d", index, payload[0])
			}
			// QUIC is allowed to release synchronously before returning.
			packet.Release()
		}
		return len(packets), nil
	}
	active, cancel := newActiveBatchFixture(t, sender, 1280, 64<<10)
	defer cancel()
	var releases [4]atomic.Int32
	packets := make([]*transport.Packet, len(releases))
	for index := range packets {
		packets[index] = activeOwnedPacket(t, byte(index+1), &releases[index])
	}
	var payloads [transport.MaxTUNBatchSize][]byte
	if !active.sendOutboundBatch(packets, payloads[:len(packets)]) {
		t.Fatal("owned send ended the active session")
	}
	if sender.ownedCalls.Load() != 1 || len(sender.snapshotCalls()) != 0 {
		t.Fatalf("owned calls = %d, copy calls = %d", sender.ownedCalls.Load(), len(sender.snapshotCalls()))
	}
	if got := active.peer.metrics.txPackets.Load(); got != uint64(len(packets)) {
		t.Fatalf("TX packets = %d, want %d", got, len(packets))
	}
	requireActiveBatchReleaseCounts(t, releases[:])
	active.peer.queue.Close()
}

func TestActiveSessionOwnedPartialErrorRequeuesUnacceptedSuffix(t *testing.T) {
	wantErr := errors.New("owned partial failure")
	sender := new(activeOwnedSender)
	sender.sendOwned = func(_ context.Context, packets []session.OwnedPacket) (int, error) {
		packets[0].Release()
		packets[1].Release()
		return 2, wantErr
	}
	active, cancel := newActiveBatchFixture(t, sender, 1280, 64<<10)
	defer cancel()
	var releases [4]atomic.Int32
	packets := make([]*transport.Packet, len(releases))
	for index := range packets {
		packets[index] = activeOwnedPacket(t, byte(index+1), &releases[index])
	}
	var payloads [transport.MaxTUNBatchSize][]byte
	if active.sendOutboundBatch(packets, payloads[:len(packets)]) {
		t.Fatal("terminal owned partial error kept the session active")
	}
	if releases[0].Load() != 1 || releases[1].Load() != 1 || releases[2].Load() != 0 || releases[3].Load() != 0 {
		t.Fatalf("release split = [%d %d %d %d]", releases[0].Load(), releases[1].Load(), releases[2].Load(), releases[3].Load())
	}
	dequeued := make([]*transport.Packet, 2)
	if count := active.peer.queue.TryDequeueBatch(dequeued); count != 2 || dequeued[0] != packets[2] || dequeued[1] != packets[3] {
		t.Fatalf("requeued suffix = %v", dequeued)
	}
	for _, packet := range dequeued {
		packet.Release()
	}
	requireActiveBatchReleaseCounts(t, releases[:])
	active.peer.queue.Close()
}

func TestActiveSessionOwnedSendFallsBackWithoutHeadroom(t *testing.T) {
	sender := new(activeOwnedSender)
	sender.sendOwned = func(context.Context, []session.OwnedPacket) (int, error) {
		t.Fatal("owned path accepted a packet without headroom")
		return 0, nil
	}
	active, cancel := newActiveBatchFixture(t, sender, 1280, 64<<10)
	defer cancel()
	var releases atomic.Int32
	packet := activeBatchPacket(t, 7, 64, &releases)
	var payloads [1][]byte
	if !active.sendOutboundBatch([]*transport.Packet{packet}, payloads[:]) {
		t.Fatal("copy fallback ended the active session")
	}
	if sender.ownedCalls.Load() != 0 || len(sender.snapshotCalls()) != 1 {
		t.Fatalf("owned calls = %d, copy calls = %d", sender.ownedCalls.Load(), len(sender.snapshotCalls()))
	}
	if releases.Load() != 1 {
		t.Fatalf("fallback releases = %d, want 1", releases.Load())
	}
	active.peer.queue.Close()
}

func TestOwnedPacketReleaseBatchWaitsForAcceptedPrefix(t *testing.T) {
	manager := &Manager{callbackStop: true}
	var releases [4]atomic.Int32
	packets := make([]*transport.Packet, len(releases))
	for index := range packets {
		packets[index] = activeOwnedPacket(t, byte(index+1), &releases[index])
	}
	batch := newOwnedPacketReleaseBatch(manager, packets)
	var callbacks sync.WaitGroup
	callbacks.Add(2)
	for range 2 {
		go func() {
			defer callbacks.Done()
			batch.releaseOne()
		}()
	}
	callbacks.Wait()
	for index := range 2 {
		if packets[index].Released() {
			t.Fatalf("packet %d released before accepted prefix was known", index)
		}
	}

	batch.finalize(2)
	if releases[0].Load() != 1 || releases[1].Load() != 1 || releases[2].Load() != 0 || releases[3].Load() != 0 {
		t.Fatalf("release split = [%d %d %d %d], want [1 1 0 0]", releases[0].Load(), releases[1].Load(), releases[2].Load(), releases[3].Load())
	}
	packets[2].Release()
	packets[3].Release()
}

func BenchmarkActiveSessionOwnedSendBatch(b *testing.B) {
	for _, size := range []int{1, 16, transport.MaxTUNBatchSize} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			sender := new(activeOwnedSender)
			active, cancel := newActiveBatchFixture(b, sender, 1280, transport.MaxTUNBatchSize*1280)
			b.Cleanup(func() {
				cancel()
				active.peer.queue.Close()
			})
			pool, err := transport.NewPacketPool(1280)
			if err != nil {
				b.Fatal(err)
			}
			packets := make([]*transport.Packet, size)
			payloads := make([][]byte, size)
			b.ReportAllocs()
			b.SetBytes(int64(size * 1200))
			b.ReportMetric(float64(size), "packets/op")
			b.ResetTimer()
			for range b.N {
				for index := range packets {
					packets[index], err = pool.Acquire(1200)
					if err != nil {
						b.Fatal(err)
					}
				}
				if !active.sendOutboundBatch(packets, payloads) {
					b.Fatal("owned batch ended the active session")
				}
			}
		})
	}
}

var (
	_ packetBatchSession      = (*activeOwnedSender)(nil)
	_ ownedPacketBatchSession = (*activeOwnedSender)(nil)
)
