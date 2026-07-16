package bbr

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

func TestPacketNumberQueueStoresHugeGapsSparsely(t *testing.T) {
	queue := newPacketNumberIndexedQueue[int](2, 4)
	first, second := 11, 22
	if !queue.Emplace(1, &first) || !queue.Emplace(1<<60, &second) {
		t.Fatal("failed to insert increasing packet numbers")
	}
	if got := queue.EntrySlotsUsed(); got != 2 {
		t.Fatalf("huge packet-number gap used %d slots, want 2", got)
	}
	if got := queue.GetEntry(1 << 60); got == nil || *got != second {
		t.Fatalf("second entry = %v", got)
	}
}

func TestPacketNumberQueueHardBoundAndCompaction(t *testing.T) {
	queue := newPacketNumberIndexedQueue[int](1, 4)
	packetNumbers := []congestion.PacketNumber{1, 10, 100, 1000}
	for i, packetNumber := range packetNumbers {
		value := i
		if !queue.Emplace(packetNumber, &value) {
			t.Fatalf("insert %d failed", packetNumber)
		}
	}
	overflow := 5
	if queue.Emplace(10_000, &overflow) {
		t.Fatal("queue grew beyond its hard entry bound")
	}
	if queue.EntrySlotsUsed() > 4 || cap(queue.slots) > 4 || queue.NumberOfPresentEntries() != 4 {
		t.Fatalf("slots=%d capacity=%d present=%d", queue.EntrySlotsUsed(), cap(queue.slots), queue.NumberOfPresentEntries())
	}
	if !queue.Remove(10, nil) || !queue.Remove(100, nil) {
		t.Fatal("failed to remove sparse entries")
	}
	if !queue.Emplace(10_000, &overflow) {
		t.Fatal("queue didn't reclaim tombstones")
	}
	if queue.EntrySlotsUsed() > 4 || queue.NumberOfPresentEntries() != 3 {
		t.Fatalf("compacted slots=%d present=%d", queue.EntrySlotsUsed(), queue.NumberOfPresentEntries())
	}
	if !queue.Remove(1, nil) {
		t.Fatal("failed to remove the head entry")
	}
	next := 6
	if !queue.Emplace(20_000, &next) || cap(queue.slots) > 4 {
		t.Fatalf("head compaction exceeded hard capacity: %d", cap(queue.slots))
	}
	queue.RemoveUpTo(10_000)
	if queue.FirstPacket() != 10_000 || queue.LastPacket() != 20_000 {
		t.Fatalf("first=%d last=%d", queue.FirstPacket(), queue.LastPacket())
	}
}

func TestBandwidthSamplerACKOnlyGapAttack(t *testing.T) {
	sampler := newBandwidthSampler(roundTripCount(bandwidthWindowSize))
	const hugePacketNumber = congestion.PacketNumber(1 << 60)
	sampler.OnPacketSent(monotime.Time(time.Second), 1, 1280, 0, true)
	// ACK-only packets advance the QUIC packet number without creating sampler state.
	sampler.OnPacketSent(monotime.Time(time.Second+1), hugePacketNumber, 64, 1280, false)
	sampler.OnPacketSent(monotime.Time(time.Second+2), hugePacketNumber+1, 1280, 1280, true)

	if got := sampler.connectionStateMap.EntrySlotsUsed(); got != 2 {
		t.Fatalf("ACK-only gap used %d slots, want 2", got)
	}
	if got := sampler.connectionStateMap.NumberOfPresentEntries(); got != 2 {
		t.Fatalf("tracked %d packets, want 2", got)
	}
	if sampler.connectionStateMap.EntrySlotsUsed() > maxTrackedPacketStates {
		t.Fatal("sampler exceeded its packet-state hard bound")
	}
}
