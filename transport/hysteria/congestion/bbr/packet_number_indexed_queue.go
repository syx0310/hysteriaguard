// Portions adapted from Hysteria v2.10.0.
// Copyright 2023 Toby
// SPDX-License-Identifier: MIT

package bbr

import "github.com/apernet/quic-go/congestion"

// packetNumberIndexedQueue stores only congestion-controlled packet numbers.
// QUIC packet numbers include ACK-only packets, so consecutive tracked packets
// can have arbitrarily large numeric gaps. Storage is therefore sparse and
// bounded independently of the packet number span.
type packetNumberIndexedQueue[T any] struct {
	slots      []packetNumberEntry[T]
	index      map[congestion.PacketNumber]int
	head       int
	present    int
	maxEntries int
	lastPacket congestion.PacketNumber
}

type packetNumberEntry[T any] struct {
	packetNumber congestion.PacketNumber
	present      bool
	entry        T
}

func newPacketNumberIndexedQueue[T any](initialCapacity, maxEntries int) *packetNumberIndexedQueue[T] {
	if maxEntries < 1 {
		maxEntries = 1
	}
	initialCapacity = min(max(initialCapacity, 0), maxEntries)
	return &packetNumberIndexedQueue[T]{
		slots:      make([]packetNumberEntry[T], 0, initialCapacity),
		index:      make(map[congestion.PacketNumber]int, initialCapacity),
		maxEntries: maxEntries,
		lastPacket: invalidPacketNumber,
	}
}

// Emplace inserts an entry in strictly increasing packet-number order. It
// returns false instead of growing beyond maxEntries; losing a bandwidth sample
// is safer than allowing peer-controlled memory growth.
func (q *packetNumberIndexedQueue[T]) Emplace(packetNumber congestion.PacketNumber, entry *T) bool {
	if packetNumber < 0 || entry == nil {
		return false
	}
	if q.present > 0 && packetNumber <= q.lastPacket {
		return false
	}
	if q.present >= q.maxEntries {
		return false
	}
	if len(q.slots)-q.head >= q.maxEntries {
		q.compact()
		if len(q.slots) >= q.maxEntries {
			return false
		}
	}
	q.ensureCapacity()
	index := len(q.slots)
	q.slots = append(q.slots, packetNumberEntry[T]{
		packetNumber: packetNumber,
		present:      true,
		entry:        *entry,
	})
	q.index[packetNumber] = index
	q.present++
	q.lastPacket = packetNumber
	return true
}

func (q *packetNumberIndexedQueue[T]) ensureCapacity() {
	if len(q.slots) < cap(q.slots) {
		return
	}
	if q.head > 0 {
		q.compact()
		if len(q.slots) < cap(q.slots) {
			return
		}
	}
	nextCapacity := max(1, cap(q.slots)*2)
	if nextCapacity > q.maxEntries {
		nextCapacity = q.maxEntries
	}
	slots := make([]packetNumberEntry[T], len(q.slots), nextCapacity)
	copy(slots, q.slots)
	q.slots = slots
}

// GetEntry retrieves the entry associated with packetNumber.
func (q *packetNumberIndexedQueue[T]) GetEntry(packetNumber congestion.PacketNumber) *T {
	index, ok := q.index[packetNumber]
	if !ok {
		return nil
	}
	slot := &q.slots[index]
	if !slot.present {
		return nil
	}
	return &slot.entry
}

// Remove deletes packetNumber and invokes f with the entry when present.
func (q *packetNumberIndexedQueue[T]) Remove(packetNumber congestion.PacketNumber, f func(T)) bool {
	index, ok := q.index[packetNumber]
	if !ok {
		return false
	}
	slot := &q.slots[index]
	if f != nil {
		f(slot.entry)
	}
	delete(q.index, packetNumber)
	slot.present = false
	slot.entry = *new(T)
	q.present--
	q.cleanup()
	return true
}

// RemoveUpTo removes entries with packet numbers smaller than packetNumber.
func (q *packetNumberIndexedQueue[T]) RemoveUpTo(packetNumber congestion.PacketNumber) {
	for q.head < len(q.slots) && q.slots[q.head].packetNumber < packetNumber {
		slot := &q.slots[q.head]
		if slot.present {
			delete(q.index, slot.packetNumber)
			slot.present = false
			slot.entry = *new(T)
			q.present--
		}
		q.head++
	}
	q.cleanup()
}

func (q *packetNumberIndexedQueue[T]) IsEmpty() bool {
	return q.present == 0
}

func (q *packetNumberIndexedQueue[T]) NumberOfPresentEntries() int {
	return q.present
}

// EntrySlotsUsed returns the sparse slot count, including tombstones that will
// be reclaimed by the next compaction. It never exceeds maxEntries.
func (q *packetNumberIndexedQueue[T]) EntrySlotsUsed() int {
	return len(q.slots) - q.head
}

func (q *packetNumberIndexedQueue[T]) FirstPacket() congestion.PacketNumber {
	if q.IsEmpty() {
		return invalidPacketNumber
	}
	return q.slots[q.head].packetNumber
}

func (q *packetNumberIndexedQueue[T]) LastPacket() congestion.PacketNumber {
	if q.IsEmpty() {
		return invalidPacketNumber
	}
	return q.lastPacket
}

func (q *packetNumberIndexedQueue[T]) cleanup() {
	for q.head < len(q.slots) && !q.slots[q.head].present {
		q.head++
	}
	if q.present == 0 {
		clear(q.index)
		clear(q.slots)
		q.slots = q.slots[:0]
		q.head = 0
		q.lastPacket = invalidPacketNumber
		return
	}
	if q.head > len(q.slots)/2 {
		q.compact()
	}
}

func (q *packetNumberIndexedQueue[T]) compact() {
	if q.head == 0 && len(q.slots) == q.present {
		return
	}
	next := 0
	for i := q.head; i < len(q.slots); i++ {
		slot := q.slots[i]
		if !slot.present {
			continue
		}
		q.slots[next] = slot
		q.index[slot.packetNumber] = next
		next++
	}
	clear(q.slots[next:])
	q.slots = q.slots[:next]
	q.head = 0
}
