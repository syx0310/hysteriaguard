/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 HysteriaGuard Authors. All Rights Reserved.
 */

package device

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/syx0310/hysteriaguard/transport"
)

const (
	initialRawInboundQueueCapacity = 16
	rawQueuePacketBits             = 13
	rawQueuePacketMask             = (1 << rawQueuePacketBits) - 1
	maxRawQueuePublishedBytes      = (1 << (64 - rawQueuePacketBits)) - 1
)

// Keep packed queue gauges wide enough for every permitted resident count.
// Both expressions become invalid array lengths if MaxQueuedPackets outgrows
// the selected bit width or the width is increased unnecessarily.
var (
	_ [rawQueuePacketMask - transport.MaxQueuedPackets]struct{}
	_ [transport.MaxQueuedPackets - (1 << (rawQueuePacketBits - 1))]struct{}
)

type rawInboundPacket struct {
	peerID        transport.PeerID
	runGeneration uint64
	incarnation   uint64
	generation    uint64
	packet        *transport.Packet
}

type rawQueueDrainReason uint8

const (
	rawQueueDrainNotRunning rawQueueDrainReason = iota
	rawQueueDrainLifecycle
)

// RawQueueDropStats reports dropped packet count and visible payload bytes.
type RawQueueDropStats struct {
	Packets int
	Bytes   int
}

// RawQueueMutation reports one queue operation. Accepted counts inputs retained
// by the queue. CurrentBytes and HighWaterBytes are immutable Packet storage charges;
// accepted and dropped byte counters are visible inner payload bytes. Rejected
// reports inputs with no transferable ownership and is not an ownership drop.
// NotRunning is a reusable Down drain, Lifecycle is terminal close drain, and
// Closed is a live packet submitted after terminal close.
type RawQueueMutation struct {
	AcceptedPackets  int
	AcceptedBytes    int
	DroppedPackets   int
	DroppedBytes     int
	TailDropped      RawQueueDropStats
	Oversize         RawQueueDropStats
	Closed           RawQueueDropStats
	NotRunning       RawQueueDropStats
	Lifecycle        RawQueueDropStats
	Rejected         RawQueueDropStats
	CurrentPackets   int
	CurrentBytes     int
	HighWaterPackets int
	HighWaterBytes   int
}

func (m *RawQueueMutation) addDrop(reason *RawQueueDropStats, packets, bytes int) {
	if packets == 0 {
		return
	}
	reason.Packets += packets
	reason.Bytes += bytes
	m.DroppedPackets += packets
	m.DroppedBytes += bytes
}

func (m *RawQueueMutation) addRejected(packets, bytes int) {
	m.Rejected.Packets += packets
	m.Rejected.Bytes += bytes
}

// rawInboundQueue retains session identity until the final TUN write. The
// generic transport queue intentionally carries packets only, so stale-session
// filtering remains a Device responsibility. Capacity is charged by immutable
// packet backing storage rather than visible payload length, with an independent
// packet-count bound for per-packet overhead.
type rawInboundQueue struct {
	mu                 sync.Mutex
	items              []rawInboundPacket
	head               int
	count              int
	bytes              int
	maxBytes           int
	highWaterPackets   int
	highWaterBytes     int
	closed             bool
	notify             chan struct{}
	publishedState     atomic.Uint64
	publishedHighWater atomic.Uint64
}

func newRawInboundQueue(maxBytes int) (*rawInboundQueue, error) {
	if maxBytes <= 0 || uint64(maxBytes) > maxRawQueuePublishedBytes {
		return nil, transport.ErrInvalidQueueLimit
	}
	return &rawInboundQueue{
		items:    make([]rawInboundPacket, initialRawInboundQueueCapacity),
		maxBytes: maxBytes,
		notify:   make(chan struct{}, 1),
	}, nil
}

func (q *rawInboundQueue) signal() {
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

func (q *rawInboundQueue) drainSignal() {
	select {
	case <-q.notify:
	default:
	}
}

func (q *rawInboundQueue) growLocked() {
	if q.count < len(q.items) || len(q.items) >= transport.MaxQueuedPackets {
		return
	}
	capacity := min(len(q.items)*2, transport.MaxQueuedPackets)
	items := make([]rawInboundPacket, capacity)
	for index := range q.count {
		items[index] = q.items[(q.head+index)%len(q.items)]
	}
	q.items = items
	q.head = 0
}

func (q *rawInboundQueue) pushBackLocked(item rawInboundPacket) {
	q.growLocked()
	index := (q.head + q.count) % len(q.items)
	q.items[index] = item
	q.count++
	q.bytes += item.packet.AccountedSize()
	q.highWaterPackets = max(q.highWaterPackets, q.count)
	q.highWaterBytes = max(q.highWaterBytes, q.bytes)
}

func (q *rawInboundQueue) popFrontLocked() (rawInboundPacket, bool) {
	if q.count == 0 {
		return rawInboundPacket{}, false
	}
	item := q.items[q.head]
	q.items[q.head] = rawInboundPacket{}
	q.head = (q.head + 1) % len(q.items)
	q.count--
	q.bytes -= item.packet.AccountedSize()
	if q.count == 0 {
		q.head = 0
	}
	return item, true
}

func (q *rawInboundQueue) finishMutationLocked(mutation *RawQueueMutation) {
	mutation.CurrentPackets = q.count
	mutation.CurrentBytes = q.bytes
	mutation.HighWaterPackets = q.highWaterPackets
	mutation.HighWaterBytes = q.highWaterBytes
	q.publishStateLocked()
}

func packRawQueueState(packets, bytes int) uint64 {
	return uint64(bytes)<<rawQueuePacketBits | uint64(packets)
}

func unpackRawQueueState(state uint64) (packets, bytes uint64) {
	return state & rawQueuePacketMask, state >> rawQueuePacketBits
}

func (q *rawInboundQueue) publishStateLocked() {
	q.publishedHighWater.Store(packRawQueueState(q.highWaterPackets, q.highWaterBytes))
	q.publishedState.Store(packRawQueueState(q.count, q.bytes))
}

func (q *rawInboundQueue) canFitLocked(packetCost int) bool {
	return q.count < transport.MaxQueuedPackets && packetCost <= q.maxBytes-q.bytes
}

// enqueue always takes ownership of item.packet when it is live.
func (q *rawInboundQueue) enqueue(item rawInboundPacket) RawQueueMutation {
	mutation, callbacks := q.enqueueDeferred(item)
	callbacks.Run()
	return mutation
}

// enqueueDeferred takes ownership of a live packet without invoking its user
// callback. A nil or already released packet has no transferable ownership.
func (q *rawInboundQueue) enqueueDeferred(item rawInboundPacket) (RawQueueMutation, transport.PacketReleaseCallbacks) {
	var items [1]rawInboundPacket
	items[0] = item
	return q.enqueueBatchDeferred(items[:])
}

// enqueueBatchDeferred enqueues items in input order under one queue lock. Once
// capacity rejects an input, all later live inputs in the batch are the rejected
// tail even when one of them would fit by itself.
func (q *rawInboundQueue) enqueueBatchDeferred(items []rawInboundPacket) (RawQueueMutation, transport.PacketReleaseCallbacks) {
	var mutation RawQueueMutation
	if len(items) == 0 {
		q.mu.Lock()
		q.finishMutationLocked(&mutation)
		q.mu.Unlock()
		return mutation, transport.PacketReleaseCallbacks{}
	}

	var callbacks transport.PacketReleaseCallbacks
	q.mu.Lock()
	wasEmpty := q.count == 0
	queueFull := false
	for _, item := range items {
		if item.packet == nil {
			continue
		}
		if item.packet.Released() {
			mutation.addRejected(1, item.packet.Len())
			continue
		}
		if q.closed {
			mutation.addDrop(&mutation.Closed, 1, item.packet.Len())
			deferred, _ := item.packet.ReleaseDeferred()
			callbacks.Append(deferred)
			continue
		}
		if queueFull {
			mutation.addDrop(&mutation.TailDropped, 1, item.packet.Len())
			deferred, _ := item.packet.ReleaseDeferred()
			callbacks.Append(deferred)
			continue
		}
		packetCost := item.packet.AccountedSize()
		if packetCost > q.maxBytes {
			mutation.addDrop(&mutation.Oversize, 1, item.packet.Len())
			deferred, _ := item.packet.ReleaseDeferred()
			callbacks.Append(deferred)
			continue
		}
		if !q.canFitLocked(packetCost) {
			queueFull = true
			mutation.addDrop(&mutation.TailDropped, 1, item.packet.Len())
			deferred, _ := item.packet.ReleaseDeferred()
			callbacks.Append(deferred)
			continue
		}
		q.pushBackLocked(item)
		mutation.AcceptedPackets++
		mutation.AcceptedBytes += item.packet.Len()
	}
	if wasEmpty && q.count != 0 {
		q.signal()
	}
	q.finishMutationLocked(&mutation)
	q.mu.Unlock()
	return mutation, callbacks
}

// dequeue blocks until an item is available, the queue closes, or ctx ends.
func (q *rawInboundQueue) dequeue(ctx context.Context) (rawInboundPacket, bool) {
	var items [1]rawInboundPacket
	if q.dequeueBatch(ctx, items[:]) == 0 {
		return rawInboundPacket{}, false
	}
	return items[0], true
}

// dequeueBatch blocks until at least one item is available, then transfers up
// to len(dst) items in FIFO order under one lock.
func (q *rawInboundQueue) dequeueBatch(ctx context.Context, dst []rawInboundPacket) int {
	if len(dst) == 0 {
		return 0
	}
	for {
		q.mu.Lock()
		if q.count != 0 {
			count := min(len(dst), q.count)
			for index := 0; index < count; index++ {
				dst[index], _ = q.popFrontLocked()
			}
			if q.count == 0 {
				q.drainSignal()
			}
			q.publishStateLocked()
			q.mu.Unlock()
			return count
		}
		closed := q.closed
		q.mu.Unlock()
		if closed {
			return 0
		}
		select {
		case <-ctx.Done():
			return 0
		case <-q.notify:
		}
	}
}

func (q *rawInboundQueue) tryDequeue() (rawInboundPacket, bool) {
	var items [1]rawInboundPacket
	if q.tryDequeueBatch(items[:]) == 0 {
		return rawInboundPacket{}, false
	}
	return items[0], true
}

// tryDequeueBatch immediately transfers up to len(dst) items in FIFO order.
func (q *rawInboundQueue) tryDequeueBatch(dst []rawInboundPacket) int {
	if len(dst) == 0 {
		return 0
	}
	q.mu.Lock()
	count := min(len(dst), q.count)
	for index := 0; index < count; index++ {
		dst[index], _ = q.popFrontLocked()
	}
	if q.count == 0 {
		q.drainSignal()
	}
	q.publishStateLocked()
	q.mu.Unlock()
	return count
}

func (q *rawInboundQueue) drain() RawQueueMutation {
	mutation, callbacks := q.drainDeferred()
	callbacks.Run()
	return mutation
}

func (q *rawInboundQueue) drainLocked(reason rawQueueDrainReason) (RawQueueMutation, transport.PacketReleaseCallbacks) {
	var mutation RawQueueMutation
	var callbacks transport.PacketReleaseCallbacks
	dropStats := &mutation.NotRunning
	if reason == rawQueueDrainLifecycle {
		dropStats = &mutation.Lifecycle
	}
	for q.count != 0 {
		item, _ := q.popFrontLocked()
		mutation.addDrop(dropStats, 1, item.packet.Len())
		deferred, _ := item.packet.ReleaseDeferred()
		callbacks.Append(deferred)
	}
	q.drainSignal()
	q.finishMutationLocked(&mutation)
	return mutation, callbacks
}

func (q *rawInboundQueue) drainDeferred() (RawQueueMutation, transport.PacketReleaseCallbacks) {
	q.mu.Lock()
	mutation, callbacks := q.drainLocked(rawQueueDrainNotRunning)
	q.mu.Unlock()
	return mutation, callbacks
}

func (q *rawInboundQueue) close() RawQueueMutation {
	mutation, callbacks := q.closeDeferred()
	callbacks.Run()
	return mutation
}

func (q *rawInboundQueue) closeDeferred() (RawQueueMutation, transport.PacketReleaseCallbacks) {
	q.mu.Lock()
	if q.closed {
		var mutation RawQueueMutation
		q.finishMutationLocked(&mutation)
		q.mu.Unlock()
		return mutation, transport.PacketReleaseCallbacks{}
	}
	q.closed = true
	mutation, callbacks := q.drainLocked(rawQueueDrainLifecycle)
	q.signal()
	q.mu.Unlock()
	return mutation, callbacks
}

func (q *rawInboundQueue) stats() (packets, bytes, highWaterPackets, highWaterBytes int, closed bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.count, q.bytes, q.highWaterPackets, q.highWaterBytes, q.closed
}

func (q *rawInboundQueue) atomicStats() (packets, bytes, highWaterPackets, highWaterBytes uint64) {
	packets, bytes = unpackRawQueueState(q.publishedState.Load())
	highWaterPackets, highWaterBytes = unpackRawQueueState(q.publishedHighWater.Load())
	return packets, bytes, highWaterPackets, highWaterBytes
}
