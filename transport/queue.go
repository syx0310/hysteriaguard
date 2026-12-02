/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 HysteriaGuard Authors. All Rights Reserved.
 */

package transport

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

var ErrInvalidQueueLimit = errors.New("packet queue byte limit must be positive")

const (
	initialPacketQueueCapacity  = 16
	queueSnapshotPacketBits     = 13 // MaxQueuedPackets is 4096.
	queueSnapshotPacketMask     = 1<<queueSnapshotPacketBits - 1
	queueSnapshotMaximumBytes   = ^uint64(0) >> queueSnapshotPacketBits
	queueSnapshotOverflowMarker = ^uint64(0)
	_                           = uint(queueSnapshotPacketMask - MaxQueuedPackets)
)

type QueueDropReason uint8

const (
	QueueDropNone QueueDropReason = iota
	// QueueDropOldest is retained for result compatibility. PacketQueue no
	// longer emits it for capacity pressure.
	QueueDropOldest
	QueueDropPacketTooLarge
	QueueDropClosed
	QueueDropAlreadyReleased
	QueueDropTail
)

type EnqueueResult struct {
	Accepted       bool
	Reason         QueueDropReason
	DroppedPackets int
	DroppedBytes   int
}

// QueueDropStats reports dropped packet count and visible payload bytes.
type QueueDropStats struct {
	Packets int
	Bytes   int
}

// PacketQueueSnapshot is a coherent view of occupancy published by a queue
// mutation before releasing the queue lock. Production-sized queues read it
// without locking.
type PacketQueueSnapshot struct {
	Packets int
	Bytes   int
}

// BatchEnqueueResult aggregates a batch without allocating one result per
// input. AcceptedPackets follows the operation's documented acceptance point.
// NilPackets is separate because nil contains no packet ownership and is not
// included in Dropped, matching EnqueueDeferred.
type BatchEnqueueResult struct {
	AcceptedPackets int
	NilPackets      int
	Dropped         QueueDropStats
	// Oldest is retained for compatibility and remains zero for PacketQueue
	// capacity decisions.
	Oldest          QueueDropStats
	Tail            QueueDropStats
	PacketTooLarge  QueueDropStats
	Closed          QueueDropStats
	AlreadyReleased QueueDropStats
}

func (r *BatchEnqueueResult) addDrop(reason QueueDropReason, packets, bytes int) {
	stats := QueueDropStats{Packets: packets, Bytes: bytes}
	r.Dropped.Packets += packets
	r.Dropped.Bytes += bytes
	switch reason {
	case QueueDropOldest:
		r.Oldest.Packets += stats.Packets
		r.Oldest.Bytes += stats.Bytes
	case QueueDropTail:
		r.Tail.Packets += stats.Packets
		r.Tail.Bytes += stats.Bytes
	case QueueDropPacketTooLarge:
		r.PacketTooLarge.Packets += stats.Packets
		r.PacketTooLarge.Bytes += stats.Bytes
	case QueueDropClosed:
		r.Closed.Packets += stats.Packets
		r.Closed.Bytes += stats.Bytes
	case QueueDropAlreadyReleased:
		r.AlreadyReleased.Packets += stats.Packets
		r.AlreadyReleased.Bytes += stats.Bytes
	}
}

// PacketReleases owns packets removed from a queue operation. Users of deferred
// queue APIs must call Release, or ReleaseDeferred followed by Run. Both paths
// are idempotent, so copied batches cannot invoke a callback more than once.
type PacketReleases struct {
	packets []*Packet
}

func (r PacketReleases) Release() {
	r.ReleaseDeferred().Run()
}

// ReleaseDeferred releases ownership of every packet while deferring their
// callbacks. The returned callbacks are safe to copy and Run more than once.
func (r PacketReleases) ReleaseDeferred() PacketReleaseCallbacks {
	var callbacks PacketReleaseCallbacks
	for _, packet := range r.packets {
		deferred, _ := packet.ReleaseDeferred()
		callbacks.Append(deferred)
	}
	return callbacks
}

func (r PacketReleases) Len() int { return len(r.packets) }

// QueueBudget enforces an aggregate byte ceiling across multiple PacketQueues
// (such as a peer's bulk and priority TX lanes). Lock ordering is strictly
// PacketQueue.mu -> QueueBudget.mu.
type QueueBudget struct {
	mu    sync.Mutex
	used  int
	limit int
}

func NewQueueBudget(limit int) (*QueueBudget, error) {
	if limit <= 0 {
		return nil, ErrInvalidQueueLimit
	}
	return &QueueBudget{limit: limit}, nil
}

func (b *QueueBudget) Limit() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	limit := b.limit
	b.mu.Unlock()
	return limit
}

func (b *QueueBudget) Used() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	used := b.used
	b.mu.Unlock()
	return used
}

func (b *QueueBudget) SetLimit(limit int) error {
	if b == nil {
		return nil
	}
	if limit <= 0 {
		return ErrInvalidQueueLimit
	}
	b.mu.Lock()
	b.limit = limit
	b.mu.Unlock()
	return nil
}

func (b *QueueBudget) tryReserve(n int) bool {
	if b == nil || n == 0 {
		return true
	}
	b.mu.Lock()
	if n > b.limit-b.used {
		b.mu.Unlock()
		return false
	}
	b.used += n
	b.mu.Unlock()
	return true
}

func (b *QueueBudget) release(n int) {
	if b == nil || n == 0 {
		return
	}
	b.mu.Lock()
	b.used -= n
	b.mu.Unlock()
}

func (b *QueueBudget) overLimit() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	over := b.used - b.limit
	b.mu.Unlock()
	return over
}

// PacketQueue is a single-consumer FIFO bounded by payload backing storage and
// packet count. Pool packets are charged at their full reusable payload
// capacity rather than their visible payload length. The ring grows lazily up
// to MaxQueuedPackets, which separately bounds Packet objects and queue slots.
// Enqueue takes ownership of every live packet. Already released packets are
// rejected without touching their potentially reused backing buffer. Capacity
// pressure preserves the resident FIFO and drops the new tail.
type PacketQueue struct {
	mu       sync.Mutex
	items    []*Packet
	head     int
	count    int
	bytes    int
	maxBytes int
	budget   *QueueBudget
	closed   bool
	notify   chan struct{}

	snapshot atomic.Uint64
}

func NewPacketQueue(maxBytes int) (*PacketQueue, error) {
	return NewPacketQueueWithBudget(maxBytes, nil)
}

func NewPacketQueueWithBudget(maxBytes int, budget *QueueBudget) (*PacketQueue, error) {
	if maxBytes <= 0 {
		return nil, ErrInvalidQueueLimit
	}
	return &PacketQueue{
		items:    make([]*Packet, initialPacketQueueCapacity),
		maxBytes: maxBytes,
		budget:   budget,
		notify:   make(chan struct{}, 1),
	}, nil
}

// MaxBytes returns the current backing-storage capacity enforced by q.
func (q *PacketQueue) MaxBytes() int {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	maxBytes := q.maxBytes
	q.mu.Unlock()
	return maxBytes
}

// publishSnapshotLocked packs the bounded packet count and byte occupancy into
// one atomic word. The overflow marker preserves correctness for theoretical
// queues above the packed range by making readers fall back to the queue lock.
func (q *PacketQueue) publishSnapshotLocked() {
	if uint64(q.bytes) > queueSnapshotMaximumBytes {
		q.snapshot.Store(queueSnapshotOverflowMarker)
		return
	}
	q.snapshot.Store(uint64(q.bytes)<<queueSnapshotPacketBits | uint64(q.count))
}

// Snapshot returns the latest coherent state without acquiring the queue lock.
func (q *PacketQueue) Snapshot() PacketQueueSnapshot {
	if q == nil {
		return PacketQueueSnapshot{}
	}
	packed := q.snapshot.Load()
	if packed != queueSnapshotOverflowMarker {
		return PacketQueueSnapshot{
			Packets: int(packed & queueSnapshotPacketMask),
			Bytes:   int(packed >> queueSnapshotPacketBits),
		}
	}
	q.mu.Lock()
	snapshot := PacketQueueSnapshot{Packets: q.count, Bytes: q.bytes}
	q.mu.Unlock()
	return snapshot
}

func (q *PacketQueue) signal() {
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

func (q *PacketQueue) drainSignal() {
	select {
	case <-q.notify:
	default:
	}
}

func (q *PacketQueue) growLocked() {
	if q.count < len(q.items) || len(q.items) >= MaxQueuedPackets {
		return
	}
	capacity := min(len(q.items)*2, MaxQueuedPackets)
	items := make([]*Packet, capacity)
	for index := range q.count {
		items[index] = q.items[(q.head+index)%len(q.items)]
	}
	q.items = items
	q.head = 0
}

func (q *PacketQueue) pushBackLocked(packet *Packet) {
	q.growLocked()
	index := (q.head + q.count) % len(q.items)
	q.items[index] = packet
	q.count++
	q.bytes += packet.AccountedSize()
}

func (q *PacketQueue) pushFrontLocked(packet *Packet) {
	q.growLocked()
	q.head = (q.head - 1 + len(q.items)) % len(q.items)
	q.items[q.head] = packet
	q.count++
	q.bytes += packet.AccountedSize()
}

func (q *PacketQueue) popFrontLocked() *Packet {
	if q.count == 0 {
		return nil
	}
	packet := q.items[q.head]
	q.items[q.head] = nil
	q.head = (q.head + 1) % len(q.items)
	q.count--
	cost := packet.AccountedSize()
	q.bytes -= cost
	q.budget.release(cost)
	if q.count == 0 {
		q.drainSignal()
	}
	return packet
}

func (q *PacketQueue) popBackLocked() *Packet {
	if q.count == 0 {
		return nil
	}
	index := (q.head + q.count - 1) % len(q.items)
	packet := q.items[index]
	q.items[index] = nil
	q.count--
	cost := packet.AccountedSize()
	q.bytes -= cost
	q.budget.release(cost)
	if q.count == 0 {
		q.head = 0
		q.drainSignal()
	}
	return packet
}

func (q *PacketQueue) exceedsMaxLocked(packetCost int) bool {
	if packetCost > q.maxBytes {
		return true
	}
	return q.budget != nil && packetCost > q.budget.Limit()
}

func (q *PacketQueue) canFitLocked(packetCost int) bool {
	return q.count < MaxQueuedPackets && packetCost <= q.maxBytes-q.bytes
}

func (q *PacketQueue) reserveFitLocked(packetCost int) bool {
	if !q.canFitLocked(packetCost) {
		return false
	}
	return q.budget.tryReserve(packetCost)
}

func (q *PacketQueue) Enqueue(packet *Packet) EnqueueResult {
	result, releases := q.EnqueueDeferred(packet)
	releases.Release()
	return result
}

// EnqueueDeferred performs the queue mutation without invoking Packet release
// callbacks. The caller owns the returned releases and must call Release after
// dropping any outer lifecycle locks or in-flight operation registrations.
func (q *PacketQueue) EnqueueDeferred(packet *Packet) (EnqueueResult, PacketReleases) {
	if packet == nil {
		return EnqueueResult{Reason: QueueDropPacketTooLarge}, PacketReleases{}
	}
	if packet.Released() {
		return EnqueueResult{
			Reason:         QueueDropAlreadyReleased,
			DroppedPackets: 1,
			DroppedBytes:   packet.Len(),
		}, PacketReleases{}
	}

	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return EnqueueResult{
			Reason:         QueueDropClosed,
			DroppedPackets: 1,
			DroppedBytes:   packet.Len(),
		}, PacketReleases{packets: []*Packet{packet}}
	}
	packetCost := packet.AccountedSize()
	if q.exceedsMaxLocked(packetCost) {
		q.mu.Unlock()
		return EnqueueResult{
			Reason:         QueueDropPacketTooLarge,
			DroppedPackets: 1,
			DroppedBytes:   packet.Len(),
		}, PacketReleases{packets: []*Packet{packet}}
	}

	if !q.reserveFitLocked(packetCost) {
		q.mu.Unlock()
		return EnqueueResult{
			Reason:         QueueDropTail,
			DroppedPackets: 1,
			DroppedBytes:   packet.Len(),
		}, PacketReleases{packets: []*Packet{packet}}
	}

	wasEmpty := q.count == 0
	q.pushBackLocked(packet)
	q.publishSnapshotLocked()
	if wasEmpty {
		q.signal()
	}
	q.mu.Unlock()

	return EnqueueResult{Accepted: true}, PacketReleases{}
}

// EnqueueBatchDeferred enqueues packets in input order under one queue lock.
// Once capacity rejects an input, all later live inputs in that batch are the
// rejected tail, even if a later packet would fit by itself. Every live input
// transfers ownership, including rejected inputs returned in PacketReleases.
func (q *PacketQueue) EnqueueBatchDeferred(packets []*Packet) (BatchEnqueueResult, PacketReleases) {
	var result BatchEnqueueResult
	if len(packets) == 0 {
		return result, PacketReleases{}
	}
	var dropped []*Packet

	q.mu.Lock()
	wasEmpty := q.count == 0
	queueFull := false
	for _, packet := range packets {
		if packet == nil {
			result.NilPackets++
			continue
		}
		if packet.Released() {
			result.addDrop(QueueDropAlreadyReleased, 1, packet.Len())
			continue
		}
		if q.closed {
			result.addDrop(QueueDropClosed, 1, packet.Len())
			dropped = append(dropped, packet)
			continue
		}
		if queueFull {
			result.addDrop(QueueDropTail, 1, packet.Len())
			dropped = append(dropped, packet)
			continue
		}
		packetCost := packet.AccountedSize()
		if q.exceedsMaxLocked(packetCost) {
			result.addDrop(QueueDropPacketTooLarge, 1, packet.Len())
			dropped = append(dropped, packet)
			continue
		}
		if !q.reserveFitLocked(packetCost) {
			queueFull = true
			result.addDrop(QueueDropTail, 1, packet.Len())
			dropped = append(dropped, packet)
			continue
		}
		q.pushBackLocked(packet)
		result.AcceptedPackets++
	}
	if wasEmpty && q.count != 0 {
		q.signal()
	}
	if result.AcceptedPackets != 0 {
		q.publishSnapshotLocked()
	}
	q.mu.Unlock()
	return result, PacketReleases{packets: dropped}
}

// PrependBatchDeferred restores packets removed by a single consumer to the
// front of the queue. Input order is preserved ahead of every resident packet,
// including packets concurrently enqueued after the original dequeue. The
// combined logical FIFO is [restored old + resident new]; capacity pressure
// drops its tail, first from resident packets and then from restored packets.
// Every live input transfers ownership, including rejected inputs returned in
// PacketReleases. AcceptedPackets counts packets retained by the final queue.
func (q *PacketQueue) PrependBatchDeferred(packets []*Packet) (BatchEnqueueResult, PacketReleases) {
	var result BatchEnqueueResult
	if len(packets) == 0 {
		return result, PacketReleases{}
	}

	valid := make([]*Packet, 0, len(packets))
	dropped := make([]*Packet, 0, len(packets))
	q.mu.Lock()
	for _, packet := range packets {
		if packet == nil {
			result.NilPackets++
			continue
		}
		if packet.Released() {
			result.addDrop(QueueDropAlreadyReleased, 1, packet.Len())
			continue
		}
		if q.closed {
			result.addDrop(QueueDropClosed, 1, packet.Len())
			dropped = append(dropped, packet)
			continue
		}
		if q.exceedsMaxLocked(packet.AccountedSize()) {
			result.addDrop(QueueDropPacketTooLarge, 1, packet.Len())
			dropped = append(dropped, packet)
			continue
		}
		valid = append(valid, packet)
	}

	var validBytes int64
	for _, packet := range valid {
		validBytes += int64(packet.AccountedSize())
	}
	retained := len(valid)
	reserved := false
	fits := func() bool {
		if q.count+retained > MaxQueuedPackets || int64(q.bytes)+validBytes > int64(q.maxBytes) {
			return false
		}
		if validBytes == 0 || q.budget == nil {
			return true
		}
		if q.budget.tryReserve(int(validBytes)) {
			reserved = true
			return true
		}
		return false
	}
	for q.count != 0 && !fits() {
		packet := q.popBackLocked()
		result.addDrop(QueueDropTail, 1, packet.Len())
		dropped = append(dropped, packet)
	}
	for retained != 0 && !reserved && !fits() {
		retained--
		packet := valid[retained]
		validBytes -= int64(packet.AccountedSize())
		result.addDrop(QueueDropTail, 1, packet.Len())
		dropped = append(dropped, packet)
	}
	for index := retained - 1; index >= 0; index-- {
		q.pushFrontLocked(valid[index])
		result.AcceptedPackets++
	}
	if q.count != 0 {
		q.signal()
	}
	if result.AcceptedPackets != 0 || result.Tail.Packets != 0 {
		q.publishSnapshotLocked()
	}
	q.mu.Unlock()
	return result, PacketReleases{packets: dropped}
}

// Dequeue blocks until a packet is available, the queue closes, or ctx ends.
// A successful call transfers ownership to the caller.
func (q *PacketQueue) Dequeue(ctx context.Context) (*Packet, bool) {
	var packets [1]*Packet
	if q.DequeueBatch(ctx, packets[:]) == 0 {
		return nil, false
	}
	return packets[0], true
}

// DequeueBatch blocks until at least one packet is available, then transfers up
// to len(dst) packets in FIFO order under one lock. An empty dst returns
// immediately. A zero result means the context ended or the closed queue drained.
func (q *PacketQueue) DequeueBatch(ctx context.Context, dst []*Packet) int {
	if len(dst) == 0 {
		return 0
	}
	for {
		q.mu.Lock()
		if q.count != 0 {
			count := min(len(dst), q.count)
			for index := 0; index < count; index++ {
				dst[index] = q.popFrontLocked()
			}
			q.publishSnapshotLocked()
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

// TryDequeue transfers the next packet without blocking.
func (q *PacketQueue) TryDequeue() (*Packet, bool) {
	var packets [1]*Packet
	if q.TryDequeueBatch(packets[:]) == 0 {
		return nil, false
	}
	return packets[0], true
}

// TryDequeueBatch immediately transfers up to len(dst) packets in FIFO order.
func (q *PacketQueue) TryDequeueBatch(dst []*Packet) int {
	if len(dst) == 0 {
		return 0
	}
	q.mu.Lock()
	count := min(len(dst), q.count)
	for index := 0; index < count; index++ {
		dst[index] = q.popFrontLocked()
	}
	if count != 0 {
		q.publishSnapshotLocked()
	}
	q.mu.Unlock()
	return count
}

// SetMaxBytes updates the bound and releases tail packets immediately when
// the queue no longer fits.
func (q *PacketQueue) SetMaxBytes(maxBytes int) (EnqueueResult, error) {
	result, releases, err := q.SetMaxBytesDeferred(maxBytes)
	releases.Release()
	return result, err
}

// SetMaxBytesDeferred updates the bound while deferring release callbacks.
func (q *PacketQueue) SetMaxBytesDeferred(maxBytes int) (EnqueueResult, PacketReleases, error) {
	if maxBytes <= 0 {
		return EnqueueResult{}, PacketReleases{}, ErrInvalidQueueLimit
	}
	q.mu.Lock()
	q.maxBytes = maxBytes
	var dropped []*Packet
	var droppedBytes int
	for q.count != 0 && (q.bytes > q.maxBytes || q.budget.overLimit() > 0) {
		tail := q.popBackLocked()
		droppedBytes += tail.Len()
		dropped = append(dropped, tail)
	}
	if len(dropped) != 0 {
		q.publishSnapshotLocked()
	}
	q.mu.Unlock()
	result := EnqueueResult{
		Accepted:       true,
		DroppedPackets: len(dropped),
		DroppedBytes:   droppedBytes,
	}
	if len(dropped) != 0 {
		result.Reason = QueueDropTail
	}
	return result, PacketReleases{packets: dropped}, nil
}

// Drain releases every queued packet while keeping the queue reusable.
func (q *PacketQueue) Drain() EnqueueResult {
	result, releases := q.DrainDeferred()
	releases.Release()
	return result
}

func (q *PacketQueue) drainLocked() ([]*Packet, int) {
	packets := make([]*Packet, 0, q.count)
	var droppedBytes int
	for q.count != 0 {
		packet := q.popFrontLocked()
		packets = append(packets, packet)
		droppedBytes += packet.Len()
	}
	return packets, droppedBytes
}

// DrainDeferred removes every packet while deferring release callbacks.
func (q *PacketQueue) DrainDeferred() (EnqueueResult, PacketReleases) {
	q.mu.Lock()
	packets, droppedBytes := q.drainLocked()
	if len(packets) != 0 {
		q.publishSnapshotLocked()
	}
	q.mu.Unlock()
	return EnqueueResult{
		Reason:         QueueDropClosed,
		DroppedPackets: len(packets),
		DroppedBytes:   droppedBytes,
	}, PacketReleases{packets: packets}
}

// Close is terminal and releases every queued packet.
func (q *PacketQueue) Close() EnqueueResult {
	result, releases := q.CloseDeferred()
	releases.Release()
	return result
}

// CloseDeferred closes the queue while deferring release callbacks.
func (q *PacketQueue) CloseDeferred() (EnqueueResult, PacketReleases) {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return EnqueueResult{Reason: QueueDropClosed}, PacketReleases{}
	}
	q.closed = true
	packets, droppedBytes := q.drainLocked()
	if len(packets) != 0 {
		q.publishSnapshotLocked()
	}
	q.signal()
	q.mu.Unlock()
	return EnqueueResult{
		Reason:         QueueDropClosed,
		DroppedPackets: len(packets),
		DroppedBytes:   droppedBytes,
	}, PacketReleases{packets: packets}
}

// Stats reports queued packets and their storage charge, not just visible
// payload bytes. maxBytes is expressed in the same storage units.
func (q *PacketQueue) Stats() (packets, bytes, maxBytes int, closed bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.count, q.bytes, q.maxBytes, q.closed
}
