/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 HysteriaGuard Authors. All Rights Reserved.
 */

package transport

import (
	"container/list"
	"context"
	"errors"
	"sync"
)

var ErrInvalidQueueLimit = errors.New("packet queue byte limit must be positive")

type QueueDropReason uint8

const (
	QueueDropNone QueueDropReason = iota
	QueueDropOldest
	QueueDropPacketTooLarge
	QueueDropClosed
	QueueDropAlreadyReleased
)

type EnqueueResult struct {
	Accepted       bool
	Reason         QueueDropReason
	DroppedPackets int
	DroppedBytes   int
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

// PacketQueue is a single-consumer FIFO bounded by payload backing storage and
// packet count. Pool packets are charged at their full reusable payload
// capacity rather than their visible payload length. MaxQueuedPackets provides
// an independent bound for headroom, Packet objects, and list nodes. Enqueue
// takes ownership of every live packet. Already released packets are rejected
// without touching their potentially reused backing buffer. When capacity is
// exhausted, old packets are released first so recent traffic is retained.
type PacketQueue struct {
	mu       sync.Mutex
	items    list.List
	bytes    int
	maxBytes int
	closed   bool
	notify   chan struct{}
}

func NewPacketQueue(maxBytes int) (*PacketQueue, error) {
	if maxBytes <= 0 {
		return nil, ErrInvalidQueueLimit
	}
	return &PacketQueue{maxBytes: maxBytes, notify: make(chan struct{}, 1)}, nil
}

func (q *PacketQueue) signal() {
	select {
	case q.notify <- struct{}{}:
	default:
	}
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
	if packetCost > q.maxBytes {
		q.mu.Unlock()
		return EnqueueResult{
			Reason:         QueueDropPacketTooLarge,
			DroppedPackets: 1,
			DroppedBytes:   packet.Len(),
		}, PacketReleases{packets: []*Packet{packet}}
	}

	dropped := make([]*Packet, 0, 1)
	droppedBytes := 0
	for q.bytes > q.maxBytes-packetCost || q.items.Len() >= MaxQueuedPackets {
		front := q.items.Front()
		if front == nil {
			break
		}
		old := front.Value.(*Packet)
		q.items.Remove(front)
		q.bytes -= old.AccountedSize()
		droppedBytes += old.Len()
		dropped = append(dropped, old)
	}
	q.items.PushBack(packet)
	q.bytes += packetCost
	q.signal()
	q.mu.Unlock()

	result := EnqueueResult{Accepted: true}
	if len(dropped) != 0 {
		result.Reason = QueueDropOldest
		result.DroppedPackets = len(dropped)
		result.DroppedBytes = droppedBytes
	}
	return result, PacketReleases{packets: dropped}
}

// Dequeue blocks until a packet is available, the queue closes, or ctx ends.
// A successful call transfers ownership to the caller.
func (q *PacketQueue) Dequeue(ctx context.Context) (*Packet, bool) {
	for {
		q.mu.Lock()
		front := q.items.Front()
		if front != nil {
			packet := front.Value.(*Packet)
			q.items.Remove(front)
			q.bytes -= packet.AccountedSize()
			if q.items.Len() != 0 {
				q.signal()
			}
			q.mu.Unlock()
			return packet, true
		}
		closed := q.closed
		q.mu.Unlock()
		if closed {
			return nil, false
		}
		select {
		case <-ctx.Done():
			return nil, false
		case <-q.notify:
		}
	}
}

// TryDequeue transfers the next packet without blocking.
func (q *PacketQueue) TryDequeue() (*Packet, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	front := q.items.Front()
	if front == nil {
		return nil, false
	}
	packet := front.Value.(*Packet)
	q.items.Remove(front)
	q.bytes -= packet.AccountedSize()
	if q.items.Len() != 0 {
		q.signal()
	}
	return packet, true
}

// SetMaxBytes updates the bound and releases oldest packets immediately when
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
	dropped := make([]*Packet, 0)
	droppedBytes := 0
	for q.bytes > q.maxBytes {
		front := q.items.Front()
		old := front.Value.(*Packet)
		q.items.Remove(front)
		q.bytes -= old.AccountedSize()
		droppedBytes += old.Len()
		dropped = append(dropped, old)
	}
	q.mu.Unlock()
	result := EnqueueResult{
		Accepted:       true,
		DroppedPackets: len(dropped),
		DroppedBytes:   droppedBytes,
	}
	if len(dropped) != 0 {
		result.Reason = QueueDropOldest
	}
	return result, PacketReleases{packets: dropped}, nil
}

// Drain releases every queued packet while keeping the queue reusable.
func (q *PacketQueue) Drain() EnqueueResult {
	result, releases := q.DrainDeferred()
	releases.Release()
	return result
}

// DrainDeferred removes every packet while deferring release callbacks.
func (q *PacketQueue) DrainDeferred() (EnqueueResult, PacketReleases) {
	q.mu.Lock()
	packets := make([]*Packet, 0, q.items.Len())
	droppedBytes := 0
	for elem := q.items.Front(); elem != nil; elem = elem.Next() {
		packet := elem.Value.(*Packet)
		packets = append(packets, packet)
		droppedBytes += packet.Len()
	}
	q.items.Init()
	q.bytes = 0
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
	packets := make([]*Packet, 0, q.items.Len())
	droppedBytes := 0
	for elem := q.items.Front(); elem != nil; elem = elem.Next() {
		packet := elem.Value.(*Packet)
		packets = append(packets, packet)
		droppedBytes += packet.Len()
	}
	q.items.Init()
	q.bytes = 0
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
	return q.items.Len(), q.bytes, q.maxBytes, q.closed
}
