/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 HysteriaGuard Authors. All Rights Reserved.
 */

package device

import (
	"container/list"
	"context"
	"sync"

	"golang.zx2c4.com/wireguard/transport"
)

type rawInboundPacket struct {
	peerID        transport.PeerID
	runGeneration uint64
	incarnation   uint64
	generation    uint64
	packet        *transport.Packet
}

// rawInboundQueue retains session identity until the final TUN write. The
// generic transport queue intentionally carries packets only, so stale-session
// filtering remains a Device responsibility. Capacity is charged by immutable
// packet backing storage rather than visible payload length, with an independent
// packet-count bound for per-packet overhead.
type rawInboundQueue struct {
	mu       sync.Mutex
	items    list.List
	bytes    int
	maxBytes int
	closed   bool
	notify   chan struct{}
}

func newRawInboundQueue(maxBytes int) (*rawInboundQueue, error) {
	if maxBytes <= 0 {
		return nil, transport.ErrInvalidQueueLimit
	}
	return &rawInboundQueue{maxBytes: maxBytes, notify: make(chan struct{}, 1)}, nil
}

func (q *rawInboundQueue) signal() {
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// enqueue always takes ownership of item.packet.
func (q *rawInboundQueue) enqueue(item rawInboundPacket) bool {
	accepted, callbacks := q.enqueueDeferred(item)
	callbacks.Run()
	return accepted
}

// enqueueDeferred takes ownership without invoking packet callbacks.
func (q *rawInboundQueue) enqueueDeferred(item rawInboundPacket) (bool, transport.PacketReleaseCallbacks) {
	if item.packet == nil {
		return false, transport.PacketReleaseCallbacks{}
	}
	if item.packet.Released() {
		return false, transport.PacketReleaseCallbacks{}
	}
	packetCost := item.packet.AccountedSize()
	q.mu.Lock()
	if q.closed || packetCost > q.maxBytes {
		callbacks, _ := item.packet.ReleaseDeferred()
		q.mu.Unlock()
		return false, callbacks
	}
	var callbacks transport.PacketReleaseCallbacks
	for q.bytes > q.maxBytes-packetCost || q.items.Len() >= transport.MaxQueuedPackets {
		front := q.items.Front()
		if front == nil {
			break
		}
		old := front.Value.(rawInboundPacket)
		q.items.Remove(front)
		q.bytes -= old.packet.AccountedSize()
		deferred, _ := old.packet.ReleaseDeferred()
		callbacks.Append(deferred)
	}
	q.items.PushBack(item)
	q.bytes += packetCost
	q.signal()
	q.mu.Unlock()
	return true, callbacks
}

func (q *rawInboundQueue) dequeue(ctx context.Context) (rawInboundPacket, bool) {
	for {
		q.mu.Lock()
		front := q.items.Front()
		if front != nil {
			item := front.Value.(rawInboundPacket)
			q.items.Remove(front)
			q.bytes -= item.packet.AccountedSize()
			if q.items.Len() != 0 {
				q.signal()
			}
			q.mu.Unlock()
			return item, true
		}
		closed := q.closed
		q.mu.Unlock()
		if closed {
			return rawInboundPacket{}, false
		}
		select {
		case <-ctx.Done():
			return rawInboundPacket{}, false
		case <-q.notify:
		}
	}
}

func (q *rawInboundQueue) tryDequeue() (rawInboundPacket, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	front := q.items.Front()
	if front == nil {
		return rawInboundPacket{}, false
	}
	item := front.Value.(rawInboundPacket)
	q.items.Remove(front)
	q.bytes -= item.packet.AccountedSize()
	if q.items.Len() != 0 {
		q.signal()
	}
	return item, true
}

func (q *rawInboundQueue) drain() {
	q.drainDeferred().Run()
}

func (q *rawInboundQueue) drainDeferred() transport.PacketReleaseCallbacks {
	q.mu.Lock()
	var callbacks transport.PacketReleaseCallbacks
	for elem := q.items.Front(); elem != nil; elem = elem.Next() {
		deferred, _ := elem.Value.(rawInboundPacket).packet.ReleaseDeferred()
		callbacks.Append(deferred)
	}
	q.items.Init()
	q.bytes = 0
	q.mu.Unlock()
	return callbacks
}

func (q *rawInboundQueue) close() {
	q.closeDeferred().Run()
}

func (q *rawInboundQueue) closeDeferred() transport.PacketReleaseCallbacks {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return transport.PacketReleaseCallbacks{}
	}
	q.closed = true
	var callbacks transport.PacketReleaseCallbacks
	for elem := q.items.Front(); elem != nil; elem = elem.Next() {
		deferred, _ := elem.Value.(rawInboundPacket).packet.ReleaseDeferred()
		callbacks.Append(deferred)
	}
	q.items.Init()
	q.bytes = 0
	q.signal()
	q.mu.Unlock()
	return callbacks
}
