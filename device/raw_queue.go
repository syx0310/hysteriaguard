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
	generation    uint64
	packet        *transport.Packet
}

// rawInboundQueue retains session identity until the final TUN write. The
// generic transport queue intentionally carries packets only, so stale-session
// filtering remains a Device responsibility.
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
	if item.packet == nil {
		return false
	}
	q.mu.Lock()
	if q.closed || item.packet.Len() > q.maxBytes {
		q.mu.Unlock()
		item.packet.Release()
		return false
	}
	dropped := make([]*transport.Packet, 0, 1)
	for q.bytes+item.packet.Len() > q.maxBytes {
		front := q.items.Front()
		if front == nil {
			break
		}
		old := front.Value.(rawInboundPacket)
		q.items.Remove(front)
		q.bytes -= old.packet.Len()
		dropped = append(dropped, old.packet)
	}
	q.items.PushBack(item)
	q.bytes += item.packet.Len()
	q.signal()
	q.mu.Unlock()
	for _, packet := range dropped {
		packet.Release()
	}
	return true
}

func (q *rawInboundQueue) dequeue(ctx context.Context) (rawInboundPacket, bool) {
	for {
		q.mu.Lock()
		front := q.items.Front()
		if front != nil {
			item := front.Value.(rawInboundPacket)
			q.items.Remove(front)
			q.bytes -= item.packet.Len()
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
	q.bytes -= item.packet.Len()
	if q.items.Len() != 0 {
		q.signal()
	}
	return item, true
}

func (q *rawInboundQueue) drain() {
	q.mu.Lock()
	packets := make([]*transport.Packet, 0, q.items.Len())
	for elem := q.items.Front(); elem != nil; elem = elem.Next() {
		packets = append(packets, elem.Value.(rawInboundPacket).packet)
	}
	q.items.Init()
	q.bytes = 0
	q.mu.Unlock()
	for _, packet := range packets {
		packet.Release()
	}
}

func (q *rawInboundQueue) close() {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.closed = true
	packets := make([]*transport.Packet, 0, q.items.Len())
	for elem := q.items.Front(); elem != nil; elem = elem.Next() {
		packets = append(packets, elem.Value.(rawInboundPacket).packet)
	}
	q.items.Init()
	q.bytes = 0
	q.signal()
	q.mu.Unlock()
	for _, packet := range packets {
		packet.Release()
	}
}
