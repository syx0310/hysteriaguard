/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 HysteriaGuard Authors. All Rights Reserved.
 */

package transport

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

var ErrInvalidPacketBuffer = errors.New("invalid packet buffer")

// Packet owns one complete IP packet and its backing buffer. Bytes and Buffer
// are borrowed views valid only until ownership is transferred or Release is
// called. Release is idempotent and invokes the release callback at most once.
type Packet struct {
	buffer      []byte
	offset      int
	size        int
	release     func()
	released    atomic.Bool
	releaseOnce sync.Once
}

// PacketReleaseCallbacks contains callbacks whose packet ownership has already
// been released. Run is idempotent, including across copied values.
type PacketReleaseCallbacks struct {
	callbacks []func()
}

// Append adds another callback batch to c.
func (c *PacketReleaseCallbacks) Append(other PacketReleaseCallbacks) {
	c.callbacks = append(c.callbacks, other.callbacks...)
}

// Run invokes every deferred callback at most once.
func (c PacketReleaseCallbacks) Run() {
	for _, callback := range c.callbacks {
		callback()
	}
}

// Len reports the number of non-empty callbacks in the batch.
func (c PacketReleaseCallbacks) Len() int { return len(c.callbacks) }

func NewPacket(buffer []byte, offset, size int, release func()) (*Packet, error) {
	if offset < 0 || size < 0 || offset > len(buffer) || size > len(buffer)-offset {
		return nil, ErrInvalidPacketBuffer
	}
	return &Packet{buffer: buffer, offset: offset, size: size, release: release}, nil
}

// NewPacketCopy returns an independently owned packet with the required TUN
// headroom. It is intended for control paths and tests; hot paths should use a
// PacketPool.
func NewPacketCopy(data []byte) *Packet {
	buffer := make([]byte, PacketHeadroom+len(data))
	copy(buffer[PacketHeadroom:], data)
	packet, _ := NewPacket(buffer, PacketHeadroom, len(data), nil)
	return packet
}

func (p *Packet) Bytes() []byte {
	if p == nil {
		return nil
	}
	return p.buffer[p.offset : p.offset+p.size]
}

// Buffer returns a TUN-compatible backing slice and the payload offset.
func (p *Packet) Buffer() ([]byte, int) {
	if p == nil {
		return nil, 0
	}
	return p.buffer[:p.offset+p.size], p.offset
}

func (p *Packet) Len() int {
	if p == nil {
		return 0
	}
	return p.size
}

func (p *Packet) Headroom() int {
	if p == nil {
		return 0
	}
	return p.offset
}

// Truncate reduces the visible packet size. It must only be called by the
// current owner before the packet is concurrently visible.
func (p *Packet) Truncate(size int) error {
	if p == nil || size < 0 || size > p.size {
		return ErrInvalidPacketBuffer
	}
	p.size = size
	return nil
}

// Release returns true only for the caller that performed the actual release.
func (p *Packet) Release() bool {
	callbacks, released := p.ReleaseDeferred()
	callbacks.Run()
	return released
}

// ReleaseDeferred atomically releases packet ownership without invoking the
// user callback. The callback must later be invoked with Run. This split lets
// lifecycle code publish completion before running callbacks that may reenter
// the lifecycle API.
func (p *Packet) ReleaseDeferred() (PacketReleaseCallbacks, bool) {
	if p == nil || !p.released.CompareAndSwap(false, true) {
		return PacketReleaseCallbacks{}, false
	}
	if p.release == nil {
		return PacketReleaseCallbacks{}, true
	}
	callback := func() {
		p.releaseOnce.Do(p.release)
	}
	return PacketReleaseCallbacks{callbacks: []func(){callback}}, true
}

func (p *Packet) Released() bool {
	return p == nil || p.released.Load()
}

// PacketPool supplies buffers with PacketHeadroom bytes before the payload.
// Packet objects themselves are deliberately not reused: a stale Release on a
// reused object could otherwise release a new owner's buffer.
type PacketPool struct {
	maxPacketSize int
	buffers       sync.Pool
}

func NewPacketPool(maxPacketSize int) (*PacketPool, error) {
	if maxPacketSize <= 0 || maxPacketSize > MaxInnerPacketSize {
		return nil, fmt.Errorf("max packet size %d: %w", maxPacketSize, ErrInvalidPacketBuffer)
	}
	pool := &PacketPool{maxPacketSize: maxPacketSize}
	pool.buffers.New = func() any {
		return make([]byte, PacketHeadroom+maxPacketSize)
	}
	return pool, nil
}

func (p *PacketPool) MaxPacketSize() int { return p.maxPacketSize }

func (p *PacketPool) Acquire(size int) (*Packet, error) {
	if size < 0 || size > p.maxPacketSize {
		return nil, fmt.Errorf("packet size %d exceeds pool maximum %d: %w", size, p.maxPacketSize, ErrInvalidPacketBuffer)
	}
	buffer := p.buffers.Get().([]byte)
	packet, err := NewPacket(buffer, PacketHeadroom, size, func() {
		p.buffers.Put(buffer)
	})
	if err != nil {
		p.buffers.Put(buffer)
		return nil, err
	}
	return packet, nil
}

func (p *PacketPool) Copy(data []byte) (*Packet, error) {
	packet, err := p.Acquire(len(data))
	if err != nil {
		return nil, err
	}
	copy(packet.Bytes(), data)
	return packet, nil
}
