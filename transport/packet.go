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
	"time"
)

var ErrInvalidPacketBuffer = errors.New("invalid packet buffer")

// Packet owns one complete IP packet and its backing buffer. Bytes and Buffer
// are borrowed views valid only until ownership is transferred or Release is
// called. Release is idempotent and invokes the release callback at most once.
type Packet struct {
	buffer        []byte
	offset        int
	size          int
	accountedSize int
	enqueuedAt    time.Time
	pool          *PacketPool
	pooledBuffer  *[]byte
	release       func()
	released      atomic.Bool
	validatedIP   bool
	releaseOnce   sync.Once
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

// NewPacket copies the payload into an exactly sized owned allocation. Bytes
// before offset are reserved but not copied. release is a trusted notification
// callback; memory captured by that callback is external to Packet accounting.
func NewPacket(buffer []byte, offset, size int, release func()) (*Packet, error) {
	if offset < 0 || offset > PacketHeadroom || size < 0 || offset > len(buffer) || size > len(buffer)-offset {
		return nil, ErrInvalidPacketBuffer
	}
	// A caller can use a full-slice expression to hide an arbitrarily large
	// allocation behind a small cap. Copying is the only way this public
	// constructor can give ownership queues a provable storage charge.
	owned := make([]byte, offset+size)
	copy(owned[offset:], buffer[offset:offset+size])
	return &Packet{
		buffer:        owned,
		offset:        offset,
		size:          size,
		accountedSize: max(size, 1),
		release:       release,
	}, nil
}

// NewPacketCopy returns an independently owned packet with the required TUN
// headroom. It is intended for control paths and tests; hot paths should use a
// PacketPool.
func NewPacketCopy(data []byte) *Packet {
	buffer := make([]byte, PacketHeadroom+len(data))
	copy(buffer[PacketHeadroom:], data)
	return &Packet{buffer: buffer, offset: PacketHeadroom, size: len(data), accountedSize: max(len(data), 1)}
}

func (p *Packet) Bytes() []byte {
	if p == nil || p.released.Load() {
		return nil
	}
	return p.buffer[p.offset : p.offset+p.size]
}

// Buffer returns a TUN-compatible backing slice and the payload offset.
func (p *Packet) Buffer() ([]byte, int) {
	if p == nil || p.released.Load() {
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

// AccountedSize is the immutable backing-storage charge used by ownership
// queues. Ordinary pool packets are charged at their full reusable payload
// capacity, preventing tiny packets from hiding a maximum-MTU backing behind a
// byte limit. Headroom and queue-node overhead are bounded by MaxQueuedPackets.
func (p *Packet) AccountedSize() int {
	if p == nil {
		return 0
	}
	return p.accountedSize
}

func (p *Packet) Headroom() int {
	if p == nil {
		return 0
	}
	return p.offset
}

// SetEnqueuedAt records when the packet entered the transport TX queue for AQM
// sojourn-time tracking.
func (p *Packet) SetEnqueuedAt(at time.Time) {
	if p != nil {
		p.enqueuedAt = at
	}
}

// EnqueuedAt returns the recorded TX enqueue time, or zero if unset.
func (p *Packet) EnqueuedAt() time.Time {
	if p == nil {
		return time.Time{}
	}
	return p.enqueuedAt
}

// SetValidatedIP marks whether the packet's IPv4/IPv6 header and total length
// have already passed full RFC/extension-header validation by the current owner.
func (p *Packet) SetValidatedIP(ok bool) {
	if p != nil {
		p.validatedIP = ok
	}
}

// ValidatedIP reports whether full IP header validation was recorded on p.
func (p *Packet) ValidatedIP() bool {
	return p != nil && !p.released.Load() && p.validatedIP
}

// Truncate reduces the visible packet size. It must only be called by the
// current owner before the packet is concurrently visible.
func (p *Packet) Truncate(size int) error {
	if p == nil || size < 0 || size > p.size {
		return ErrInvalidPacketBuffer
	}
	if size != p.size {
		p.validatedIP = false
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

// ReleaseDeferred atomically releases packet ownership and immediately returns
// internal storage to its pool, while deferring only the user callback. The
// callback must later be invoked with Run. This split bounds retained packet
// memory without running reentrant user code inside lifecycle barriers.
func (p *Packet) ReleaseDeferred() (PacketReleaseCallbacks, bool) {
	if p == nil || !p.released.CompareAndSwap(false, true) {
		return PacketReleaseCallbacks{}, false
	}
	if p.pool != nil && p.pooledBuffer != nil {
		p.pool.buffers.Put(p.pooledBuffer)
	}
	p.buffer = nil
	p.pool = nil
	p.pooledBuffer = nil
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
		buffer := make([]byte, PacketHeadroom+maxPacketSize)
		return &buffer
	}
	return pool, nil
}

func (p *PacketPool) MaxPacketSize() int { return p.maxPacketSize }

func (p *PacketPool) Acquire(size int) (*Packet, error) {
	if size < 0 || size > p.maxPacketSize {
		return nil, fmt.Errorf("packet size %d exceeds pool maximum %d: %w", size, p.maxPacketSize, ErrInvalidPacketBuffer)
	}
	pooledBuffer := p.buffers.Get().(*[]byte)
	return &Packet{
		buffer:        *pooledBuffer,
		offset:        PacketHeadroom,
		size:          size,
		accountedSize: p.maxPacketSize,
		pool:          p,
		pooledBuffer:  pooledBuffer,
	}, nil
}

func (p *PacketPool) Copy(data []byte) (*Packet, error) {
	packet, err := p.Acquire(len(data))
	if err != nil {
		return nil, err
	}
	copy(packet.Bytes(), data)
	return packet, nil
}
