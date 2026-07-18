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
	buffer        []byte
	offset        int
	size          int
	accountedSize int
	pool          *PacketPool
	pooledBuffer  *[]byte
	reclaim       func()
	release       func()
	released      atomic.Bool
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
	return newPacket(owned, offset, size, max(size, 1), nil, release)
}

func newPacket(buffer []byte, offset, size, accountedSize int, reclaim, release func()) (*Packet, error) {
	if offset < 0 || size < 0 || offset > len(buffer) || size > len(buffer)-offset {
		return nil, ErrInvalidPacketBuffer
	}
	if accountedSize < max(size, 1) {
		return nil, ErrInvalidPacketBuffer
	}
	return &Packet{
		buffer:        buffer,
		offset:        offset,
		size:          size,
		accountedSize: accountedSize,
		reclaim:       reclaim,
		release:       release,
	}, nil
}

// NewPacketCopy returns an independently owned packet with the required TUN
// headroom. It is intended for control paths and tests; hot paths should use a
// PacketPool.
func NewPacketCopy(data []byte) *Packet {
	buffer := make([]byte, PacketHeadroom+len(data))
	copy(buffer[PacketHeadroom:], data)
	packet, _ := newPacket(buffer, PacketHeadroom, len(data), max(len(data), 1), nil, nil)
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

// AccountedSize is the immutable payload-storage charge used by ownership
// queues. Pool packets are charged at their full reusable payload capacity,
// preventing tiny packets from hiding a maximum-MTU backing buffer behind a
// byte limit. PacketHeadroom and queue-node overhead are bounded separately by
// MaxQueuedPackets. Arbitrary objects retained by a trusted release callback
// are not Packet-owned storage and are outside this accounting contract.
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

// ReleaseDeferred atomically releases packet ownership and immediately returns
// internal storage to its pool, while deferring only the user callback. The
// callback must later be invoked with Run. This split bounds retained packet
// memory without running reentrant user code inside lifecycle barriers.
func (p *Packet) ReleaseDeferred() (PacketReleaseCallbacks, bool) {
	if p == nil || !p.released.CompareAndSwap(false, true) {
		return PacketReleaseCallbacks{}, false
	}
	if p.reclaim != nil {
		p.reclaim()
	} else if p.pool != nil && p.pooledBuffer != nil {
		p.pool.buffers.Put(p.pooledBuffer)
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
	maxPacketSize  int
	buffers        sync.Pool
	receiveBuffers sync.Pool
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
	pool.receiveBuffers.New = func() any {
		buffer := make([]byte, PacketHeadroom+maxPacketSize+PacketReceiveFramingBytes)
		return &buffer
	}
	return pool, nil
}

func (p *PacketPool) MaxPacketSize() int { return p.maxPacketSize }

// MaxReceiveAccountedSize is the complete non-headroom backing charge retained
// by an adopted receive packet, including the bounded wire-framing tail.
func (p *PacketPool) MaxReceiveAccountedSize() int {
	if p == nil {
		return 0
	}
	return p.maxPacketSize + PacketReceiveFramingBytes
}

// AcquireReceiveBuffer returns pool-owned storage for one framed receive
// payload. The caller writes at PacketHeadroom and must invoke release exactly
// once unless the buffer is transferred to AdoptTrustedReceiveBuffer. Framing
// bytes are removed by rebasing the slice, not by moving the inner IP packet.
func (p *PacketPool) AcquireReceiveBuffer(size int) (buffer []byte, offset int, release func(), err error) {
	maximum := 0
	if p != nil {
		maximum = p.MaxReceiveAccountedSize()
	}
	if p == nil || size < 0 || size > maximum {
		return nil, 0, nil, fmt.Errorf("receive payload size %d exceeds pool maximum %d: %w", size, maximum, ErrInvalidPacketBuffer)
	}
	pooledBuffer := p.receiveBuffers.Get().(*[]byte)
	canonical := *pooledBuffer
	return canonical, PacketHeadroom, sync.OnceFunc(func() {
		*pooledBuffer = canonical
		p.receiveBuffers.Put(pooledBuffer)
	}), nil
}

// AdoptTrustedReceiveBuffer transfers a lease returned by
// AcquireReceiveBuffer into a Packet without copying. It is intentionally a
// trusted integration API: arbitrary external buffers must use NewPacket so a
// full-slice expression cannot hide an oversized allocation. buffer must be
// rebased so the complete inner IP packet starts at PacketHeadroom.
func (p *PacketPool) AdoptTrustedReceiveBuffer(buffer []byte, offset, size int, release func()) (*Packet, error) {
	if p == nil || release == nil || offset != PacketHeadroom || size < 0 || size > p.maxPacketSize ||
		offset > len(buffer) || size > len(buffer)-offset || cap(buffer) > PacketHeadroom+p.MaxReceiveAccountedSize() {
		return nil, ErrInvalidPacketBuffer
	}
	return newPacket(buffer, offset, size, p.MaxReceiveAccountedSize(), release, nil)
}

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
