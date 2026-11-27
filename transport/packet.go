/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 HysteriaGuard Authors. All Rights Reserved.
 */

package transport

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrInvalidPacketBuffer = errors.New("invalid packet buffer")
	ErrReceiveBufferBudget = errors.New("receive buffer budget exhausted")
)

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
// byte limit. Receive-adopted packets include headroom in their exact size-class
// charge because they can exist below product queue count limits. Ordinary pool
// headroom and queue-node overhead are bounded separately by MaxQueuedPackets.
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
	reclaim := p.reclaim
	p.reclaim = nil
	if reclaim != nil {
		reclaim()
	} else if p.pool != nil && p.pooledBuffer != nil {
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

const (
	receiveBufferClassBytes           = 128
	receiveBufferAccountingShardCount = 64
	defaultReceiveBufferLeaseCap      = 128
	maximumReceiveBufferCacheBytes    = 16 << 20
)

const (
	receiveLeaseAllocatorOwned uint32 = iota + 1
	receiveLeasePacketOwned
	receiveLeaseReleased
)

type receiveBufferHolder struct {
	buffer     []byte
	classIndex int
	retention  *receiveBufferRetention
}

type receiveBufferRetention struct {
	accounting    *receiveBufferAccounting
	charge        int64
	shardIndex    int
	retained      atomic.Bool
	cacheReserved atomic.Bool
	cached        atomic.Bool
}

type receiveLeaseReleaseObserver struct {
	once sync.Once
	fn   func()
}

func (o *receiveLeaseReleaseObserver) notify() {
	if o != nil {
		o.once.Do(func() {
			fn := o.fn
			o.fn = nil
			fn()
		})
	}
}

// ReceiveBufferLease is an unforgeable allocation capability returned by a
// PacketPool. Value copies share one private state machine, so copying a public
// descriptor cannot duplicate ownership of its backing.
type ReceiveBufferLease struct {
	capability *receiveBufferLeaseCapability
}

type receiveBufferLeaseCapability struct {
	pool      atomic.Pointer[PacketPool]
	holder    atomic.Pointer[receiveBufferHolder]
	observer  atomic.Pointer[receiveLeaseReleaseObserver]
	requested uint32
	charge    uint32
	state     atomic.Uint32
}

// Keep the public wrapper and its private state in one escaping allocation.
// This preserves copy-safe shared state without adding another hot-path alloc.
type receiveBufferLeaseAllocation struct {
	lease      ReceiveBufferLease
	capability receiveBufferLeaseCapability
}

// Buffer returns the writable receive storage and payload offset while the
// lease is allocator-owned. The returned slice must not outlive Release or a
// successful AdoptReceiveBuffer call.
func (l *ReceiveBufferLease) Buffer() ([]byte, int, bool) {
	capability := l.sharedCapability()
	if capability == nil || capability.state.Load() != receiveLeaseAllocatorOwned {
		return nil, 0, false
	}
	holder := capability.holder.Load()
	if holder == nil {
		return nil, 0, false
	}
	return holder.buffer, PacketHeadroom, true
}

// AccountedSize is the complete backing charge, including TUN headroom.
func (l *ReceiveBufferLease) AccountedSize() int {
	capability := l.sharedCapability()
	if capability == nil {
		return 0
	}
	return int(capability.charge)
}

// BindReleaseObserver installs one lifecycle observer. If Release already won
// the race, the observer is notified before this method returns.
func (l *ReceiveBufferLease) BindReleaseObserver(fn func()) bool {
	capability := l.sharedCapability()
	if capability == nil || fn == nil {
		return false
	}
	observer := &receiveLeaseReleaseObserver{fn: fn}
	if !capability.observer.CompareAndSwap(nil, observer) {
		return false
	}
	if capability.state.Load() == receiveLeaseReleased {
		observer.notify()
	}
	return true
}

// BindReceiveBufferLease validates pool provenance before installing a release
// observer. It does not transfer allocator ownership.
func (p *PacketPool) BindReceiveBufferLease(l *ReceiveBufferLease, fn func()) bool {
	if !p.OwnsReceiveBufferLease(l) {
		return false
	}
	return l.BindReleaseObserver(fn)
}

// OwnsReceiveBufferLease reports whether l is a live capability from p.
func (p *PacketPool) OwnsReceiveBufferLease(l *ReceiveBufferLease) bool {
	capability := l.sharedCapability()
	if p == nil || capability == nil || capability.pool.Load() != p || capability.holder.Load() == nil {
		return false
	}
	state := capability.state.Load()
	return state == receiveLeaseAllocatorOwned || state == receiveLeasePacketOwned
}

// Release abandons an allocator-owned lease at most once. After a successful
// AdoptReceiveBuffer, only the adopted Packet's private reclaim path can return
// the backing; stale public lease copies cannot release a live Packet.
func (l *ReceiveBufferLease) Release() {
	capability := l.sharedCapability()
	if capability == nil {
		return
	}
	if !capability.state.CompareAndSwap(receiveLeaseAllocatorOwned, receiveLeaseReleased) {
		return
	}
	capability.finishRelease()
}

func (c *receiveBufferLeaseCapability) releasePacketOwned() {
	if c == nil || !c.state.CompareAndSwap(receiveLeasePacketOwned, receiveLeaseReleased) {
		return
	}
	c.finishRelease()
}

func (c *receiveBufferLeaseCapability) finishRelease() {
	pool := c.pool.Swap(nil)
	holder := c.holder.Swap(nil)
	if pool != nil && holder != nil {
		pool.releaseReceiveBuffer(holder, int(c.charge))
	}
	if observer := c.observer.Load(); observer != nil {
		observer.notify()
	}
}

func (l *ReceiveBufferLease) sharedCapability() *receiveBufferLeaseCapability {
	if l == nil {
		return nil
	}
	return l.capability
}

// ReceiveBufferPoolStats reports storage retained by allocator-owned leases,
// adopted packets, and the bounded reusable cache.
type ReceiveBufferPoolStats struct {
	BudgetBytes            int
	LiveBytes              int
	CachedBytes            int
	RetainedBytes          int
	LiveHighWaterBytes     int
	RetainedHighWaterBytes int
	Acquired               uint64
	Released               uint64
	BudgetRejects          uint64
}

type receiveBufferAccountingShard struct {
	liveBytes     atomic.Int64
	cachedBytes   atomic.Int64
	liveHighWater atomic.Int64
	acquired      atomic.Uint64
	released      atomic.Uint64
	_             [24]byte
}

// Accounting is separate from receiveBufferPool so an AddCleanup argument
// cannot reach its holder target through the sync.Pool object graph. Retained
// backing stays charged until explicit discard or cleanup, so delayed cleanup
// can only overestimate memory use, never permit a budget overrun.
type receiveBufferAccounting struct {
	budget            atomic.Int64
	cacheLimit        atomic.Int64
	cacheReserved     atomic.Int64
	retainedBytes     atomic.Int64
	retainedHighWater atomic.Int64
	budgetRejects     atomic.Uint64
	nextShard         atomic.Uint64
	shards            [receiveBufferAccountingShardCount]receiveBufferAccountingShard
}

type receiveBufferPool struct {
	free       []sync.Pool
	accounting *receiveBufferAccounting
}

// PacketPool supplies buffers with PacketHeadroom bytes before the payload.
// Packet objects themselves are deliberately not reused: a stale Release on a
// reused object could otherwise release a new owner's buffer.
type PacketPool struct {
	maxPacketSize int
	buffers       sync.Pool
	receive       receiveBufferPool
}

func NewPacketPool(maxPacketSize int) (*PacketPool, error) {
	if maxPacketSize <= 0 || maxPacketSize > MaxInnerPacketSize {
		return nil, fmt.Errorf("max packet size %d: %w", maxPacketSize, ErrInvalidPacketBuffer)
	}
	maximumPayload := maxPacketSize + PacketReceiveFramingBytes
	maximumAccounted := PacketHeadroom + maximumPayload
	classCount := (maximumPayload + receiveBufferClassBytes - 1) / receiveBufferClassBytes
	defaultBudget := maximumAccounted * defaultReceiveBufferLeaseCap
	free := make([]sync.Pool, classCount)
	accounting := &receiveBufferAccounting{}
	pool := &PacketPool{
		maxPacketSize: maxPacketSize,
		receive: receiveBufferPool{
			free:       free,
			accounting: accounting,
		},
	}
	accounting.budget.Store(int64(defaultBudget))
	accounting.cacheLimit.Store(int64(min(defaultBudget/4, maximumReceiveBufferCacheBytes)))
	pool.buffers.New = func() any {
		buffer := make([]byte, PacketHeadroom+maxPacketSize)
		return &buffer
	}
	return pool, nil
}

func (p *PacketPool) MaxPacketSize() int { return p.maxPacketSize }

// MaxReceivePayloadSize is the largest framed QUIC DATAGRAM payload accepted by
// this pool.
func (p *PacketPool) MaxReceivePayloadSize() int {
	if p == nil {
		return 0
	}
	return p.maxPacketSize + PacketReceiveFramingBytes
}

// MaxReceiveAccountedSize is the complete backing charge retained by a maximum
// receive packet, including TUN headroom and the bounded wire-framing tail.
func (p *PacketPool) MaxReceiveAccountedSize() int {
	if p == nil {
		return 0
	}
	return PacketHeadroom + p.MaxReceivePayloadSize()
}

// SetReceiveBufferBudget replaces the process-run receive backing limit. It must
// be called before the first receive allocation.
func (p *PacketPool) SetReceiveBufferBudget(bytes int) error {
	if p == nil || bytes < p.MaxReceiveAccountedSize() {
		return ErrInvalidPacketBuffer
	}
	accounting := p.receive.accounting
	if accounting == nil || accounting.totalAcquired() != 0 || accounting.totalLiveBytes() != 0 {
		return ErrInvalidPacketBuffer
	}
	accounting.budget.Store(int64(bytes))
	accounting.cacheLimit.Store(int64(min(bytes/4, maximumReceiveBufferCacheBytes)))
	return nil
}

func (p *PacketPool) receiveClass(size int) (index, charge int, ok bool) {
	maximum := 0
	if p != nil {
		maximum = p.MaxReceivePayloadSize()
	}
	if p == nil || size < 0 || size > maximum {
		return 0, 0, false
	}
	capacity := max(size, 1)
	index = (capacity - 1) / receiveBufferClassBytes
	capacity = min((index+1)*receiveBufferClassBytes, maximum)
	charge = PacketHeadroom + capacity
	return index, charge, true
}

// AcquireReceiveBuffer reserves size-classed storage for one framed DATAGRAM.
// Its live and cached backing remain within the configured process-run budget.
func (p *PacketPool) AcquireReceiveBuffer(size int) (*ReceiveBufferLease, error) {
	classIndex, charge, ok := p.receiveClass(size)
	if !ok {
		maximum := 0
		if p != nil {
			maximum = p.MaxReceivePayloadSize()
		}
		return nil, fmt.Errorf("receive payload size %d exceeds pool maximum %d: %w", size, maximum, ErrInvalidPacketBuffer)
	}

	accounting := p.receive.accounting
	var holder *receiveBufferHolder
	if cached := p.receive.free[classIndex].Get(); cached != nil {
		holder = cached.(*receiveBufferHolder)
		retention := holder.retention
		if !retention.cached.Swap(false) {
			panic("transport: receive buffer cache returned a non-cached holder")
		}
		accounting.shards[retention.shardIndex].cachedBytes.Add(-retention.charge)
	} else {
		if !reserveAtomicBytes(&accounting.retainedBytes, accounting.budget.Load(), int64(charge)) {
			accounting.budgetRejects.Add(1)
			return nil, ErrReceiveBufferBudget
		}
		updateAtomicInt64HighWater(&accounting.retainedHighWater, accounting.retainedBytes.Load())
		shardIndex := int(accounting.nextShard.Add(1)-1) & (receiveBufferAccountingShardCount - 1)
		retention := &receiveBufferRetention{
			accounting: accounting,
			charge:     int64(charge),
			shardIndex: shardIndex,
		}
		retention.retained.Store(true)
		holder = &receiveBufferHolder{
			buffer:     make([]byte, charge),
			classIndex: classIndex,
			retention:  retention,
		}
		runtime.AddCleanup(holder, cleanupReceiveBufferHolder, retention)
	}
	stats := &accounting.shards[holder.retention.shardIndex]
	live := stats.liveBytes.Add(int64(charge))
	updateAtomicInt64HighWater(&stats.liveHighWater, live)
	stats.acquired.Add(1)
	allocation := new(receiveBufferLeaseAllocation)
	allocation.lease.capability = &allocation.capability
	allocation.capability.requested = uint32(size)
	allocation.capability.charge = uint32(charge)
	allocation.capability.pool.Store(p)
	allocation.capability.holder.Store(holder)
	allocation.capability.state.Store(receiveLeaseAllocatorOwned)
	return &allocation.lease, nil
}

func reserveAtomicBytes(destination *atomic.Int64, limit, charge int64) bool {
	for {
		current := destination.Load()
		if charge > limit-current {
			return false
		}
		if destination.CompareAndSwap(current, current+charge) {
			return true
		}
	}
}

func updateAtomicInt64HighWater(destination *atomic.Int64, current int64) {
	for {
		highWater := destination.Load()
		if current <= highWater || destination.CompareAndSwap(highWater, current) {
			return
		}
	}
}

func cleanupReceiveBufferHolder(retention *receiveBufferRetention) {
	if retention == nil || retention.accounting == nil {
		return
	}
	accounting := retention.accounting
	if retention.cached.Swap(false) {
		accounting.shards[retention.shardIndex].cachedBytes.Add(-retention.charge)
	}
	if retention.cacheReserved.Swap(false) {
		accounting.cacheReserved.Add(-retention.charge)
	}
	if retention.retained.Swap(false) {
		accounting.retainedBytes.Add(-retention.charge)
	}
}

func (p *PacketPool) releaseReceiveBuffer(holder *receiveBufferHolder, charge int) {
	retention := holder.retention
	accounting := retention.accounting
	stats := &accounting.shards[retention.shardIndex]
	stats.liveBytes.Add(-int64(charge))
	stats.released.Add(1)
	// A holder keeps its cache reservation while alternating between live and
	// cached states. The uncontended reuse path therefore avoids a global CAS.
	if retention.cacheReserved.Load() || reserveAtomicBytes(&accounting.cacheReserved, accounting.cacheLimit.Load(), retention.charge) {
		retention.cacheReserved.Store(true)
		retention.cached.Store(true)
		stats.cachedBytes.Add(retention.charge)
		p.receive.free[holder.classIndex].Put(holder)
		runtime.KeepAlive(holder)
		return
	}
	if retention.retained.Swap(false) {
		accounting.retainedBytes.Add(-retention.charge)
	}
}

// ReceiveBufferStats returns a concurrent-safe receive backing snapshot. Fields
// can advance between loads. Live high water is a conservative sum of shard
// high-water marks and is clamped to the hard retained-backing budget.
func (p *PacketPool) ReceiveBufferStats() ReceiveBufferPoolStats {
	if p == nil || p.receive.accounting == nil {
		return ReceiveBufferPoolStats{}
	}
	accounting := p.receive.accounting
	liveBytes := accounting.totalLiveBytes()
	cachedBytes := accounting.totalCachedBytes()
	liveHighWater := accounting.totalLiveHighWaterBytes()
	acquired := accounting.totalAcquired()
	released := accounting.totalReleased()
	budget := accounting.budget.Load()
	retainedHighWater := accounting.retainedHighWater.Load()
	return ReceiveBufferPoolStats{
		BudgetBytes:            int(budget),
		LiveBytes:              int(min(liveBytes, budget)),
		CachedBytes:            int(min(cachedBytes, budget)),
		RetainedBytes:          int(accounting.retainedBytes.Load()),
		LiveHighWaterBytes:     int(min(liveHighWater, retainedHighWater)),
		RetainedHighWaterBytes: int(retainedHighWater),
		Acquired:               acquired,
		Released:               released,
		BudgetRejects:          accounting.budgetRejects.Load(),
	}
}

func (a *receiveBufferAccounting) totalLiveBytes() int64 {
	var total int64
	for index := range a.shards {
		total += a.shards[index].liveBytes.Load()
	}
	return total
}

func (a *receiveBufferAccounting) totalCachedBytes() int64 {
	var total int64
	for index := range a.shards {
		total += a.shards[index].cachedBytes.Load()
	}
	return total
}

func (a *receiveBufferAccounting) totalLiveHighWaterBytes() int64 {
	var total int64
	for index := range a.shards {
		total += a.shards[index].liveHighWater.Load()
	}
	return total
}

func (a *receiveBufferAccounting) totalAcquired() uint64 {
	var total uint64
	for index := range a.shards {
		total += a.shards[index].acquired.Load()
	}
	return total
}

func (a *receiveBufferAccounting) totalReleased() uint64 {
	var total uint64
	for index := range a.shards {
		total += a.shards[index].released.Load()
	}
	return total
}

// AdoptReceiveBuffer transfers a capability returned by this pool into a Packet
// without copying. buffer must expose exact TUN headroom after removing no more
// than PacketReceiveFramingBytes from the original receive payload.
func (p *PacketPool) AdoptReceiveBuffer(lease *ReceiveBufferLease, buffer []byte, offset, size int, release func()) (*Packet, error) {
	capability := lease.sharedCapability()
	if p == nil || capability == nil || release == nil || capability.pool.Load() != p ||
		capability.state.Load() != receiveLeaseAllocatorOwned || offset != PacketHeadroom || size < 0 || size > p.maxPacketSize ||
		len(buffer) != offset+size || cap(buffer) != len(buffer) || len(buffer) == 0 {
		return nil, ErrInvalidPacketBuffer
	}
	holder := capability.holder.Load()
	if holder == nil {
		return nil, ErrInvalidPacketBuffer
	}
	canonical := holder.buffer
	framingBytes := int(capability.requested) - size
	if framingBytes < 0 || framingBytes > PacketReceiveFramingBytes || framingBytes >= len(canonical) ||
		&buffer[0] != &canonical[framingBytes] {
		return nil, ErrInvalidPacketBuffer
	}
	if !capability.state.CompareAndSwap(receiveLeaseAllocatorOwned, receiveLeasePacketOwned) {
		return nil, ErrInvalidPacketBuffer
	}
	reclaim := func() {
		// Publish the product-owned release before the fork exposes its lower
		// allocator release. A sampler between the two then subtracts the bound
		// release instead of permanently counting both layers.
		capability.releasePacketOwned()
		release()
	}
	return newPacket(buffer, offset, size, int(capability.charge), reclaim, nil)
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
