/* SPDX-License-Identifier: MIT */

package transport

import (
	"bytes"
	"errors"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPacketReleaseIsIdempotent(t *testing.T) {
	var releases atomic.Int32
	buffer := make([]byte, PacketHeadroom+4)
	packet, err := NewPacket(buffer, PacketHeadroom, 4, func() { releases.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	copy(packet.Bytes(), []byte{1, 2, 3, 4})
	if got := packet.Bytes(); !bytes.Equal(got, []byte{1, 2, 3, 4}) {
		t.Fatalf("unexpected packet data: %v", got)
	}
	if !packet.Release() {
		t.Fatal("first Release did not own the release")
	}
	if packet.Release() {
		t.Fatal("second Release performed the release again")
	}
	if got := releases.Load(); got != 1 {
		t.Fatalf("release callback ran %d times, want 1", got)
	}
}

func TestPacketReleaseClearsBorrowedBackingViews(t *testing.T) {
	pool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pool.Acquire(64)
	if err != nil {
		t.Fatal(err)
	}
	if !packet.Release() {
		t.Fatal("packet release failed")
	}
	if packet.Bytes() != nil {
		t.Fatal("released packet retained its payload view")
	}
	if buffer, offset := packet.Buffer(); buffer != nil || offset != 0 {
		t.Fatalf("released packet buffer = (%v, %d), want nil/0", buffer, offset)
	}
	if packet.Len() != 64 {
		t.Fatalf("released packet length metadata = %d, want 64", packet.Len())
	}
}

func TestPacketReleaseDeferredSeparatesOwnershipAndCallback(t *testing.T) {
	var releases atomic.Int32
	packet, err := NewPacket(make([]byte, PacketHeadroom+1), PacketHeadroom, 1, func() { releases.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	callbacks, released := packet.ReleaseDeferred()
	if !released || !packet.Released() || callbacks.Len() != 1 {
		t.Fatalf("deferred release: released=%v packet=%v callbacks=%d", released, packet.Released(), callbacks.Len())
	}
	if got := releases.Load(); got != 0 {
		t.Fatalf("callback ran during ownership release: %d", got)
	}
	copyOfCallbacks := callbacks
	var wait sync.WaitGroup
	wait.Add(2)
	go func() {
		defer wait.Done()
		callbacks.Run()
	}()
	go func() {
		defer wait.Done()
		copyOfCallbacks.Run()
	}()
	wait.Wait()
	if got := releases.Load(); got != 1 {
		t.Fatalf("copied callbacks ran %d times, want 1", got)
	}
	if packet.Release() {
		t.Fatal("Release succeeded after deferred ownership release")
	}
}

func TestEventReleaseDeferredHandlesMalformedDuplicateOwnership(t *testing.T) {
	var firstReleases, secondReleases atomic.Int32
	first, err := NewPacket(make([]byte, PacketHeadroom+1), PacketHeadroom, 1, func() { firstReleases.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewPacket(make([]byte, PacketHeadroom+1), PacketHeadroom, 1, func() { secondReleases.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	event := Event{
		Type:    EventPacketBatch,
		Packet:  first,
		Packets: []*Packet{first, second, first, nil},
	}

	callbacks := event.ReleaseDeferred()
	if !first.Released() || !second.Released() {
		t.Fatal("event did not release every unique packet")
	}
	if got := callbacks.Len(); got != 2 {
		t.Fatalf("deferred callbacks = %d, want 2", got)
	}
	if firstReleases.Load() != 0 || secondReleases.Load() != 0 {
		t.Fatal("event release ran a user callback synchronously")
	}
	callbacks.Run()
	callbacks.Run()
	if got := firstReleases.Load(); got != 1 {
		t.Fatalf("first release callback ran %d times, want 1", got)
	}
	if got := secondReleases.Load(); got != 1 {
		t.Fatalf("second release callback ran %d times, want 1", got)
	}
}

func TestPacketReleaseDeferredReclaimsPoolStorageBeforeUserCallback(t *testing.T) {
	var reclaims, releases atomic.Int32
	packet, err := newPacket(
		make([]byte, PacketHeadroom+64),
		PacketHeadroom,
		1,
		64,
		func() { reclaims.Add(1) },
		func() { releases.Add(1) },
	)
	if err != nil {
		t.Fatal(err)
	}
	callbacks, released := packet.ReleaseDeferred()
	if !released || reclaims.Load() != 1 || releases.Load() != 0 {
		t.Fatalf("deferred release: released=%v reclaims=%d callbacks=%d", released, reclaims.Load(), releases.Load())
	}
	callbacks.Run()
	if reclaims.Load() != 1 || releases.Load() != 1 {
		t.Fatalf("completed release: reclaims=%d callbacks=%d", reclaims.Load(), releases.Load())
	}
}

func TestPacketCopiesCapacityRestrictedExternalBacking(t *testing.T) {
	backing := make([]byte, 1<<20)
	backing[PacketHeadroom] = 7
	visible := backing[: PacketHeadroom+1 : PacketHeadroom+1]
	packet, err := NewPacket(visible, PacketHeadroom, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if packet.AccountedSize() != 1 {
		t.Fatalf("accounted size = %d, want owned payload size 1", packet.AccountedSize())
	}
	if &packet.buffer[0] == &visible[0] {
		t.Fatal("packet retained caller-controlled backing")
	}
	backing[PacketHeadroom] = 9
	if packet.Bytes()[0] != 7 {
		t.Fatalf("packet changed with source backing: %d", packet.Bytes()[0])
	}
	packet.Release()
}

func TestPacketRejectsUnboundedExternalHeadroom(t *testing.T) {
	if _, err := NewPacket(make([]byte, PacketHeadroom+2), PacketHeadroom+1, 1, nil); err == nil {
		t.Fatal("external packet accepted more than PacketHeadroom bytes")
	}
}

func TestPacketStorageChargeIsImmutableAcrossTruncate(t *testing.T) {
	pool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pool.Acquire(1280)
	if err != nil {
		t.Fatal(err)
	}
	if err := packet.Truncate(1); err != nil {
		t.Fatal(err)
	}
	if packet.AccountedSize() != 1280 {
		t.Fatalf("accounted size after truncate = %d, want 1280", packet.AccountedSize())
	}
	packet.Release()
}

func TestPacketPoolHeadroomAndBounds(t *testing.T) {
	pool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pool.Copy([]byte{4, 5, 6})
	if err != nil {
		t.Fatal(err)
	}
	buffer, offset := packet.Buffer()
	if offset != PacketHeadroom {
		t.Fatalf("headroom = %d, want %d", offset, PacketHeadroom)
	}
	if len(buffer) != PacketHeadroom+3 {
		t.Fatalf("buffer length = %d, want %d", len(buffer), PacketHeadroom+3)
	}
	if packet.AccountedSize() != 1280 {
		t.Fatalf("accounted size = %d, want full pool capacity", packet.AccountedSize())
	}
	packet.Release()
	if _, err := pool.Acquire(1281); err == nil {
		t.Fatal("oversize allocation unexpectedly succeeded")
	}
}

func TestPacketPoolConcurrentReleaseReturnsBufferOnce(t *testing.T) {
	oldProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(oldProcs)
	oldGCPercent := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(oldGCPercent)

	pool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pool.Acquire(1280)
	if err != nil {
		t.Fatal(err)
	}
	var successful atomic.Int32
	var wait sync.WaitGroup
	for range 64 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if packet.Release() {
				successful.Add(1)
			}
		}()
	}
	wait.Wait()
	if got := successful.Load(); got != 1 {
		t.Fatalf("successful concurrent releases = %d, want 1", got)
	}
	first, err := pool.Acquire(1280)
	if err != nil {
		t.Fatal(err)
	}
	second, err := pool.Acquire(1280)
	if err != nil {
		t.Fatal(err)
	}
	firstBuffer, _ := first.Buffer()
	secondBuffer, _ := second.Buffer()
	if &firstBuffer[0] == &secondBuffer[0] {
		t.Fatal("two live packets received the same pooled backing")
	}
	first.Release()
	second.Release()
}

func TestPacketPoolAdoptsRebasedReceiveBufferWithoutCopy(t *testing.T) {
	pool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	const framingBytes = 3
	want := []byte{0x45, 0, 0, 4}
	lease, err := pool.AcquireReceiveBuffer(framingBytes + len(want))
	if err != nil {
		t.Fatal(err)
	}
	buffer, offset, ok := lease.Buffer()
	if !ok {
		t.Fatal("receive lease has no writable buffer")
	}
	copy(buffer[offset:offset+framingBytes], []byte{0, 0, 0})
	copy(buffer[offset+framingBytes:], want)

	// HTTP/3 and CONNECT-IP consume framing by advancing Offset. Rebase the
	// backing slice by the same amount to restore the exact TUN headroom.
	end := framingBytes + PacketHeadroom + len(want)
	rebased := buffer[framingBytes:end:end]
	var releases atomic.Int32
	release := func() {
		releases.Add(1)
		lease.Release()
	}
	packet, err := pool.AdoptReceiveBuffer(lease, rebased, PacketHeadroom, len(want), release)
	if err != nil {
		lease.Release()
		t.Fatal(err)
	}
	if got := packet.Bytes(); !bytes.Equal(got, want) {
		t.Fatalf("adopted bytes = %x, want %x", got, want)
	}
	if packet.Headroom() != PacketHeadroom {
		t.Fatalf("adopted headroom = %d, want %d", packet.Headroom(), PacketHeadroom)
	}
	if packet.AccountedSize() != lease.AccountedSize() || packet.AccountedSize() >= pool.MaxReceiveAccountedSize() {
		t.Fatalf("adopted storage charge = %d, lease/max = %d/%d", packet.AccountedSize(), lease.AccountedSize(), pool.MaxReceiveAccountedSize())
	}
	packet.Bytes()[0] = 0x60
	if buffer[offset+framingBytes] != 0x60 {
		t.Fatal("adoption copied the receive payload")
	}
	if !packet.Release() || packet.Release() {
		t.Fatal("adopted packet release was not idempotent")
	}
	release()
	if releases.Load() != 2 {
		t.Fatalf("QUIC release callback calls = %d, want 2 idempotent lease calls", releases.Load())
	}
	stats := pool.ReceiveBufferStats()
	if stats.Acquired != 1 || stats.Released != 1 || stats.LiveBytes != 0 || stats.RetainedBytes > stats.BudgetBytes {
		t.Fatalf("receive pool stats after adoption release = %+v", stats)
	}
}

func TestPacketPoolReceiveBufferRejectsInvalidProvenanceWithoutTakingLease(t *testing.T) {
	pool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	if lease, err := pool.AcquireReceiveBuffer(pool.MaxReceivePayloadSize() + 1); err == nil || lease != nil {
		t.Fatal("oversized receive allocation was accepted")
	}
	lease, err := pool.AcquireReceiveBuffer(32)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	buffer, _, ok := lease.Buffer()
	if !ok {
		t.Fatal("receive lease has no buffer")
	}
	validSize := 29
	validEnd := 3 + PacketHeadroom + validSize
	valid := buffer[3:validEnd:validEnd]
	release := func() { lease.Release() }
	hidden := make([]byte, 64<<20)
	hidden = hidden[: PacketHeadroom+validSize : PacketHeadroom+validSize]
	for _, test := range []struct {
		name    string
		lease   *ReceiveBufferLease
		buffer  []byte
		offset  int
		size    int
		release func()
	}{
		{name: "fake lease", lease: &ReceiveBufferLease{}, buffer: valid, offset: PacketHeadroom, size: validSize, release: release},
		{name: "headroom", lease: lease, buffer: valid, offset: PacketHeadroom - 1, size: validSize, release: release},
		{name: "size", lease: lease, buffer: valid, offset: PacketHeadroom, size: 1281, release: release},
		{name: "bounds", lease: lease, buffer: valid[:PacketHeadroom], offset: PacketHeadroom, size: 1, release: release},
		{name: "non-exact slice", lease: lease, buffer: buffer[3:], offset: PacketHeadroom, size: validSize, release: release},
		{name: "hidden backing", lease: lease, buffer: hidden, offset: PacketHeadroom, size: validSize, release: release},
		{name: "release", lease: lease, buffer: valid, offset: PacketHeadroom, size: validSize},
	} {
		t.Run(test.name, func(t *testing.T) {
			if packet, err := pool.AdoptReceiveBuffer(test.lease, test.buffer, test.offset, test.size, test.release); err == nil || packet != nil {
				t.Fatal("invalid receive buffer was adopted")
			}
		})
	}
	otherPool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	if packet, err := otherPool.AdoptReceiveBuffer(lease, valid, PacketHeadroom, validSize, release); err == nil || packet != nil {
		t.Fatal("cross-pool receive lease was adopted")
	}
	packet, err := pool.AdoptReceiveBuffer(lease, valid, PacketHeadroom, validSize, release)
	if err != nil {
		t.Fatal(err)
	}
	if duplicate, err := pool.AdoptReceiveBuffer(lease, valid, PacketHeadroom, validSize, release); err == nil || duplicate != nil {
		t.Fatal("already adopted receive lease was adopted twice")
	}
	packet.Release()
	if stale, err := pool.AdoptReceiveBuffer(lease, valid, PacketHeadroom, validSize, release); err == nil || stale != nil {
		t.Fatal("released receive lease was adopted")
	}
}

func TestPacketPoolReceiveBufferRetainsMaximumPacketAndFraming(t *testing.T) {
	pool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	rawSize := pool.MaxReceivePayloadSize()
	lease, err := pool.AcquireReceiveBuffer(rawSize)
	if err != nil {
		t.Fatal(err)
	}
	buffer, offset, ok := lease.Buffer()
	if !ok {
		t.Fatal("receive lease has no buffer")
	}
	buffer[offset+PacketReceiveFramingBytes] = 0x60
	end := PacketReceiveFramingBytes + PacketHeadroom + pool.MaxPacketSize()
	rebased := buffer[PacketReceiveFramingBytes:end:end]
	packet, err := pool.AdoptReceiveBuffer(lease, rebased, PacketHeadroom, pool.MaxPacketSize(), lease.Release)
	if err != nil {
		lease.Release()
		t.Fatal(err)
	}
	if packet.Bytes()[0] != 0x60 || packet.AccountedSize() != pool.MaxReceiveAccountedSize() {
		t.Fatalf("maximum receive packet byte=%x charge=%d, want 60/%d", packet.Bytes()[0], packet.AccountedSize(), pool.MaxReceiveAccountedSize())
	}
	packet.Release()
}

func TestPacketPoolReceiveSizeClassesAndBudgetBoundAllRetainedBacking(t *testing.T) {
	pool, err := NewPacketPool(1500)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.SetReceiveBufferBudget(4 * pool.MaxReceiveAccountedSize()); err != nil {
		t.Fatal(err)
	}
	lease, err := pool.AcquireReceiveBuffer(1209)
	if err != nil {
		t.Fatal(err)
	}
	buffer, offset, ok := lease.Buffer()
	if !ok || offset != PacketHeadroom {
		t.Fatal("receive size-class lease is not writable")
	}
	if lease.AccountedSize() != PacketHeadroom+1280 || len(buffer) != PacketHeadroom+1280 {
		t.Fatalf("1209-byte class charge/buffer = %d/%d, want %d", lease.AccountedSize(), len(buffer), PacketHeadroom+1280)
	}
	lease.Release()
	stats := pool.ReceiveBufferStats()
	if stats.LiveBytes != 0 || stats.CachedBytes != PacketHeadroom+1280 || stats.RetainedBytes != PacketHeadroom+1280 || stats.RetainedBytes > stats.BudgetBytes {
		t.Fatalf("receive size-class cache stats = %+v", stats)
	}

	budgetPool, err := NewPacketPool(1500)
	if err != nil {
		t.Fatal(err)
	}
	if err := budgetPool.SetReceiveBufferBudget(4 * budgetPool.MaxReceiveAccountedSize()); err != nil {
		t.Fatal(err)
	}
	leases := make([]*ReceiveBufferLease, 0, 4)
	for range 4 {
		lease, acquireErr := budgetPool.AcquireReceiveBuffer(budgetPool.MaxReceivePayloadSize())
		if acquireErr != nil {
			t.Fatal(acquireErr)
		}
		leases = append(leases, lease)
	}
	if lease, acquireErr := budgetPool.AcquireReceiveBuffer(budgetPool.MaxReceivePayloadSize()); !errors.Is(acquireErr, ErrReceiveBufferBudget) || lease != nil {
		t.Fatalf("over-budget acquire = (%v, %v), want budget error", lease, acquireErr)
	}
	stats = budgetPool.ReceiveBufferStats()
	if stats.LiveBytes > stats.BudgetBytes || stats.RetainedBytes > stats.BudgetBytes || stats.BudgetRejects != 1 {
		t.Fatalf("over-budget receive stats = %+v", stats)
	}
	for _, lease := range leases {
		lease.Release()
	}
	stats = budgetPool.ReceiveBufferStats()
	if stats.LiveBytes != 0 || stats.Acquired != stats.Released || stats.RetainedBytes > stats.BudgetBytes {
		t.Fatalf("released receive budget stats = %+v", stats)
	}
}

func TestPacketPoolReceiveCacheCleanupReturnsRetainedBudget(t *testing.T) {
	pool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.SetReceiveBufferBudget(4 * pool.MaxReceiveAccountedSize()); err != nil {
		t.Fatal(err)
	}
	lease, err := pool.AcquireReceiveBuffer(pool.MaxReceivePayloadSize())
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()
	if lease.capability.pool.Load() != nil || lease.capability.holder.Load() != nil {
		t.Fatal("released receive lease retained its pool or backing holder")
	}
	stats := pool.ReceiveBufferStats()
	if stats.LiveBytes != 0 || stats.CachedBytes != pool.MaxReceiveAccountedSize() || stats.RetainedBytes != stats.CachedBytes {
		t.Fatalf("released receive cache stats = %+v", stats)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		debug.FreeOSMemory()
		stats = pool.ReceiveBufferStats()
		if stats.CachedBytes == 0 && stats.RetainedBytes == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("GC-dropped receive cache retained budget: %+v", stats)
		}
		time.Sleep(time.Millisecond)
	}
	if stats.Acquired != 1 || stats.Released != 1 {
		t.Fatalf("GC cleanup changed receive lifecycle counters: %+v", stats)
	}
}

func TestReceiveBufferLeaseReleaseObserverRacesExactlyOnce(t *testing.T) {
	for range 100 {
		pool, err := NewPacketPool(1280)
		if err != nil {
			t.Fatal(err)
		}
		lease, err := pool.AcquireReceiveBuffer(1200)
		if err != nil {
			t.Fatal(err)
		}
		var notifications atomic.Int32
		start := make(chan struct{})
		var wait sync.WaitGroup
		wait.Add(2)
		go func() {
			defer wait.Done()
			<-start
			lease.BindReleaseObserver(func() { notifications.Add(1) })
		}()
		go func() {
			defer wait.Done()
			<-start
			lease.Release()
		}()
		close(start)
		wait.Wait()
		lease.Release()
		if notifications.Load() != 1 {
			t.Fatalf("release notifications = %d, want 1", notifications.Load())
		}
		if observer := lease.capability.observer.Load(); observer == nil || observer.fn != nil {
			t.Fatal("released receive lease retained its observer callback")
		}
		stats := pool.ReceiveBufferStats()
		if stats.Acquired != 1 || stats.Released != 1 || stats.LiveBytes != 0 {
			t.Fatalf("raced release stats = %+v", stats)
		}
	}
}

func TestPacketPoolZeroLengthReceiveCannotHideMaximumBacking(t *testing.T) {
	pool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.SetReceiveBufferBudget(pool.MaxReceiveAccountedSize()); err != nil {
		t.Fatal(err)
	}
	classCharge := PacketHeadroom + receiveBufferClassBytes
	count := pool.MaxReceiveAccountedSize() / classCharge
	leases := make([]*ReceiveBufferLease, 0, count)
	for range count {
		lease, acquireErr := pool.AcquireReceiveBuffer(0)
		if acquireErr != nil {
			t.Fatal(acquireErr)
		}
		if lease.AccountedSize() != classCharge {
			t.Fatalf("zero-length lease charge = %d, want %d", lease.AccountedSize(), classCharge)
		}
		leases = append(leases, lease)
	}
	if lease, acquireErr := pool.AcquireReceiveBuffer(0); !errors.Is(acquireErr, ErrReceiveBufferBudget) || lease != nil {
		t.Fatalf("zero-length over-budget acquire = (%v, %v)", lease, acquireErr)
	}
	stats := pool.ReceiveBufferStats()
	if stats.LiveBytes != count*classCharge || stats.RetainedBytes != stats.LiveBytes || stats.RetainedBytes > stats.BudgetBytes {
		t.Fatalf("zero-length receive backing stats = %+v", stats)
	}
	for _, lease := range leases {
		lease.Release()
	}
}

func TestPacketPoolConcurrentReceiveBudgetInvariant(t *testing.T) {
	pool, err := NewPacketPool(1500)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.SetReceiveBufferBudget(8 * pool.MaxReceiveAccountedSize()); err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	for worker := range 32 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for iteration := range 500 {
				size := 64 + (worker+iteration)%1440
				lease, acquireErr := pool.AcquireReceiveBuffer(size)
				if errors.Is(acquireErr, ErrReceiveBufferBudget) {
					continue
				}
				if acquireErr != nil {
					t.Errorf("receive acquire: %v", acquireErr)
					return
				}
				buffer, offset, ok := lease.Buffer()
				if !ok {
					t.Error("live receive lease has no buffer")
					return
				}
				buffer[offset] = byte(worker)
				stats := pool.ReceiveBufferStats()
				if stats.LiveBytes < 0 || stats.CachedBytes < 0 || stats.RetainedBytes < 0 ||
					stats.LiveBytes > stats.BudgetBytes || stats.CachedBytes > stats.BudgetBytes ||
					stats.RetainedBytes > stats.BudgetBytes {
					lease.Release()
					t.Errorf("receive budget invariant = %+v", stats)
					return
				}
				lease.Release()
			}
		}()
	}
	wait.Wait()
	deadline := time.Now().Add(5 * time.Second)
	stats := pool.ReceiveBufferStats()
	for stats.CachedBytes != stats.RetainedBytes && time.Now().Before(deadline) {
		runtime.Gosched()
		stats = pool.ReceiveBufferStats()
	}
	if stats.LiveBytes != 0 || stats.Acquired != stats.Released || stats.CachedBytes != stats.RetainedBytes ||
		stats.CachedBytes < 0 || stats.RetainedBytes > stats.BudgetBytes {
		t.Fatalf("final concurrent receive stats = %+v", stats)
	}
}

func TestPacketPoolStaleReleaseCannotReclaimCurrentLease(t *testing.T) {
	oldProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(oldProcs)
	oldGCPercent := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(oldGCPercent)

	pool, err := NewPacketPool(64)
	if err != nil {
		t.Fatal(err)
	}
	var stale, current *Packet
	for range 100 {
		stale, err = pool.Acquire(4)
		if err != nil {
			t.Fatal(err)
		}
		staleBuffer, _ := stale.Buffer()
		staleAddress := &staleBuffer[0]
		stale.Release()
		current, err = pool.Acquire(4)
		if err != nil {
			t.Fatal(err)
		}
		currentBuffer, _ := current.Buffer()
		if &currentBuffer[0] == staleAddress {
			break
		}
		current.Release()
		current = nil
	}
	if current == nil {
		t.Fatal("PacketPool did not reuse a backing in 100 attempts")
	}
	currentBuffer, _ := current.Buffer()
	copy(current.Bytes(), []byte("live"))
	if stale.Release() {
		t.Fatal("stale packet released a current lease")
	}
	other, err := pool.Acquire(4)
	if err != nil {
		t.Fatal(err)
	}
	otherBuffer, _ := other.Buffer()
	if &otherBuffer[0] == &currentBuffer[0] {
		t.Fatal("stale release duplicated a live pooled backing")
	}
	if string(current.Bytes()) != "live" {
		t.Fatalf("stale release changed current payload: %q", current.Bytes())
	}
	current.Release()
	other.Release()
}

func TestPacketPoolHolderKeepsCanonicalBufferAcrossRelease(t *testing.T) {
	oldProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(oldProcs)
	oldGCPercent := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(oldGCPercent)

	pool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pool.Acquire(1280)
	if err != nil {
		t.Fatal(err)
	}
	holder := packet.pooledBuffer
	packet.buffer = packet.buffer[:PacketHeadroom+1]
	packet.Release()
	if len(*holder) != PacketHeadroom+1280 {
		t.Fatalf("canonical holder length = %d, want %d", len(*holder), PacketHeadroom+1280)
	}
	next, err := pool.Acquire(1280)
	if err != nil {
		t.Fatal(err)
	}
	next.Release()
}

func TestPacketPoolReleaseAcrossGCAndParallelUse(t *testing.T) {
	pool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pool.Acquire(1280)
	if err != nil {
		t.Fatal(err)
	}
	packet.Release()
	runtime.GC()

	var wait sync.WaitGroup
	for range 16 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for range 1000 {
				first, firstErr := pool.Acquire(1280)
				second, secondErr := pool.Acquire(1280)
				if firstErr != nil || secondErr != nil {
					t.Errorf("parallel Acquire errors = %v, %v", firstErr, secondErr)
					return
				}
				firstBuffer, _ := first.Buffer()
				secondBuffer, _ := second.Buffer()
				if &firstBuffer[0] == &secondBuffer[0] {
					t.Error("parallel outstanding packets shared a backing")
					return
				}
				first.Release()
				second.Release()
			}
		}()
	}
	wait.Wait()
}

func BenchmarkPacketPoolAcquireRelease1500(b *testing.B) {
	pool, err := NewPacketPool(1500)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for range b.N {
		packet, err := pool.Acquire(1500)
		if err != nil {
			b.Fatal(err)
		}
		packet.Release()
	}
}

func BenchmarkPacketPoolCopy1200(b *testing.B) {
	pool, err := NewPacketPool(1500)
	if err != nil {
		b.Fatal(err)
	}
	payload := make([]byte, 1200)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for range b.N {
		packet, err := pool.Copy(payload)
		if err != nil {
			b.Fatal(err)
		}
		packet.Release()
	}
}

func BenchmarkPacketPoolAcquireReleaseParallel(b *testing.B) {
	pool, err := NewPacketPool(1500)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.RunParallel(func(parallel *testing.PB) {
		for parallel.Next() {
			packet, err := pool.Acquire(1500)
			if err != nil {
				b.Error(err)
				return
			}
			packet.Release()
		}
	})
}

func BenchmarkPacketPoolReceiveLease1200(b *testing.B) {
	pool, err := NewPacketPool(1500)
	if err != nil {
		b.Fatal(err)
	}
	if err := pool.SetReceiveBufferBudget(64 << 20); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		lease, acquireErr := pool.AcquireReceiveBuffer(1209)
		if acquireErr != nil {
			b.Fatal(acquireErr)
		}
		lease.Release()
	}
}

func BenchmarkPacketPoolReceiveLease1200Parallel(b *testing.B) {
	pool, err := NewPacketPool(1500)
	if err != nil {
		b.Fatal(err)
	}
	if err := pool.SetReceiveBufferBudget(64 << 20); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			lease, acquireErr := pool.AcquireReceiveBuffer(1209)
			if acquireErr != nil {
				b.Fatal(acquireErr)
			}
			lease.Release()
		}
	})
}
