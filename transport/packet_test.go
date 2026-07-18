/* SPDX-License-Identifier: MIT */

package transport

import (
	"bytes"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"testing"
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
	buffer, offset, release, err := pool.AcquireReceiveBuffer(framingBytes + len(want))
	if err != nil {
		t.Fatal(err)
	}
	copy(buffer[offset:offset+framingBytes], []byte{0, 0, 0})
	copy(buffer[offset+framingBytes:], want)

	// HTTP/3 and CONNECT-IP consume framing by advancing Offset. Rebase the
	// backing slice by the same amount to restore the exact TUN headroom.
	rebased := buffer[framingBytes:]
	packet, err := pool.AdoptTrustedReceiveBuffer(rebased, PacketHeadroom, len(want), release)
	if err != nil {
		release()
		t.Fatal(err)
	}
	if got := packet.Bytes(); !bytes.Equal(got, want) {
		t.Fatalf("adopted bytes = %x, want %x", got, want)
	}
	if packet.Headroom() != PacketHeadroom {
		t.Fatalf("adopted headroom = %d, want %d", packet.Headroom(), PacketHeadroom)
	}
	if packet.AccountedSize() != pool.MaxReceiveAccountedSize() {
		t.Fatalf("adopted storage charge = %d, want %d", packet.AccountedSize(), pool.MaxReceiveAccountedSize())
	}
	packet.Bytes()[0] = 0x60
	if buffer[offset+framingBytes] != 0x60 {
		t.Fatal("adoption copied the receive payload")
	}
	if !packet.Release() || packet.Release() {
		t.Fatal("adopted packet release was not idempotent")
	}
	// The allocator callback is independently idempotent across descriptor
	// copies, as required by the QUIC receive API.
	release()
}

func TestPacketPoolReceiveBufferRejectsInvalidBoundsWithoutTakingLease(t *testing.T) {
	pool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, release, err := pool.AcquireReceiveBuffer(pool.MaxReceiveAccountedSize() + 1); err == nil || release != nil {
		t.Fatal("oversized receive allocation was accepted")
	}
	buffer, _, release, err := pool.AcquireReceiveBuffer(32)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	for _, test := range []struct {
		name    string
		buffer  []byte
		offset  int
		size    int
		release func()
	}{
		{name: "headroom", buffer: buffer, offset: PacketHeadroom - 1, size: 1, release: release},
		{name: "size", buffer: buffer, offset: PacketHeadroom, size: 1281, release: release},
		{name: "bounds", buffer: buffer[:PacketHeadroom], offset: PacketHeadroom, size: 1, release: release},
		{name: "release", buffer: buffer, offset: PacketHeadroom, size: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			if packet, err := pool.AdoptTrustedReceiveBuffer(test.buffer, test.offset, test.size, test.release); err == nil || packet != nil {
				t.Fatal("invalid receive buffer was adopted")
			}
		})
	}
}

func TestPacketPoolReceiveBufferRetainsMaximumPacketAndFraming(t *testing.T) {
	pool, err := NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	rawSize := pool.MaxPacketSize() + PacketReceiveFramingBytes
	buffer, offset, release, err := pool.AcquireReceiveBuffer(rawSize)
	if err != nil {
		t.Fatal(err)
	}
	buffer[offset+PacketReceiveFramingBytes] = 0x60
	rebased := buffer[PacketReceiveFramingBytes:]
	packet, err := pool.AdoptTrustedReceiveBuffer(rebased, PacketHeadroom, pool.MaxPacketSize(), release)
	if err != nil {
		release()
		t.Fatal(err)
	}
	if packet.Bytes()[0] != 0x60 || packet.AccountedSize() != rawSize {
		t.Fatalf("maximum receive packet byte=%x charge=%d, want 60/%d", packet.Bytes()[0], packet.AccountedSize(), rawSize)
	}
	packet.Release()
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
