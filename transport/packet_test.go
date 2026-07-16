/* SPDX-License-Identifier: MIT */

package transport

import (
	"bytes"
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

func TestPacketAccountsHiddenBackingCapacity(t *testing.T) {
	buffer := make([]byte, PacketHeadroom+1, PacketHeadroom+128)
	packet, err := NewPacket(buffer, PacketHeadroom, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if packet.AccountedSize() != 128 {
		t.Fatalf("accounted size = %d, want backing payload capacity 128", packet.AccountedSize())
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
