// SPDX-License-Identifier: MIT

package transport_test

import (
	"testing"

	"golang.zx2c4.com/wireguard/transport"
)

func TestReceiveLeaseRejectsHiddenExternalBacking(t *testing.T) {
	pool, err := transport.NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := pool.AcquireReceiveBuffer(1280 + transport.PacketReceiveFramingBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	huge := make([]byte, 64<<20)
	visible := huge[: transport.PacketHeadroom+1280 : transport.PacketHeadroom+1280]
	packet, err := pool.AdoptReceiveBuffer(lease, visible, transport.PacketHeadroom, 1280, lease.Release)
	if err == nil || packet != nil {
		if packet != nil {
			packet.Release()
		}
		t.Fatal("receive lease accepted a hidden external backing allocation")
	}
	stats := pool.ReceiveBufferStats()
	if stats.Acquired != 1 || stats.Released != 0 || stats.LiveBytes != lease.AccountedSize() {
		t.Fatalf("rejected provenance consumed the lease: %+v", stats)
	}
}

func TestZeroValueReceiveLeaseCannotForgePoolProvenance(t *testing.T) {
	pool, err := transport.NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, transport.PacketHeadroom+1280)
	lease := new(transport.ReceiveBufferLease)
	if packet, err := pool.AdoptReceiveBuffer(lease, buffer, transport.PacketHeadroom, 1280, func() {}); err == nil || packet != nil {
		t.Fatal("zero-value receive lease forged pool provenance")
	}
}

func TestReceiveLeaseValueCopySharesOneOwnershipState(t *testing.T) {
	pool, err := transport.NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := pool.AcquireReceiveBuffer(64)
	if err != nil {
		t.Fatal(err)
	}
	clone := *lease
	buffer, offset, ok := lease.Buffer()
	if !ok {
		t.Fatal("original receive lease has no writable buffer")
	}
	exact := buffer[: offset+64 : offset+64]
	packet, err := pool.AdoptReceiveBuffer(lease, exact, offset, 64, lease.Release)
	if err != nil {
		lease.Release()
		t.Fatal(err)
	}
	if duplicate, duplicateErr := pool.AdoptReceiveBuffer(&clone, exact, offset, 64, clone.Release); duplicateErr == nil || duplicate != nil {
		if duplicate != nil {
			duplicate.Release()
		}
		packet.Release()
		t.Fatal("receive lease value copy duplicated backing ownership")
	}
	packet.Bytes()[0] = 0x45
	clone.Release()
	thirdLease, err := pool.AcquireReceiveBuffer(64)
	if err != nil {
		packet.Release()
		t.Fatal(err)
	}
	thirdBuffer, thirdOffset, ok := thirdLease.Buffer()
	if !ok {
		thirdLease.Release()
		packet.Release()
		t.Fatal("new receive lease has no writable buffer")
	}
	thirdBuffer[thirdOffset] = 0x60
	if packet.Bytes()[0] != 0x45 {
		thirdLease.Release()
		packet.Release()
		t.Fatal("stale receive lease copy released a live Packet backing")
	}
	thirdLease.Release()
	packet.Release()
	clone.Release()
	stats := pool.ReceiveBufferStats()
	if stats.Acquired != 2 || stats.Released != 2 || stats.LiveBytes != 0 || stats.LiveBytes < 0 {
		t.Fatalf("copied receive lease lifecycle stats = %+v", stats)
	}
}
