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
