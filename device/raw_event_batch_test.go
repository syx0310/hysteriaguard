// SPDX-License-Identifier: MIT

package device

import (
	"bytes"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/transporttest"
)

func TestRawDevicePacketBatchPreservesValidOrderAndAccountsOnce(t *testing.T) {
	devices, tuns, managers, ids := newRawDevicePair(t)
	device := devices[1]
	peerID := ids[0]
	validFirst := ipv4UDPPacket(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 32)
	validSecond := ipv4UDPPacket(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 36)
	var releases [3]atomic.Int32
	packets := []*transport.Packet{
		newRawReleasePacket(t, validFirst, 0, func() { releases[0].Add(1) }),
		newRawReleasePacket(t, []byte{0x45, 0}, transport.PacketHeadroom, func() { releases[1].Add(1) }),
		newRawReleasePacket(t, validSecond, transport.PacketHeadroom, func() { releases[2].Add(1) }),
	}
	if !injectRawEvent(t, device, managers[1], transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPacketBatch, Packets: packets,
	}) {
		t.Fatal("packet batch event was not injected")
	}

	if got := receiveRawPacket(t, tuns[1]); !bytes.Equal(got, validFirst) {
		t.Fatalf("first batch packet = %x, want %x", got, validFirst)
	}
	if got := receiveRawPacket(t, tuns[1]); !bytes.Equal(got, validSecond) {
		t.Fatalf("second batch packet = %x, want %x", got, validSecond)
	}
	for index := range releases {
		waitRawReleaseCount(t, &releases[index], 1)
		if !packets[index].Released() {
			t.Fatalf("source packet %d retained ownership", index)
		}
	}
	snapshot := device.MetricsSnapshot()
	wantBytes := uint64(len(validFirst) + len(validSecond))
	if snapshot.InboundQueueAcceptedPackets != 2 || snapshot.InboundQueueAcceptedBytes != wantBytes ||
		snapshot.InboundQueueDroppedPackets != 0 || snapshot.TUNConsumedPackets != 2 || snapshot.TUNConsumedBytes != wantBytes {
		t.Fatalf("mixed packet batch metrics = %+v", snapshot)
	}
}

func TestRawDevicePacketBatchCopyFailureReleasesSource(t *testing.T) {
	devices, tuns, _, ids := newRawDevicePair(t)
	device := devices[1]
	peerID := ids[0]
	limitedPool, err := transport.NewPacketPool(20)
	if err != nil {
		t.Fatal(err)
	}
	originalPool := device.pool
	device.pool = limitedPool
	defer func() { device.pool = originalPool }()
	data := ipv4UDPPacket(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 32)
	var releases atomic.Int32
	packet := newRawReleasePacket(t, data, 0, func() { releases.Add(1) })
	callbacks := device.handleTransportEvent(transport.Event{
		PeerID: peerID, RunGeneration: 1, Incarnation: currentIncarnation(t, device, peerID), Generation: 1,
		Type: transport.EventPacketBatch, Packets: []*transport.Packet{packet},
	})
	if !packet.Released() || releases.Load() != 0 {
		t.Fatalf("copy failure release state: released=%v callbacks=%d", packet.Released(), releases.Load())
	}
	callbacks.Run()
	waitRawReleaseCount(t, &releases, 1)
	expectNoRawPacket(t, tuns[1])
	if snapshot := device.MetricsSnapshot(); snapshot.InboundQueueAcceptedPackets != 0 || snapshot.InboundQueueDroppedPackets != 0 {
		t.Fatalf("copy failure changed inbound queue metrics: %+v", snapshot)
	}
}

func TestRawDeviceRejectsInvalidPacketBatchOwnership(t *testing.T) {
	devices, tuns, _, ids := newRawDevicePair(t)
	device := devices[1]
	peerID := ids[0]
	incarnation := currentIncarnation(t, device, peerID)
	data := ipv4UDPPacket(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 32)
	tests := []struct {
		name            string
		runGeneration   uint64
		type_           transport.EventType
		single          bool
		batchCount      int
		duplicateSingle bool
	}{
		{name: "stale-run", runGeneration: 2, type_: transport.EventPacketBatch, batchCount: 3},
		{name: "unknown-event", runGeneration: 1, type_: transport.EventType(255), batchCount: 3},
		{name: "mixed-single-event", runGeneration: 1, type_: transport.EventPacket, single: true, batchCount: 1},
		{name: "mixed-batch-event", runGeneration: 1, type_: transport.EventPacketBatch, single: true, batchCount: 1},
		{name: "duplicate-mixed-ownership", runGeneration: 1, type_: transport.EventPacketBatch, single: true, batchCount: 1, duplicateSingle: true},
		{name: "oversized-batch", runGeneration: 1, type_: transport.EventPacketBatch, batchCount: transport.MaxTUNBatchSize + 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			packetCount := test.batchCount
			if test.single && !test.duplicateSingle {
				packetCount++
			}
			releases := make([]atomic.Int32, packetCount)
			packets := make([]*transport.Packet, test.batchCount)
			for index := range packets {
				callbackIndex := index
				packets[index] = newRawReleasePacket(t, data, transport.PacketHeadroom, func() { releases[callbackIndex].Add(1) })
			}
			var single *transport.Packet
			if test.single {
				if test.duplicateSingle {
					single = packets[0]
				} else {
					single = newRawReleasePacket(t, data, transport.PacketHeadroom, func() { releases[len(releases)-1].Add(1) })
				}
			}
			event := transport.Event{
				PeerID: peerID, RunGeneration: test.runGeneration, Incarnation: incarnation, Generation: 1,
				Type: test.type_, Packet: single, Packets: packets,
			}
			callbacks := device.handleTransportEvent(event)
			if releases[0].Load() != 0 {
				t.Fatal("user callback ran inside transport event handling")
			}
			callbacks.Run()
			for index := range releases {
				if got := releases[index].Load(); got != 1 {
					t.Fatalf("unique packet %d released %d times, want 1", index, got)
				}
			}
		})
	}
	expectNoRawPacket(t, tuns[1])
	if snapshot := device.MetricsSnapshot(); snapshot.InboundQueueAcceptedPackets != 0 || snapshot.InboundQueueDroppedPackets != 0 {
		t.Fatalf("rejected batches changed inbound queue metrics: %+v", snapshot)
	}
}

func TestRawDevicePacketBatchReleasesWhileDownAndClosed(t *testing.T) {
	tunDevice := newRawTestTUN(1)
	manager := transporttest.NewManager(transporttest.Options{})
	device, peerID, _ := newRunningRawTestDevice(t, tunDevice, manager, 8192)
	incarnation := currentIncarnation(t, device, peerID)
	data := ipv4UDPPacket(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 32)

	if err := device.Down(); err != nil {
		t.Fatal(err)
	}
	var downReleases [2]atomic.Int32
	downPackets := []*transport.Packet{
		newRawReleasePacket(t, data, transport.PacketHeadroom, func() { downReleases[0].Add(1) }),
		newRawReleasePacket(t, data, transport.PacketHeadroom, func() { downReleases[1].Add(1) }),
	}
	callbacks := device.handleTransportEvent(transport.Event{
		PeerID: peerID, RunGeneration: 1, Incarnation: incarnation, Generation: 1,
		Type: transport.EventPacketBatch, Packets: downPackets,
	})
	callbacks.Run()
	for index := range downReleases {
		if got := downReleases[index].Load(); got != 1 {
			t.Fatalf("down packet %d released %d times", index, got)
		}
	}

	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	var closedReleases [2]atomic.Int32
	closedPackets := []*transport.Packet{
		newRawReleasePacket(t, data, transport.PacketHeadroom, func() { closedReleases[0].Add(1) }),
		newRawReleasePacket(t, data, transport.PacketHeadroom, func() { closedReleases[1].Add(1) }),
	}
	callbacks = device.handleTransportEvent(transport.Event{
		PeerID: peerID, RunGeneration: 1, Incarnation: incarnation, Generation: 1,
		Type: transport.EventPacketBatch, Packets: closedPackets,
	})
	callbacks.Run()
	for index := range closedReleases {
		if got := closedReleases[index].Load(); got != 1 {
			t.Fatalf("closed packet %d released %d times", index, got)
		}
	}
}

func TestRawDevicePacketBatchGenerationRaceRejectsWholeWrite(t *testing.T) {
	devices, tuns, managers, ids := newRawDevicePair(t)
	device := devices[1]
	peerID := ids[0]
	incarnation := currentIncarnation(t, device, peerID)
	data := ipv4UDPPacket(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 32)
	var releases [3]atomic.Int32
	items := make([]rawInboundPacket, len(releases))
	for index := range items {
		callbackIndex := index
		items[index] = rawInboundPacket{
			peerID: peerID, runGeneration: 1, incarnation: incarnation, generation: 1,
			packet: newRawReleasePacket(t, data, transport.PacketHeadroom, func() { releases[callbackIndex].Add(1) }),
		}
	}
	if !injectRawEvent(t, device, managers[1], transport.Event{
		PeerID: peerID, RunGeneration: 1, Incarnation: incarnation, Generation: 2,
		Type: transport.EventSessionUp,
	}) {
		t.Fatal("replacement SessionUp was not injected")
	}
	waitGeneration(t, device, peerID, 2)
	writeItems, bufs, callbacks := device.beginTUNWrite(items, nil)
	if len(writeItems) != 0 || len(bufs) != 0 {
		t.Fatalf("stale batch reached TUN write: items=%d buffers=%d", len(writeItems), len(bufs))
	}
	callbacks.Run()
	for index := range releases {
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("stale packet %d released %d times", index, got)
		}
	}
	expectNoRawPacket(t, tuns[1])
	snapshot := device.MetricsSnapshot()
	if snapshot.TUNRejectedPackets != 3 || snapshot.TUNRejectedBytes != uint64(3*len(data)) ||
		snapshot.TUNStalePackets != 3 || snapshot.TUNStaleBytes != uint64(3*len(data)) || snapshot.TUNNotRunningPackets != 0 {
		t.Fatalf("stale packet batch metrics = %+v", snapshot)
	}
}

func TestRawDeviceMalformedControlEventsReleaseMixedFields(t *testing.T) {
	tests := []struct {
		name       string
		type_      transport.EventType
		generation uint64
		innerMTU   int
	}{
		{name: "session-up", type_: transport.EventSessionUp, generation: 2, innerMTU: 1400},
		{name: "session-down", type_: transport.EventSessionDown, generation: 1},
		{name: "path-mtu", type_: transport.EventPathMTUChanged, generation: 1, innerMTU: 1400},
		{name: "outbound-too-large", type_: transport.EventOutboundPacketTooLarge, generation: 1, innerMTU: 1280},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			devices, tuns, _, ids := newRawDevicePair(t)
			device := devices[1]
			peerID := ids[0]
			incarnation := currentIncarnation(t, device, peerID)
			primaryData := []byte{1}
			if test.type_ == transport.EventOutboundPacketTooLarge {
				primaryData = ipv4UDPPacket(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 1400)
			}
			var releases [2]atomic.Int32
			primary := newRawReleasePacket(t, primaryData, transport.PacketHeadroom, func() { releases[0].Add(1) })
			extra := newRawReleasePacket(t, []byte{2}, 0, func() { releases[1].Add(1) })
			callbacks := device.handleTransportEvent(transport.Event{
				PeerID: peerID, RunGeneration: 1, Incarnation: incarnation, Generation: test.generation,
				Type: test.type_, Packet: primary, Packets: []*transport.Packet{primary, extra, primary}, InnerMTU: test.innerMTU,
			})
			if !primary.Released() || !extra.Released() || releases[0].Load() != 0 || releases[1].Load() != 0 {
				t.Fatalf("mixed-field deferred release state: primary=%v extra=%v callbacks=%d/%d", primary.Released(), extra.Released(), releases[0].Load(), releases[1].Load())
			}
			if got := callbacks.Len(); got != 2 {
				t.Fatalf("mixed-field callbacks = %d, want 2", got)
			}
			callbacks.Run()
			callbacks.Run()
			for index := range releases {
				if got := releases[index].Load(); got != 1 {
					t.Fatalf("control packet %d released %d times, want 1", index, got)
				}
			}
			switch test.type_ {
			case transport.EventSessionUp:
				if !device.generationActive(peerID, 2) {
					t.Fatal("SessionUp metadata was not applied")
				}
			case transport.EventSessionDown:
				if device.generationActive(peerID, 1) {
					t.Fatal("SessionDown metadata was not applied")
				}
			case transport.EventPathMTUChanged:
				_, _, innerMTU := device.activeSession(peerID)
				if innerMTU != 1400 {
					t.Fatalf("path MTU = %d, want 1400", innerMTU)
				}
			case transport.EventOutboundPacketTooLarge:
				expectNoRawPacket(t, tuns[1])
			}
		})
	}
}

func TestRawDevicePacketBatchCallbacksAreDeferredUntilAfterQueueUnlock(t *testing.T) {
	tunDevice := &blockingWriteTUN{
		rawTestTUN:   newRawTestTUN(1),
		writeStarted: make(chan struct{}),
	}
	manager := transporttest.NewManager(transporttest.Options{})
	data := ipv4UDPPacket(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 32)
	device, peerID, _ := newRunningRawTestDevice(t, tunDevice, manager, len(data))
	var releases [3]atomic.Int32
	blocking := newRawReleasePacket(t, data, transport.PacketHeadroom, func() { releases[0].Add(1) })
	injectRawEvent(t, device, manager, transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPacket, Packet: blocking,
	})
	select {
	case <-tunDevice.writeStarted:
	case <-time.After(time.Second):
		t.Fatal("first TUN write did not block")
	}

	closed := make(chan error, 1)
	resident := newRawReleasePacket(t, data, transport.PacketHeadroom, func() { releases[1].Add(1) })
	tail := newRawReleasePacket(t, data, transport.PacketHeadroom, func() {
		releases[2].Add(1)
		closed <- device.Close()
	})
	if !injectRawEvent(t, device, manager, transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPacketBatch, Packets: []*transport.Packet{resident, tail},
	}) {
		t.Fatal("queue-pressure packet batch was not injected")
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("batch tail-drop callback deadlocked under queue lock")
	}
	for index := range releases {
		waitRawReleaseCount(t, &releases[index], 1)
	}
	snapshot := device.MetricsSnapshot()
	if snapshot.InboundQueueAcceptedPackets != 2 || snapshot.InboundQueueTailDroppedPackets != 1 ||
		snapshot.InboundQueueLifecyclePackets != 1 || snapshot.InboundQueueDroppedPackets != 2 {
		t.Fatalf("batch tail-drop metrics = %+v", snapshot)
	}
}

func newRawAcceptBenchmarkDevice(b *testing.B) (*RawDevice, transport.Event) {
	b.Helper()
	pool, err := transport.NewPacketPool(1500)
	if err != nil {
		b.Fatal(err)
	}
	inbound, err := newRawInboundQueue(transport.MaxQueuedPackets * 64)
	if err != nil {
		b.Fatal(err)
	}
	peerID := rawPeerID(1)
	prepared, err := prepareRawPolicy(rawTestPeerConfig())
	if err != nil {
		b.Fatal(err)
	}
	device := &RawDevice{
		config:             RawDeviceConfig{MaxInnerPacketSize: 1500},
		pool:               pool,
		inbound:            inbound,
		generations:        map[transport.PeerID]uint64{peerID: 1},
		activeIncarnations: map[transport.PeerID]uint64{peerID: 1},
	}
	device.policies.installPreparedPeer(peerID, prepared)
	device.activeRunGeneration.Store(1)
	device.state.value.Store(uint32(rawDeviceUp))
	return device, transport.Event{
		PeerID: peerID, RunGeneration: 1, Incarnation: 1, Generation: 1,
	}
}

func BenchmarkRawDeviceAcceptPacketEvents(b *testing.B) {
	tests := []struct {
		name  string
		batch bool
	}{
		{name: "sequential"},
		{name: "batch", batch: true},
	}
	for _, size := range []int{1, 16, transport.MaxTUNBatchSize} {
		for _, test := range tests {
			b.Run(fmt.Sprintf("packets-%d/%s", size, test.name), func(b *testing.B) {
				b.StopTimer()
				device, baseEvent := newRawAcceptBenchmarkDevice(b)
				data := ipv4UDPPacket(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 32)
				dequeued := make([]rawInboundPacket, size)
				newPackets := func() []*transport.Packet {
					packets := make([]*transport.Packet, size)
					for index := range packets {
						packets[index] = transport.NewPacketCopy(data)
					}
					return packets
				}
				admit := func(packets []*transport.Packet) {
					if test.batch {
						event := baseEvent
						event.Type = transport.EventPacketBatch
						event.Packets = packets
						device.acceptTransportPacketBatch(event)
						return
					}
					event := baseEvent
					event.Type = transport.EventPacket
					for _, packet := range packets {
						event.Packet = packet
						device.acceptTransportPacket(event)
					}
				}
				drain := func() {
					if count := device.inbound.tryDequeueBatch(dequeued); count != size {
						b.Fatalf("dequeued %d packets, want %d", count, size)
					}
					for index := range dequeued {
						dequeued[index].packet.Release()
						dequeued[index] = rawInboundPacket{}
					}
				}

				// Warm policy locks and grow the batch queue before measurement.
				admit(newPackets())
				drain()
				b.ReportAllocs()
				b.ReportMetric(float64(size), "packets/op")
				b.ResetTimer()
				for range b.N {
					packets := newPackets()
					b.StartTimer()
					admit(packets)
					b.StopTimer()
					drain()
				}
			})
		}
	}
}
