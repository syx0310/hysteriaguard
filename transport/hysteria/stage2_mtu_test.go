// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/fec"
)

func TestAsymmetricPeerMTUNegotiationAndLegacyOversizedFallback(t *testing.T) {
	stack := newManagerLoopbackStack(t)
	stack.server.options.PMTUConfig.MaximumInnerMTU = 1450
	stack.client.options.PMTUConfig.MaximumInnerMTU = 1450

	// Server device MTU = 1280; Client device MTU = 1380.
	serverDev := transport.DeviceConfig{MaxInnerPacketSize: 1280, TUNBatchSize: 8, RunGeneration: stack.serverRun}
	if err := stack.server.Start(context.Background(), serverDev); err != nil {
		t.Fatal(err)
	}
	clientDev := transport.DeviceConfig{MaxInnerPacketSize: 1380, TUNBatchSize: 8, RunGeneration: stack.clientRun}
	if err := stack.client.Start(context.Background(), clientDev); err != nil {
		t.Fatal(err)
	}

	// Trigger dial and wait for both sides to come up.
	trigger := managerIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 1, 0, 2}, []byte("hello"))
	if res := managerSendCurrent(stack.client, stack.serverPeerID, managerPacketFromBytes(t, trigger, nil)); !res.Accepted() {
		t.Fatalf("trigger send = %+v", res)
	}
	serverUp := managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	clientUp := managerWaitEvent(t, stack.client, func(ev transport.Event) bool {
		return ev.PeerID == stack.serverPeerID && ev.Type == transport.EventSessionUp
	})
	if serverUp.InnerMTU != 1280 || clientUp.InnerMTU != 1280 {
		t.Fatalf("negotiated SessionUp InnerMTU: server=%d client=%d, want 1280/1280", serverUp.InnerMTU, clientUp.InnerMTU)
	}

	clientActive := managerCurrentActive(t, stack.client, stack.serverPeerID)
	if clientActive.maxInnerMTU != 1280 {
		t.Fatalf("client maxInnerMTU = %d, want clamped 1280 from server HysteriaGuard-Max-Packet", clientActive.maxInnerMTU)
	}

	// Simulate a legacy client bypassing HysteriaGuard-Max-Packet and sending:
	// 1) An oversized 1360B IPv4 DF=0 packet directly over the QUIC stream -> server must fragment inbound and keep session alive!
	serverActive := managerCurrentActive(t, stack.server, stack.clientPeerID)
	df0Payload := bytes.Repeat([]byte{0xab}, 1340)
	df0Pkt := managerIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 1, 0, 2}, df0Payload)
	wireDF0, err := connectip.AppendIPDatagram(nil, df0Pkt, connectip.DefaultMaxIPDatagramBytes-1)
	if err != nil {
		t.Fatal(err)
	}
	// Wait briefly for loopback DPLPMTUD to allow 1365B raw datagram on client->server.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := clientActive.session.SendExtensionDatagrams(context.Background(), [][]byte{wireDF0}); err == nil {
			break
		}
		_ = clientActive.session.WakePathMTUDiscovery(context.Background())
		time.Sleep(15 * time.Millisecond)
	}

	// Collect fragments delivered on server Events() and verify session stays up.
	var gotFragments int
	collectTimer := time.NewTimer(500 * time.Millisecond)
	defer collectTimer.Stop()
	for gotFragments < 2 {
		select {
		case ev := <-stack.server.Events():
			if ev.Type == transport.EventSessionDown {
				t.Fatalf("server session closed on oversized legacy packet: %v", ev.Err)
			}
			if ev.Type == transport.EventPacket && ev.Packet != nil {
				if ev.Packet.Len() > 1280 {
					t.Fatalf("inbound fragment len %d > 1280", ev.Packet.Len())
				}
				if len(ev.Packet.Bytes()) >= 20 && binary.BigEndian.Uint16(ev.Packet.Bytes()[6:8])&0x3fff != 0 {
					gotFragments++
				}
				ev.Release()
			} else if ev.Type == transport.EventPacketBatch {
				for _, p := range ev.Packets {
					if p != nil && len(p.Bytes()) >= 20 && binary.BigEndian.Uint16(p.Bytes()[6:8])&0x3fff != 0 {
						gotFragments++
					}
				}
				ev.Release()
			}
		case <-collectTimer.C:
			t.Fatalf("timed out waiting for inbound IPv4 fragments, got %d", gotFragments)
		}
	}

	// 2) Oversized 1360B IPv4 DF=1 packet -> server emits in-band ICMP PTB and increments RxOversizedPTB without closing!
	df1Pkt := append([]byte(nil), df0Pkt...)
	df1Pkt[6] = 0x40 // DF=1
	df1Pkt[10], df1Pkt[11] = 0, 0
	binary.BigEndian.PutUint16(df1Pkt[10:12], managerChecksum(df1Pkt[:20]))
	wireDF1, err := connectip.AppendIPDatagram(nil, df1Pkt, connectip.DefaultMaxIPDatagramBytes-1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientActive.session.SendExtensionDatagrams(context.Background(), [][]byte{wireDF1}); err != nil {
		t.Fatalf("send oversized DF=1 wire = %v", err)
	}
	managerWaitPeerMetrics(t, stack.server.Metrics(), stack.clientPeerID, func(s PeerMetricsSnapshot) bool {
		return s.RxOversizedPTB >= 1 && s.Active
	})

	// 3) Legacy peer sending an oversized 1360B IPv4 DF=0 packet wrapped in RS-v1 FEC ContextIDData ->
	// server must admit the oversized FEC wire frame, decode, fragment inbound to <= 1280B, and keep session alive!
	fecDataWire := fec.MarshalDataDatagram(nil, 901, 1, 0, df0Pkt)
	if _, err := clientActive.session.SendExtensionDatagrams(context.Background(), [][]byte{fecDataWire}); err != nil {
		t.Fatalf("send oversized FEC data wire = %v", err)
	}
	gotFECFrags := 0
	fecTimer := time.NewTimer(500 * time.Millisecond)
	defer fecTimer.Stop()
	for gotFECFrags < 2 {
		select {
		case ev := <-stack.server.Events():
			if ev.Type == transport.EventSessionDown {
				t.Fatalf("server session closed on oversized FEC packet: %v", ev.Err)
			}
			if ev.Type == transport.EventPacket && ev.Packet != nil {
				if ev.Packet.Len() > 1280 {
					t.Fatalf("inbound FEC fragment len %d > 1280", ev.Packet.Len())
				}
				gotFECFrags++
				ev.Release()
			} else if ev.Type == transport.EventPacketBatch {
				for _, p := range ev.Packets {
					if p != nil {
						if p.Len() > 1280 {
							t.Fatalf("inbound FEC batch fragment len %d > 1280", p.Len())
						}
						gotFECFrags++
					}
				}
				ev.Release()
			}
		case <-fecTimer.C:
			t.Fatalf("timed out waiting for inbound oversized FEC fragments, got %d", gotFECFrags)
		}
	}
	_ = serverActive
}

func TestAsymmetricPeerMTUReverseOrientationNegotiation(t *testing.T) {
	stack := newManagerLoopbackStack(t)
	stack.server.options.PMTUConfig.MaximumInnerMTU = 1450
	stack.client.options.PMTUConfig.MaximumInnerMTU = 1450

	// Reverse orientation: Server device MTU = 1380; Client device MTU = 1280.
	serverDev := transport.DeviceConfig{MaxInnerPacketSize: 1380, TUNBatchSize: 8, RunGeneration: stack.serverRun}
	if err := stack.server.Start(context.Background(), serverDev); err != nil {
		t.Fatal(err)
	}
	clientDev := transport.DeviceConfig{MaxInnerPacketSize: 1280, TUNBatchSize: 8, RunGeneration: stack.clientRun}
	if err := stack.client.Start(context.Background(), clientDev); err != nil {
		t.Fatal(err)
	}
	trigger := managerIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 1, 0, 2}, []byte("hello"))
	if res := managerSendCurrent(stack.client, stack.serverPeerID, managerPacketFromBytes(t, trigger, nil)); !res.Accepted() {
		t.Fatalf("trigger send = %+v", res)
	}
	_ = managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	_ = managerWaitEvent(t, stack.client, func(ev transport.Event) bool {
		return ev.PeerID == stack.serverPeerID && ev.Type == transport.EventSessionUp
	})
	serverActive := managerCurrentActive(t, stack.server, stack.clientPeerID)
	if serverActive.maxInnerMTU != 1280 {
		t.Fatalf("server maxInnerMTU = %d, want clamped 1280 from client HysteriaGuard-Max-Packet", serverActive.maxInnerMTU)
	}
}
