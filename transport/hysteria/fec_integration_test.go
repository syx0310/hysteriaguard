// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/transport"
)

func TestFECNegotiatedAndFullMTUPacketsProtected(t *testing.T) {
	stack := newManagerLoopbackStack(t)
	stack.start(t)

	serverUp := managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	clientUp := managerWaitEvent(t, stack.client, func(event transport.Event) bool {
		return event.PeerID == stack.serverPeerID && event.Type == transport.EventSessionUp
	})
	if serverUp.InnerMTU != 1280 || clientUp.InnerMTU != 1280 {
		t.Fatalf("initial MTUs = server %d client %d, want 1280", serverUp.InnerMTU, clientUp.InnerMTU)
	}

	warmManagerPath(t, stack)

	clientPeer := stack.client.activePeer(stack.serverPeerID)
	if clientPeer == nil {
		t.Fatal("missing client peer")
	}
	clientPeer.mu.Lock()
	active := clientPeer.active
	clientPeer.mu.Unlock()
	if active == nil || active.session == nil {
		t.Fatal("missing active client session")
	}
	if !active.session.FECNegotiated() {
		t.Fatal("expected RS-v1 FEC to be negotiated between dial and accept peers")
	}
	if got := active.fecMaxInner.Load(); got < 1280 {
		t.Fatalf("fecMaxInner = %d, want >= 1280 so full-MTU packets receive FEC protection", got)
	}

	// Simulate 10% outer transport loss so FEC activates on the client sender.
	active.fecController.ObserveTransport(100, 10)
	if active.fecController.CurrentParity() == 0 {
		t.Fatal("expected non-zero FEC parity at 10% simulated loss")
	}

	const count = 16
	for i := range count {
		payload := bytes.Repeat([]byte{byte(0x20 + i)}, 1280-20)
		pkt := managerIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 1, 0, 2}, payload)
		if len(pkt) != 1280 {
			t.Fatalf("packet %d len = %d, want 1280", i, len(pkt))
		}
		if res := managerSendCurrent(stack.client, stack.serverPeerID, managerPacketFromBytes(t, pkt, nil)); !res.Accepted() {
			t.Fatalf("Send(%d) = %+v", i, res)
		}
	}

	received := 0
	deadline := time.After(5 * time.Second)
	for received < count {
		select {
		case ev := <-stack.server.Events():
			if ev.PeerID != stack.clientPeerID {
				ev.Release()
				continue
			}
			switch ev.Type {
			case transport.EventPacket:
				if ev.Packet.Len() != 1280 {
					t.Fatalf("received packet len = %d, want 1280", ev.Packet.Len())
				}
				received++
			case transport.EventPacketBatch:
				for _, p := range ev.Packets {
					if p.Len() != 1280 {
						t.Fatalf("received batch packet len = %d, want 1280", p.Len())
					}
					received++
				}
			}
			ev.Release()
		case <-deadline:
			t.Fatalf("timed out after receiving %d/%d full-MTU FEC packets", received, count)
		}
	}

	managerWaitPeerMetrics(t, stack.client.Metrics(), stack.serverPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.FECShardsSent > 0
	})
}

func TestPriorityQueueRoutingAndInboundMTUCeiling(t *testing.T) {
	resolved, peerID := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })

	peerCfg := transport.PeerConfig{
		Incarnation:  1,
		TxQueueBytes: resolved.Peers()[0].QueueBytes(),
	}
	if err := manager.AddPeer(peerID, peerCfg); err != nil {
		t.Fatal(err)
	}
	peer := manager.activePeer(peerID)
	if peer == nil || peer.priorityQueue == nil {
		t.Fatal("expected priorityQueue to be initialized by AddPeer")
	}

	// Build a TCP SYN (control -> priority), pure TCP ACK (priority), and TCP data (bulk).
	makeTCP := func(flags byte, payloadLen int) []byte {
		total := 20 + 20 + payloadLen
		pkt := make([]byte, total)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
		pkt[8] = 64
		pkt[9] = 6
		pkt[20+12] = 0x50
		pkt[20+13] = flags
		return pkt
	}
	synPkt := transport.NewPacketCopy(makeTCP(0x02, 0))
	ackPkt := transport.NewPacketCopy(makeTCP(0x10, 0))
	dataPkt := transport.NewPacketCopy(makeTCP(0x10, 200))

	if err := manager.Start(t.Context(), transport.DeviceConfig{
		RunGeneration:      1,
		TUNBatchSize:       16,
		MaxInnerPacketSize: 1360,
	}); err != nil {
		t.Fatal(err)
	}
	ident := transport.SendIdentity{RunGeneration: 1, Incarnation: 1}
	if res := manager.Send(peerID, ident, dataPkt); !res.Accepted() {
		t.Fatalf("Send(data) = %+v", res)
	}
	if res := manager.Send(peerID, ident, synPkt); !res.Accepted() {
		t.Fatalf("Send(syn) = %+v", res)
	}
	if res := manager.Send(peerID, ident, ackPkt); !res.Accepted() {
		t.Fatalf("Send(ack) = %+v", res)
	}

	prioSnap := peer.priorityQueue.Snapshot()
	bulkSnap := peer.queue.Snapshot()
	if prioSnap.Packets != 2 || bulkSnap.Packets != 1 {
		t.Fatalf("queue split = priority:%d bulk:%d, want priority:2 bulk:1", prioSnap.Packets, bulkSnap.Packets)
	}
	// Combined TX queue metric gauge must include both priority and bulk queues.
	snap := manager.Metrics().Snapshot()
	if len(snap.Peers) != 1 || snap.Peers[0].TxQueuePackets != 3 {
		t.Fatalf("combined TxQueuePackets = %+v, want 3", snap.Peers)
	}

	// Verify maxInboundPacketSize allows up to device.MaxInnerPacketSize even if outbound innerMTU is lower.
	active := &activeSession{
		run: &managerRun{device: transport.DeviceConfig{MaxInnerPacketSize: 1360}},
	}
	active.innerMTU.Store(1280)
	if got := active.maxInboundPacketSize(); got != 1360 {
		t.Fatalf("maxInboundPacketSize() = %d, want 1360", got)
	}
}
