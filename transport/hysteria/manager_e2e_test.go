// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/config"
	"golang.zx2c4.com/wireguard/transport"
	"golang.zx2c4.com/wireguard/transport/hysteria/connectip"
	"golang.zx2c4.com/wireguard/transport/hysteria/pmtu"
)

type managerLoopbackStack struct {
	server        *Manager
	client        *Manager
	serverPeerID  transport.PeerID
	clientPeerID  transport.PeerID
	serverPacket  net.PacketConn
	serverStarted atomic.Bool
	clientRun     uint64
	serverRun     uint64
}

func TestManagerTokenQUICEndToEndMalformedPacketIsolationAndProtocolReconnect(t *testing.T) {
	stack := newManagerLoopbackStack(t)
	stack.start(t)
	earlyPacket := managerIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 1, 0, 2}, bytes.Repeat([]byte{0x40}, 24))
	if result := managerSendCurrent(stack.client, stack.serverPeerID, managerPacketFromBytes(t, earlyPacket, nil)); !result.Accepted() {
		t.Fatalf("early Send = %+v", result)
	}
	serverUp := managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	clientUp := managerWaitEvent(t, stack.client, func(event transport.Event) bool {
		return event.PeerID == stack.serverPeerID && event.Type == transport.EventSessionUp
	})
	if serverUp.InnerMTU != 1280 || clientUp.InnerMTU != 1280 {
		t.Fatalf("initial MTUs = server %d client %d", serverUp.InnerMTU, clientUp.InnerMTU)
	}
	managerWaitPeerMetrics(t, stack.server.Metrics(), stack.clientPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.CWNDBytes > 0
	})
	managerWaitPeerMetrics(t, stack.client.Metrics(), stack.serverPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.CWNDBytes > 0
	})
	managerWaitPeerMetrics(t, stack.server.Metrics(), stack.clientPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.Active && snapshot.OuterTXPackets > 0 && snapshot.OuterTXBytes > 0 &&
			snapshot.OuterRXPackets > 0 && snapshot.OuterRXBytes > 0
	})
	if stack.server.ListenerAddr() == nil {
		t.Fatal("running listener did not expose its address")
	}
	earlyReceived := managerWaitEvent(t, stack.server, func(event transport.Event) bool {
		return event.PeerID == stack.clientPeerID && managerEventIsPacket(event)
	})
	earlyReceivedPacket := managerSingleEventPacket(t, earlyReceived)
	if !bytes.Equal(earlyReceivedPacket.Bytes(), earlyPacket) {
		t.Fatalf("early packet = %x, want %x", earlyReceivedPacket.Bytes(), earlyPacket)
	}
	earlyReceived.Release()

	clientToServer := managerIPv4Packet([4]byte{10, 0, 0, 1}, [4]byte{10, 1, 0, 1}, bytes.Repeat([]byte{0x41}, 44))
	clientReleased := make(chan struct{})
	if result := managerSendCurrent(stack.client, stack.serverPeerID, managerPacketFromBytes(t, clientToServer, func() { close(clientReleased) })); !result.Accepted() {
		t.Fatalf("client Send = %+v", result)
	}
	managerAwaitSignal(t, clientReleased, "client packet ownership release")
	received := managerWaitEvent(t, stack.server, func(event transport.Event) bool {
		return event.PeerID == stack.clientPeerID && managerEventIsPacket(event)
	})
	receivedPacket := managerSingleEventPacket(t, received)
	if !bytes.Equal(receivedPacket.Bytes(), clientToServer) {
		t.Fatalf("server packet = %x, want %x", receivedPacket.Bytes(), clientToServer)
	}
	received.Release()

	serverToClient := managerIPv4Packet([4]byte{10, 1, 0, 1}, [4]byte{10, 0, 0, 1}, bytes.Repeat([]byte{0x42}, 28))
	serverReleased := make(chan struct{})
	if result := managerSendCurrent(stack.server, stack.clientPeerID, managerPacketFromBytes(t, serverToClient, func() { close(serverReleased) })); !result.Accepted() {
		t.Fatalf("server Send = %+v", result)
	}
	managerAwaitSignal(t, serverReleased, "server packet ownership release")
	received = managerWaitEvent(t, stack.client, func(event transport.Event) bool {
		return event.PeerID == stack.serverPeerID && managerEventIsPacket(event)
	})
	receivedPacket = managerSingleEventPacket(t, received)
	if !bytes.Equal(receivedPacket.Bytes(), serverToClient) {
		t.Fatalf("client packet = %x, want %x", receivedPacket.Bytes(), serverToClient)
	}
	received.Release()

	active := managerCurrentActive(t, stack.client, stack.serverPeerID)
	quarterStreamID := uint64(active.session.StreamID() / 4)
	if quarterStreamID >= 64 {
		t.Fatalf("test session Quarter Stream ID %d needs multi-byte varint", quarterStreamID)
	}
	// Raw QUIC DATAGRAM payload: Quarter Stream ID, known Context ID 0, then no
	// IP header. This is a malformed inner L3 packet, not a CONNECT-IP envelope
	// violation, so it must be dropped without replacing the active session.
	serverBeforeMalformed := managerPeerSnapshot(t, stack.server.Metrics(), stack.clientPeerID)
	if err := active.session.QUICConn().SendDatagram([]byte{byte(quarterStreamID), 0}); err != nil {
		t.Fatalf("send malformed inner packet: %v", err)
	}
	managerWaitPeerMetrics(t, stack.server.Metrics(), stack.clientPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.Active && snapshot.SessionStarts == serverBeforeMalformed.SessionStarts &&
			snapshot.CONNECTIPDatagram.MalformedPacketDrops > serverBeforeMalformed.CONNECTIPDatagram.MalformedPacketDrops
	})
	afterMalformed := managerIPv4Packet([4]byte{10, 0, 0, 3}, [4]byte{10, 1, 0, 3}, []byte("packet after malformed Context 0 payload"))
	if result := managerSendCurrent(stack.client, stack.serverPeerID, managerPacketFromBytes(t, afterMalformed, nil)); !result.Accepted() {
		t.Fatalf("send after malformed packet = %+v", result)
	}
	received = managerWaitEvent(t, stack.server, func(event transport.Event) bool {
		return event.PeerID == stack.clientPeerID && event.Generation == serverUp.Generation && managerEventIsPacket(event)
	})
	receivedPacket = managerSingleEventPacket(t, received)
	if !bytes.Equal(receivedPacket.Bytes(), afterMalformed) {
		t.Fatalf("packet after malformed drop = %x, want %x", receivedPacket.Bytes(), afterMalformed)
	}
	received.Release()

	// A truncated multi-byte Context ID is a malformed CONNECT-IP envelope.
	// It is fatal and must drive the normal session replacement path.
	if err := active.session.QUICConn().SendDatagram([]byte{byte(quarterStreamID), 0x40}); err != nil {
		t.Fatalf("send malformed Context envelope: %v", err)
	}
	managerWaitEvent(t, stack.server, func(event transport.Event) bool {
		return event.PeerID == stack.clientPeerID && event.Type == transport.EventSessionDown && event.Generation == serverUp.Generation
	})
	reconnectedServer := managerWaitEvent(t, stack.server, func(event transport.Event) bool {
		return event.PeerID == stack.clientPeerID && event.Type == transport.EventSessionUp && event.Generation > serverUp.Generation
	})
	reconnectedClient := managerWaitEvent(t, stack.client, func(event transport.Event) bool {
		return event.PeerID == stack.serverPeerID && event.Type == transport.EventSessionUp && event.Generation > clientUp.Generation
	})
	if reconnectedServer.InnerMTU != 1280 || reconnectedClient.InnerMTU != 1280 {
		t.Fatal("reconnected session lost its verified MTU")
	}
}

func TestManagerCompleteL3MatrixUsesOwnedDirectQUICFastPath(t *testing.T) {
	stack := newManagerLoopbackStack(t)
	stack.start(t)
	managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)

	clientBefore := managerWaitPeerMetrics(t, stack.client.Metrics(), stack.serverPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.Active && snapshot.HTTP3Datagram.ReceiveOwnedDirectActive
	})
	serverBefore := managerWaitPeerMetrics(t, stack.server.Metrics(), stack.clientPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.Active && snapshot.HTTP3Datagram.ReceiveOwnedDirectActive
	})

	clientIPv6 := netip.MustParseAddr("2001:db8:10::2").As16()
	serverIPv6 := netip.MustParseAddr("2001:db8:11::2").As16()
	packets := [][]byte{
		managerIPv4PacketProtocol([4]byte{10, 0, 0, 2}, [4]byte{10, 1, 0, 2}, connectip.IPProtocolICMP, []byte{8, 0, 0, 0, 0, 1, 0, 1}),
		managerIPv6PacketProtocol(clientIPv6, serverIPv6, connectip.IPProtocolICMPv6, []byte{128, 0, 0, 0, 0, 1, 0, 1}),
		managerIPv4PacketProtocol([4]byte{10, 0, 0, 3}, [4]byte{10, 1, 0, 3}, 253, []byte("ipv4 protocol 253")),
		managerIPv6PacketProtocol(clientIPv6, serverIPv6, 253, []byte("ipv6 next-header 253")),
		managerIPv6PacketProtocol(clientIPv6, serverIPv6, 253, make([]byte, 1280-40)),
	}
	released := make([]chan struct{}, len(packets))
	for index, packetBytes := range packets {
		released[index] = make(chan struct{})
		packet := managerPacketWithHeadroomFromBytes(t, packetBytes, func() { close(released[index]) })
		if result := managerSendCurrent(stack.client, stack.serverPeerID, packet); !result.Accepted() {
			t.Fatalf("send packet %d = %+v", index, result)
		}
	}
	for index := range released {
		managerAwaitSignal(t, released[index], fmt.Sprintf("owned packet %d serialization release", index))
	}

	var received [][]byte
	for len(received) < len(packets) {
		event := managerWaitEvent(t, stack.server, func(event transport.Event) bool {
			return event.PeerID == stack.clientPeerID && managerEventIsPacket(event)
		})
		for _, packet := range managerEventPackets(event) {
			if packet.Headroom() != transport.PacketHeadroom {
				t.Fatalf("receive-owned L3 headroom = %d, want %d", packet.Headroom(), transport.PacketHeadroom)
			}
			received = append(received, append([]byte(nil), packet.Bytes()...))
		}
		event.Release()
	}
	if !equalPacketSet(received, packets) {
		t.Fatalf("received L3 matrix = %x, want %x", received, packets)
	}

	clientAfter := managerWaitPeerMetrics(t, stack.client.Metrics(), stack.serverPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.QUICDatagram.OwnedSubmitted >= clientBefore.QUICDatagram.OwnedSubmitted+uint64(len(packets)) &&
			snapshot.QUICDatagram.OwnedSerializationReleases >= clientBefore.QUICDatagram.OwnedSerializationReleases+uint64(len(packets))
	})
	if clientAfter.QUICDatagram.SendCopiedBytes != clientBefore.QUICDatagram.SendCopiedBytes ||
		clientAfter.QUICDatagram.SendCopyAllocations != clientBefore.QUICDatagram.SendCopyAllocations ||
		clientAfter.QUICDatagram.OwnedAbandonmentReleases != clientBefore.QUICDatagram.OwnedAbandonmentReleases {
		t.Fatalf("client fast-path counters changed unexpectedly: before=%+v after=%+v", clientBefore.QUICDatagram, clientAfter.QUICDatagram)
	}
	serverAfter := managerWaitPeerMetrics(t, stack.server.Metrics(), stack.clientPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.HTTP3Datagram.ReceiveOwnedDirectActive &&
			snapshot.HTTP3Datagram.ReceiveOwnedDirectDatagrams >= serverBefore.HTTP3Datagram.ReceiveOwnedDirectDatagrams+uint64(len(packets)) &&
			snapshot.ReceiveOwnedAdoptions >= serverBefore.ReceiveOwnedAdoptions+uint64(len(packets))
	})
	if serverAfter.HTTP3Datagram.ReceiveQueueOverflowDrops != serverBefore.HTTP3Datagram.ReceiveQueueOverflowDrops ||
		serverAfter.HTTP3Datagram.ReceiveDirectClosedDrops != serverBefore.HTTP3Datagram.ReceiveDirectClosedDrops ||
		serverAfter.ReceiveFallbackCopies != serverBefore.ReceiveFallbackCopies ||
		serverAfter.QUICDatagram.ReceiveAllocatorFallbacks != serverBefore.QUICDatagram.ReceiveAllocatorFallbacks ||
		serverAfter.QUICDatagram.ReceiveLegacyCopyAllocations != serverBefore.QUICDatagram.ReceiveLegacyCopyAllocations ||
		serverAfter.HTTP3Datagram.ReceiveLegacyCopyAllocations != serverBefore.HTTP3Datagram.ReceiveLegacyCopyAllocations {
		t.Fatalf("server direct-path drops changed unexpectedly: before=%+v after=%+v", serverBefore.HTTP3Datagram, serverAfter.HTTP3Datagram)
	}
	if err := stack.client.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := stack.server.Stop(); err != nil {
		t.Fatal(err)
	}
	for role, snapshot := range map[string]PeerMetricsSnapshot{
		"client": managerPeerSnapshot(t, stack.client.Metrics(), stack.serverPeerID),
		"server": managerPeerSnapshot(t, stack.server.Metrics(), stack.clientPeerID),
	} {
		if snapshot.QUICDatagram.ReceiveAllocatorAcquired != snapshot.QUICDatagram.ReceiveAllocatorReleased ||
			snapshot.QUICDatagram.ReceiveAllocatorOutstanding != 0 {
			t.Fatalf("%s receive allocator teardown = acquired %d released %d outstanding %d", role,
				snapshot.QUICDatagram.ReceiveAllocatorAcquired,
				snapshot.QUICDatagram.ReceiveAllocatorReleased,
				snapshot.QUICDatagram.ReceiveAllocatorOutstanding,
			)
		}
	}
}

func TestManagerAllocatorMetricsIncludeEventReleasedAfterStop(t *testing.T) {
	stack := newManagerLoopbackStack(t)
	stack.start(t)
	managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)
	baseline := managerWaitPeerMetrics(t, stack.server.Metrics(), stack.clientPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.Active && snapshot.HTTP3Datagram.ReceiveOwnedDirectActive
	})

	packetBytes := managerIPv4PacketProtocol(
		[4]byte{10, 0, 0, 2}, [4]byte{10, 1, 0, 2}, connectip.IPProtocolICMP,
		[]byte{8, 0, 0, 0, 0, 1, 0, 1},
	)
	packet := managerPacketWithHeadroomFromBytes(t, packetBytes, nil)
	if result := managerSendCurrent(stack.client, stack.serverPeerID, packet); !result.Accepted() {
		t.Fatalf("send = %+v", result)
	}
	event := managerWaitEvent(t, stack.server, func(event transport.Event) bool {
		return event.PeerID == stack.clientPeerID && managerEventIsPacket(event)
	})
	defer event.Release()
	managerWaitPeerMetrics(t, stack.server.Metrics(), stack.clientPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.ReceiveOwnedAdoptions > baseline.ReceiveOwnedAdoptions &&
			snapshot.QUICDatagram.ReceiveAllocatorAcquired > baseline.QUICDatagram.ReceiveAllocatorAcquired &&
			snapshot.QUICDatagram.ReceiveAllocatorOutstanding > 0
	})

	if err := stack.client.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := stack.server.Stop(); err != nil {
		t.Fatal(err)
	}
	stopped := managerPeerSnapshot(t, stack.server.Metrics(), stack.clientPeerID)
	if stopped.QUICDatagram.ReceiveAllocatorOutstanding == 0 {
		t.Fatal("retired session hid the event-owned receive lease")
	}
	event.Release()
	managerWaitPeerMetrics(t, stack.server.Metrics(), stack.clientPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.QUICDatagram.ReceiveAllocatorAcquired == snapshot.QUICDatagram.ReceiveAllocatorReleased &&
			snapshot.QUICDatagram.ReceiveAllocatorOutstanding == 0
	})
}

func TestManagerRenoCongestionWindowObservedEndToEnd(t *testing.T) {
	stack := newManagerLoopbackStackWithFallback(t, "reno")
	stack.start(t)
	managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)

	serverActive := managerCurrentActive(t, stack.server, stack.clientPeerID)
	clientActive := managerCurrentActive(t, stack.client, stack.serverPeerID)
	for role, active := range map[string]*activeSession{"server": serverActive, "client": clientActive} {
		if active.controller != nil {
			t.Fatalf("%s installed %T, want quic-go default Reno", role, active.controller)
		}
		if window, observed := active.observation.congestionWindow(); !observed || window <= 0 {
			t.Fatalf("%s Reno CWND = %d, observed=%v", role, window, observed)
		}
	}
	if snapshot := managerPeerSnapshot(t, stack.server.Metrics(), stack.clientPeerID); !snapshot.Active || snapshot.CWNDBytes <= 0 {
		t.Fatalf("server published Reno SessionUp before CWND: %+v", snapshot)
	}
	if snapshot := managerPeerSnapshot(t, stack.client.Metrics(), stack.serverPeerID); !snapshot.Active || snapshot.CWNDBytes <= 0 {
		t.Fatalf("client published Reno SessionUp before CWND: %+v", snapshot)
	}
}

func TestManagerAddressRequestAllocationEndToEnd(t *testing.T) {
	stack := newManagerLoopbackStackWithDynamicAddress(t)
	stack.start(t)
	managerWaitEvent(t, stack.server, func(event transport.Event) bool {
		return event.PeerID == stack.clientPeerID && event.Type == transport.EventSessionUp
	})
	managerWaitEvent(t, stack.client, func(event transport.Event) bool {
		return event.PeerID == stack.serverPeerID && event.Type == transport.EventSessionUp
	})
	client := managerCurrentActive(t, stack.client, stack.serverPeerID)
	request := &connectip.AddressRequest{Addresses: []connectip.Address{
		{RequestID: 2, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
		{RequestID: 1, Prefix: netip.MustParsePrefix("10.0.0.3/32")},
	}}
	if err := client.capsules.RegisterAddressRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := client.session.SendCapsule(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	managerWaitCapsuleState(t, client, func(snapshot connectip.CapsuleStateSnapshot) bool {
		return len(snapshot.Assigned) == 2 && snapshot.Assigned[0].RequestID == 2 && snapshot.Assigned[1].RequestID == 1
	})

	exhausted := &connectip.AddressRequest{Addresses: []connectip.Address{{
		RequestID: 3, Prefix: netip.MustParsePrefix("0.0.0.0/32"),
	}}}
	if err := client.capsules.RegisterAddressRequest(exhausted); err != nil {
		t.Fatal(err)
	}
	if err := client.session.SendCapsule(context.Background(), exhausted); err != nil {
		t.Fatal(err)
	}
	managerWaitCapsuleState(t, client, func(snapshot connectip.CapsuleStateSnapshot) bool {
		_, rejected := snapshot.RejectedRequests[3]
		return rejected && len(snapshot.Assigned) == 2 && len(snapshot.OutstandingRequests) == 0
	})
}

func TestManagerRunIdentityRejectsStaleSendAndPreservesUpOrderingEndToEnd(t *testing.T) {
	stack := newManagerLoopbackStack(t)
	stack.start(t)
	initialServerUp := managerWaitEvent(t, stack.server, func(event transport.Event) bool {
		return event.PeerID == stack.clientPeerID && event.Type == transport.EventSessionUp
	})
	managerWaitEvent(t, stack.client, func(event transport.Event) bool {
		return event.PeerID == stack.serverPeerID && event.Type == transport.EventSessionUp
	})
	previousRun := managerCurrentSendIdentity(stack.client, stack.serverPeerID)
	if err := stack.client.Stop(); err != nil {
		t.Fatal(err)
	}
	stack.clientRun++
	device := transport.DeviceConfig{MaxInnerPacketSize: 1280, TUNBatchSize: 8, RunGeneration: stack.clientRun}
	if err := stack.client.Start(context.Background(), device); err != nil {
		t.Fatal(err)
	}
	staleReleased := make(chan struct{})
	stale := managerIPv4Packet([4]byte{10, 0, 0, 9}, [4]byte{10, 1, 0, 9}, []byte("stale"))
	result := stack.client.Send(stack.serverPeerID, previousRun, managerPacketFromBytes(t, stale, func() { close(staleReleased) }))
	if result.Status != transport.SendDroppedStaleIdentity || !errors.Is(result.Err, transport.ErrStaleIdentity) {
		t.Fatalf("previous-run Send = %+v", result)
	}
	managerAwaitSignal(t, staleReleased, "previous-run packet release")

	current := managerIPv4Packet([4]byte{10, 0, 0, 10}, [4]byte{10, 1, 0, 10}, []byte("current"))
	if result := managerSendCurrent(stack.client, stack.serverPeerID, managerPacketFromBytes(t, current, nil)); !result.Accepted() {
		t.Fatalf("current-run Send = %+v", result)
	}
	reconnected := managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	if reconnected.Generation <= initialServerUp.Generation {
		t.Fatalf("reconnected generation = %d, initial %d", reconnected.Generation, initialServerUp.Generation)
	}
	received := managerWaitEvent(t, stack.server, func(event transport.Event) bool {
		return event.PeerID == stack.clientPeerID && managerEventIsPacket(event)
	})
	receivedPacket := managerSingleEventPacket(t, received)
	if !bytes.Equal(receivedPacket.Bytes(), current) {
		t.Fatalf("post-restart packet = %x, want %x", receivedPacket.Bytes(), current)
	}
	received.Release()
}

func TestRemovePeerCancelsAndJoinsAcceptedSetup(t *testing.T) {
	stack := newManagerLoopbackStack(t)
	gate := newManagerDiscoveryGate(t)
	stack.server.discoverPathMTU = gate.discover
	stack.start(t)
	managerAwaitSignal(t, gate.entered, "accepted PMTU setup")
	removed := make(chan error, 1)
	go func() { removed <- stack.server.RemovePeer(stack.clientPeerID) }()
	managerAwaitSignal(t, gate.canceled, "accepted setup cancellation")
	select {
	case err := <-removed:
		t.Fatalf("RemovePeer returned before accepted setup joined: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	gate.release()
	managerAwaitSignal(t, gate.returned, "accepted setup return")
	select {
	case err := <-removed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RemovePeer did not join accepted setup")
	}
	if failures := managerPeerSnapshot(t, stack.server.Metrics(), stack.clientPeerID).SessionFailures; failures != 0 {
		t.Fatalf("ordinary accepted setup cancellation counted as %d failures", failures)
	}
}

func TestRemovePeerCancelsAndJoinsDialSetup(t *testing.T) {
	stack := newManagerLoopbackStack(t)
	gate := newManagerDiscoveryGate(t)
	stack.client.discoverPathMTU = gate.discover
	stack.start(t)
	managerAwaitSignal(t, gate.entered, "dial PMTU setup")
	removed := make(chan error, 1)
	go func() { removed <- stack.client.RemovePeer(stack.serverPeerID) }()
	managerAwaitSignal(t, gate.canceled, "dial setup cancellation")
	select {
	case err := <-removed:
		t.Fatalf("RemovePeer returned before dial setup joined: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	gate.release()
	managerAwaitSignal(t, gate.returned, "dial setup return")
	select {
	case err := <-removed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RemovePeer did not join dial setup")
	}
}

func TestManagerConfigurationRejectsMasqueradeURLUserInfo(t *testing.T) {
	certificatePath, privateKeyPath, pin := managerServerIdentity(t)
	if _, err := managerTryResolveLoopbackConfig(t, true, 443, certificatePath, privateKeyPath, pin, "https://user:secret@example.test/", false); err == nil || !strings.Contains(err.Error(), "MasqueradeURL") {
		t.Fatalf("userinfo masquerade error = %v", err)
	}
}

type managerDiscoveryGate struct {
	entered      chan struct{}
	canceled     chan struct{}
	allow        chan struct{}
	returned     chan struct{}
	enteredOnce  sync.Once
	canceledOnce sync.Once
	allowOnce    sync.Once
	returnedOnce sync.Once
}

func newManagerDiscoveryGate(t *testing.T) *managerDiscoveryGate {
	t.Helper()
	gate := &managerDiscoveryGate{
		entered: make(chan struct{}), canceled: make(chan struct{}),
		allow: make(chan struct{}), returned: make(chan struct{}),
	}
	t.Cleanup(gate.release)
	return gate
}

func (g *managerDiscoveryGate) discover(ctx context.Context, _ pmtu.Prober, _ pmtu.Config) (pmtu.Result, error) {
	g.enteredOnce.Do(func() { close(g.entered) })
	<-ctx.Done()
	g.canceledOnce.Do(func() { close(g.canceled) })
	<-g.allow
	g.returnedOnce.Do(func() { close(g.returned) })
	return pmtu.Result{}, ctx.Err()
}

func (g *managerDiscoveryGate) release() {
	g.allowOnce.Do(func() { close(g.allow) })
}

func newManagerLoopbackStack(t *testing.T) *managerLoopbackStack {
	return newManagerLoopbackStackWithOptions(t, false)
}

func newManagerLoopbackStackWithDynamicAddress(t *testing.T) *managerLoopbackStack {
	return newManagerLoopbackStackWithOptions(t, true)
}

func newManagerLoopbackStackWithOptions(t *testing.T, dynamicAddress bool) *managerLoopbackStack {
	return newManagerLoopbackStackConfigured(t, dynamicAddress, "")
}

func newManagerLoopbackStackWithFallback(t *testing.T, fallback string) *managerLoopbackStack {
	return newManagerLoopbackStackConfigured(t, false, fallback)
}

func newManagerLoopbackStackConfigured(t *testing.T, dynamicAddress bool, fallback string) *managerLoopbackStack {
	t.Helper()
	packetConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	certificatePath, privateKeyPath, pin := managerServerIdentity(t)
	port := packetConn.LocalAddr().(*net.UDPAddr).Port
	serverPeerID := transport.PeerID(bytesToID(31))
	clientPeerID := transport.PeerID(bytesToID(32))
	serverResolved := managerResolveLoopbackConfig(t, true, port, certificatePath, privateKeyPath, pin, "", dynamicAddress, fallback)
	clientResolved := managerResolveLoopbackConfig(t, false, port, certificatePath, privateKeyPath, pin, "", dynamicAddress, fallback)
	probeConfig := pmtu.Config{
		MinimumInnerMTU: 1280,
		MaximumInnerMTU: 1280,
		RetryInterval:   50 * time.Millisecond,
		ProbeTimeout:    5 * time.Second,
		MaxAttempts:     100,
	}
	stack := &managerLoopbackStack{
		serverPeerID: serverPeerID,
		clientPeerID: clientPeerID,
		serverPacket: packetConn,
		serverRun:    1,
		clientRun:    1,
	}
	stack.server, err = NewManager(serverResolved, Options{
		EventBuffer: 64, PMTUConfig: probeConfig, ReprobeInterval: time.Hour,
		ListenPacket: func(context.Context, string, string) (net.PacketConn, error) {
			if !stack.serverStarted.CompareAndSwap(false, true) {
				return nil, errors.New("test listener was opened more than once")
			}
			return packetConn, nil
		},
	})
	if err != nil {
		_ = packetConn.Close()
		t.Fatal(err)
	}
	stack.client, err = NewManager(clientResolved, Options{
		EventBuffer: 64, PMTUConfig: probeConfig, ReprobeInterval: time.Hour,
	})
	if err != nil {
		_ = stack.server.Close()
		t.Fatal(err)
	}
	if err := stack.server.AddPeer(clientPeerID, transport.PeerConfig{TxQueueBytes: 1 << 16, Incarnation: 1}); err != nil {
		t.Fatal(err)
	}
	if err := stack.client.AddPeer(serverPeerID, transport.PeerConfig{TxQueueBytes: 1 << 16, Incarnation: 1}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stack.client.Close()
		_ = stack.server.Close()
		_ = packetConn.Close()
	})
	return stack
}

func (s *managerLoopbackStack) start(t *testing.T) {
	t.Helper()
	device := transport.DeviceConfig{MaxInnerPacketSize: 1280, TUNBatchSize: 8}
	device.RunGeneration = s.serverRun
	if err := s.server.Start(context.Background(), device); err != nil {
		t.Fatal(err)
	}
	device.RunGeneration = s.clientRun
	if err := s.client.Start(context.Background(), device); err != nil {
		t.Fatal(err)
	}
}

func managerResolveLoopbackConfig(t *testing.T, server bool, port int, certificatePath, privateKeyPath, pin, masqueradeURL string, dynamicAddress bool, fallbacks ...string) *config.ResolvedConfig {
	t.Helper()
	resolved, err := managerTryResolveLoopbackConfig(t, server, port, certificatePath, privateKeyPath, pin, masqueradeURL, dynamicAddress, fallbacks...)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func managerTryResolveLoopbackConfig(t *testing.T, server bool, port int, certificatePath, privateKeyPath, pin, masqueradeURL string, dynamicAddress bool, fallbacks ...string) (*config.ResolvedConfig, error) {
	t.Helper()
	var fallback string
	if len(fallbacks) != 0 {
		fallback = fallbacks[0]
	}
	var token config.SecretRef
	if err := token.UnmarshalText([]byte("env:MANAGER_E2E_TOKEN")); err != nil {
		t.Fatal(err)
	}
	transportConfig := config.TransportConfig{
		HandshakeTimeout:  config.Duration(3 * time.Second),
		IdleTimeout:       config.Duration(5 * time.Second),
		KeepAlive:         config.Duration(time.Second),
		InboundQueueBytes: 1 << 16,
	}
	var raw *config.Config
	if server {
		peer := config.PeerConfig{
			PeerID: managerEncodedID(32), Role: config.RoleAccept,
			AuthProfile: config.ProfileMasqueradeToken, Token: token,
			AllowedIPs: []string{"10.0.0.0/24", "2001:db8:10::/64"}, SourceIPs: []string{"10.0.0.0/24", "2001:db8:10::/64"},
			RoutesToPeer: []string{"10.1.0.0/24", "2001:db8:11::/64"}, RoutesByPeer: []string{"10.0.0.0/24", "2001:db8:10::/64"},
			QueueBytes: 1 << 16, FallbackCongestion: fallback,
		}
		if dynamicAddress {
			peer.AssignedToPeer = []string{"10.0.0.2/32", "10.0.0.3/32"}
			peer.AcceptDynamicAddressCapsules = true
		}
		raw = &config.Config{
			Version: config.CurrentVersion,
			Interface: config.InterfaceConfig{
				Name: "hgs", Address: []string{"10.1.0.1/24"}, MTU: 1280,
				PeerID: managerEncodedID(31), ListenAddress: fmt.Sprintf("127.0.0.1:%d", port),
				AuthProfile:    config.ProfileMasqueradeToken,
				TLSCertificate: certificatePath, TLSPrivateKey: privateKeyPath,
				MasqueradeURL: masqueradeURL,
			},
			Transport: transportConfig,
			Peers:     []config.PeerConfig{peer},
		}
	} else {
		peer := config.PeerConfig{
			PeerID: managerEncodedID(31), Role: config.RoleDial,
			AuthProfile: config.ProfileMasqueradeToken,
			Endpoint:    fmt.Sprintf("127.0.0.1:%d", port), ServerName: "localhost", SPKIPin: pin, Token: token,
			AllowedIPs: []string{"10.1.0.0/24", "2001:db8:11::/64"}, SourceIPs: []string{"10.1.0.0/24", "2001:db8:11::/64"},
			RoutesToPeer: []string{"10.0.0.0/24", "2001:db8:10::/64"}, RoutesByPeer: []string{"10.1.0.0/24", "2001:db8:11::/64"},
			QueueBytes: 1 << 16, FallbackCongestion: fallback,
			ReconnectMin: config.Duration(200 * time.Millisecond), ReconnectMax: config.Duration(300 * time.Millisecond),
		}
		if dynamicAddress {
			peer.AssignedByPeer = []string{"10.0.0.2/32", "10.0.0.3/32"}
			peer.AcceptDynamicAddressCapsules = true
		}
		raw = &config.Config{
			Version:   config.CurrentVersion,
			Interface: config.InterfaceConfig{Name: "hgc", Address: []string{"10.0.0.1/24"}, MTU: 1280, PeerID: managerEncodedID(32)},
			Transport: transportConfig,
			Peers:     []config.PeerConfig{peer},
		}
	}
	return config.Resolve(raw, config.ResolveOptions{LookupEnv: func(name string) (string, bool) {
		return managerStrongToken(71), name == "MANAGER_E2E_TOKEN"
	}})
}

func managerServerIdentity(t *testing.T) (string, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	certificatePath := filepath.Join(directory, "server.crt")
	privateKeyPath := filepath.Join(directory, "server.key")
	if err := os.WriteFile(certificatePath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privateKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
	return certificatePath, privateKeyPath, "sha256:" + base64.RawStdEncoding.EncodeToString(digest[:])
}

func bytesToID(value byte) [32]byte {
	var id [32]byte
	for index := range id {
		id[index] = value
	}
	return id
}

func managerIPv4Packet(source, destination [4]byte, payload []byte) []byte {
	return managerIPv4PacketProtocol(source, destination, 17, payload)
}

func managerIPv4PacketProtocol(source, destination [4]byte, protocol byte, payload []byte) []byte {
	packet := make([]byte, 20+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = protocol
	copy(packet[12:16], source[:])
	copy(packet[16:20], destination[:])
	copy(packet[20:], payload)
	binary.BigEndian.PutUint16(packet[10:12], managerChecksum(packet[:20]))
	return packet
}

func managerIPv6PacketProtocol(source, destination [16]byte, nextHeader byte, payload []byte) []byte {
	packet := make([]byte, 40+len(payload))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(payload)))
	packet[6] = nextHeader
	packet[7] = 64
	copy(packet[8:24], source[:])
	copy(packet[24:40], destination[:])
	copy(packet[40:], payload)
	return packet
}

func equalPacketSet(got, want [][]byte) bool {
	if len(got) != len(want) {
		return false
	}
	matched := make([]bool, len(want))
	for _, gotPacket := range got {
		found := false
		for index, wantPacket := range want {
			if !matched[index] && bytes.Equal(gotPacket, wantPacket) {
				matched[index] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func managerChecksum(data []byte) uint16 {
	var sum uint32
	for index := 0; index+1 < len(data); index += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[index : index+2]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func managerPacketFromBytes(t *testing.T, data []byte, release func()) *transport.Packet {
	t.Helper()
	buffer := append([]byte(nil), data...)
	packet, err := transport.NewPacket(buffer, 0, len(buffer), release)
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func managerPacketWithHeadroomFromBytes(t *testing.T, data []byte, release func()) *transport.Packet {
	t.Helper()
	buffer := make([]byte, transport.PacketHeadroom+len(data))
	copy(buffer[transport.PacketHeadroom:], data)
	packet, err := transport.NewPacket(buffer, transport.PacketHeadroom, len(data), release)
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func managerEventIsPacket(event transport.Event) bool {
	return event.Type == transport.EventPacket || event.Type == transport.EventPacketBatch
}

func managerEventPackets(event transport.Event) []*transport.Packet {
	if event.Type == transport.EventPacketBatch {
		return event.Packets
	}
	if event.Type == transport.EventPacket && event.Packet != nil {
		return []*transport.Packet{event.Packet}
	}
	return nil
}

func managerSingleEventPacket(t *testing.T, event transport.Event) *transport.Packet {
	t.Helper()
	packets := managerEventPackets(event)
	if len(packets) != 1 || packets[0] == nil {
		event.Release()
		t.Fatalf("packet event contains %d packets", len(packets))
	}
	return packets[0]
}

func managerWaitEvent(t *testing.T, manager *Manager, matches func(transport.Event) bool) transport.Event {
	t.Helper()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case event, ok := <-manager.Events():
			if !ok {
				t.Fatal("manager Events closed while waiting")
			}
			if event.PeerID != (transport.PeerID{}) && event.Incarnation == 0 {
				event.Release()
				t.Fatalf("peer-scoped event %v omitted incarnation", event.Type)
			}
			if matches(event) {
				return event
			}
			event.Release()
		case <-deadline.C:
			t.Fatal("timed out waiting for manager event")
		}
	}
}

func managerWaitUpBeforePacket(t *testing.T, manager *Manager, id transport.PeerID) transport.Event {
	t.Helper()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case event, ok := <-manager.Events():
			if !ok {
				t.Fatal("manager Events closed while waiting for SessionUp")
			}
			if event.PeerID != (transport.PeerID{}) && event.Incarnation == 0 {
				event.Release()
				t.Fatalf("peer-scoped event %v omitted incarnation", event.Type)
			}
			if event.PeerID != id {
				event.Release()
				continue
			}
			switch event.Type {
			case transport.EventSessionUp:
				return event
			case transport.EventPacket, transport.EventPacketBatch:
				event.Release()
				t.Fatal("packet event overtook its generation's SessionUp event")
			}
			event.Release()
		case <-deadline.C:
			t.Fatal("timed out waiting for ordered SessionUp")
		}
	}
}

func managerCurrentActive(t *testing.T, manager *Manager, id transport.PeerID) *activeSession {
	t.Helper()
	manager.mu.Lock()
	peer := manager.peers[id]
	manager.mu.Unlock()
	if peer == nil {
		t.Fatal("active peer is absent")
	}
	peer.mu.Lock()
	active := peer.active
	peer.mu.Unlock()
	if active == nil {
		t.Fatal("peer has no active session")
	}
	return active
}

func managerPeerSnapshot(t *testing.T, metrics *Metrics, id transport.PeerID) PeerMetricsSnapshot {
	t.Helper()
	for _, peer := range metrics.Snapshot().Peers {
		if peer.PeerID == id {
			return peer
		}
	}
	t.Fatalf("metrics for peer %x are absent", id)
	return PeerMetricsSnapshot{}
}

func managerWaitPeerMetrics(t *testing.T, metrics *Metrics, id transport.PeerID, matches func(PeerMetricsSnapshot) bool) PeerMetricsSnapshot {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		snapshot := managerPeerSnapshot(t, metrics, id)
		if matches(snapshot) {
			return snapshot
		}
		time.Sleep(5 * time.Millisecond)
	}
	snapshot := managerPeerSnapshot(t, metrics, id)
	t.Fatalf("timed out waiting for peer metrics: %+v", snapshot)
	return PeerMetricsSnapshot{}
}

func managerWaitCapsuleState(t *testing.T, active *activeSession, matches func(connectip.CapsuleStateSnapshot) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if matches(active.capsules.Snapshot()) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for capsule state: %#v", active.capsules.Snapshot())
}
