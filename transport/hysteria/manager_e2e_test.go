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

	quic "github.com/apernet/quic-go"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/fec"
	"github.com/syx0310/hysteriaguard/transport/hysteria/pmtu"
	"github.com/syx0310/hysteriaguard/transport/hysteria/session"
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

func TestManagerCompleteL3PacketsOverQUICDatagrams(t *testing.T) {
	stack := newManagerLoopbackStack(t)
	stack.start(t)
	managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)

	warmManagerPath(t, stack)

	clientBefore := managerWaitPeerMetrics(t, stack.client.Metrics(), stack.serverPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.Active
	})
	serverBefore := managerWaitPeerMetrics(t, stack.server.Metrics(), stack.clientPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.Active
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
		managerAwaitSignal(t, released[index], fmt.Sprintf("packet %d send release", index))
	}

	var received [][]byte
	for len(received) < len(packets) {
		event := managerWaitEvent(t, stack.server, func(event transport.Event) bool {
			return event.PeerID == stack.clientPeerID && managerEventIsPacket(event)
		})
		for _, packet := range managerEventPackets(event) {
			if packet.Headroom() != transport.PacketHeadroom {
				t.Fatalf("received L3 headroom = %d, want %d", packet.Headroom(), transport.PacketHeadroom)
			}
			received = append(received, append([]byte(nil), packet.Bytes()...))
		}
		event.Release()
	}
	if !equalPacketSet(received, packets) {
		t.Fatalf("received L3 matrix = %x, want %x", received, packets)
	}

	wantCount := uint64(len(packets))
	var wantBytes uint64
	for _, packet := range packets {
		wantBytes += uint64(len(packet))
	}
	clientAfter := managerWaitPeerMetrics(t, stack.client.Metrics(), stack.serverPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.TxPackets >= clientBefore.TxPackets+wantCount && snapshot.TxBytes >= clientBefore.TxBytes+wantBytes
	})
	serverAfter := managerWaitPeerMetrics(t, stack.server.Metrics(), stack.clientPeerID, func(snapshot PeerMetricsSnapshot) bool {
		return snapshot.RxPackets >= serverBefore.RxPackets+wantCount && snapshot.RxBytes >= serverBefore.RxBytes+wantBytes
	})
	if clientAfter.TxBytes-clientBefore.TxBytes != wantBytes || serverAfter.RxBytes-serverBefore.RxBytes != wantBytes {
		t.Fatalf("sent and received byte counts = %d, %d, want %d", clientAfter.TxBytes-clientBefore.TxBytes, serverAfter.RxBytes-serverBefore.RxBytes, wantBytes)
	}
}

func TestManagerReceivedPacketSurvivesStopUntilReleased(t *testing.T) {
	stack := newManagerLoopbackStack(t)
	stack.start(t)
	managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)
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
	if err := stack.client.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := stack.server.Stop(); err != nil {
		t.Fatal(err)
	}
	received := managerSingleEventPacket(t, event)
	if !bytes.Equal(received.Bytes(), packetBytes) {
		t.Fatalf("packet after stop = %x, want %x", received.Bytes(), packetBytes)
	}
	event.Release()
	if !received.Released() {
		t.Fatal("event release left the packet live")
	}
}

func TestManagerDefaultCongestionWindowObservedEndToEnd(t *testing.T) {
	stack := newManagerLoopbackStack(t)
	stack.start(t)
	managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)

	serverActive := managerCurrentActive(t, stack.server, stack.clientPeerID)
	clientActive := managerCurrentActive(t, stack.client, stack.serverPeerID)
	for role, active := range map[string]*activeSession{"server": serverActive, "client": clientActive} {
		if active.controller == nil {
			t.Fatalf("%s did not install the default BBR controller", role)
		}
		if window, observed := active.currentCongestionWindow(); !observed || window <= 0 {
			t.Fatalf("%s BBR CWND = %d, observed=%v", role, window, observed)
		}
	}
	if snapshot := managerPeerSnapshot(t, stack.server.Metrics(), stack.clientPeerID); !snapshot.Active || snapshot.CWNDBytes <= 0 {
		t.Fatalf("server published BBR SessionUp before CWND: %+v", snapshot)
	}
	if snapshot := managerPeerSnapshot(t, stack.client.Metrics(), stack.serverPeerID); !snapshot.Active || snapshot.CWNDBytes <= 0 {
		t.Fatalf("client published BBR SessionUp before CWND: %+v", snapshot)
	}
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

func TestRemovePeerCancelsAndJoinsSessionSetup(t *testing.T) {
	for _, role := range []string{"dial", "accept"} {
		t.Run(role, func(t *testing.T) {
			stack := newManagerLoopbackStack(t)
			manager, id := stack.client, stack.serverPeerID
			if role == "accept" {
				manager, id = stack.server, stack.clientPeerID
			}
			peer := manager.activePeer(id)
			entered, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			t.Cleanup(unblock)
			manager.currentDatagramSize = func(s *session.Session) (*quic.DatagramTooLargeError, error) {
				close(entered)
				<-release
				return s.CurrentDatagramSizeError()
			}
			stack.start(t)
			managerAwaitSignal(t, entered, "session setup")
			removed := make(chan error, 1)
			go func() { removed <- manager.RemovePeer(id) }()
			managerAwaitSignal(t, peer.lifetime.Done(), "peer cancellation")
			select {
			case err := <-removed:
				t.Fatalf("RemovePeer returned before setup joined: %v", err)
			case <-time.After(20 * time.Millisecond):
			}
			unblock()
			select {
			case err := <-removed:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("RemovePeer did not join session setup")
			}
			if failures := peer.metrics.sessionFailures.Load(); failures != 0 {
				t.Fatalf("ordinary setup cancellation counted as %d failures", failures)
			}
		})
	}
}

func TestManagerSynchronizesPathMTUWithoutProbeDatagrams(t *testing.T) {
	stack := newManagerLoopbackStack(t)
	const deviceMTU = 1420
	var simulatedPayload atomic.Int64
	// Start at a payload whose inner ceiling already satisfies 1280B IPv6 while
	// FEC safe ceiling remains below 1280B, so no startup wake datagrams are needed.
	simulatedPayload.Store(1290)
	var queries atomic.Int64
	stack.client.currentDatagramSize = func(s *session.Session) (*quic.DatagramTooLargeError, error) {
		queries.Add(1)
		if _, err := s.CurrentDatagramSizeError(); err != nil {
			return nil, err
		}
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: simulatedPayload.Load()}, nil
	}
	stack.server.currentDatagramSize = func(s *session.Session) (*quic.DatagramTooLargeError, error) {
		if _, err := s.CurrentDatagramSizeError(); err != nil {
			return nil, err
		}
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: simulatedPayload.Load()}, nil
	}
	stack.client.options.PMTUConfig = pmtu.Config{}
	stack.client.options.ReprobeInterval = 20 * time.Millisecond
	device := transport.DeviceConfig{MaxInnerPacketSize: deviceMTU, TUNBatchSize: 8, RunGeneration: 1}
	for _, manager := range []*Manager{stack.server, stack.client} {
		if err := manager.Start(context.Background(), device); err != nil {
			t.Fatal(err)
		}
	}
	managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	up := managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)
	client := managerCurrentActive(t, stack.client, stack.serverPeerID)
	server := managerCurrentActive(t, stack.server, stack.clientPeerID)
	if up.InnerMTU != 1281 || client.fecMaxInner.Load() != 1290-1-1-7-fec.MaxDatagramOverhead {
		t.Fatalf("initial inner/FEC MTU = %d/%d", up.InnerMTU, client.fecMaxInner.Load())
	}
	deadline := time.Now().Add(2 * time.Second)
	for queries.Load() < 4 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if queries.Load() < 4 {
		t.Fatal("idle local ceiling was not sampled")
	}
	// A PMTU probe uses an unregistered context ID, counted by the peer.
	for _, active := range []*activeSession{client, server} {
		if got := active.session.DatagramStats().UnknownContextDrops; got != 0 {
			t.Fatalf("received %d startup/idle probe datagrams", got)
		}
	}
	simulatedPayload.Store(1380)
	if err := stack.client.ReprobePeer(stack.serverPeerID); err != nil {
		t.Fatal(err)
	}
	changed := managerWaitEvent(t, stack.client, func(event transport.Event) bool {
		return event.Type == transport.EventPathMTUChanged && event.InnerMTU > up.InnerMTU
	})
	want := 1380 - 1 - 1 - 7 - fec.MaxDatagramOverhead
	if changed.InnerMTU != want || client.fecMaxInner.Load() != int64(want) ||
		client.peer.metrics.innerMTU.Load() != int64(want) {
		t.Fatalf("promoted event/FEC/gauge MTU = %d/%d/%d, want %d", changed.InnerMTU, client.fecMaxInner.Load(), client.peer.metrics.innerMTU.Load(), want)
	}
}

func TestManagerBackgroundMinimumMTUVerification(t *testing.T) {
	t.Run("DisablePMTUD fails fast when ceiling below 1280", func(t *testing.T) {
		packetConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = packetConn.Close() })
		cert, key, pin := managerServerIdentity(t)
		port := packetConn.LocalAddr().(*net.UDPAddr).Port

		serverRaw := managerRawLoopbackConfig(t, true, port, cert, key, pin)
		serverRaw.Interface.DisablePMTUD = true
		clientRaw := managerRawLoopbackConfig(t, false, port, cert, key, pin)
		clientRaw.Interface.DisablePMTUD = true

		serverRes := resolveLoopbackRaw(t, serverRaw)
		clientRes := resolveLoopbackRaw(t, clientRaw)
		serverPeerID := transport.PeerID(clientRes.Peers()[0].PeerID())
		clientPeerID := transport.PeerID(serverRes.Peers()[0].PeerID())

		server, err := NewManager(serverRes, Options{
			ListenPacket: func(context.Context, string, string) (net.PacketConn, error) { return packetConn, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = server.Close() })
		client, err := NewManager(clientRes, Options{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })

		if err := server.AddPeer(clientPeerID, transport.PeerConfig{TxQueueBytes: config.DefaultQueueBytes, Incarnation: 1}); err != nil {
			t.Fatal(err)
		}
		if err := client.AddPeer(serverPeerID, transport.PeerConfig{TxQueueBytes: config.DefaultQueueBytes, Incarnation: 1}); err != nil {
			t.Fatal(err)
		}
		device := transport.DeviceConfig{MaxInnerPacketSize: 1400, TUNBatchSize: 8, RunGeneration: 1}
		if err := server.Start(context.Background(), device); err != nil {
			t.Fatal(err)
		}
		if err := client.Start(context.Background(), device); err != nil {
			t.Fatal(err)
		}
		snap := managerWaitPeerMetrics(t, client.Metrics(), serverPeerID, func(s PeerMetricsSnapshot) bool {
			return s.SessionFailures >= 1
		})
		if snap.Active || snap.SessionStarts != 0 {
			t.Fatalf("DisablePMTUD session unexpectedly activated: %+v", snap)
		}
	})

	t.Run("stuck below 1280 closes CONNECT-IP stream with ErrMinimumMTUUnavailable", func(t *testing.T) {
		stack := newManagerLoopbackStack(t)
		stack.client.currentDatagramSize = func(s *session.Session) (*quic.DatagramTooLargeError, error) {
			if _, err := s.CurrentDatagramSizeError(); err != nil {
				return nil, err
			}
			// Simulate outer_mtu=1320 (inner ceiling ~1230 < 1280).
			return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1240}, nil
		}
		stack.client.options.PMTUConfig = pmtu.Config{
			MinimumInnerMTU: pmtu.MinimumIPv6InnerMTU,
			MaximumInnerMTU: 1400,
			RetryInterval:   15 * time.Millisecond,
			ProbeTimeout:    120 * time.Millisecond,
			MaxAttempts:     64,
		}
		device := transport.DeviceConfig{MaxInnerPacketSize: 1400, TUNBatchSize: 8, RunGeneration: 1}
		for _, manager := range []*Manager{stack.server, stack.client} {
			if err := manager.Start(context.Background(), device); err != nil {
				t.Fatal(err)
			}
		}
		// SessionUp still arrives immediately for fast startup...
		managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)
		// ...then background verifier fails-close with ErrMinimumMTUUnavailable.
		down := managerWaitEvent(t, stack.client, func(event transport.Event) bool {
			return event.Type == transport.EventSessionDown
		})
		if !errors.Is(down.Err, pmtu.ErrMinimumMTUUnavailable) {
			t.Fatalf("SessionDown.Err = %v, want ErrMinimumMTUUnavailable", down.Err)
		}
	})

	t.Run("idle loopback verifies 1280 in background and delivers 1280B IPv6", func(t *testing.T) {
		stack := newManagerLoopbackStack(t)
		stack.client.options.PMTUConfig = pmtu.Config{}
		stack.server.options.PMTUConfig = pmtu.Config{}
		device := transport.DeviceConfig{MaxInnerPacketSize: 1400, TUNBatchSize: 8, RunGeneration: 1}
		for _, manager := range []*Manager{stack.server, stack.client} {
			if err := manager.Start(context.Background(), device); err != nil {
				t.Fatal(err)
			}
		}
		managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
		managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)

		// Without sending any traffic or keepalive, background verifier promotes MTU > 1280.
		changed := managerWaitEvent(t, stack.client, func(event transport.Event) bool {
			return event.Type == transport.EventPathMTUChanged && event.InnerMTU > pmtu.MinimumIPv6InnerMTU
		})
		if changed.InnerMTU <= pmtu.MinimumIPv6InnerMTU {
			t.Fatalf("promoted InnerMTU = %d", changed.InnerMTU)
		}

		// Build a 1280-byte IPv6 packet and verify immediate first-packet delivery.
		pkt := make([]byte, 1280)
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:6], uint16(len(pkt)-40))
		pkt[6] = 17 // UDP
		pkt[7] = 64
		copy(pkt[8:24], netip.MustParseAddr("fd00::2").AsSlice())
		copy(pkt[24:40], netip.MustParseAddr("fd00::1").AsSlice())
		binary.BigEndian.PutUint16(pkt[40:42], 50000)
		binary.BigEndian.PutUint16(pkt[42:44], 50001)
		binary.BigEndian.PutUint16(pkt[44:46], uint16(len(pkt)-40))

		if res := managerSendCurrent(stack.client, stack.serverPeerID, managerPacketFromBytes(t, pkt, nil)); !res.Accepted() {
			t.Fatalf("send 1280B IPv6 = %+v", res)
		}
		ev := managerWaitEvent(t, stack.server, managerEventIsPacket)
		got := managerSingleEventPacket(t, ev).Bytes()
		if !bytes.Equal(got, pkt) {
			t.Fatalf("1280B IPv6 mismatch: got len %d, want 1280", len(got))
		}
		ev.Release()
	})
}

func TestManagerConfigurationRejectsMasqueradeURLUserInfo(t *testing.T) {
	certificatePath, privateKeyPath, pin := managerServerIdentity(t)
	raw := managerRawLoopbackConfig(t, true, 443, certificatePath, privateKeyPath, pin)
	raw.Interface.MasqueradeURL = "https://user:secret@example.test/"
	if _, err := config.Resolve(raw, config.ResolveOptions{}); err == nil || !strings.Contains(err.Error(), "MasqueradeURL") {
		t.Fatalf("userinfo masquerade error = %v", err)
	}
}

// Exchange small data packets until DPLPMTUD grows the live ceiling to the
// full device MTU. Each send is acknowledged here by consuming the L3 event.
func warmManagerPath(t *testing.T, stack *managerLoopbackStack) {
	t.Helper()
	client := managerCurrentActive(t, stack.client, stack.serverPeerID)
	wire := managerIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 1, 0, 2}, []byte("warmup"))
	deadline := time.Now().Add(5 * time.Second)
	for client.fecMaxInner.Load() < 1280 {
		if time.Now().After(deadline) {
			t.Fatalf("FEC ceiling remained at %d", client.fecMaxInner.Load())
		}
		if result := managerSendCurrent(stack.client, stack.serverPeerID, managerPacketFromBytes(t, wire, nil)); !result.Accepted() {
			t.Fatalf("send warmup packet: %+v", result)
		}
		event := managerWaitEvent(t, stack.server, managerEventIsPacket)
		event.Release()
		time.Sleep(10 * time.Millisecond)
	}
}

func newManagerLoopbackStack(t *testing.T) *managerLoopbackStack {
	t.Helper()
	packetConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	certificatePath, privateKeyPath, pin := managerServerIdentity(t)
	port := packetConn.LocalAddr().(*net.UDPAddr).Port
	serverResolved := resolveLoopbackRaw(t, managerRawLoopbackConfig(t, true, port, certificatePath, privateKeyPath, pin))
	clientResolved := resolveLoopbackRaw(t, managerRawLoopbackConfig(t, false, port, certificatePath, privateKeyPath, pin))
	serverPeerID := transport.PeerID(clientResolved.Peers()[0].PeerID())
	clientPeerID := transport.PeerID(serverResolved.Peers()[0].PeerID())
	if serverPeerID != clientPeerID {
		t.Fatal("shared token yielded different peer IDs")
	}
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
	if err := stack.server.AddPeer(clientPeerID, transport.PeerConfig{TxQueueBytes: config.DefaultQueueBytes, Incarnation: 1}); err != nil {
		t.Fatal(err)
	}
	if err := stack.client.AddPeer(serverPeerID, transport.PeerConfig{TxQueueBytes: config.DefaultQueueBytes, Incarnation: 1}); err != nil {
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

func resolveLoopbackRaw(t *testing.T, raw *config.Config) *config.ResolvedConfig {
	t.Helper()
	resolved, err := config.Resolve(raw, config.ResolveOptions{LookupEnv: func(name string) (string, bool) {
		return " test#token;with\twhitespace ", name == "MANAGER_E2E_TOKEN"
	}})
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func managerRawLoopbackConfig(t *testing.T, server bool, port int, certPath, keyPath, pin string) *config.Config {
	t.Helper()
	var data string
	if server {
		data = fmt.Sprintf(`[Interface]
Name = hgs
Address = 10.1.0.1/24
ListenAddress = 127.0.0.1:%d
TLSCert = %s
TLSKey = %s

[Peer]
Token = env:MANAGER_E2E_TOKEN
AllowedIPs = 10.0.0.0/24, 2001:db8:10::/64
`, port, certPath, keyPath)
	} else {
		data = fmt.Sprintf(`[Interface]
Name = hgc
Address = 10.0.0.1/24

[Peer]
Endpoint = 127.0.0.1:%d
ServerName = localhost
Insecure = true
SPKIPin = %s
Token = env:MANAGER_E2E_TOKEN
AllowedIPs = 10.1.0.0/24, 2001:db8:11::/64
`, port, pin)
	}
	cfg, err := config.Load([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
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
