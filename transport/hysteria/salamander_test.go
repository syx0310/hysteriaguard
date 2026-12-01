// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport"
)

func TestManagerSalamanderRoundTripAndRotation(t *testing.T) {
	// Reserve the port until the first listener starts. Subsequent starts
	// reopen that same address through the production socket path.
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	port := socket.LocalAddr().(*net.UDPAddr).Port
	cert, key, pin := managerServerIdentity(t)
	stack := &managerLoopbackStack{
		serverRun: 1, clientRun: 1,
	}
	peerConfig := transport.PeerConfig{TxQueueBytes: config.DefaultQueueBytes, Incarnation: 1}
	create := func(server bool, peerID *transport.PeerID) (*Manager, *config.Config) {
		t.Helper()
		raw := managerRawLoopbackConfig(t, server, port, cert, key, pin)
		raw.Interface.Salamander = "first test key"
		options := Options{}
		if server {
			options.ListenPacket = func(context.Context, string, string) (net.PacketConn, error) { return socket, nil }
		} else {
			raw.Interface.Salamander = "different client default"
			raw.Peers[0].Salamander = "first test key"
		}
		resolved := resolveLoopbackRaw(t, raw)
		*peerID = transport.PeerID(resolved.Peers()[0].PeerID())
		m, err := NewManager(resolved, options)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		if err := m.AddPeer(*peerID, peerConfig); err != nil {
			t.Fatal(err)
		}
		return m, raw
	}
	var serverRaw, clientRaw *config.Config
	stack.server, serverRaw = create(true, &stack.clientPeerID)
	stack.client, clientRaw = create(false, &stack.serverPeerID)
	stack.start(t)
	managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)
	managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	active := managerCurrentActive(t, stack.client, stack.serverPeerID)
	if !active.session.FECNegotiated() {
		t.Fatal("FEC was not negotiated")
	}
	active.fecController.ObserveTransport(100, 10)
	exchange := func(from, to *Manager, id transport.PeerID, marker byte) {
		t.Helper()
		want := managerIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 1, 0, 2}, []byte{marker})
		if result := managerSendCurrent(from, id, managerPacketFromBytes(t, want, nil)); !result.Accepted() {
			t.Fatalf("Send = %+v", result)
		}
		event := managerWaitEvent(t, to, managerEventIsPacket)
		defer event.Release()
		if got := managerSingleEventPacket(t, event).Bytes(); !bytes.Equal(got, want) {
			t.Fatalf("received %x, want %x", got, want)
		}
	}
	exchange(stack.client, stack.server, stack.serverPeerID, 1)
	exchange(stack.server, stack.client, stack.clientPeerID, 2)
	managerWaitPeerMetrics(t, stack.client.Metrics(), stack.serverPeerID, func(s PeerMetricsSnapshot) bool { return s.FECShardsSent > 0 })

	for _, m := range []*Manager{stack.client, stack.server} {
		if err := m.Stop(); err != nil {
			t.Fatal(err)
		}
		m.socketMu.Lock()
		remaining := len(m.sockets)
		m.socketMu.Unlock()
		if remaining != 0 {
			t.Fatalf("%d sockets still registered after stop", remaining)
		}
	}
	serverRaw.Interface.Salamander = "rotated test key"
	if err := stack.server.ReloadConfig(resolveLoopbackRaw(t, serverRaw)); err != nil {
		t.Fatal(err)
	}
	if err := stack.server.UpdatePeer(stack.clientPeerID, peerConfig); err != nil {
		t.Fatal(err)
	}
	stack.server.options.ListenPacket = nil
	stack.serverRun++
	stack.clientRun++
	before := managerPeerSnapshot(t, stack.client.Metrics(), stack.serverPeerID)
	stack.start(t)
	deadline := time.After(15 * time.Second)
	for managerPeerSnapshot(t, stack.client.Metrics(), stack.serverPeerID).SessionFailures == before.SessionFailures {
		select {
		case <-deadline:
			t.Fatal("mismatched keys did not produce a handshake failure")
		case <-time.After(25 * time.Millisecond):
		}
	}
	if s := managerPeerSnapshot(t, stack.client.Metrics(), stack.serverPeerID); s.Active || s.SessionStarts != before.SessionStarts {
		t.Fatal("mismatched PSKs established a session")
	}

	if err := stack.client.Stop(); err != nil {
		t.Fatal(err)
	}
	clientRaw.Peers[0].Salamander = "rotated test key"
	if err := stack.client.ReloadConfig(resolveLoopbackRaw(t, clientRaw)); err != nil {
		t.Fatal(err)
	}
	if err := stack.client.UpdatePeer(stack.serverPeerID, peerConfig); err != nil {
		t.Fatal(err)
	}
	stack.clientRun++
	stack.start(t)
	managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)
	managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	exchange(stack.client, stack.server, stack.serverPeerID, 3)
}
