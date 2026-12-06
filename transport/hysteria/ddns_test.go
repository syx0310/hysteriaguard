// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport"
)

type mutableDNSResolver struct {
	mu    sync.Mutex
	addrs []netip.Addr
	err   error
	calls atomic.Int64
}

func (r *mutableDNSResolver) setAddrs(addrs ...netip.Addr) {
	r.mu.Lock()
	r.addrs = append([]netip.Addr(nil), addrs...)
	r.err = nil
	r.mu.Unlock()
}

func (r *mutableDNSResolver) setError(err error) {
	r.mu.Lock()
	r.err = err
	r.mu.Unlock()
}

func (r *mutableDNSResolver) LookupNetIP(_ context.Context, _ string, _ string) ([]netip.Addr, error) {
	r.calls.Add(1)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	return append([]netip.Addr(nil), r.addrs...), nil
}

func listenDualLoopbackSamePort(t *testing.T) (sockV4, sockV6 net.PacketConn, secondAddr netip.Addr, port int) {
	t.Helper()
	s4, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port = s4.LocalAddr().(*net.UDPAddr).Port
	if s2, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.2:%d", port)); err == nil {
		t.Cleanup(func() {
			_ = s4.Close()
			_ = s2.Close()
		})
		return s4, s2, netip.MustParseAddr("127.0.0.2"), port
	}
	s6, err := net.ListenPacket("udp6", fmt.Sprintf("[::1]:%d", port))
	if err != nil {
		_ = s4.Close()
		t.Skipf("neither 127.0.0.2 nor [::1] available on port %d: %v", port, err)
	}
	t.Cleanup(func() {
		_ = s4.Close()
		_ = s6.Close()
	})
	return s4, s6, netip.MustParseAddr("::1"), port
}

func TestDDNSWatchdogSwitchesOnIPChangeAndSurvivesDNSFailure(t *testing.T) {
	sockA, sockB, addrB, port := listenDualLoopbackSamePort(t)
	addrA := netip.MustParseAddr("127.0.0.1")

	cert, key, pin := managerServerIdentity(t)
	serverARaw := managerRawLoopbackConfig(t, true, port, cert, key, pin)
	serverAResolved := resolveLoopbackRaw(t, serverARaw)
	clientPeerID := transport.PeerID(serverAResolved.Peers()[0].PeerID())

	makeServer := func(conn net.PacketConn) *Manager {
		t.Helper()
		mgr, err := NewManager(serverAResolved, Options{
			ListenPacket: func(context.Context, string, string) (net.PacketConn, error) { return conn, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mgr.Close() })
		if err := mgr.AddPeer(clientPeerID, transport.PeerConfig{TxQueueBytes: config.DefaultQueueBytes, Incarnation: 1}); err != nil {
			t.Fatal(err)
		}
		return mgr
	}

	serverA := makeServer(sockA)
	serverB := makeServer(sockB)

	resolver := &mutableDNSResolver{}
	resolver.setAddrs(addrA)

	clientRaw := managerRawLoopbackConfig(t, false, port, cert, key, pin)
	clientRaw.Peers[0].Endpoint = fmt.Sprintf("home.ddns.example:%d", port)
	clientRaw.Peers[0].ServerName = "127.0.0.1"
	clientRaw.Peers[0].DDNSInterval = config.DDNSInterval(5 * time.Second)
	clientResolved := resolveLoopbackRaw(t, clientRaw)
	serverPeerID := transport.PeerID(clientResolved.Peers()[0].PeerID())

	// Override resolved DDNSInterval via fast live check using ReresolvePeers and
	// a short 5s periodic interval.
	client, err := NewManager(clientResolved, Options{Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if err := client.AddPeer(serverPeerID, transport.PeerConfig{TxQueueBytes: config.DefaultQueueBytes, Incarnation: 1}); err != nil {
		t.Fatal(err)
	}

	devCfg := transport.DeviceConfig{MaxInnerPacketSize: 1280, TUNBatchSize: 32, RunGeneration: 1}
	if err := serverA.Start(context.Background(), devCfg); err != nil {
		t.Fatal(err)
	}
	if err := serverB.Start(context.Background(), devCfg); err != nil {
		t.Fatal(err)
	}
	if err := client.Start(context.Background(), devCfg); err != nil {
		t.Fatal(err)
	}

	managerWaitUpBeforePacket(t, client, serverPeerID)
	managerWaitUpBeforePacket(t, serverA, clientPeerID)

	// 1. Transient DNS outage must keep the active session alive without switches.
	resolver.setError(errors.New("temporary upstream DNS timeout"))
	results, err := client.ReresolvePeers(context.Background(), "", false)
	if err != nil || len(results) != 1 || results[0].Error == "" || results[0].Switched {
		t.Fatalf("expected non-fatal DNS failure result, got %+v, err=%v", results, err)
	}
	snap := managerPeerSnapshot(t, client.Metrics(), serverPeerID)
	if !snap.Active || snap.DDNSFailures == 0 || snap.DDNSSwitches != 0 {
		t.Fatalf("unexpected metrics after transient DNS failure: %+v", snap)
	}

	payloadA := managerIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 1, 0, 2}, []byte("still-on-A"))
	if res := managerSendCurrent(client, serverPeerID, managerPacketFromBytes(t, payloadA, nil)); !res.Accepted() {
		t.Fatalf("send on A after DNS failure = %+v", res)
	}
	evA := managerWaitEvent(t, serverA, managerEventIsPacket)
	if !bytes.Equal(managerSingleEventPacket(t, evA).Bytes(), payloadA) {
		t.Fatal("payload mismatch on serverA")
	}
	evA.Release()

	// 2. DDNS record updates from addrA -> addrB; periodic watchdog (5s) must
	// automatically switch client from serverA to serverB without manual action.
	resolver.setAddrs(addrB)
	managerWaitUpBeforePacket(t, serverB, clientPeerID)
	// Wait for client's reconnected SessionUp event.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		s := managerPeerSnapshot(t, client.Metrics(), serverPeerID)
		if s.DDNSSwitches >= 1 && s.SessionStarts >= 2 && s.Active {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	snap = managerPeerSnapshot(t, client.Metrics(), serverPeerID)
	if snap.DDNSSwitches < 1 || snap.SessionStarts < 2 || !snap.Active {
		t.Fatalf("watchdog did not switch to addrB: %+v", snap)
	}

	payloadB := managerIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 1, 0, 2}, []byte("now-on-B"))
	if res := managerSendCurrent(client, serverPeerID, managerPacketFromBytes(t, payloadB, nil)); !res.Accepted() {
		t.Fatalf("send on B = %+v", res)
	}
	evB := managerWaitEvent(t, serverB, managerEventIsPacket)
	if !bytes.Equal(managerSingleEventPacket(t, evB).Bytes(), payloadB) {
		t.Fatal("payload mismatch on serverB")
	}
	evB.Release()

	// 3. Explicit ReresolvePeers switch back to addrA immediately.
	resolver.setAddrs(addrA)
	encodedID := encodeTransportPeerID(serverPeerID)
	results, err = client.ReresolvePeers(context.Background(), encodedID[:8], false)
	if err != nil || len(results) != 1 || !results[0].Switched {
		t.Fatalf("explicit ReresolvePeers back to addrA failed: %+v, err=%v", results, err)
	}
	managerWaitUpBeforePacket(t, serverA, clientPeerID)
}

func TestDDNSNoPollingWhileDormant(t *testing.T) {
	sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sock.Close() })
	port := sock.LocalAddr().(*net.UDPAddr).Port

	cert, key, pin := managerServerIdentity(t)
	serverRaw := managerRawLoopbackConfig(t, true, port, cert, key, pin)
	serverRaw.Interface.IdleTimeout = config.Duration(350 * time.Millisecond)
	serverResolved := resolveLoopbackRaw(t, serverRaw)
	clientPeerID := transport.PeerID(serverResolved.Peers()[0].PeerID())

	server, err := NewManager(serverResolved, Options{
		ListenPacket: func(context.Context, string, string) (net.PacketConn, error) { return sock, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	if err := server.AddPeer(clientPeerID, transport.PeerConfig{TxQueueBytes: config.DefaultQueueBytes, Incarnation: 1}); err != nil {
		t.Fatal(err)
	}

	resolver := &mutableDNSResolver{}
	resolver.setAddrs(netip.MustParseAddr("127.0.0.1"))

	clientRaw := managerRawLoopbackConfig(t, false, port, cert, key, pin)
	clientRaw.Interface.IdleTimeout = config.Duration(350 * time.Millisecond)
	clientRaw.Peers[0].Endpoint = fmt.Sprintf("dormant.ddns.example:%d", port)
	clientRaw.Peers[0].ServerName = "127.0.0.1"
	clientRaw.Peers[0].DDNSInterval = config.DDNSInterval(5 * time.Second)
	clientResolved := resolveLoopbackRaw(t, clientRaw)
	serverPeerID := transport.PeerID(clientResolved.Peers()[0].PeerID())

	client, err := NewManager(clientResolved, Options{Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if err := client.AddPeer(serverPeerID, transport.PeerConfig{TxQueueBytes: config.DefaultQueueBytes, Incarnation: 1}); err != nil {
		t.Fatal(err)
	}

	devCfg := transport.DeviceConfig{MaxInnerPacketSize: 1280, TUNBatchSize: 32, RunGeneration: 1}
	if err := server.Start(context.Background(), devCfg); err != nil {
		t.Fatal(err)
	}
	if err := client.Start(context.Background(), devCfg); err != nil {
		t.Fatal(err)
	}

	managerWaitUpBeforePacket(t, client, serverPeerID)
	_ = managerWaitEvent(t, client, func(ev transport.Event) bool {
		return ev.Type == transport.EventSessionDown
	})
	callsAtDormant := resolver.calls.Load()
	time.Sleep(6200 * time.Millisecond)
	if got := resolver.calls.Load(); got != callsAtDormant {
		t.Fatalf("dormant peer polled DNS: calls=%d, want %d", got, callsAtDormant)
	}

	// Unforced ReresolvePeers with unchanged IP must NOT wake a dormant peer.
	res, err := client.ReresolvePeers(context.Background(), "", false)
	if err != nil || len(res) != 1 || res[0].Switched {
		t.Fatalf("unforced ReresolvePeers on dormant peer = %+v, err=%v", res, err)
	}
	time.Sleep(250 * time.Millisecond)
	if snap := managerPeerSnapshot(t, client.Metrics(), serverPeerID); snap.Active || snap.SessionStarts != 1 {
		t.Fatalf("unforced ReresolvePeers woke dormant peer: %+v", snap)
	}
}
