// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport"
)

type backoffReadCounter struct{ calls atomic.Int32 }

func (r *backoffReadCounter) Read(data []byte) (int, error) {
	r.calls.Add(1)
	clear(data)
	return len(data), nil
}

func TestDormantDialerWakesOnPacketAndKeepAliveReload(t *testing.T) {
	const idle = 350 * time.Millisecond
	const backoff = time.Second
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	cert, key, pin := managerServerIdentity(t)
	port := socket.LocalAddr().(*net.UDPAddr).Port
	jitter := new(backoffReadCounter)
	makeManager := func(server bool, remoteID *transport.PeerID) (*Manager, *config.Config) {
		t.Helper()
		raw := managerRawLoopbackConfig(t, server, port, cert, key, pin)
		raw.Interface.IdleTimeout = config.Duration(idle)
		options := Options{}
		if server {
			options.ListenPacket = func(context.Context, string, string) (net.PacketConn, error) { return socket, nil }
		} else {
			options.Rand = jitter
		}
		resolved := resolveLoopbackRaw(t, raw)
		*remoteID = transport.PeerID(resolved.Peers()[0].PeerID())
		manager, err := NewManager(resolved, options)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = manager.Close() })
		if err := manager.AddPeer(*remoteID, transport.PeerConfig{TxQueueBytes: config.DefaultQueueBytes, Incarnation: 1}); err != nil {
			t.Fatal(err)
		}
		return manager, raw
	}

	stack := &managerLoopbackStack{

		clientRun: 1, serverRun: 1,
	}
	stack.server, _ = makeManager(true, &stack.clientPeerID)
	client, raw := makeManager(false, &stack.serverPeerID)
	stack.client = client
	stack.start(t)
	managerWaitUpBeforePacket(t, client, stack.serverPeerID)
	managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	waitParked := func(wantStarts uint64) {
		t.Helper()
		event := managerWaitEvent(t, client, func(event transport.Event) bool {
			return event.Type == transport.EventSessionDown
		})
		var idleErr *quic.IdleTimeoutError
		if !errors.As(event.Err, &idleErr) {
			t.Fatalf("session down error = %v", event.Err)
		}
		// A redial using the ordinary backoff would occur within 1.5 intervals.
		time.Sleep(2 * backoff)
		metrics := managerPeerSnapshot(t, client.Metrics(), stack.serverPeerID)
		if metrics.Active || metrics.SessionStarts != wantStarts || metrics.Reconnects != wantStarts-1 ||
			metrics.SessionFailures != 0 || jitter.calls.Load() != 0 {
			t.Fatalf("after idle: starts=%d reconnects=%d failures=%d active=%v backoff calls=%d",
				metrics.SessionStarts, metrics.Reconnects, metrics.SessionFailures, metrics.Active, jitter.calls.Load())
		}
		// Wait briefly for one-shot background 1280B verification to finish if needed;
		// once verified, idle peers must not receive continuous keepalive/probe traffic.
		if drops := metrics.CONNECTIPDatagram.UnknownContextDrops; drops > wantStarts*2 {
			t.Fatalf("idle peer received %d unexpected context datagrams across %d starts", drops, wantStarts)
		}
	}

	waitParked(1)
	want := managerIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 1, 0, 2}, []byte("wake up"))
	if result := managerSendCurrent(client, stack.serverPeerID, managerPacketFromBytes(t, want, nil)); !result.Accepted() {
		t.Fatalf("enqueue while dormant = %+v", result)
	}
	managerWaitUpBeforePacket(t, client, stack.serverPeerID)
	event := managerWaitEvent(t, stack.server, managerEventIsPacket)
	if got := managerSingleEventPacket(t, event).Bytes(); !bytes.Equal(got, want) {
		t.Fatalf("queued wakeup packet = %x, want %x", got, want)
	}
	event.Release()

	waitParked(2)
	raw.Peers[0].PersistentKeepalive = config.Duration(idle / 5)
	if err := client.ReloadConfig(resolveLoopbackRaw(t, raw)); err != nil {
		t.Fatal(err)
	}
	managerWaitUpBeforePacket(t, client, stack.serverPeerID)
	time.Sleep(2 * idle)
	metrics := managerPeerSnapshot(t, client.Metrics(), stack.serverPeerID)
	if !metrics.Active || metrics.SessionStarts != 3 || metrics.Reconnects != 2 ||
		metrics.SessionFailures != 0 || jitter.calls.Load() != 0 {
		t.Fatalf("after keepalive reload: starts=%d reconnects=%d failures=%d active=%v backoff calls=%d",
			metrics.SessionStarts, metrics.Reconnects, metrics.SessionFailures, metrics.Active, jitter.calls.Load())
	}
}

func TestDormantWakeupDeliversFirstBulkUDPPacketAfterRedialDelay(t *testing.T) {
	const idle = 300 * time.Millisecond
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	cert, key, pin := managerServerIdentity(t)
	port := socket.LocalAddr().(*net.UDPAddr).Port

	var dialAttempts atomic.Int32
	makeManager := func(server bool, remoteID *transport.PeerID) *Manager {
		t.Helper()
		raw := managerRawLoopbackConfig(t, server, port, cert, key, pin)
		raw.Interface.IdleTimeout = config.Duration(idle)
		options := Options{}
		if server {
			options.ListenPacket = func(context.Context, string, string) (net.PacketConn, error) { return socket, nil }
		} else {
			options.ListenPacket = func(ctx context.Context, network, address string) (net.PacketConn, error) {
				if dialAttempts.Add(1) >= 2 {
					select {
					case <-time.After(650 * time.Millisecond):
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return net.ListenPacket(network, address)
			}
		}
		resolved := resolveLoopbackRaw(t, raw)
		*remoteID = transport.PeerID(resolved.Peers()[0].PeerID())
		manager, err := NewManager(resolved, options)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = manager.Close() })
		if err := manager.AddPeer(*remoteID, transport.PeerConfig{TxQueueBytes: config.DefaultQueueBytes, Incarnation: 1}); err != nil {
			t.Fatal(err)
		}
		return manager
	}

	stack := &managerLoopbackStack{clientRun: 1, serverRun: 1}
	stack.server = makeManager(true, &stack.clientPeerID)
	stack.client = makeManager(false, &stack.serverPeerID)
	stack.start(t)
	managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)
	managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)

	// Wait until the idle session parks dormant.
	down := managerWaitEvent(t, stack.client, func(event transport.Event) bool {
		return event.Type == transport.EventSessionDown
	})
	var idleErr *quic.IdleTimeoutError
	if !errors.As(down.Err, &idleErr) {
		t.Fatalf("session down error = %v, want IdleTimeoutError", down.Err)
	}

	// Build an ordinary non-DNS/non-NTP UDP packet (classified as bulk, port 50000->50001).
	udpPayload := make([]byte, 120)
	udpPayload[0], udpPayload[1] = 0xC3, 0x50 // src port 50000
	udpPayload[2], udpPayload[3] = 0xC3, 0x51 // dst port 50001
	udpPayload[4], udpPayload[5] = 0, byte(len(udpPayload))
	copy(udpPayload[8:], []byte("first-dormant-udp-packet"))
	want := managerIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 1, 0, 2}, udpPayload)

	if result := managerSendCurrent(stack.client, stack.serverPeerID, managerPacketFromBytes(t, want, nil)); !result.Accepted() {
		t.Fatalf("enqueue waking UDP packet = %+v", result)
	}
	managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)
	event := managerWaitEvent(t, stack.server, managerEventIsPacket)
	if got := managerSingleEventPacket(t, event).Bytes(); !bytes.Equal(got, want) {
		t.Fatalf("first waking UDP packet = %x, want %x", got, want)
	}
	event.Release()
	metrics := managerPeerSnapshot(t, stack.client.Metrics(), stack.serverPeerID)
	if metrics.StaleDrops != 0 {
		t.Fatalf("client StaleDrops = %d, want 0 after 650ms dormant redial", metrics.StaleDrops)
	}
}
