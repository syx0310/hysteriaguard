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
	const backoff = 80 * time.Millisecond
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	cert, key, pin := managerServerIdentity(t)
	port := socket.LocalAddr().(*net.UDPAddr).Port
	jitter := new(backoffReadCounter)
	makeManager := func(server bool, remoteID transport.PeerID) (*Manager, *config.Config) {
		t.Helper()
		raw := managerRawLoopbackConfig(t, server, port, cert, key, pin, "", false)
		raw.Transport.KeepAlive = 0
		raw.Transport.DisableKeepAlive = true
		raw.Transport.IdleTimeout = config.Duration(idle)
		raw.Peers[0].ReconnectMin = config.Duration(backoff)
		raw.Peers[0].ReconnectMax = config.Duration(backoff)
		options := Options{}
		if server {
			options.ListenPacket = func(context.Context, string, string) (net.PacketConn, error) { return socket, nil }
		} else {
			options.Rand = jitter
		}
		manager, err := NewManager(resolveLoopbackRaw(t, raw), options)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = manager.Close() })
		if err := manager.AddPeer(remoteID, transport.PeerConfig{TxQueueBytes: 1 << 16, Incarnation: 1}); err != nil {
			t.Fatal(err)
		}
		return manager, raw
	}

	stack := &managerLoopbackStack{
		clientPeerID: transport.PeerID(bytesToID(32)), serverPeerID: transport.PeerID(bytesToID(31)),
		clientRun: 1, serverRun: 1,
	}
	stack.server, _ = makeManager(true, stack.clientPeerID)
	client, raw := makeManager(false, stack.serverPeerID)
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
		time.Sleep(4 * backoff)
		metrics := managerPeerSnapshot(t, client.Metrics(), stack.serverPeerID)
		if metrics.Active || metrics.SessionStarts != wantStarts || metrics.Reconnects != wantStarts-1 ||
			metrics.SessionFailures != 0 || jitter.calls.Load() != 0 {
			t.Fatalf("after idle: starts=%d reconnects=%d failures=%d active=%v backoff calls=%d",
				metrics.SessionStarts, metrics.Reconnects, metrics.SessionFailures, metrics.Active, jitter.calls.Load())
		}
		if drops := metrics.CONNECTIPDatagram.UnknownContextDrops; drops != 0 {
			t.Fatalf("idle peer received %d unexpected context datagrams", drops)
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
	raw.Transport.DisableKeepAlive = false
	raw.Transport.KeepAlive = config.Duration(idle / 5)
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
