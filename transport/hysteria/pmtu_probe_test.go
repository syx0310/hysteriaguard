// SPDX-License-Identifier: MIT

package hysteria

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/pmtu"
	"github.com/syx0310/hysteriaguard/transport/hysteria/session"
)

// mtuDropPacketConn wraps a UDP net.PacketConn and silently drops outbound
// datagrams whose UDP payload exceeds maxPayload (simulating an intermediate
// router dropping DF=1 packets when outer path MTU is smaller than local NIC).
type mtuDropPacketConn struct {
	net.PacketConn
	maxPayload *atomic.Int64
}

func (c *mtuDropPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if limit := c.maxPayload.Load(); limit > 0 && int64(len(p)) > limit {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

func newCappedLoopbackStack(t *testing.T, udpPayloadCap *atomic.Int64, pmtuCfg pmtu.Config) *managerLoopbackStack {
	t.Helper()
	rawServerConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawServerConn.Close() })
	serverConn := &mtuDropPacketConn{PacketConn: rawServerConn, maxPayload: udpPayloadCap}

	cert, key, pin := managerServerIdentity(t)
	port := rawServerConn.LocalAddr().(*net.UDPAddr).Port
	serverRes := resolveLoopbackRaw(t, managerRawLoopbackConfig(t, true, port, cert, key, pin))
	clientRes := resolveLoopbackRaw(t, managerRawLoopbackConfig(t, false, port, cert, key, pin))

	serverPeerID := transport.PeerID(clientRes.Peers()[0].PeerID())
	clientPeerID := transport.PeerID(serverRes.Peers()[0].PeerID())

	server, err := NewManager(serverRes, Options{
		PMTUConfig:      pmtuCfg,
		ReprobeInterval: 25 * time.Millisecond,
		ListenPacket: func(context.Context, string, string) (net.PacketConn, error) {
			return serverConn, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })

	client, err := NewManager(clientRes, Options{
		PMTUConfig:      pmtuCfg,
		ReprobeInterval: 25 * time.Millisecond,
		ListenPacket: func(ctx context.Context, network, address string) (net.PacketConn, error) {
			lc := net.ListenConfig{}
			pc, err := lc.ListenPacket(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &mtuDropPacketConn{PacketConn: pc, maxPayload: udpPayloadCap}, nil
		},
	})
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

	return &managerLoopbackStack{
		server:       server,
		client:       client,
		serverPeerID: serverPeerID,
		clientPeerID: clientPeerID,
		serverPacket: serverConn,
	}
}

func TestPMTUProbeEchoRoundTripAndValidation(t *testing.T) {
	src := netip.MustParseAddr("fd00::1")
	dst := netip.MustParseAddr("fd00::2")
	const nonce = uint64(0x1122334455667788)

	req := buildPMTUProbeEcho(src, dst, icmpv6TypeEchoRequest, 7, nonce, pmtu.MinimumIPv6InnerMTU)
	if len(req) != 1280 {
		t.Fatalf("len(req) = %d, want 1280", len(req))
	}
	if _, err := connectip.ParseIPPacket(req, connectip.DefaultIPParseLimits()); err != nil {
		t.Fatalf("ParseIPPacket(req) failed: %v", err)
	}
	icmpType, seq, gotNonce, ok := parsePMTUProbeEcho(req)
	if !ok || icmpType != icmpv6TypeEchoRequest || seq != 7 || gotNonce != nonce {
		t.Fatalf("parsePMTUProbeEcho(req) = (%d, %d, %x, %v)", icmpType, seq, gotNonce, ok)
	}

	reply := buildPMTUProbeReply(req)
	if len(reply) != len(req) {
		t.Fatalf("len(reply) = %d, want %d", len(reply), len(req))
	}
	if _, err := connectip.ParseIPPacket(reply, connectip.DefaultIPParseLimits()); err != nil {
		t.Fatalf("ParseIPPacket(reply) failed: %v", err)
	}
	icmpType, seq, gotNonce, ok = parsePMTUProbeEcho(reply)
	if !ok || icmpType != icmpv6TypeEchoReply || seq != 7 || gotNonce != nonce {
		t.Fatalf("parsePMTUProbeEcho(reply) = (%d, %d, %x, %v)", icmpType, seq, gotNonce, ok)
	}

	bad := append([]byte(nil), req...)
	bad[len(bad)-1] ^= 0xff
	if _, _, _, ok := parsePMTUProbeEcho(bad); ok {
		t.Fatal("parsePMTUProbeEcho accepted corrupted checksum")
	}

	userPing := append([]byte(nil), req...)
	userPing[48] = 'X'
	userPing[42], userPing[43] = 0, 0
	binary.BigEndian.PutUint16(userPing[42:44], icmpv6Checksum(userPing[8:24], userPing[24:40], userPing[40:]))
	if _, _, _, ok := parsePMTUProbeEcho(userPing); ok {
		t.Fatal("parsePMTUProbeEcho intercepted non-HG ICMPv6 Echo")
	}
}

func TestManagerBorderline1280VerifiedViaICMPv6Echo(t *testing.T) {
	t.Run("borderline ceiling stays online when 1280B Echo succeeds", func(t *testing.T) {
		var capBytes atomic.Int64
		// outer IPv4 MTU = 1352 -> UDP payload limit = 1324 bytes.
		capBytes.Store(1324)
		cfg := pmtu.Config{
			MinimumInnerMTU: pmtu.MinimumIPv6InnerMTU,
			MaximumInnerMTU: 1400,
			RetryInterval:   15 * time.Millisecond,
			ProbeTimeout:    400 * time.Millisecond,
			MaxAttempts:     64,
		}
		stack := newCappedLoopbackStack(t, &capBytes, cfg)
		// Also pin currentDatagramSize to the exact borderline payload (1286)
		// observed on outer_mtu=1352 normal / outer_mtu=1360 Salamander.
		borderline := func(s *session.Session) (*quic.DatagramTooLargeError, error) {
			if _, err := s.CurrentDatagramSizeError(); err != nil {
				return nil, err
			}
			return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1286}, nil
		}
		stack.client.currentDatagramSize = borderline
		stack.server.currentDatagramSize = borderline

		device := transport.DeviceConfig{MaxInnerPacketSize: 1400, TUNBatchSize: 8, RunGeneration: 1}
		for _, manager := range []*Manager{stack.server, stack.client} {
			if err := manager.Start(context.Background(), device); err != nil {
				t.Fatal(err)
			}
		}

		managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
		managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)

		clientActive := managerCurrentActive(t, stack.client, stack.serverPeerID)
		if clientActive.initialProbeCeiling != 1277 {
			t.Fatalf("initialProbeCeiling = %d, want 1277", clientActive.initialProbeCeiling)
		}
		if clientActive.initialRawCeiling != 1284 {
			t.Fatalf("initialRawCeiling = %d, want 1284", clientActive.initialRawCeiling)
		}

		// Stay well past ProbeTimeout (400ms): must remain online with zero leaked probes.
		deadline := time.NewTimer(650 * time.Millisecond)
		defer deadline.Stop()
	drain:
		for {
			select {
			case ev := <-stack.client.Events():
				if ev.Type == transport.EventSessionDown {
					t.Fatalf("borderline 1280B session falsely closed: %v", ev.Err)
				}
				if ev.Type == transport.EventPacket || ev.Type == transport.EventPacketBatch {
					t.Fatalf("internal PMTU Echo probe leaked into client events: %+v", ev)
				}
			case ev := <-stack.server.Events():
				if ev.Type == transport.EventSessionDown {
					t.Fatalf("server borderline 1280B session falsely closed: %v", ev.Err)
				}
				if ev.Type == transport.EventPacket || ev.Type == transport.EventPacketBatch {
					t.Fatalf("internal PMTU Echo probe leaked into server events: %+v", ev)
				}
			case <-deadline.C:
				break drain
			}
		}

		snap := stack.client.Metrics().Snapshot()
		var gotPeer *PeerMetricsSnapshot
		for i := range snap.Peers {
			if snap.Peers[i].PeerID == stack.serverPeerID {
				gotPeer = &snap.Peers[i]
				break
			}
		}
		if gotPeer == nil || !gotPeer.Active || gotPeer.InnerMTU != 1280 {
			t.Fatalf("unexpected borderline peer snapshot after ProbeTimeout: %+v", gotPeer)
		}
	})

	t.Run("borderline ceiling closes when 1280B packets are dropped on the wire", func(t *testing.T) {
		var capBytes atomic.Int64
		// outer IPv4 MTU = 1320 -> UDP payload limit = 1292 bytes: QUIC 1280B
		// Initial handshake packets traverse, while 1280B inner IPv6 datagrams
		// (~1322B UDP payload) are dropped on the wire.
		capBytes.Store(1292)
		cfg := pmtu.Config{
			MinimumInnerMTU: pmtu.MinimumIPv6InnerMTU,
			MaximumInnerMTU: 1400,
			RetryInterval:   15 * time.Millisecond,
			ProbeTimeout:    300 * time.Millisecond,
			MaxAttempts:     64,
		}
		stack := newCappedLoopbackStack(t, &capBytes, cfg)
		// Spoof a borderline MaxDatagramPayloadSize=1286 so RawInnerPacketCeiling >= 1280
		// while the actual UDP path drops 1280B packets.
		stack.client.currentDatagramSize = func(s *session.Session) (*quic.DatagramTooLargeError, error) {
			if _, err := s.CurrentDatagramSizeError(); err != nil {
				return nil, err
			}
			return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1286}, nil
		}
		device := transport.DeviceConfig{MaxInnerPacketSize: 1400, TUNBatchSize: 8, RunGeneration: 1}
		for _, manager := range []*Manager{stack.server, stack.client} {
			if err := manager.Start(context.Background(), device); err != nil {
				t.Fatal(err)
			}
		}
		managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)
		down := managerWaitEvent(t, stack.client, func(ev transport.Event) bool {
			return ev.Type == transport.EventSessionDown
		})
		if !errors.Is(down.Err, pmtu.ErrMinimumMTUUnavailable) {
			t.Fatalf("SessionDown.Err = %v, want ErrMinimumMTUUnavailable", down.Err)
		}
	})
}

func TestManagerMidSessionPMTUDowngradeAndRecovery(t *testing.T) {
	var capBytes atomic.Int64
	capBytes.Store(1472) // outer IPv4 MTU = 1500
	cfg := pmtu.Config{
		MinimumInnerMTU: pmtu.MinimumIPv6InnerMTU,
		MaximumInnerMTU: 1360,
		RetryInterval:   15 * time.Millisecond,
		ProbeTimeout:    500 * time.Millisecond,
		MaxAttempts:     64,
	}
	stack := newCappedLoopbackStack(t, &capBytes, cfg)
	var simulatedPayload atomic.Int64
	simulatedPayload.Store(1400)
	querySize := func(s *session.Session) (*quic.DatagramTooLargeError, error) {
		if _, err := s.CurrentDatagramSizeError(); err != nil {
			return nil, err
		}
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: simulatedPayload.Load()}, nil
	}
	stack.client.currentDatagramSize = querySize
	stack.server.currentDatagramSize = querySize
	device := transport.DeviceConfig{MaxInnerPacketSize: 1360, TUNBatchSize: 8, RunGeneration: 1}
	for _, manager := range []*Manager{stack.server, stack.client} {
		if err := manager.Start(context.Background(), device); err != nil {
			t.Fatal(err)
		}
	}
	managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)

	clientActive := managerCurrentActive(t, stack.client, stack.serverPeerID)
	if got := clientActive.innerMTU.Load(); got != 1360 {
		t.Fatalf("initial innerMTU = %d, want 1360", got)
	}

	// 1. Direct syncPathMTU downward update when QUIC ceiling drops.
	simulatedPayload.Store(1320) // ProbeInnerPacketCeiling = 1311
	if err := stack.client.ReprobePeer(stack.serverPeerID); err != nil {
		t.Fatal(err)
	}
	downEv := managerWaitEvent(t, stack.client, func(ev transport.Event) bool {
		return ev.Type == transport.EventPathMTUChanged && ev.InnerMTU < 1360
	})
	if downEv.InnerMTU >= 1360 || downEv.InnerMTU < 1280 {
		t.Fatalf("downward syncPathMTU InnerMTU = %d, want in [1280, 1360)", downEv.InnerMTU)
	}

	// Restore ceiling to 1400 -> innerMTU returns to 1360.
	simulatedPayload.Store(1400)
	if err := stack.client.ReprobePeer(stack.serverPeerID); err != nil {
		t.Fatal(err)
	}
	managerWaitEvent(t, stack.client, func(ev transport.Event) bool {
		return ev.Type == transport.EventPathMTUChanged && ev.InnerMTU == 1360
	})

	// 2. Wait for real QUIC DPLPMTUD to pass 1360B on loopback before simulating
	// a silent router PMTU drop from 1500 (UDP 1472) -> 1380 (UDP 1352).
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if clientActive.probeRoundTripMTU(1360, 150*time.Millisecond) {
			break
		}
		_ = clientActive.session.WakePathMTUDiscovery(context.Background())
		time.Sleep(25 * time.Millisecond)
	}
	if !clientActive.probeRoundTripMTU(1360, 200*time.Millisecond) {
		t.Fatal("baseline 1360B Echo probe never succeeded before downgrade")
	}

	// Drop outer path MTU from 1500 to 1380 (UDP payload cap = 1352 bytes).
	capBytes.Store(1352)
	clientActive.runMidSessionPMTUReprobe(1360, false)
	recovered := int(clientActive.innerMTU.Load())
	if recovered < 1280 || recovered >= 1360 {
		t.Fatalf("recovered innerMTU = %d, want in [1280, 1360)", recovered)
	}
	// Verify recovered MTU actually traverses end-to-end.
	if !clientActive.probeRoundTripWithRetry(recovered, 2, 200*time.Millisecond) {
		t.Fatalf("recovered innerMTU %d failed end-to-end Echo verification", recovered)
	}
	// syncPathMTU must respect verifiedMaxMTU and not bump back up to 1360.
	clientActive.syncPathMTU()
	if got := int(clientActive.innerMTU.Load()); got != recovered {
		t.Fatalf("syncPathMTU overrode verified cap: got %d, want %d", got, recovered)
	}
	// Failed upward check must NOT knock innerMTU down to 1280.
	clientActive.runMidSessionPMTUReprobe(1360, true)
	if got := int(clientActive.innerMTU.Load()); got != recovered {
		t.Fatalf("failed upward check altered innerMTU: got %d, want %d", got, recovered)
	}

	// Lift outer MTU back to 1500 (UDP payload 1472) -> upward recovery restores 1360.
	capBytes.Store(1472)
	clientActive.runMidSessionPMTUReprobe(1360, true)
	if got := int(clientActive.innerMTU.Load()); got != 1360 {
		t.Fatalf("upward recovery innerMTU = %d, want 1360", got)
	}
	if got := clientActive.verifiedMaxMTU.Load(); got != 0 {
		t.Fatalf("verifiedMaxMTU = %d after full recovery, want 0", got)
	}
}

func TestManagerMidSessionPMTUDropBelow1280Closes(t *testing.T) {
	var capBytes atomic.Int64
	capBytes.Store(1472)
	cfg := pmtu.Config{
		MinimumInnerMTU: pmtu.MinimumIPv6InnerMTU,
		MaximumInnerMTU: 1360,
		RetryInterval:   15 * time.Millisecond,
		ProbeTimeout:    250 * time.Millisecond,
		MaxAttempts:     32,
	}
	stack := newCappedLoopbackStack(t, &capBytes, cfg)
	device := transport.DeviceConfig{MaxInnerPacketSize: 1360, TUNBatchSize: 8, RunGeneration: 1}
	for _, manager := range []*Manager{stack.server, stack.client} {
		if err := manager.Start(context.Background(), device); err != nil {
			t.Fatal(err)
		}
	}
	managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)
	managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)

	clientActive := managerCurrentActive(t, stack.client, stack.serverPeerID)
	// Wait until QUIC DPLPMTUD allows >= 1280B before simulating drop below 1280B.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if clientActive.probeRoundTripMTU(1280, 150*time.Millisecond) {
			break
		}
		_ = clientActive.session.WakePathMTUDiscovery(context.Background())
		time.Sleep(25 * time.Millisecond)
	}

	// Drop UDP payload cap to 1200B (small 64B probes pass, 1280B fails).
	capBytes.Store(1200)
	go clientActive.runMidSessionPMTUReprobe(1360, false)

	down := managerWaitEvent(t, stack.client, func(ev transport.Event) bool {
		return ev.Type == transport.EventSessionDown
	})
	if !errors.Is(down.Err, pmtu.ErrMinimumMTUUnavailable) {
		t.Fatalf("SessionDown.Err = %v, want ErrMinimumMTUUnavailable", down.Err)
	}
}

func TestManagerTailLargePacketDoesNotPreventDormantIdle(t *testing.T) {
	const idle = 900 * time.Millisecond
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	cert, key, pin := managerServerIdentity(t)
	port := socket.LocalAddr().(*net.UDPAddr).Port

	makeManager := func(server bool, remoteID *transport.PeerID) *Manager {
		t.Helper()
		raw := managerRawLoopbackConfig(t, server, port, cert, key, pin)
		raw.Interface.IdleTimeout = config.Duration(idle)
		options := Options{
			ReprobeInterval: 50 * time.Millisecond,
		}
		if server {
			options.ListenPacket = func(context.Context, string, string) (net.PacketConn, error) { return socket, nil }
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
	device := transport.DeviceConfig{MaxInnerPacketSize: 1360, TUNBatchSize: 8, RunGeneration: 1}
	for _, m := range []*Manager{stack.server, stack.client} {
		if err := m.Start(context.Background(), device); err != nil {
			t.Fatal(err)
		}
	}
	managerWaitUpBeforePacket(t, stack.client, stack.serverPeerID)
	managerWaitUpBeforePacket(t, stack.server, stack.clientPeerID)

	clientActive := managerCurrentActive(t, stack.client, stack.serverPeerID)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if clientActive.probeRoundTripMTU(1280, 100*time.Millisecond) {
			break
		}
		_ = clientActive.session.WakePathMTUDiscovery(context.Background())
		time.Sleep(20 * time.Millisecond)
	}

	// 1. Server sends one small packet to client so seenInnerRX becomes true.
	inboundSmall := managerIPv4Packet([4]byte{10, 1, 0, 2}, [4]byte{10, 0, 0, 2}, make([]byte, 64))
	if res := managerSendCurrent(stack.server, stack.clientPeerID, managerPacketFromBytes(t, inboundSmall, nil)); !res.Accepted() {
		t.Fatalf("server send small packet: %+v", res)
	}
	rxEv := managerWaitEvent(t, stack.client, managerEventIsPacket)
	rxEv.Release()

	// 2. Client sends a >= 1280B tail packet and both sides go silent.
	tailPayload := make([]byte, 1280-20)
	tailLarge := managerIPv4Packet([4]byte{10, 0, 0, 2}, [4]byte{10, 1, 0, 2}, tailPayload)
	if res := managerSendCurrent(stack.client, stack.serverPeerID, managerPacketFromBytes(t, tailLarge, nil)); !res.Accepted() {
		t.Fatalf("client send tail 1280B packet: %+v", res)
	}
	srvEv := managerWaitEvent(t, stack.server, managerEventIsPacket)
	srvEv.Release()

	// Simulate elapsed cooldown so a repeat probe would fire if stall state was not cleared.
	clientActive.lastReprobeAt.Store(1)

	down := managerWaitEvent(t, stack.client, func(ev transport.Event) bool {
		return ev.Type == transport.EventSessionDown
	})
	var idleErr *quic.IdleTimeoutError
	if !errors.As(down.Err, &idleErr) {
		t.Fatalf("SessionDown.Err = %v, want IdleTimeoutError", down.Err)
	}
}

type reject1280Outbound struct {
	active        *activeSession
	calls         atomic.Int64
	wakeDiscovery atomic.Int64
}

func (r *reject1280Outbound) SendPackets(_ context.Context, pkts [][]byte) (int, error) {
	if len(pkts) > 0 && len(pkts[0]) >= pmtu.MinimumIPv6InnerMTU {
		r.calls.Add(1)
		return 0, &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1200}
	}
	for _, pkt := range pkts {
		if _, _, _, ok := parsePMTUProbeEcho(pkt); ok {
			r.active.handleInboundPMTUProbe(buildPMTUProbeReply(pkt))
		}
	}
	return len(pkts), nil
}

func (r *reject1280Outbound) ProbeInnerPacketCeiling(*quic.DatagramTooLargeError) int { return 1190 }
func (r *reject1280Outbound) WakePathMTUDiscovery(context.Context) error {
	r.wakeDiscovery.Add(1)
	return nil
}
func (r *reject1280Outbound) Close() error { return nil }

func TestMidSessionPMTUReprobeThrottlesSynchronousSendRejection(t *testing.T) {
	cfg := pmtu.Config{
		MinimumInnerMTU: pmtu.MinimumIPv6InnerMTU,
		MaximumInnerMTU: 1360,
		RetryInterval:   40 * time.Millisecond,
		ProbeTimeout:    160 * time.Millisecond,
		MaxAttempts:     32,
	}
	resolved, peerID := managerTestConfig(t, nil)
	mgr, err := NewManager(resolved, Options{PMTUConfig: cfg})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wrapper := &reject1280Outbound{}
	active := &activeSession{
		manager:     mgr,
		peer:        &managedPeer{id: peerID},
		outbound:    wrapper,
		ctx:         ctx,
		cancel:      cancel,
		maxInnerMTU: 1360,
	}
	wrapper.active = active

	active.runMidSessionPMTUReprobe(1360, false)
	// 2 initial 1360B attempts + 4 initial 1280B attempts + throttled retries across 160ms (~4 attempts) + final check.
	if wakes := wrapper.wakeDiscovery.Load(); wakes < 3 || wakes > 6 {
		t.Fatalf("unexpected WakePathMTUDiscovery count in 160ms window: got %d, want 3..6", wakes)
	}
	if got := wrapper.calls.Load(); got < 9 || got > 16 {
		t.Fatalf("unexpected synchronous SendPackets rejections: got %d calls in 160ms", got)
	}
	if term := active.terminalErr.Load(); term == nil || !errors.Is(*term, pmtu.ErrMinimumMTUUnavailable) {
		t.Fatalf("terminalErr = %v, want ErrMinimumMTUUnavailable", term)
	}
}
