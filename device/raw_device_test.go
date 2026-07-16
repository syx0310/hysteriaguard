/* SPDX-License-Identifier: MIT */

package device

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/transport"
	"golang.zx2c4.com/wireguard/transport/transporttest"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

type rawTestTUN struct {
	outbound chan []byte
	inbound  chan []byte
	events   chan tun.Event
	closed   chan struct{}
	batch    int
	once     sync.Once
}

type blockingWriteTUN struct {
	*rawTestTUN
	writeStarted chan struct{}
	writeOnce    sync.Once
}

type closeErrorTUN struct {
	*rawTestTUN
	err error
}

func (t *closeErrorTUN) Close() error {
	_ = t.rawTestTUN.Close()
	return t.err
}

type faultTransportManager struct {
	transport.Manager
	addErr    error
	updateErr error
}

func (m *faultTransportManager) AddPeer(id transport.PeerID, config transport.PeerConfig) error {
	if m.addErr != nil {
		return m.addErr
	}
	return m.Manager.AddPeer(id, config)
}

func (m *faultTransportManager) UpdatePeer(id transport.PeerID, config transport.PeerConfig) error {
	if m.updateErr != nil {
		return m.updateErr
	}
	return m.Manager.UpdatePeer(id, config)
}

func (t *blockingWriteTUN) Write(_ [][]byte, _ int) (int, error) {
	t.writeOnce.Do(func() { close(t.writeStarted) })
	<-t.closed
	return 0, os.ErrClosed
}

func newRawTestTUN(batch int) *rawTestTUN {
	return &rawTestTUN{
		outbound: make(chan []byte, 16),
		inbound:  make(chan []byte, 16),
		events:   make(chan tun.Event, 16),
		closed:   make(chan struct{}),
		batch:    batch,
	}
}

func (t *rawTestTUN) File() *os.File { return nil }
func (t *rawTestTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	case packet := <-t.outbound:
		n := copy(bufs[0][offset:], packet)
		sizes[0] = n
		return 1, nil
	}
}
func (t *rawTestTUN) Write(bufs [][]byte, offset int) (int, error) {
	for i, buffer := range bufs {
		packet := append([]byte(nil), buffer[offset:]...)
		select {
		case <-t.closed:
			return i, os.ErrClosed
		case t.inbound <- packet:
		}
	}
	return len(bufs), nil
}
func (t *rawTestTUN) MTU() (int, error)        { return 1280, nil }
func (t *rawTestTUN) Name() (string, error)    { return "raw-test", nil }
func (t *rawTestTUN) Events() <-chan tun.Event { return t.events }
func (t *rawTestTUN) BatchSize() int           { return t.batch }
func (t *rawTestTUN) Close() error {
	t.once.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}

func ipv6Packet(source, destination netip.Addr, payload []byte) []byte {
	packet := make([]byte, 40+len(payload))
	packet[0] = 6 << 4
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(payload)))
	packet[6] = 17
	packet[7] = 64
	sourceBytes := source.As16()
	destinationBytes := destination.As16()
	copy(packet[8:24], sourceBytes[:])
	copy(packet[24:40], destinationBytes[:])
	copy(packet[40:], payload)
	return packet
}

func waitGeneration(t *testing.T, device *RawDevice, id transport.PeerID, want uint64) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if device.generationActive(id, want) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("generation %d did not become active", want)
}

func waitInnerMTU(t *testing.T, device *RawDevice, id transport.PeerID, want int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		_, innerMTU := device.activeSession(id)
		if innerMTU == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	_, got := device.activeSession(id)
	t.Fatalf("inner MTU = %d, want %d", got, want)
}

func receiveRawPacket(t *testing.T, device *rawTestTUN) []byte {
	t.Helper()
	select {
	case packet := <-device.inbound:
		return packet
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for TUN packet")
		return nil
	}
}

func expectNoRawPacket(t *testing.T, device *rawTestTUN) {
	t.Helper()
	select {
	case packet := <-device.inbound:
		t.Fatalf("unexpected TUN packet: %x", packet)
	case <-time.After(50 * time.Millisecond):
	}
}

func newRawDevicePair(t *testing.T) ([2]*RawDevice, [2]*rawTestTUN, [2]*transporttest.Manager, [2]transport.PeerID) {
	t.Helper()
	var devices [2]*RawDevice
	var tuns [2]*rawTestTUN
	var managers [2]*transporttest.Manager
	ids := [2]transport.PeerID{rawPeerID(1), rawPeerID(2)}
	ipv4 := [2]netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	ipv6 := [2]netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")}
	for i := range devices {
		tuns[i] = newRawTestTUN(4)
		managers[i] = transporttest.NewManager(transporttest.Options{})
		var err error
		devices[i], err = NewRawDevice(tuns[i], managers[i], NewLogger(LogLevelSilent, ""), RawDeviceConfig{
			MaxInnerPacketSize: 1500,
			InboundQueueBytes:  8192,
			InterfaceAddresses: []netip.Prefix{
				netip.PrefixFrom(ipv4[i], 24),
				netip.PrefixFrom(ipv6[i], 64),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		remote := i ^ 1
		if err := devices[i].AddPeer(ids[remote], RawPeerConfig{
			Transport: transport.PeerConfig{TxQueueBytes: 8192},
			OutboundRoutes: []netip.Prefix{
				netip.PrefixFrom(ipv4[remote], 32),
				netip.PrefixFrom(ipv6[remote], 128),
			},
			InboundSources: []netip.Prefix{
				netip.PrefixFrom(ipv4[remote], 32),
				netip.PrefixFrom(ipv6[remote], 128),
			},
			InboundRoutes: []RawInboundRoute{
				{Prefix: netip.PrefixFrom(ipv4[i], 32)},
				{Prefix: netip.PrefixFrom(ipv6[i], 128)},
			},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := managers[0].LinkPeer(ids[1], managers[1], ids[0]); err != nil {
		t.Fatal(err)
	}
	if err := managers[1].LinkPeer(ids[0], managers[0], ids[1]); err != nil {
		t.Fatal(err)
	}
	for i := range devices {
		if err := devices[i].Up(); err != nil {
			t.Fatal(err)
		}
		waitGeneration(t, devices[i], ids[i^1], 1)
	}
	t.Cleanup(func() {
		devices[0].Close()
		devices[1].Close()
	})
	return devices, tuns, managers, ids
}

func ipv4UDPPacket(source, destination netip.Addr, size int) []byte {
	packet := make([]byte, size)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(size))
	packet[8] = 64
	packet[9] = 17
	copy(packet[12:16], source.AsSlice())
	copy(packet[16:20], destination.AsSlice())
	return packet
}

func TestRawDevicePathMTUGeneratesICMPAndAllowsIncrease(t *testing.T) {
	devices, tuns, managers, ids := newRawDevicePair(t)
	device := devices[0]
	peerID := ids[1]
	managers[0].InjectEvent(transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPathMTUChanged, InnerMTU: 1280,
	})
	waitInnerMTU(t, device, peerID, 1280)
	managers[0].InjectEvent(transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPathMTUChanged, InnerMTU: 1279,
	})
	time.Sleep(10 * time.Millisecond)
	waitInnerMTU(t, device, peerID, 1280)

	oversized := ipv4UDPPacket(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 1400)
	tuns[0].outbound <- oversized
	response := receiveRawPacket(t, tuns[0])
	if len(response) < 28 || response[0]>>4 != 4 || response[9] != 1 || response[20] != 3 || response[21] != 4 {
		t.Fatalf("unexpected IPv4 PTB response: %x", response)
	}
	if got := binary.BigEndian.Uint16(response[26:28]); got != 1280 {
		t.Fatalf("advertised MTU = %d", got)
	}
	if got := netip.AddrFrom4([4]byte(response[12:16])); got.String() != "192.0.2.1" {
		t.Fatalf("ICMP source = %s", got)
	}
	expectNoRawPacket(t, tuns[1])

	managers[0].InjectEvent(transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPathMTUChanged, InnerMTU: 1500,
	})
	waitInnerMTU(t, device, peerID, 1500)
	tuns[0].outbound <- oversized
	if got := receiveRawPacket(t, tuns[1]); !bytes.Equal(got, oversized) {
		t.Fatalf("packet below increased ceiling changed: got %x want %x", got, oversized)
	}
}

func TestRawLocalAddressesPreserveHostsAndRejectUnsafeValues(t *testing.T) {
	ipv4, ipv6, err := rawLocalAddresses([]netip.Prefix{
		netip.MustParsePrefix("192.0.2.9/24"),
		netip.MustParsePrefix("2001:db8::9/64"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if ipv4.String() != "192.0.2.9" || ipv6.String() != "2001:db8::9" {
		t.Fatalf("local addresses = %s, %s", ipv4, ipv6)
	}
	for _, value := range []string{"0.0.0.0/0", "224.0.0.1/32", "::/0", "ff02::1/128", "::ffff:192.0.2.1/128"} {
		if _, _, err := rawLocalAddresses([]netip.Prefix{netip.MustParsePrefix(value)}); err == nil {
			t.Fatalf("unsafe interface address %s accepted", value)
		}
	}
}

func TestRawDeviceHandlesFirstOversizeRaceAndStaleEvent(t *testing.T) {
	devices, tuns, managers, ids := newRawDevicePair(t)
	device := devices[0]
	peerID := ids[1]
	oversized := ipv4UDPPacket(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 1400)
	var releases atomic.Int32
	buffer := make([]byte, transport.PacketHeadroom+len(oversized))
	copy(buffer[transport.PacketHeadroom:], oversized)
	packet, _ := transport.NewPacket(buffer, transport.PacketHeadroom, len(oversized), func() { releases.Add(1) })
	managers[0].InjectEvent(transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventOutboundPacketTooLarge, Packet: packet, InnerMTU: 1280,
	})
	response := receiveRawPacket(t, tuns[0])
	if response[20] != 3 || response[21] != 4 {
		t.Fatalf("first-race packet did not generate fragmentation needed: %x", response)
	}
	if releases.Load() != 1 {
		t.Fatalf("first-race packet released %d times", releases.Load())
	}
	waitInnerMTU(t, device, peerID, 1280)

	stale := transport.NewPacketCopy(oversized)
	managers[0].InjectEvent(transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 2,
		Type: transport.EventOutboundPacketTooLarge, Packet: stale, InnerMTU: 1280,
	})
	deadline := time.Now().Add(time.Second)
	for !stale.Released() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !stale.Released() {
		t.Fatal("stale oversize event packet was not released")
	}
	expectNoRawPacket(t, tuns[0])
}

func TestRawDeviceScopesPathMTUToSessionGeneration(t *testing.T) {
	devices, _, managers, ids := newRawDevicePair(t)
	device := devices[0]
	peerID := ids[1]
	managers[0].InjectEvent(transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPathMTUChanged, InnerMTU: 1280,
	})
	waitInnerMTU(t, device, peerID, 1280)
	managers[0].InjectEvent(transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 2,
		Type: transport.EventSessionUp,
	})
	waitGeneration(t, device, peerID, 2)
	if _, innerMTU := device.activeSession(peerID); innerMTU != 0 {
		t.Fatalf("replacement inherited old inner MTU %d", innerMTU)
	}
	managers[0].InjectEvent(transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPathMTUChanged, InnerMTU: 1400,
	})
	time.Sleep(10 * time.Millisecond)
	if _, innerMTU := device.activeSession(peerID); innerMTU != 0 {
		t.Fatalf("stale generation restored inner MTU %d", innerMTU)
	}
	managers[0].InjectEvent(transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 2,
		Type: transport.EventPathMTUChanged, InnerMTU: 1400,
	})
	waitInnerMTU(t, device, peerID, 1400)
}

func TestRawDevicePairIPv4AndIPv6(t *testing.T) {
	_, tuns, _, _ := newRawDevicePair(t)
	ipv4 := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	tuns[0].outbound <- ipv4
	if got := receiveRawPacket(t, tuns[1]); !bytes.Equal(got, ipv4) {
		t.Fatalf("IPv4 packet changed in transit:\n got %x\nwant %x", got, ipv4)
	}
	ipv6 := ipv6Packet(netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("2001:db8::1"), []byte("raw-ipv6"))
	tuns[1].outbound <- ipv6
	if got := receiveRawPacket(t, tuns[0]); !bytes.Equal(got, ipv6) {
		t.Fatalf("IPv6 packet changed in transit:\n got %x\nwant %x", got, ipv6)
	}
}

func TestRawDeviceDropsSpoofedAndOldGenerationPackets(t *testing.T) {
	devices, tuns, managers, ids := newRawDevicePair(t)
	valid := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	spoofed := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.9"))
	var spoofReleases atomic.Int32
	spoofBuffer := append([]byte(nil), spoofed...)
	spoofPacket, _ := transport.NewPacket(spoofBuffer, 0, len(spoofBuffer), func() { spoofReleases.Add(1) })
	managers[1].InjectEvent(transport.Event{PeerID: ids[0], RunGeneration: 1, Generation: 1, Type: transport.EventPacket, Packet: spoofPacket})
	expectNoRawPacket(t, tuns[1])
	if got := spoofReleases.Load(); got != 1 {
		t.Fatalf("spoofed packet released %d times, want 1", got)
	}

	if err := devices[1].Down(); err != nil {
		t.Fatal(err)
	}
	if err := devices[1].Up(); err != nil {
		t.Fatal(err)
	}
	waitGeneration(t, devices[1], ids[0], 2)
	var staleReleases atomic.Int32
	staleBuffer := append([]byte(nil), valid...)
	stalePacket, _ := transport.NewPacket(staleBuffer, 0, len(staleBuffer), func() { staleReleases.Add(1) })
	managers[1].InjectEvent(transport.Event{PeerID: ids[0], RunGeneration: 2, Generation: 1, Type: transport.EventPacket, Packet: stalePacket})
	expectNoRawPacket(t, tuns[1])
	if got := staleReleases.Load(); got != 1 {
		t.Fatalf("stale packet released %d times, want 1", got)
	}
}

func TestRawDeviceEnforcesInboundDestinationAndProtocol(t *testing.T) {
	devices, tuns, managers, ids := newRawDevicePair(t)
	device := devices[1]
	peerID := ids[0]
	peerConfig := device.peers[peerID]
	peerConfig.InboundRoutes = []RawInboundRoute{
		{Prefix: mustPrefix("192.0.2.2/32"), Protocol: 17},
		{Prefix: mustPrefix("2001:db8::2/128"), Protocol: 17},
	}
	if err := device.UpdatePeer(peerID, peerConfig); err != nil {
		t.Fatal(err)
	}

	inject := func(data []byte) *transport.Packet {
		t.Helper()
		packet := transport.NewPacketCopy(data)
		managers[1].InjectEvent(transport.Event{
			PeerID: peerID, RunGeneration: 1, Generation: 1,
			Type: transport.EventPacket, Packet: packet,
		})
		return packet
	}

	wrongDestination := tuntest.Ping(netip.MustParseAddr("192.0.2.99"), netip.MustParseAddr("192.0.2.1"))
	inject(wrongDestination)
	expectNoRawPacket(t, tuns[1])

	wrongProtocol := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	wrongProtocol[9] = 6
	inject(wrongProtocol)
	expectNoRawPacket(t, tuns[1])

	validUDP := append([]byte(nil), wrongProtocol...)
	validUDP[9] = 17
	inject(validUDP)
	if got := receiveRawPacket(t, tuns[1]); !bytes.Equal(got, validUDP) {
		t.Fatalf("valid UDP packet changed: got %x want %x", got, validUDP)
	}

	extensionPayload := append([]byte{17, 0, 0, 0, 0, 0, 0, 0}, []byte("udp payload")...)
	extended := ipv6Packet(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), extensionPayload)
	extended[6] = 0
	inject(extended)
	if got := receiveRawPacket(t, tuns[1]); !bytes.Equal(got, extended) {
		t.Fatalf("IPv6 extension packet changed: got %x want %x", got, extended)
	}

	mapped := ipv6Packet(netip.MustParseAddr("::ffff:192.0.2.1"), netip.MustParseAddr("2001:db8::2"), []byte("mapped"))
	inject(mapped)
	expectNoRawPacket(t, tuns[1])
}

func TestRawDeviceCopiesExactSliceToHeadroomAndReleasesOnce(t *testing.T) {
	_, tuns, managers, ids := newRawDevicePair(t)
	packetBytes := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	var releases atomic.Int32
	buffer := append([]byte(nil), packetBytes...)
	packet, _ := transport.NewPacket(buffer, 0, len(buffer), func() { releases.Add(1) })
	managers[1].InjectEvent(transport.Event{PeerID: ids[0], RunGeneration: 1, Generation: 1, Type: transport.EventPacket, Packet: packet})
	if got := receiveRawPacket(t, tuns[1]); !bytes.Equal(got, packetBytes) {
		t.Fatalf("copied packet changed: got %x want %x", got, packetBytes)
	}
	if got := releases.Load(); got != 1 {
		t.Fatalf("source packet released %d times, want 1", got)
	}
	packet.Release()
	if got := releases.Load(); got != 1 {
		t.Fatalf("source packet released %d times after stale release, want 1", got)
	}
}

func TestRawDeviceRechecksQueuedPacketGenerationBeforeTUNWrite(t *testing.T) {
	devices, tuns, managers, ids := newRawDevicePair(t)
	packetBytes := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	var releases atomic.Int32
	buffer := make([]byte, transport.PacketHeadroom+len(packetBytes))
	copy(buffer[transport.PacketHeadroom:], packetBytes)
	packet, _ := transport.NewPacket(buffer, transport.PacketHeadroom, len(packetBytes), func() { releases.Add(1) })

	// Model a packet already dequeued by the writer when a replacement session
	// becomes active. The final write linearization must reject it.
	managers[1].InjectEvent(transport.Event{PeerID: ids[0], RunGeneration: 1, Generation: 2, Type: transport.EventSessionUp})
	waitGeneration(t, devices[1], ids[0], 2)
	writeItems, bufs := devices[1].beginTUNWrite([]rawInboundPacket{{
		peerID:        ids[0],
		runGeneration: 1,
		generation:    1,
		packet:        packet,
	}}, nil)
	if len(writeItems) != 0 || len(bufs) != 0 {
		t.Fatalf("stale dequeued packet was committed: items=%d buffers=%d", len(writeItems), len(bufs))
	}
	expectNoRawPacket(t, tuns[1])
	deadline := time.Now().Add(time.Second)
	for releases.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := releases.Load(); got != 1 {
		t.Fatalf("queued stale packet released %d times, want 1", got)
	}
}

func TestRawDeviceIgnoresSessionEventsFromPreviousRun(t *testing.T) {
	devices, tuns, managers, ids := newRawDevicePair(t)
	device := devices[1]
	manager := managers[1]
	peerID := ids[0]
	if err := device.Down(); err != nil {
		t.Fatal(err)
	}
	if err := device.Up(); err != nil {
		t.Fatal(err)
	}
	waitGeneration(t, device, peerID, 2)
	if got := device.activeRunGeneration.Load(); got != 2 {
		t.Fatalf("active run generation = %d, want 2", got)
	}

	packetBytes := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	var releases atomic.Int32
	buffer := make([]byte, transport.PacketHeadroom+len(packetBytes))
	copy(buffer[transport.PacketHeadroom:], packetBytes)
	packet, _ := transport.NewPacket(buffer, transport.PacketHeadroom, len(packetBytes), func() { releases.Add(1) })
	// These events are ordered on one manager channel. Waiting for the packet
	// release proves both stale control events were dispatched first.
	manager.InjectEvent(transport.Event{PeerID: peerID, RunGeneration: 1, Generation: 99, Type: transport.EventSessionUp})
	manager.InjectEvent(transport.Event{PeerID: peerID, RunGeneration: 1, Generation: 2, Type: transport.EventSessionDown})
	manager.InjectEvent(transport.Event{PeerID: peerID, RunGeneration: 1, Generation: 99, Type: transport.EventPacket, Packet: packet})
	deadline := time.Now().Add(time.Second)
	for releases.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := releases.Load(); got != 1 {
		t.Fatalf("stale-run packet released %d times, want 1", got)
	}
	if !device.generationActive(peerID, 2) {
		t.Fatal("stale-run SessionUp/Down changed the active session generation")
	}
	expectNoRawPacket(t, tuns[1])

	manager.InjectEvent(transport.Event{PeerID: peerID, RunGeneration: 2, Generation: 2, Type: transport.EventPacket, Packet: transport.NewPacketCopy(packetBytes)})
	if got := receiveRawPacket(t, tuns[1]); !bytes.Equal(got, packetBytes) {
		t.Fatalf("current-run packet changed: got %x want %x", got, packetBytes)
	}
}

func TestRawDeviceStartStopFiftyTimes(t *testing.T) {
	tunDevice := newRawTestTUN(1)
	manager := transporttest.NewManager(transporttest.Options{})
	device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
	if err != nil {
		t.Fatal(err)
	}
	id := rawPeerID(1)
	if err := device.AddPeer(id, RawPeerConfig{InboundSources: []netip.Prefix{mustPrefix("192.0.2.0/24")}}); err != nil {
		t.Fatal(err)
	}
	for generation := uint64(1); generation <= 50; generation++ {
		if err := device.Up(); err != nil {
			t.Fatal(err)
		}
		waitGeneration(t, device, id, generation)
		if err := device.Down(); err != nil {
			t.Fatal(err)
		}
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-device.Wait():
	case <-time.After(time.Second):
		t.Fatal("device did not close")
	}
}

func TestRawDeviceBatchSizeUsesOnlyTUN(t *testing.T) {
	tunDevice := newRawTestTUN(7)
	manager := transporttest.NewManager(transporttest.Options{})
	device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
	if err != nil {
		t.Fatal(err)
	}
	if got := device.BatchSize(); got != 7 {
		t.Fatalf("batch size = %d, want TUN batch size 7", got)
	}
	device.Close()
}

func TestParseRawIPPacketRejectsUnsupportedIPv6Jumbogram(t *testing.T) {
	packet := make([]byte, 48)
	packet[0] = 6 << 4
	packet[6] = 0 // Hop-by-Hop options, where a Jumbo Payload option would live.
	packet[7] = 64
	if _, _, _, err := parseRawIPPacket(packet); !errors.Is(err, ErrMalformedIP) {
		t.Fatalf("jumbogram parse error = %v, want ErrMalformedIP", err)
	}
	if _, _, length, err := parseRawIPPacket(packet[:40]); err != nil || length != 40 {
		t.Fatalf("empty regular IPv6 packet rejected: length=%d err=%v", length, err)
	}
}

func TestRawDeviceCloseUnblocksInFlightTUNWrite(t *testing.T) {
	tunDevice := &blockingWriteTUN{
		rawTestTUN:   newRawTestTUN(1),
		writeStarted: make(chan struct{}),
	}
	manager := transporttest.NewManager(transporttest.Options{})
	device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
	if err != nil {
		t.Fatal(err)
	}
	id := rawPeerID(1)
	if err := device.AddPeer(id, RawPeerConfig{
		InboundSources: []netip.Prefix{mustPrefix("192.0.2.1/32")},
		InboundRoutes:  []RawInboundRoute{{Prefix: mustPrefix("192.0.2.2/32")}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := device.Up(); err != nil {
		t.Fatal(err)
	}
	waitGeneration(t, device, id, 1)
	packetBytes := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	manager.InjectEvent(transport.Event{PeerID: id, RunGeneration: 1, Generation: 1, Type: transport.EventPacket, Packet: transport.NewPacketCopy(packetBytes)})
	select {
	case <-tunDevice.writeStarted:
	case <-time.After(time.Second):
		t.Fatal("TUN write did not start")
	}
	closed := make(chan error, 1)
	go func() { closed <- device.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close deadlocked behind in-flight TUN write")
	}
}

func TestRawDeviceCloseReturnsSameErrorToEveryCaller(t *testing.T) {
	wantErr := errors.New("injected TUN close failure")
	tunDevice := &closeErrorTUN{rawTestTUN: newRawTestTUN(1), err: wantErr}
	manager := transporttest.NewManager(transporttest.Options{})
	device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
	if err != nil {
		t.Fatal(err)
	}
	const callers = 32
	results := make(chan error, callers)
	var callersWG sync.WaitGroup
	callersWG.Add(callers)
	for range callers {
		go func() {
			defer callersWG.Done()
			results <- device.Close()
		}()
	}
	callersWG.Wait()
	close(results)
	for err := range results {
		if !errors.Is(err, wantErr) {
			t.Fatalf("Close error = %v, want injected error", err)
		}
	}
	if err := device.Close(); !errors.Is(err, wantErr) {
		t.Fatalf("subsequent Close error = %v, want injected error", err)
	}
}

func TestRawDeviceDownDoesNotWaitForInFlightTUNWrite(t *testing.T) {
	tunDevice := &blockingWriteTUN{
		rawTestTUN:   newRawTestTUN(1),
		writeStarted: make(chan struct{}),
	}
	manager := transporttest.NewManager(transporttest.Options{})
	device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
	if err != nil {
		t.Fatal(err)
	}
	id := rawPeerID(1)
	if err := device.AddPeer(id, RawPeerConfig{
		InboundSources: []netip.Prefix{mustPrefix("192.0.2.1/32")},
		InboundRoutes:  []RawInboundRoute{{Prefix: mustPrefix("192.0.2.2/32")}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := device.Up(); err != nil {
		t.Fatal(err)
	}
	waitGeneration(t, device, id, 1)
	packetBytes := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	var inFlightReleases atomic.Int32
	buffer := make([]byte, transport.PacketHeadroom+len(packetBytes))
	copy(buffer[transport.PacketHeadroom:], packetBytes)
	packet, _ := transport.NewPacket(buffer, transport.PacketHeadroom, len(packetBytes), func() { inFlightReleases.Add(1) })
	manager.InjectEvent(transport.Event{PeerID: id, RunGeneration: 1, Generation: 1, Type: transport.EventPacket, Packet: packet})
	select {
	case <-tunDevice.writeStarted:
	case <-time.After(time.Second):
		t.Fatal("TUN write did not start")
	}

	down := make(chan error, 1)
	go func() { down <- device.Down() }()
	select {
	case err := <-down:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Down waited for in-flight TUN write")
	}
	if device.generationActive(id, 1) {
		t.Fatal("Down returned with the old generation still active")
	}

	var postDownReleases atomic.Int32
	postDownBuffer := make([]byte, transport.PacketHeadroom+len(packetBytes))
	copy(postDownBuffer[transport.PacketHeadroom:], packetBytes)
	postDown, _ := transport.NewPacket(postDownBuffer, transport.PacketHeadroom, len(packetBytes), func() { postDownReleases.Add(1) })
	manager.InjectEvent(transport.Event{PeerID: id, RunGeneration: 1, Generation: 1, Type: transport.EventPacket, Packet: postDown})
	deadline := time.Now().Add(time.Second)
	for postDownReleases.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := postDownReleases.Load(); got != 1 {
		t.Fatalf("post-Down packet released %d times, want 1", got)
	}
	if got := inFlightReleases.Load(); got != 0 {
		t.Fatalf("in-flight packet released before blocked Write returned: %d", got)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	if got := inFlightReleases.Load(); got != 1 {
		t.Fatalf("in-flight packet released %d times after Close, want 1", got)
	}
}

func TestRawDeviceManagerFailureDoesNotChangePolicy(t *testing.T) {
	fault := errors.New("injected manager failure")
	t.Run("add", func(t *testing.T) {
		tunDevice := newRawTestTUN(1)
		manager := &faultTransportManager{
			Manager: transporttest.NewManager(transporttest.Options{}),
			addErr:  fault,
		}
		device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
		if err != nil {
			t.Fatal(err)
		}
		defer device.Close()
		id := rawPeerID(1)
		err = device.AddPeer(id, RawPeerConfig{
			OutboundRoutes: []netip.Prefix{mustPrefix("10.0.0.0/8")},
			InboundSources: []netip.Prefix{mustPrefix("192.0.2.0/24")},
		})
		if !errors.Is(err, fault) {
			t.Fatalf("AddPeer error = %v, want injected failure", err)
		}
		if _, ok := device.peers[id]; ok {
			t.Fatal("failed AddPeer installed local peer config")
		}
		if _, ok := device.policies.route(netip.MustParseAddr("10.1.2.3")); ok {
			t.Fatal("failed AddPeer installed outbound route")
		}
		if device.policies.permitsSource(id, netip.MustParseAddr("192.0.2.1")) {
			t.Fatal("failed AddPeer installed inbound source policy")
		}
	})

	t.Run("update", func(t *testing.T) {
		tunDevice := newRawTestTUN(1)
		manager := &faultTransportManager{Manager: transporttest.NewManager(transporttest.Options{})}
		device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
		if err != nil {
			t.Fatal(err)
		}
		defer device.Close()
		id := rawPeerID(1)
		oldConfig := RawPeerConfig{
			OutboundRoutes: []netip.Prefix{mustPrefix("10.0.0.0/8")},
			InboundSources: []netip.Prefix{mustPrefix("192.0.2.0/24")},
		}
		if err := device.AddPeer(id, oldConfig); err != nil {
			t.Fatal(err)
		}
		manager.updateErr = fault
		err = device.UpdatePeer(id, RawPeerConfig{
			Transport:      transport.PeerConfig{TxQueueBytes: 1024},
			OutboundRoutes: []netip.Prefix{mustPrefix("203.0.113.0/24")},
			InboundSources: []netip.Prefix{mustPrefix("198.51.100.0/24")},
		})
		if !errors.Is(err, fault) {
			t.Fatalf("UpdatePeer error = %v, want injected failure", err)
		}
		if got, ok := device.policies.route(netip.MustParseAddr("10.1.2.3")); !ok || got != id {
			t.Fatalf("old outbound route changed after failed update: peer=%x ok=%v", got[0], ok)
		}
		if _, ok := device.policies.route(netip.MustParseAddr("203.0.113.1")); ok {
			t.Fatal("failed UpdatePeer installed new outbound route")
		}
		if !device.policies.permitsSource(id, netip.MustParseAddr("192.0.2.1")) {
			t.Fatal("failed UpdatePeer removed old source policy")
		}
		if device.policies.permitsSource(id, netip.MustParseAddr("198.51.100.1")) {
			t.Fatal("failed UpdatePeer installed new source policy")
		}
		if got := device.peers[id].Transport.TxQueueBytes; got != oldConfig.Transport.TxQueueBytes {
			t.Fatalf("local peer config changed after failed update: queue=%d", got)
		}
	})
}
