/* SPDX-License-Identifier: MIT */

package device

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/transporttest"
	"github.com/syx0310/hysteriaguard/tun"
	"github.com/syx0310/hysteriaguard/tun/tuntest"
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

type immediateInboundManager struct {
	*transporttest.Manager
	packet   []byte
	injected atomic.Bool
}

type blockedRawSend struct {
	peerID   transport.PeerID
	identity transport.SendIdentity
	packet   *transport.Packet
}

type blockingSendManager struct {
	transport.Manager
	entered  chan blockedRawSend
	resume   chan struct{}
	result   chan transport.SendResult
	observed chan []byte
	once     sync.Once
	calls    atomic.Int32
}

type rawTUNAcquireTracker struct {
	mu       sync.Mutex
	calls    int
	failAt   int
	failErr  error
	packets  []*transport.Packet
	releases map[*transport.Packet]int
}

type tooManySegmentsTUN struct {
	*rawTestTUN
	packet []byte
	reads  atomic.Int32
}

type readErrorTUN struct {
	*rawTestTUN
	err error
}

type rawBatchReadTUN struct {
	*rawTestTUN
	batches chan [][]byte
}

type recordedRawBatch struct {
	peerID   transport.PeerID
	identity transport.SendIdentity
	packets  [][]byte
}

type recordingBatchManager struct {
	transport.Manager
	batches chan recordedRawBatch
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

func (m *immediateInboundManager) AddPeer(id transport.PeerID, config transport.PeerConfig) error {
	if err := m.Manager.AddPeer(id, config); err != nil {
		return err
	}
	processed := make(chan struct{})
	packet, err := transport.NewPacket(append([]byte(nil), m.packet...), 0, len(m.packet), func() { close(processed) })
	if err != nil {
		return err
	}
	emitted := m.Manager.InjectEvent(transport.Event{
		PeerID:        id,
		RunGeneration: 1,
		Incarnation:   config.Incarnation,
		Generation:    1,
		Type:          transport.EventPacket,
		Packet:        packet,
	})
	m.injected.Store(emitted)
	if !emitted {
		return errors.New("immediate inbound event was not emitted")
	}
	select {
	case <-processed:
		return nil
	case <-time.After(time.Second):
		return errors.New("immediate inbound event was not processed")
	}
}

func newBlockingSendManager(manager transport.Manager) *blockingSendManager {
	return &blockingSendManager{
		Manager:  manager,
		entered:  make(chan blockedRawSend, 1),
		resume:   make(chan struct{}),
		result:   make(chan transport.SendResult, 1),
		observed: make(chan []byte, 16),
	}
}

func newRawTUNAcquireTracker() *rawTUNAcquireTracker {
	return &rawTUNAcquireTracker{releases: make(map[*transport.Packet]int)}
}

func (t *rawTUNAcquireTracker) acquire(size int) (*transport.Packet, error) {
	t.mu.Lock()
	t.calls++
	call := t.calls
	failAt, failErr := t.failAt, t.failErr
	t.mu.Unlock()
	if call == failAt {
		return nil, failErr
	}
	var packet *transport.Packet
	packet, err := transport.NewPacket(make([]byte, transport.PacketHeadroom+size), transport.PacketHeadroom, size, func() {
		t.mu.Lock()
		t.releases[packet]++
		t.mu.Unlock()
	})
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	t.packets = append(t.packets, packet)
	t.mu.Unlock()
	return packet, nil
}

func (t *rawTUNAcquireTracker) counts() (calls, acquired, released int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, count := range t.releases {
		released += count
	}
	return t.calls, len(t.packets), released
}

func waitRawTUNTrackerReleased(t *testing.T, tracker *rawTUNAcquireTracker, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, _, released := tracker.counts()
		if released == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	_, _, released := tracker.counts()
	t.Fatalf("TUN packet callbacks = %d, want %d", released, want)
}

func (t *rawTUNAcquireTracker) assertReleasedExactlyOnce(test *testing.T) {
	test.Helper()
	t.mu.Lock()
	defer t.mu.Unlock()
	for index, packet := range t.packets {
		if count := t.releases[packet]; count != 1 {
			test.Errorf("packet %d release count = %d, want 1", index, count)
		}
	}
}

func waitRawTUNAcquireCalls(t *testing.T, tracker *rawTUNAcquireTracker, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		calls, _, _ := tracker.counts()
		if calls == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	calls, _, _ := tracker.counts()
	t.Fatalf("TUN packet acquire calls = %d, want %d", calls, want)
}

func (m *blockingSendManager) Send(id transport.PeerID, identity transport.SendIdentity, packet *transport.Packet) transport.SendResult {
	m.calls.Add(1)
	blocked := false
	m.once.Do(func() {
		blocked = true
		m.entered <- blockedRawSend{peerID: id, identity: identity, packet: packet}
		<-m.resume
	})
	var observed []byte
	if !blocked {
		observed = append([]byte(nil), packet.Bytes()...)
	}
	result := m.Manager.Send(id, identity, packet)
	if blocked {
		m.result <- result
	} else {
		m.observed <- observed
	}
	return result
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

func (t *tooManySegmentsTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	read := t.reads.Add(1)
	if read <= 2 {
		n := copy(bufs[0][offset:], t.packet)
		sizes[0] = n
		if read == 1 {
			return 1, tun.ErrTooManySegments
		}
		return 1, nil
	}
	<-t.closed
	return 0, os.ErrClosed
}

func (t *readErrorTUN) Read([][]byte, []int, int) (int, error) {
	return 0, t.err
}

func (t *rawBatchReadTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	case packets := <-t.batches:
		if len(packets) > len(bufs) {
			return 0, fmt.Errorf("test batch has %d packets, capacity %d", len(packets), len(bufs))
		}
		for index, packet := range packets {
			sizes[index] = copy(bufs[index][offset:], packet)
		}
		return len(packets), nil
	}
}

func (m *recordingBatchManager) SendBatch(id transport.PeerID, identity transport.SendIdentity, packets []*transport.Packet) transport.BatchSendResult {
	recorded := recordedRawBatch{peerID: id, identity: identity, packets: make([][]byte, len(packets))}
	for index, packet := range packets {
		recorded.packets[index] = append([]byte(nil), packet.Bytes()...)
	}
	m.batches <- recorded
	result := transport.BatchSendResult{Status: transport.SendAccepted}
	for _, packet := range packets {
		sent := m.Manager.Send(id, identity, packet)
		if sent.Accepted() {
			result.AcceptedPackets++
		} else if result.AcceptedPackets == 0 {
			result.Status = sent.Status
			result.Err = sent.Err
		}
		result.DroppedPackets += sent.DroppedPackets
		result.DroppedBytes += sent.DroppedBytes
	}
	return result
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
		_, _, innerMTU := device.activeSession(id)
		if innerMTU == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	_, _, got := device.activeSession(id)
	t.Fatalf("inner MTU = %d, want %d", got, want)
}

func currentIncarnation(t *testing.T, device *RawDevice, id transport.PeerID) uint64 {
	t.Helper()
	device.catalogMu.Lock()
	entry := device.catalog[id]
	device.catalogMu.Unlock()
	if entry == nil || entry.incarnation == 0 {
		t.Fatalf("peer %x has no active incarnation", id[0])
	}
	return entry.incarnation
}

func injectRawEvent(t *testing.T, device *RawDevice, manager *transporttest.Manager, event transport.Event) bool {
	t.Helper()
	if event.Incarnation == 0 {
		event.Incarnation = currentIncarnation(t, device, event.PeerID)
	}
	return manager.InjectEvent(event)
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

func rawTestPeerConfig() RawPeerConfig {
	return RawPeerConfig{
		Transport:      transport.PeerConfig{TxQueueBytes: 8192},
		OutboundRoutes: []netip.Prefix{mustPrefix("192.0.2.1/32")},
		InboundSources: []netip.Prefix{mustPrefix("192.0.2.1/32")},
		InboundRoutes:  []RawInboundRoute{{Prefix: mustPrefix("192.0.2.2/32")}},
	}
}

func newRunningRawTestDevice(t *testing.T, tunDevice tun.Device, manager transport.Manager, inboundQueueBytes int) (*RawDevice, transport.PeerID, RawPeerConfig) {
	t.Helper()
	device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{
		MaxInnerPacketSize: 1500,
		InboundQueueBytes:  inboundQueueBytes,
		InterfaceAddresses: []netip.Prefix{
			mustPrefix("192.0.2.2/24"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = device.Close() })
	id := rawPeerID(1)
	config := rawTestPeerConfig()
	if err := device.AddPeer(id, config); err != nil {
		t.Fatal(err)
	}
	if err := device.Up(); err != nil {
		t.Fatal(err)
	}
	waitGeneration(t, device, id, 1)
	return device, id, config
}

func newRawReleasePacket(t *testing.T, data []byte, headroom int, release func()) *transport.Packet {
	t.Helper()
	buffer := make([]byte, headroom+len(data))
	copy(buffer[headroom:], data)
	packet, err := transport.NewPacket(buffer, headroom, len(data), release)
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func waitRawReleaseCount(t *testing.T, count *atomic.Int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for count.Load() != want && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := count.Load(); got != want {
		t.Fatalf("release callback count = %d, want %d", got, want)
	}
}

func waitRawInboundQueueLen(t *testing.T, device *RawDevice, want int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		got, _, _, _, _ := device.inbound.stats()
		if got == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	got, _, _, _, _ := device.inbound.stats()
	t.Fatalf("inbound queue length = %d, want %d", got, want)
}

func uniqueRawPeerID(value uint64) transport.PeerID {
	var id transport.PeerID
	binary.LittleEndian.PutUint64(id[:8], value)
	return id
}

func ipv4UDPPacket(source, destination netip.Addr, size int) []byte {
	packet := make([]byte, size)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(size))
	packet[6] = 0x40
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
	injectRawEvent(t, device, managers[0], transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPathMTUChanged, InnerMTU: 1280,
	})
	waitInnerMTU(t, device, peerID, 1280)
	injectRawEvent(t, device, managers[0], transport.Event{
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
	if snapshot := device.MetricsSnapshot(); snapshot.InboundQueueAcceptedPackets != 1 || snapshot.InboundQueueAcceptedBytes != uint64(len(response)) || snapshot.InboundQueueHighWaterPackets != 1 {
		t.Fatalf("control packet inbound queue metrics = %+v", snapshot)
	}
	expectNoRawPacket(t, tuns[1])

	injectRawEvent(t, device, managers[0], transport.Event{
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
	injectRawEvent(t, device, managers[0], transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventOutboundPacketTooLarge, Packet: packet, InnerMTU: 1280,
	})
	response := receiveRawPacket(t, tuns[0])
	if response[20] != 3 || response[21] != 4 {
		t.Fatalf("first-race packet did not generate fragmentation needed: %x", response)
	}
	if !packet.Released() {
		t.Fatal("first-race packet ownership was not released before feedback delivery")
	}
	waitRawReleaseCount(t, &releases, 1)
	waitInnerMTU(t, device, peerID, 1280)

	stale := transport.NewPacketCopy(oversized)
	injectRawEvent(t, device, managers[0], transport.Event{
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
	injectRawEvent(t, device, managers[0], transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPathMTUChanged, InnerMTU: 1280,
	})
	waitInnerMTU(t, device, peerID, 1280)
	injectRawEvent(t, device, managers[0], transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 2,
		Type: transport.EventSessionUp,
	})
	waitGeneration(t, device, peerID, 2)
	if _, _, innerMTU := device.activeSession(peerID); innerMTU != 0 {
		t.Fatalf("replacement inherited old inner MTU %d", innerMTU)
	}
	injectRawEvent(t, device, managers[0], transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPathMTUChanged, InnerMTU: 1400,
	})
	time.Sleep(10 * time.Millisecond)
	if _, _, innerMTU := device.activeSession(peerID); innerMTU != 0 {
		t.Fatalf("stale generation restored inner MTU %d", innerMTU)
	}
	injectRawEvent(t, device, managers[0], transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 2,
		Type: transport.EventPathMTUChanged, InnerMTU: 1400,
	})
	waitInnerMTU(t, device, peerID, 1400)
}

func TestRawDeviceRemoveReaddRejectsPreviousIncarnationEvents(t *testing.T) {
	tunDevice := newRawTestTUN(1)
	manager := transporttest.NewManager(transporttest.Options{})
	device, peerID, peerConfig := newRunningRawTestDevice(t, tunDevice, manager, 8192)
	oldIncarnation := currentIncarnation(t, device, peerID)

	if err := device.RemovePeer(peerID); err != nil {
		t.Fatal(err)
	}
	if _, incarnation, innerMTU := device.activeSession(peerID); incarnation != 0 || innerMTU != 0 {
		t.Fatalf("removed peer retained session state: incarnation=%d inner_mtu=%d", incarnation, innerMTU)
	}
	if err := device.AddPeer(peerID, peerConfig); err != nil {
		t.Fatal(err)
	}
	waitGeneration(t, device, peerID, 2)
	newIncarnation := currentIncarnation(t, device, peerID)
	if newIncarnation == oldIncarnation {
		t.Fatalf("re-added peer reused incarnation %d", newIncarnation)
	}

	inbound := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	oversized := ipv4UDPPacket(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"), 1400)
	var oldPacketReleases atomic.Int32
	var oldTooLargeReleases atomic.Int32
	oldPacket := newRawReleasePacket(t, inbound, transport.PacketHeadroom, func() { oldPacketReleases.Add(1) })
	oldTooLarge := newRawReleasePacket(t, oversized, transport.PacketHeadroom, func() { oldTooLargeReleases.Add(1) })

	for _, event := range []transport.Event{
		{PeerID: peerID, RunGeneration: 1, Incarnation: oldIncarnation, Generation: 999, Type: transport.EventSessionUp, InnerMTU: 1280},
		{PeerID: peerID, RunGeneration: 1, Incarnation: oldIncarnation, Generation: 2, Type: transport.EventSessionDown},
		{PeerID: peerID, RunGeneration: 1, Incarnation: oldIncarnation, Generation: 2, Type: transport.EventPathMTUChanged, InnerMTU: 1280},
		{PeerID: peerID, RunGeneration: 1, Incarnation: oldIncarnation, Generation: 2, Type: transport.EventPacket, Packet: oldPacket},
		{PeerID: peerID, RunGeneration: 1, Incarnation: oldIncarnation, Generation: 2, Type: transport.EventOutboundPacketTooLarge, Packet: oldTooLarge, InnerMTU: 1280},
	} {
		if !manager.InjectEvent(event) {
			t.Fatalf("failed to inject old-incarnation event type %d", event.Type)
		}
	}
	if !manager.InjectEvent(transport.Event{
		PeerID: peerID, RunGeneration: 1, Incarnation: newIncarnation, Generation: 2,
		Type: transport.EventPathMTUChanged, InnerMTU: 1400,
	}) {
		t.Fatal("failed to inject current path MTU event")
	}
	if !manager.InjectEvent(transport.Event{
		PeerID: peerID, RunGeneration: 1, Incarnation: newIncarnation, Generation: 2,
		Type: transport.EventPacket, Packet: transport.NewPacketCopy(inbound),
	}) {
		t.Fatal("failed to inject current packet")
	}

	if got := receiveRawPacket(t, tunDevice); !bytes.Equal(got, inbound) {
		t.Fatalf("first delivered packet = %x, want current packet %x", got, inbound)
	}
	expectNoRawPacket(t, tunDevice)
	waitRawReleaseCount(t, &oldPacketReleases, 1)
	waitRawReleaseCount(t, &oldTooLargeReleases, 1)
	generation, incarnation, innerMTU := device.activeSession(peerID)
	if generation != 2 || incarnation != newIncarnation || innerMTU != 1400 {
		t.Fatalf("active session = generation %d incarnation %d MTU %d", generation, incarnation, innerMTU)
	}
}

func TestRawDeviceOutboundSendRejectsRemovedMembershipSnapshot(t *testing.T) {
	tunDevice := newRawTestTUN(1)
	inner := transporttest.NewManager(transporttest.Options{})
	manager := newBlockingSendManager(inner)
	device, peerID, oldConfig := newRunningRawTestDevice(t, tunDevice, manager, 8192)
	var resumeOnce sync.Once
	resumeSend := func() { resumeOnce.Do(func() { close(manager.resume) }) }
	t.Cleanup(resumeSend)
	oldIncarnation := currentIncarnation(t, device, peerID)
	oldPacket := ipv4UDPPacket(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"), 20)
	tunDevice.outbound <- oldPacket
	var blocked blockedRawSend
	select {
	case blocked = <-manager.entered:
	case <-time.After(time.Second):
		t.Fatal("outbound Send did not reach the blocking manager")
	}
	if blocked.peerID != peerID || blocked.identity.RunGeneration != 1 || blocked.identity.Incarnation != oldIncarnation {
		t.Fatalf("captured send = peer %x identity %+v", blocked.peerID[0], blocked.identity)
	}
	if !device.configMu.TryLock() {
		t.Fatal("RawDevice retained configMu across Manager.Send")
	}
	device.configMu.Unlock()

	newConfig := oldConfig
	newConfig.OutboundRoutes = []netip.Prefix{mustPrefix("198.51.100.1/32")}
	reloaded := make(chan error, 1)
	go func() {
		if err := device.RemovePeer(peerID); err != nil {
			reloaded <- err
			return
		}
		reloaded <- device.AddPeer(peerID, newConfig)
	}()
	select {
	case err := <-reloaded:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RemovePeer/AddPeer waited for the blocked Manager.Send")
	}
	waitGeneration(t, device, peerID, 2)
	newIncarnation := currentIncarnation(t, device, peerID)
	if newIncarnation == oldIncarnation {
		t.Fatalf("re-added peer reused incarnation %d", newIncarnation)
	}
	resumeSend()
	select {
	case result := <-manager.result:
		if result.Status != transport.SendDroppedStaleIdentity || !errors.Is(result.Err, transport.ErrStaleIdentity) || result.DroppedPackets != 1 || result.DroppedBytes != len(oldPacket) {
			t.Fatalf("old membership send result = %+v", result)
		}
		if !blocked.packet.Released() {
			t.Fatal("old membership packet ownership was not released")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked old-membership Send did not return")
	}

	newPacket := ipv4UDPPacket(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.1"), 20)
	tunDevice.outbound <- oldPacket
	tunDevice.outbound <- newPacket
	select {
	case observed := <-manager.observed:
		if !bytes.Equal(observed, newPacket) {
			t.Fatalf("first post-reload Manager packet = %x, want new-route packet %x", observed, newPacket)
		}
	case <-time.After(time.Second):
		t.Fatal("new outbound route did not reach Manager.Send")
	}
	if calls := manager.calls.Load(); calls != 2 {
		t.Fatalf("Manager Send calls = %d, want blocked old snapshot and new-route packet", calls)
	}
}

func TestRawDeviceOutboundSendRejectsPreviousRunSnapshot(t *testing.T) {
	tunDevice := newRawTestTUN(1)
	inner := transporttest.NewManager(transporttest.Options{})
	manager := newBlockingSendManager(inner)
	device, peerID, _ := newRunningRawTestDevice(t, tunDevice, manager, 8192)
	var resumeOnce sync.Once
	resumeSend := func() { resumeOnce.Do(func() { close(manager.resume) }) }
	t.Cleanup(resumeSend)
	incarnation := currentIncarnation(t, device, peerID)
	packet := ipv4UDPPacket(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"), 20)
	tunDevice.outbound <- packet
	var blocked blockedRawSend
	select {
	case blocked = <-manager.entered:
	case <-time.After(time.Second):
		t.Fatal("outbound Send did not reach the blocking manager")
	}
	if blocked.identity.RunGeneration != 1 || blocked.identity.Incarnation != incarnation {
		t.Fatalf("captured send identity = %+v", blocked.identity)
	}
	if !device.configMu.TryLock() {
		t.Fatal("RawDevice retained configMu across Manager.Send")
	}
	device.configMu.Unlock()
	if err := device.Down(); err != nil {
		t.Fatal(err)
	}
	if err := device.Up(); err != nil {
		t.Fatal(err)
	}
	waitGeneration(t, device, peerID, 2)
	if runGeneration := device.activeRunGeneration.Load(); runGeneration != 2 {
		t.Fatalf("active run generation = %d, want 2", runGeneration)
	}
	resumeSend()
	select {
	case result := <-manager.result:
		if result.Status != transport.SendDroppedStaleIdentity || !errors.Is(result.Err, transport.ErrStaleIdentity) || result.DroppedPackets != 1 || result.DroppedBytes != len(packet) {
			t.Fatalf("previous-run send result = %+v", result)
		}
		if !blocked.packet.Released() {
			t.Fatal("previous-run packet ownership was not released")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked previous-run Send did not return")
	}
}

func TestRawDeviceOutboundSnapshotRejectsTransitionBetweenRunReads(t *testing.T) {
	tunDevice := newRawTestTUN(1)
	manager := transporttest.NewManager(transporttest.Options{})
	device, peerID, _ := newRunningRawTestDevice(t, tunDevice, manager, 8192)
	incarnation := currentIncarnation(t, device, peerID)
	var downErr, upErr error
	snapshot, ok := device.captureOutbound(netip.MustParseAddr("192.0.2.1"), func() {
		downErr = device.Down()
		upErr = device.Up()
	})
	if downErr != nil || upErr != nil {
		t.Fatalf("run transition errors: down=%v up=%v", downErr, upErr)
	}
	if ok {
		t.Fatalf("cross-run outbound snapshot was accepted: %+v", snapshot)
	}
	waitGeneration(t, device, peerID, 2)
	snapshot, ok = device.captureOutbound(netip.MustParseAddr("192.0.2.1"), nil)
	if !ok || snapshot.peerID != peerID || snapshot.identity.RunGeneration != 2 || snapshot.identity.Incarnation != incarnation {
		t.Fatalf("current outbound snapshot = %+v ok=%v", snapshot, ok)
	}
}

func TestRawDeviceRunningAddPublishesPolicyBeforeManagerEvents(t *testing.T) {
	tunDevice := newRawTestTUN(1)
	packet := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	manager := &immediateInboundManager{
		Manager: transporttest.NewManager(transporttest.Options{}),
		packet:  packet,
	}
	device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{
		MaxInnerPacketSize: 1500,
		InboundQueueBytes:  8192,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	if err := device.Up(); err != nil {
		t.Fatal(err)
	}
	peerID := rawPeerID(1)
	if err := device.AddPeer(peerID, rawTestPeerConfig()); err != nil {
		t.Fatal(err)
	}
	if !manager.injected.Load() {
		t.Fatal("manager did not publish its immediate inbound packet")
	}
	if got := receiveRawPacket(t, tunDevice); !bytes.Equal(got, packet) {
		t.Fatalf("immediate inbound packet = %x, want %x", got, packet)
	}
}

func TestRawDevicePeerIncarnationExhaustionIsPermanent(t *testing.T) {
	tunDevice := newRawTestTUN(1)
	manager := transporttest.NewManager(transporttest.Options{})
	device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	device.nextPeerIncarnation.Store(^uint64(0))
	if err := device.AddPeer(rawPeerID(1), RawPeerConfig{}); !errors.Is(err, ErrRawPeerLimit) {
		t.Fatalf("overflow AddPeer error = %v, want ErrRawPeerLimit", err)
	}
	if !device.incarnationExhausted {
		t.Fatal("incarnation overflow was not latched")
	}
	if err := device.AddPeer(rawPeerID(2), RawPeerConfig{}); !errors.Is(err, ErrRawPeerLimit) {
		t.Fatalf("post-overflow AddPeer error = %v, want ErrRawPeerLimit", err)
	}
	device.catalogMu.Lock()
	catalogSize := len(device.catalog)
	device.catalogMu.Unlock()
	if catalogSize != 0 || len(device.peers) != 0 {
		t.Fatalf("overflow installed state: catalog=%d peers=%d", catalogSize, len(device.peers))
	}
}

func TestRawDeviceRunGenerationExhaustionIsPermanent(t *testing.T) {
	tunDevice := newRawTestTUN(1)
	manager := transporttest.NewManager(transporttest.Options{})
	device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	device.nextRunGeneration.Store(^uint64(0))
	if err := device.Up(); !errors.Is(err, ErrRawRunExhausted) {
		t.Fatalf("overflow Up error = %v, want ErrRawRunExhausted", err)
	}
	if !device.runGenerationExhausted || device.deviceState() != rawDeviceDown || device.activeRunGeneration.Load() != 0 {
		t.Fatalf("overflow state: exhausted=%v state=%d active=%d", device.runGenerationExhausted, device.deviceState(), device.activeRunGeneration.Load())
	}
	device.nextRunGeneration.Store(0)
	if err := device.Up(); !errors.Is(err, ErrRawRunExhausted) {
		t.Fatalf("post-overflow Up error = %v, want ErrRawRunExhausted", err)
	}
}

func TestRawDeviceRejectsExactOutboundRouteConflictsTransactionally(t *testing.T) {
	fault := errors.New("manager should not receive conflicting config")
	tunDevice := newRawTestTUN(1)
	manager := &faultTransportManager{Manager: transporttest.NewManager(transporttest.Options{})}
	device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	first := rawPeerID(1)
	second := rawPeerID(2)
	third := rawPeerID(3)
	if err := device.AddPeer(first, RawPeerConfig{OutboundRoutes: []netip.Prefix{mustPrefix("10.1.2.3/8")}}); err != nil {
		t.Fatal(err)
	}
	if err := device.AddPeer(second, RawPeerConfig{OutboundRoutes: []netip.Prefix{mustPrefix("10.1.0.0/16")}}); err != nil {
		t.Fatalf("longest-prefix overlap was rejected: %v", err)
	}
	if got, ok := device.policies.route(netip.MustParseAddr("10.2.0.1")); !ok || got != first {
		t.Fatalf("outer route owner=%x ok=%v, want first peer", got[0], ok)
	}
	if got, ok := device.policies.route(netip.MustParseAddr("10.1.0.1")); !ok || got != second {
		t.Fatalf("nested route owner=%x ok=%v, want second peer", got[0], ok)
	}

	manager.addErr = fault
	err = device.AddPeer(third, RawPeerConfig{OutboundRoutes: []netip.Prefix{mustPrefix("10.0.0.0/8")}})
	if !errors.Is(err, ErrRawRouteConflict) || errors.Is(err, fault) {
		t.Fatalf("exact-conflict AddPeer error = %v, want ErrRawRouteConflict", err)
	}
	if _, exists := device.peers[third]; exists {
		t.Fatal("conflicting AddPeer installed peer state")
	}

	manager.updateErr = fault
	err = device.UpdatePeer(second, RawPeerConfig{OutboundRoutes: []netip.Prefix{mustPrefix("10.0.0.0/8")}})
	if !errors.Is(err, ErrRawRouteConflict) || errors.Is(err, fault) {
		t.Fatalf("exact-conflict UpdatePeer error = %v, want ErrRawRouteConflict", err)
	}
	err = device.SetPeerRoutes(second, []netip.Prefix{mustPrefix("10.0.0.0/8")})
	if !errors.Is(err, ErrRawRouteConflict) {
		t.Fatalf("exact-conflict SetPeerRoutes error = %v, want ErrRawRouteConflict", err)
	}
	if got, ok := device.policies.route(netip.MustParseAddr("10.2.0.1")); !ok || got != first {
		t.Fatalf("outer route changed after conflicts: owner=%x ok=%v", got[0], ok)
	}
	if got, ok := device.policies.route(netip.MustParseAddr("10.1.0.1")); !ok || got != second {
		t.Fatalf("nested route changed after conflicts: owner=%x ok=%v", got[0], ok)
	}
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

func TestRawDeviceTruncatesTUNPacketsToDeclaredIPLength(t *testing.T) {
	_, tuns, _, _ := newRawDevicePair(t)
	tests := []struct {
		name     string
		sender   *rawTestTUN
		receiver *rawTestTUN
		packet   []byte
	}{
		{
			name:     "ipv4",
			sender:   tuns[0],
			receiver: tuns[1],
			packet:   tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1")),
		},
		{
			name:     "ipv6",
			sender:   tuns[1],
			receiver: tuns[0],
			packet:   ipv6Packet(netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("2001:db8::1"), []byte("declared-length")),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			withTrailingBytes := append(append([]byte(nil), test.packet...), 0xde, 0xad, 0xbe, 0xef)
			test.sender.outbound <- withTrailingBytes
			if got := receiveRawPacket(t, test.receiver); !bytes.Equal(got, test.packet) {
				t.Fatalf("transported packet = %x, want declared packet %x", got, test.packet)
			}
		})
	}
}

func TestRawDeviceDropsSpoofedAndOldGenerationPackets(t *testing.T) {
	devices, tuns, managers, ids := newRawDevicePair(t)
	valid := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	spoofed := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.9"))
	var spoofReleases atomic.Int32
	spoofBuffer := append([]byte(nil), spoofed...)
	spoofPacket, _ := transport.NewPacket(spoofBuffer, 0, len(spoofBuffer), func() { spoofReleases.Add(1) })
	injectRawEvent(t, devices[1], managers[1], transport.Event{PeerID: ids[0], RunGeneration: 1, Generation: 1, Type: transport.EventPacket, Packet: spoofPacket})
	expectNoRawPacket(t, tuns[1])
	waitRawReleaseCount(t, &spoofReleases, 1)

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
	injectRawEvent(t, devices[1], managers[1], transport.Event{PeerID: ids[0], RunGeneration: 2, Generation: 1, Type: transport.EventPacket, Packet: stalePacket})
	expectNoRawPacket(t, tuns[1])
	waitRawReleaseCount(t, &staleReleases, 1)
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
		injectRawEvent(t, device, managers[1], transport.Event{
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
	devices, tuns, managers, ids := newRawDevicePair(t)
	packetBytes := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	var releases atomic.Int32
	buffer := append([]byte(nil), packetBytes...)
	packet, _ := transport.NewPacket(buffer, 0, len(buffer), func() { releases.Add(1) })
	injectRawEvent(t, devices[1], managers[1], transport.Event{PeerID: ids[0], RunGeneration: 1, Generation: 1, Type: transport.EventPacket, Packet: packet})
	if got := receiveRawPacket(t, tuns[1]); !bytes.Equal(got, packetBytes) {
		t.Fatalf("copied packet changed: got %x want %x", got, packetBytes)
	}
	if !packet.Released() {
		t.Fatal("source packet ownership was not released before copied delivery")
	}
	waitRawReleaseCount(t, &releases, 1)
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
	injectRawEvent(t, devices[1], managers[1], transport.Event{PeerID: ids[0], RunGeneration: 1, Generation: 2, Type: transport.EventSessionUp})
	waitGeneration(t, devices[1], ids[0], 2)
	writeItems, bufs, callbacks := devices[1].beginTUNWrite([]rawInboundPacket{{
		peerID:        ids[0],
		runGeneration: 1,
		incarnation:   currentIncarnation(t, devices[1], ids[0]),
		generation:    1,
		packet:        packet,
	}}, nil)
	callbacks.Run()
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
	if snapshot := devices[1].MetricsSnapshot(); snapshot.TUNRejectedPackets != 1 || snapshot.TUNRejectedBytes != uint64(len(packetBytes)) ||
		snapshot.TUNStalePackets != 1 || snapshot.TUNStaleBytes != uint64(len(packetBytes)) || snapshot.TUNNotRunningPackets != 0 {
		t.Fatalf("stale final-stage metrics = %+v", snapshot)
	}
}

func TestRawDeviceAccountsDequeuedPacketRejectedWhileDown(t *testing.T) {
	queue, err := newRawInboundQueue(4096)
	if err != nil {
		t.Fatal(err)
	}
	device := &RawDevice{inbound: queue}
	var releases atomic.Int32
	packet := newRawReleasePacket(t, make([]byte, 64), transport.PacketHeadroom, func() { releases.Add(1) })
	writeItems, bufs, callbacks := device.beginTUNWrite([]rawInboundPacket{{packet: packet}}, nil)
	if len(writeItems) != 0 || len(bufs) != 0 || !packet.Released() || callbacks.Len() != 1 {
		t.Fatalf("down final stage items=%d bufs=%d released=%v callbacks=%d", len(writeItems), len(bufs), packet.Released(), callbacks.Len())
	}
	snapshot := device.MetricsSnapshot()
	if snapshot.TUNRejectedPackets != 1 || snapshot.TUNRejectedBytes != 64 || snapshot.TUNNotRunningPackets != 1 || snapshot.TUNNotRunningBytes != 64 || snapshot.TUNStalePackets != 0 {
		t.Fatalf("down final-stage metrics = %+v", snapshot)
	}
	callbacks.Run()
	waitRawReleaseCount(t, &releases, 1)
}

func TestRawDeviceAccountsAmbiguousTUNWriteAndReleasesOnce(t *testing.T) {
	queue, err := newRawInboundQueue(4096)
	if err != nil {
		t.Fatal(err)
	}
	device := &RawDevice{inbound: queue}
	items := make([]rawInboundPacket, 3)
	var releases [3]atomic.Int32
	for index, size := range []int{20, 30, 40} {
		items[index].packet = newRawReleasePacket(t, make([]byte, size), transport.PacketHeadroom, func() { releases[index].Add(1) })
	}
	callbacks := device.completeTUNWrite(items, 1, errors.New("injected partial write"), transport.PacketReleaseCallbacks{})
	for index, item := range items {
		if !item.packet.Released() || releases[index].Load() != 0 {
			t.Fatalf("packet %d released=%v callback count=%d", index, item.packet.Released(), releases[index].Load())
		}
	}
	snapshot := device.MetricsSnapshot()
	if snapshot.TUNConsumedPackets != 0 || snapshot.TUNWriteDroppedPackets != 0 || snapshot.TUNWriteAmbiguousPackets != 3 || snapshot.TUNWriteAmbiguousBytes != 90 {
		t.Fatalf("ambiguous TUN write metrics = %+v", snapshot)
	}
	callbacks.Run()
	callbacks.Run()
	for index := range releases {
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("packet %d callback count = %d, want 1", index, got)
		}
	}
}

func TestRawDeviceAccountsKnownPartialTUNWrite(t *testing.T) {
	queue, err := newRawInboundQueue(4096)
	if err != nil {
		t.Fatal(err)
	}
	device := &RawDevice{inbound: queue}
	items := make([]rawInboundPacket, 3)
	for index, size := range []int{20, 30, 40} {
		items[index].packet = newRawReleasePacket(t, make([]byte, size), transport.PacketHeadroom, nil)
	}
	callbacks := device.completeTUNWrite(items, 1, nil, transport.PacketReleaseCallbacks{})
	snapshot := device.MetricsSnapshot()
	if snapshot.TUNConsumedPackets != 1 || snapshot.TUNConsumedBytes != 20 || snapshot.TUNWriteDroppedPackets != 2 ||
		snapshot.TUNWriteDroppedBytes != 70 || snapshot.TUNWriteAmbiguousPackets != 0 {
		t.Fatalf("known partial TUN write metrics = %+v", snapshot)
	}
	callbacks.Run()
}

func TestRawDeviceTUNConsumedMeansAPIAcceptanceNotKernelDelivery(t *testing.T) {
	queue, err := newRawInboundQueue(4096)
	if err != nil {
		t.Fatal(err)
	}
	device := &RawDevice{inbound: queue}
	packet := newRawReleasePacket(t, make([]byte, 24), transport.PacketHeadroom, nil)
	// Windows NativeTun can return len(bufs), nil after internally dropping a
	// packet on ERROR_BUFFER_OVERFLOW. The only portable claim is API consumed.
	callbacks := device.completeTUNWrite([]rawInboundPacket{{packet: packet}}, 1, nil, transport.PacketReleaseCallbacks{})
	snapshot := device.MetricsSnapshot()
	if snapshot.TUNConsumedPackets != 1 || snapshot.TUNConsumedBytes != 24 || snapshot.TUNWriteDroppedPackets != 0 || snapshot.TUNWriteAmbiguousPackets != 0 {
		t.Fatalf("TUN API-consumed metrics = %+v", snapshot)
	}
	callbacks.Run()
}

func TestClassifyTUNWriteResult(t *testing.T) {
	injected := errors.New("injected")
	for _, test := range []struct {
		name      string
		written   int
		submitted int
		err       error
		want      rawTUNWriteAccounting
	}{
		{name: "negative", written: -1, submitted: 3, want: rawTUNWriteAccounting{ambiguous: 3}},
		{name: "full", written: 3, submitted: 3, want: rawTUNWriteAccounting{consumed: 3}},
		{name: "partial", written: 1, submitted: 3, want: rawTUNWriteAccounting{consumed: 1, dropped: 2}},
		{name: "partial with error", written: 1, submitted: 3, err: injected, want: rawTUNWriteAccounting{ambiguous: 3}},
		{name: "large conforming partial with error", written: 20, submitted: 128, err: injected, want: rawTUNWriteAccounting{ambiguous: 128}},
		{name: "error before write", written: 0, submitted: 3, err: injected, want: rawTUNWriteAccounting{ambiguous: 3}},
		{name: "full with error", written: 3, submitted: 3, err: injected, want: rawTUNWriteAccounting{ambiguous: 3}},
		{name: "linux successful byte count", written: 300, submitted: 3, want: rawTUNWriteAccounting{consumed: 3}},
		{name: "linux byte count with error", written: 300, submitted: 3, err: injected, want: rawTUNWriteAccounting{ambiguous: 3}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := classifyTUNWriteResult(test.written, test.submitted, test.err); got != test.want {
				t.Fatalf("classifyTUNWriteResult(%d, %d, %v) = %+v, want %+v", test.written, test.submitted, test.err, got, test.want)
			}
		})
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
	injectRawEvent(t, device, manager, transport.Event{PeerID: peerID, RunGeneration: 1, Generation: 99, Type: transport.EventSessionUp})
	injectRawEvent(t, device, manager, transport.Event{PeerID: peerID, RunGeneration: 1, Generation: 2, Type: transport.EventSessionDown})
	injectRawEvent(t, device, manager, transport.Event{PeerID: peerID, RunGeneration: 1, Generation: 99, Type: transport.EventPacket, Packet: packet})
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

	injectRawEvent(t, device, manager, transport.Event{PeerID: peerID, RunGeneration: 2, Generation: 2, Type: transport.EventPacket, Packet: transport.NewPacketCopy(packetBytes)})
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

	oversized := newRawTestTUN(transport.MaxTUNBatchSize + 1)
	bounded, err := NewRawDevice(oversized, transporttest.NewManager(transporttest.Options{}), NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
	if err != nil {
		t.Fatal(err)
	}
	if got := bounded.BatchSize(); got != transport.MaxTUNBatchSize {
		t.Fatalf("bounded batch size = %d, want %d", got, transport.MaxTUNBatchSize)
	}
	bounded.Close()
}

func TestRawDeviceSendsOneManagerBatchPerTUNPeerRun(t *testing.T) {
	tunDevice := &rawBatchReadTUN{rawTestTUN: newRawTestTUN(8), batches: make(chan [][]byte, 1)}
	baseManager := transporttest.NewManager(transporttest.Options{})
	manager := &recordingBatchManager{Manager: baseManager, batches: make(chan recordedRawBatch, 1)}
	device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = device.Close() })
	peerID := rawPeerID(2)
	if err := device.AddPeer(peerID, RawPeerConfig{
		Transport:      transport.PeerConfig{TxQueueBytes: 8192},
		OutboundRoutes: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")},
	}); err != nil {
		t.Fatal(err)
	}
	if err := device.Up(); err != nil {
		t.Fatal(err)
	}
	waitGeneration(t, device, peerID, 1)

	packets := make([][]byte, 4)
	for index := range packets {
		packets[index] = ipv4UDPPacket(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 20+index)
	}
	tunDevice.batches <- packets
	select {
	case batch := <-manager.batches:
		if batch.peerID != peerID || batch.identity.RunGeneration != 1 || batch.identity.Incarnation != currentIncarnation(t, device, peerID) {
			t.Fatalf("batch identity = peer %x identity %+v", batch.peerID[0], batch.identity)
		}
		if !reflect.DeepEqual(batch.packets, packets) {
			t.Fatalf("batch packets differ: got %d want %d", len(batch.packets), len(packets))
		}
	case <-time.After(time.Second):
		t.Fatal("TUN batch did not reach Manager.SendBatch")
	}
}

func TestRawOutboundPacketBatchPreservesNonContiguousKeyOrder(t *testing.T) {
	baseManager := transporttest.NewManager(transporttest.Options{})
	t.Cleanup(func() { _ = baseManager.Close() })
	manager := &recordingBatchManager{Manager: baseManager, batches: make(chan recordedRawBatch, 3)}
	batch := rawOutboundPacketBatch{sender: manager, packets: make([]*transport.Packet, 0, 3)}
	firstID := rawPeerID(1)
	secondID := rawPeerID(2)
	firstIdentity := transport.SendIdentity{RunGeneration: 1, Incarnation: 1}
	secondIdentity := transport.SendIdentity{RunGeneration: 1, Incarnation: 2}

	batch.send(firstID, firstIdentity, transport.NewPacketCopy([]byte{1}))
	batch.send(secondID, secondIdentity, transport.NewPacketCopy([]byte{2}))
	batch.send(firstID, firstIdentity, transport.NewPacketCopy([]byte{3}))
	batch.flush()

	wantIDs := []transport.PeerID{firstID, secondID, firstID}
	wantIdentities := []transport.SendIdentity{firstIdentity, secondIdentity, firstIdentity}
	for index := range wantIDs {
		select {
		case recorded := <-manager.batches:
			if recorded.peerID != wantIDs[index] || recorded.identity != wantIdentities[index] || len(recorded.packets) != 1 || len(recorded.packets[0]) != 1 || recorded.packets[0][0] != byte(index+1) {
				t.Fatalf("batch %d = peer %x identity %+v packets %x", index, recorded.peerID[0], recorded.identity, recorded.packets)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for batch %d", index)
		}
	}
}

func TestRawTUNReadBatchRetainsUnusedSlots(t *testing.T) {
	tracker := newRawTUNAcquireTracker()
	batch := newRawTUNReadBatch(128)
	if err := batch.refill(1500, tracker.acquire); err != nil {
		t.Fatal(err)
	}
	retained := append([]*transport.Packet(nil), batch.packets[1:]...)
	for iteration := 0; iteration < 32; iteration++ {
		packet, _ := batch.take(0)
		if !packet.Release() {
			t.Fatalf("iteration %d did not release consumed packet", iteration)
		}
		if err := batch.refill(1500, tracker.acquire); err != nil {
			t.Fatal(err)
		}
		for index, packet := range retained {
			if batch.packets[index+1] != packet {
				t.Fatalf("iteration %d replaced unused slot %d", iteration, index+1)
			}
		}
	}
	batch.releaseDeferred().Run()
	calls, acquired, released := tracker.counts()
	if calls != 160 || acquired != 160 || released != 160 {
		t.Fatalf("slot lifecycle = calls %d acquired %d released %d, want 160 each", calls, acquired, released)
	}
	tracker.assertReleasedExactlyOnce(t)
}

func TestRawTUNReadBatchRefillFailureReleasesAllResidents(t *testing.T) {
	failure := errors.New("injected TUN packet allocation failure")
	tracker := newRawTUNAcquireTracker()
	tracker.failAt = 130
	tracker.failErr = failure
	batch := newRawTUNReadBatch(128)
	if err := batch.refill(1500, tracker.acquire); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 2; index++ {
		packet, _ := batch.take(index)
		packet.Release()
	}
	if err := batch.refill(1500, tracker.acquire); !errors.Is(err, failure) {
		t.Fatalf("refill error = %v, want injected failure", err)
	}
	callbacks := batch.releaseDeferred()
	callbacks.Run()
	callbacks.Run()
	batch.releaseDeferred().Run()
	calls, acquired, released := tracker.counts()
	if calls != 130 || acquired != 129 || released != 129 {
		t.Fatalf("failed refill lifecycle = calls %d acquired %d released %d", calls, acquired, released)
	}
	tracker.assertReleasedExactlyOnce(t)
	for index := range batch.packets {
		if batch.packets[index] != nil || batch.bufs[index] != nil || batch.sizes[index] != 0 {
			t.Fatalf("slot %d retained state after release", index)
		}
	}
}

func TestRawDeviceTUNReadRetainsUnusedSlotsAndReleasesOnClose(t *testing.T) {
	tests := []struct {
		name  string
		batch int
	}{
		{name: "batch-1", batch: 1},
		{name: "batch-128", batch: 128},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tunDevice := newRawTestTUN(test.batch)
			tracker := newRawTUNAcquireTracker()
			device, err := newRawDevice(
				tunDevice,
				transporttest.NewManager(transporttest.Options{}),
				NewLogger(LogLevelSilent, ""),
				RawDeviceConfig{MaxInnerPacketSize: 1500},
				tracker.acquire,
			)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = device.Close() })
			waitRawTUNAcquireCalls(t, tracker, test.batch)

			packet := ipv4UDPPacket(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"), 20)
			for range 8 {
				tunDevice.outbound <- packet
			}
			waitRawTUNAcquireCalls(t, tracker, test.batch+8)
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			want := test.batch + 8
			waitRawTUNTrackerReleased(t, tracker, want)
			calls, acquired, released := tracker.counts()
			if calls != want || acquired != want || released != want {
				t.Fatalf("closed slot lifecycle = calls %d acquired %d released %d, want %d each", calls, acquired, released, want)
			}
			tracker.assertReleasedExactlyOnce(t)
		})
	}
}

func TestRawDeviceTUNCallbackOverflowReleasesResidentSlotsBeforeClose(t *testing.T) {
	tunDevice := newRawTestTUN(128)
	tracker := newRawTUNAcquireTracker()
	device, err := newRawDevice(
		tunDevice,
		transporttest.NewManager(transporttest.Options{}),
		NewLogger(LogLevelSilent, ""),
		RawDeviceConfig{MaxInnerPacketSize: 1500},
		tracker.acquire,
	)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	unblock := make(chan struct{})
	var unblockOnce sync.Once
	unblockCallbacks := func() { unblockOnce.Do(func() { close(unblock) }) }
	defer func() {
		unblockCallbacks()
		_ = device.Close()
	}()

	blocking := newRawReleasePacket(t, nil, 0, func() {
		close(started)
		<-unblock
	})
	blockingCallbacks, _ := blocking.ReleaseDeferred()
	if accepted, initiateClose := device.submitCallbacks(blockingCallbacks); !accepted || initiateClose {
		t.Fatalf("blocking callback submission = accepted %v initiate_close %v", accepted, initiateClose)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("callback executor did not block")
	}
	for range rawCallbackQueueLimit {
		packet := newRawReleasePacket(t, nil, 0, func() {})
		callbacks, _ := packet.ReleaseDeferred()
		if accepted, initiateClose := device.submitCallbacks(callbacks); !accepted || initiateClose {
			t.Fatalf("callback queue fill = accepted %v initiate_close %v", accepted, initiateClose)
		}
	}
	waitRawTUNAcquireCalls(t, tracker, 128)
	tunDevice.outbound <- []byte{0x45}
	select {
	case <-device.Wait():
	case <-time.After(2 * time.Second):
		t.Fatal("callback overflow did not close raw device")
	}

	tracker.mu.Lock()
	packets := append([]*transport.Packet(nil), tracker.packets...)
	tracker.mu.Unlock()
	if len(packets) != 128 {
		t.Fatalf("acquired packets = %d, want 128", len(packets))
	}
	for index, packet := range packets {
		if !packet.Released() {
			t.Fatalf("resident TUN packet %d was live after RawDevice completion", index)
		}
	}
	unblockCallbacks()
	waitRawTUNTrackerReleased(t, tracker, 128)
	tracker.assertReleasedExactlyOnce(t)
}

func TestRawDeviceTUNReadAcquireFailureReleasesResidentSlots(t *testing.T) {
	failure := errors.New("injected TUN packet allocation failure")
	tracker := newRawTUNAcquireTracker()
	tracker.failAt = 65
	tracker.failErr = failure
	device, err := newRawDevice(
		newRawTestTUN(128),
		transporttest.NewManager(transporttest.Options{}),
		NewLogger(LogLevelSilent, ""),
		RawDeviceConfig{MaxInnerPacketSize: 1500},
		tracker.acquire,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = device.Close() })
	waitRawTUNAcquireCalls(t, tracker, 65)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, acquired, released := tracker.counts()
		if acquired == 64 && released == 64 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	calls, acquired, released := tracker.counts()
	if calls != 65 || acquired != 64 || released != 64 {
		t.Fatalf("allocation failure lifecycle = calls %d acquired %d released %d", calls, acquired, released)
	}
	tracker.assertReleasedExactlyOnce(t)
}

func TestRawDeviceTUNReadErrorReleasesResidentSlotsBeforeClose(t *testing.T) {
	tracker := newRawTUNAcquireTracker()
	device, err := newRawDevice(
		&readErrorTUN{rawTestTUN: newRawTestTUN(128), err: errors.New("injected TUN read failure")},
		transporttest.NewManager(transporttest.Options{}),
		NewLogger(LogLevelSilent, ""),
		RawDeviceConfig{MaxInnerPacketSize: 1500},
		tracker.acquire,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = device.Close() })
	select {
	case <-device.Wait():
	case <-time.After(2 * time.Second):
		t.Fatal("device did not close after fatal TUN read")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		calls, acquired, released := tracker.counts()
		if calls == 128 && acquired == 128 && released == 128 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	calls, acquired, released := tracker.counts()
	if calls != 128 || acquired != 128 || released != 128 {
		t.Fatalf("fatal read lifecycle = calls %d acquired %d released %d", calls, acquired, released)
	}
	tracker.assertReleasedExactlyOnce(t)
}

func TestRawDeviceTUNReadContinuesAfterTooManySegments(t *testing.T) {
	tunDevice := &tooManySegmentsTUN{
		rawTestTUN: newRawTestTUN(128),
		packet:     ipv4UDPPacket(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"), 20),
	}
	tracker := newRawTUNAcquireTracker()
	device, err := newRawDevice(
		tunDevice,
		transporttest.NewManager(transporttest.Options{}),
		NewLogger(LogLevelSilent, ""),
		RawDeviceConfig{MaxInnerPacketSize: 1500},
		tracker.acquire,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = device.Close() })
	waitRawTUNAcquireCalls(t, tracker, 130)
	deadline := time.Now().Add(2 * time.Second)
	for tunDevice.reads.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if reads := tunDevice.reads.Load(); reads != 3 {
		t.Fatalf("TUN reads = %d, want 3 after ErrTooManySegments", reads)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	calls, acquired, released := tracker.counts()
	if calls != 130 || acquired != 130 || released != 130 {
		t.Fatalf("too-many-segments lifecycle = calls %d acquired %d released %d", calls, acquired, released)
	}
	tracker.assertReleasedExactlyOnce(t)
}

func BenchmarkRawTUNReadBatchRefill(b *testing.B) {
	tests := []struct {
		name     string
		batch    int
		consumed int
	}{
		{name: "batch-1-consumed-1", batch: 1, consumed: 1},
		{name: "batch-128-consumed-1", batch: 128, consumed: 1},
		{name: "batch-128-consumed-128", batch: 128, consumed: 128},
	}
	for _, test := range tests {
		b.Run(test.name, func(b *testing.B) {
			pool, err := transport.NewPacketPool(1500)
			if err != nil {
				b.Fatal(err)
			}
			batch := newRawTUNReadBatch(test.batch)
			if err := batch.refill(1500, pool.Acquire); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				for index := 0; index < test.consumed; index++ {
					packet, _ := batch.take(index)
					packet.Release()
				}
				if err := batch.refill(1500, pool.Acquire); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(test.consumed), "packets/op")
			batch.releaseDeferred().Run()
		})
	}
}

func BenchmarkRawTUNReadBatchRebuildAll(b *testing.B) {
	pool, err := transport.NewPacketPool(1500)
	if err != nil {
		b.Fatal(err)
	}
	packets := make([]*transport.Packet, 128)
	b.ReportAllocs()
	b.ReportMetric(1, "packets/op")
	for range b.N {
		for index := range packets {
			packets[index], err = pool.Acquire(1500)
			if err != nil {
				b.Fatal(err)
			}
		}
		for index, packet := range packets {
			packet.Release()
			packets[index] = nil
		}
	}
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
	injectRawEvent(t, device, manager, transport.Event{PeerID: id, RunGeneration: 1, Generation: 1, Type: transport.EventPacket, Packet: transport.NewPacketCopy(packetBytes)})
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
	injectRawEvent(t, device, manager, transport.Event{PeerID: id, RunGeneration: 1, Generation: 1, Type: transport.EventPacket, Packet: packet})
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
	injectRawEvent(t, device, manager, transport.Event{PeerID: id, RunGeneration: 1, Generation: 1, Type: transport.EventPacket, Packet: postDown})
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

func TestRawDeviceEventReleaseCallbacksMayClose(t *testing.T) {
	tests := []struct {
		name      string
		data      func() []byte
		headroom  int
		eventType transport.EventType
		innerMTU  int
	}{
		{
			name: "rejected-packet",
			data: func() []byte {
				return tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.1"))
			},
			headroom:  transport.PacketHeadroom,
			eventType: transport.EventPacket,
		},
		{
			name: "copied-source-packet",
			data: func() []byte {
				return tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
			},
			headroom:  0,
			eventType: transport.EventPacket,
		},
		{
			name: "outbound-too-large",
			data: func() []byte {
				return ipv4UDPPacket(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"), 1400)
			},
			headroom:  transport.PacketHeadroom,
			eventType: transport.EventOutboundPacketTooLarge,
			innerMTU:  1280,
		},
		{
			name:      "path-mtu-control-packet",
			data:      func() []byte { return []byte{1} },
			headroom:  0,
			eventType: transport.EventPathMTUChanged,
			innerMTU:  1400,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tunDevice := newRawTestTUN(1)
			manager := transporttest.NewManager(transporttest.Options{})
			device, peerID, _ := newRunningRawTestDevice(t, tunDevice, manager, 8192)
			closed := make(chan error, 1)
			var releases atomic.Int32
			packet := newRawReleasePacket(t, test.data(), test.headroom, func() {
				releases.Add(1)
				closed <- device.Close()
			})
			injectRawEvent(t, device, manager, transport.Event{
				PeerID: peerID, RunGeneration: 1, Generation: 1,
				Type: test.eventType, Packet: packet, InnerMTU: test.innerMTU,
			})
			select {
			case err := <-closed:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("release callback deadlocked while closing the device")
			}
			waitRawReleaseCount(t, &releases, 1)
			select {
			case <-device.Wait():
			case <-time.After(time.Second):
				t.Fatal("callback-owned Close did not publish completion")
			}
		})
	}
}

func TestRawDeviceWrittenPacketReleaseCallbackMayClose(t *testing.T) {
	tunDevice := newRawTestTUN(1)
	manager := transporttest.NewManager(transporttest.Options{})
	device, peerID, _ := newRunningRawTestDevice(t, tunDevice, manager, 8192)
	data := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	closed := make(chan error, 1)
	var releases atomic.Int32
	packet := newRawReleasePacket(t, data, transport.PacketHeadroom, func() {
		releases.Add(1)
		closed <- device.Close()
	})
	injectRawEvent(t, device, manager, transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPacket, Packet: packet,
	})
	if got := receiveRawPacket(t, tunDevice); !bytes.Equal(got, data) {
		t.Fatalf("written packet = %x, want %x", got, data)
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("written-packet callback deadlocked while closing the device")
	}
	waitRawReleaseCount(t, &releases, 1)
}

func TestRawDeviceQueueDropReleaseCallbackMayClose(t *testing.T) {
	tunDevice := &blockingWriteTUN{
		rawTestTUN:   newRawTestTUN(1),
		writeStarted: make(chan struct{}),
	}
	manager := transporttest.NewManager(transporttest.Options{})
	data := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	device, peerID, _ := newRunningRawTestDevice(t, tunDevice, manager, len(data))
	var releases [3]atomic.Int32
	first := newRawReleasePacket(t, data, transport.PacketHeadroom, func() { releases[0].Add(1) })
	injectRawEvent(t, device, manager, transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPacket, Packet: first,
	})
	select {
	case <-tunDevice.writeStarted:
	case <-time.After(time.Second):
		t.Fatal("first TUN write did not block")
	}

	closed := make(chan error, 1)
	second := newRawReleasePacket(t, data, transport.PacketHeadroom, func() { releases[1].Add(1) })
	third := newRawReleasePacket(t, data, transport.PacketHeadroom, func() {
		releases[2].Add(1)
		closed <- device.Close()
	})
	injectRawEvent(t, device, manager, transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPacket, Packet: second,
	})
	waitRawInboundQueueLen(t, device, 1)
	injectRawEvent(t, device, manager, transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPacket, Packet: third,
	})
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queue-drop callback deadlocked while closing the device")
	}
	for i := range releases {
		waitRawReleaseCount(t, &releases[i], 1)
	}
}

func TestRawDeviceInboundQueueMetricsAccountTailDropAndDrain(t *testing.T) {
	tunDevice := &blockingWriteTUN{
		rawTestTUN:   newRawTestTUN(1),
		writeStarted: make(chan struct{}),
	}
	manager := transporttest.NewManager(transporttest.Options{})
	data := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	device, peerID, _ := newRunningRawTestDevice(t, tunDevice, manager, len(data))
	var releases [3]atomic.Int32
	for index := range releases {
		packet := newRawReleasePacket(t, data, transport.PacketHeadroom, func() { releases[index].Add(1) })
		injectRawEvent(t, device, manager, transport.Event{
			PeerID: peerID, RunGeneration: 1, Generation: 1,
			Type: transport.EventPacket, Packet: packet,
		})
		if index == 0 {
			select {
			case <-tunDevice.writeStarted:
			case <-time.After(time.Second):
				t.Fatal("first TUN write did not block")
			}
		} else {
			waitRawInboundQueueLen(t, device, 1)
		}
	}

	deadline := time.Now().Add(time.Second)
	var snapshot RawDeviceMetricsSnapshot
	for time.Now().Before(deadline) {
		snapshot = device.MetricsSnapshot()
		if snapshot.InboundQueueTailDroppedPackets == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if snapshot.InboundQueueAcceptedPackets != 2 || snapshot.InboundQueueAcceptedBytes != uint64(2*len(data)) ||
		snapshot.InboundQueueDroppedPackets != 1 || snapshot.InboundQueueDroppedBytes != uint64(len(data)) ||
		snapshot.InboundQueueTailDroppedPackets != 1 || snapshot.InboundQueueTailDroppedBytes != uint64(len(data)) ||
		snapshot.InboundQueuePackets != 1 || snapshot.InboundQueueBytes != uint64(len(data)) ||
		snapshot.InboundQueueHighWaterPackets != 1 || snapshot.InboundQueueHighWaterBytes != uint64(len(data)) {
		t.Fatalf("tail-drop metrics = %+v", snapshot)
	}
	waitRawReleaseCount(t, &releases[2], 1)

	if err := device.Down(); err != nil {
		t.Fatal(err)
	}
	snapshot = device.MetricsSnapshot()
	if snapshot.InboundQueueDroppedPackets != 2 || snapshot.InboundQueueNotRunningPackets != 1 ||
		snapshot.InboundQueueNotRunningBytes != uint64(len(data)) || snapshot.InboundQueueClosedPackets != 0 ||
		snapshot.InboundQueueLifecyclePackets != 0 || snapshot.InboundQueuePackets != 0 || snapshot.InboundQueueBytes != 0 {
		t.Fatalf("drain metrics = %+v", snapshot)
	}
	waitRawReleaseCount(t, &releases[1], 1)
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	waitRawReleaseCount(t, &releases[0], 1)
	snapshot = device.MetricsSnapshot()
	if snapshot.TUNConsumedPackets != 0 || snapshot.TUNWriteDroppedPackets != 0 || snapshot.TUNWriteAmbiguousPackets != 1 || snapshot.TUNWriteAmbiguousBytes != uint64(len(data)) ||
		snapshot.InboundQueueAcceptedPackets != snapshot.InboundQueueDroppedPackets-snapshot.InboundQueueTailDroppedPackets+snapshot.TUNRejectedPackets+
			snapshot.TUNWriteDroppedPackets+snapshot.TUNWriteAmbiguousPackets+snapshot.TUNConsumedPackets ||
		snapshot.InboundQueueAcceptedBytes != snapshot.InboundQueueDroppedBytes-snapshot.InboundQueueTailDroppedBytes+snapshot.TUNRejectedBytes+
			snapshot.TUNWriteDroppedBytes+snapshot.TUNWriteAmbiguousBytes+snapshot.TUNConsumedBytes {
		t.Fatalf("final-stage accounting = %+v", snapshot)
	}
}

func TestRawDeviceTUNDownDrainCallbackMayClose(t *testing.T) {
	tunDevice := &blockingWriteTUN{
		rawTestTUN:   newRawTestTUN(1),
		writeStarted: make(chan struct{}),
	}
	manager := transporttest.NewManager(transporttest.Options{})
	device, peerID, _ := newRunningRawTestDevice(t, tunDevice, manager, 8192)
	data := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	var firstRelease atomic.Int32
	first := newRawReleasePacket(t, data, transport.PacketHeadroom, func() { firstRelease.Add(1) })
	injectRawEvent(t, device, manager, transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPacket, Packet: first,
	})
	select {
	case <-tunDevice.writeStarted:
	case <-time.After(time.Second):
		t.Fatal("first TUN write did not block")
	}

	closed := make(chan error, 1)
	var queuedRelease atomic.Int32
	queued := newRawReleasePacket(t, data, transport.PacketHeadroom, func() {
		queuedRelease.Add(1)
		closed <- device.Close()
	})
	injectRawEvent(t, device, manager, transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPacket, Packet: queued,
	})
	waitRawInboundQueueLen(t, device, 1)
	tunDevice.events <- tun.EventDown
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TUN EventDown drain callback deadlocked while closing the device")
	}
	waitRawReleaseCount(t, &firstRelease, 1)
	waitRawReleaseCount(t, &queuedRelease, 1)
}

func TestRawDeviceReleaseCallbackMayRemoveAndReaddPeer(t *testing.T) {
	tunDevice := newRawTestTUN(1)
	manager := transporttest.NewManager(transporttest.Options{UnbufferedEvents: true})
	device, peerID, peerConfig := newRunningRawTestDevice(t, tunDevice, manager, 8192)
	oldIncarnation := currentIncarnation(t, device, peerID)
	type callbackResult struct {
		removeErr error
		addErr    error
	}
	result := make(chan callbackResult, 1)
	var releases atomic.Int32
	spoofed := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.1"))
	packet := newRawReleasePacket(t, spoofed, transport.PacketHeadroom, func() {
		releases.Add(1)
		removeErr := device.RemovePeer(peerID)
		addErr := device.AddPeer(peerID, peerConfig)
		result <- callbackResult{removeErr: removeErr, addErr: addErr}
	})
	injectRawEvent(t, device, manager, transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1,
		Type: transport.EventPacket, Packet: packet,
	})
	select {
	case got := <-result:
		if got.removeErr != nil || got.addErr != nil {
			t.Fatalf("callback peer reload errors: remove=%v add=%v", got.removeErr, got.addErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("release callback deadlocked while reloading an unbuffered manager peer")
	}
	waitRawReleaseCount(t, &releases, 1)
	waitGeneration(t, device, peerID, 2)
	if incarnation := currentIncarnation(t, device, peerID); incarnation == oldIncarnation {
		t.Fatalf("callback peer reload reused incarnation %d", incarnation)
	}

	valid := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	injectRawEvent(t, device, manager, transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 2,
		Type: transport.EventPacket, Packet: transport.NewPacketCopy(valid),
	})
	if got := receiveRawPacket(t, tunDevice); !bytes.Equal(got, valid) {
		t.Fatalf("packet after callback peer reload = %x, want %x", got, valid)
	}
}

func TestRawDeviceCloseDoesNotWaitForRunningCallbackAndAllowsRecursiveClose(t *testing.T) {
	tunDevice := newRawTestTUN(1)
	manager := transporttest.NewManager(transporttest.Options{})
	device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	unblock := make(chan struct{})
	var unblockOnce sync.Once
	unblockCallback := func() { unblockOnce.Do(func() { close(unblock) }) }
	defer func() {
		unblockCallback()
		_ = device.Close()
	}()
	firstDone := make(chan struct{})
	first := newRawReleasePacket(t, nil, 0, func() {
		close(started)
		<-unblock
		close(firstDone)
	})
	firstCallbacks, _ := first.ReleaseDeferred()
	if accepted, initiateClose := device.submitCallbacks(firstCallbacks); !accepted || initiateClose {
		t.Fatalf("first callback submission = accepted %v initiate_close %v", accepted, initiateClose)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("callback executor did not start first callback")
	}

	recursiveClose := make(chan error, 1)
	second := newRawReleasePacket(t, nil, 0, func() { recursiveClose <- device.Close() })
	secondCallbacks, _ := second.ReleaseDeferred()
	if accepted, initiateClose := device.submitCallbacks(secondCallbacks); !accepted || initiateClose {
		t.Fatalf("second callback submission = accepted %v initiate_close %v", accepted, initiateClose)
	}
	device.callbackMu.Lock()
	queued := device.callbackQueued
	device.callbackMu.Unlock()
	if queued != 1 {
		t.Fatalf("queued callbacks = %d, want 1", queued)
	}

	closeResult := make(chan error, 1)
	go func() { closeResult <- device.Close() }()
	select {
	case err := <-closeResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close waited for the running callback")
	}
	select {
	case err := <-recursiveClose:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("queued callback was lost or recursive Close deadlocked")
	}
	unblockCallback()
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("running callback did not finish after it was unblocked")
	}
}

func TestRawDeviceRunsCallbacksSubmittedAfterCloseSnapshot(t *testing.T) {
	tunDevice := newRawTestTUN(1)
	manager := transporttest.NewManager(transporttest.Options{})
	device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
	if err != nil {
		t.Fatal(err)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	recursiveClose := make(chan error, 1)
	var releases atomic.Int32
	packet := newRawReleasePacket(t, nil, 0, func() {
		releases.Add(1)
		recursiveClose <- device.Close()
	})
	callbacks, _ := packet.ReleaseDeferred()
	if accepted, initiateClose := device.submitCallbacks(callbacks); accepted || initiateClose {
		t.Fatalf("late callback submission = accepted %v initiate_close %v", accepted, initiateClose)
	}
	select {
	case err := <-recursiveClose:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("callback submitted after the Close snapshot was lost")
	}
	waitRawReleaseCount(t, &releases, 1)
}

func TestRawDeviceCallbackQueueIsBoundedAndOverflowCloses(t *testing.T) {
	tunDevice := newRawTestTUN(1)
	manager := transporttest.NewManager(transporttest.Options{})
	device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	unblock := make(chan struct{})
	var unblockOnce sync.Once
	unblockCallback := func() { unblockOnce.Do(func() { close(unblock) }) }
	defer func() {
		unblockCallback()
		_ = device.Close()
	}()
	var releases atomic.Int32
	blocking := newRawReleasePacket(t, nil, 0, func() {
		close(started)
		<-unblock
		releases.Add(1)
	})
	callbacks, _ := blocking.ReleaseDeferred()
	if accepted, initiateClose := device.submitCallbacks(callbacks); !accepted || initiateClose {
		t.Fatalf("blocking callback submission = accepted %v initiate_close %v", accepted, initiateClose)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("callback executor did not block")
	}

	for i := 0; i < rawCallbackQueueLimit; i++ {
		packet := newRawReleasePacket(t, nil, 0, func() { releases.Add(1) })
		packetCallbacks, _ := packet.ReleaseDeferred()
		if accepted, initiateClose := device.submitCallbacks(packetCallbacks); !accepted || initiateClose {
			t.Fatalf("callback %d submission = accepted %v initiate_close %v", i, accepted, initiateClose)
		}
	}
	device.callbackMu.Lock()
	queued := device.callbackQueued
	queueBatches := len(device.callbackQueue)
	device.callbackMu.Unlock()
	if queued != rawCallbackQueueLimit || queueBatches != rawCallbackQueueLimit {
		t.Fatalf("callback queue = %d callbacks in %d batches, want %d", queued, queueBatches, rawCallbackQueueLimit)
	}

	overflow := newRawReleasePacket(t, nil, 0, func() { releases.Add(1) })
	overflowCallbacks, _ := overflow.ReleaseDeferred()
	worker := rawWorker{device: device}
	if worker.submitCallbacks(overflowCallbacks) {
		t.Fatal("overflow callback was accepted without closing the device")
	}
	select {
	case <-device.Wait():
	case <-time.After(2 * time.Second):
		t.Fatal("callback queue overflow did not close the device")
	}
	waitRawReleaseCount(t, &releases, rawCallbackQueueLimit+1)
	device.callbackMu.Lock()
	queued = device.callbackQueued
	queueBatches = len(device.callbackQueue)
	closing := device.callbackClosing
	device.callbackMu.Unlock()
	if queued != 0 || queueBatches != 0 || !closing {
		t.Fatalf("overflow queue state = callbacks %d batches %d closing %v", queued, queueBatches, closing)
	}
	unblockCallback()
	waitRawReleaseCount(t, &releases, rawCallbackQueueLimit+2)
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

func TestRawDevicePeerCatalogTracksOnlyCurrentMemberships(t *testing.T) {
	t.Run("sequential-reloads", func(t *testing.T) {
		tunDevice := newRawTestTUN(1)
		manager := transporttest.NewManager(transporttest.Options{})
		device, err := NewRawDevice(tunDevice, manager, NewLogger(LogLevelSilent, ""), RawDeviceConfig{MaxInnerPacketSize: 1500})
		if err != nil {
			t.Fatal(err)
		}
		defer device.Close()
		for value := uint64(1); value <= maxRawPeers+32; value++ {
			id := uniqueRawPeerID(value)
			if err := device.AddPeer(id, RawPeerConfig{}); err != nil {
				t.Fatalf("AddPeer iteration %d: %v", value, err)
			}
			if err := device.RemovePeer(id); err != nil {
				t.Fatalf("RemovePeer iteration %d: %v", value, err)
			}
		}
		device.catalogMu.Lock()
		catalogSize := len(device.catalog)
		device.catalogMu.Unlock()
		if catalogSize != 0 {
			t.Fatalf("catalog retained %d removed memberships", catalogSize)
		}
	})

	t.Run("failed-adds", func(t *testing.T) {
		fault := errors.New("injected add failure")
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
		for value := uint64(1); value <= maxRawPeers+32; value++ {
			if err := device.AddPeer(uniqueRawPeerID(value), RawPeerConfig{}); !errors.Is(err, fault) {
				t.Fatalf("AddPeer iteration %d error = %v, want injected failure", value, err)
			}
		}
		device.catalogMu.Lock()
		catalogSize := len(device.catalog)
		device.catalogMu.Unlock()
		if catalogSize != 0 {
			t.Fatalf("catalog retained %d failed memberships", catalogSize)
		}
		manager.addErr = nil
		if err := device.AddPeer(uniqueRawPeerID(maxRawPeers+100), RawPeerConfig{}); err != nil {
			t.Fatalf("successful AddPeer after failures: %v", err)
		}
	})
}

func TestRawDeviceManagedStartOrdersLinkEvents(t *testing.T) {
	link := newRawTestTUN(1)
	link.events = make(chan tun.Event)
	d, err := NewRawDevice(link, transporttest.NewManager(transporttest.Options{}), nil, RawDeviceConfig{ManagedStart: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	checkEvent := func(event tun.Event, want rawDeviceState) {
		t.Helper()
		link.events <- event
		link.events <- 0 // wait until the event worker has finished the preceding operation
		if got := d.deviceState(); got != want {
			t.Fatalf("state after link event %d = %v, want %v", event, got, want)
		}
	}
	checkEvent(tun.EventUp, rawDeviceDown)
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	checkEvent(tun.EventDown, rawDeviceDown)
	checkEvent(tun.EventUp, rawDeviceUp)
	if err := d.Down(); err != nil {
		t.Fatal(err)
	}
	checkEvent(tun.EventUp, rawDeviceDown)
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	checkEvent(tun.EventUp, rawDeviceUp)
}

func TestRawPTBDuringAddressRefresh(t *testing.T) {
	devices, tuns, _, ids := newRawDevicePair(t)
	d := devices[0]
	peer := ids[1]
	incarnation := currentIncarnation(t, d, peer)
	addr := mustPrefix("192.0.2.9/32")
	if err := d.SetLocalAddresses([]netip.Prefix{addr}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetLocalAddresses([]netip.Prefix{mustPrefix("::/0")}); err == nil {
		t.Fatal("accepted invalid update")
	}
	oversized := ipv4UDPPacket(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 1400)
	var updates sync.WaitGroup
	updates.Go(func() {
		for range 200 {
			if err := d.SetLocalAddresses([]netip.Prefix{addr}); err != nil {
				t.Error(err)
				return
			}
		}
	})
	defer updates.Wait()
	for range 8 {
		cb := d.handleOutboundPacketTooLarge(peer, 1, incarnation, 1, 1280, transport.NewPacketCopy(oversized))
		cb.Run()
		p := receiveRawPacket(t, tuns[0])
		if len(p) < 28 || netip.AddrFrom4([4]byte(p[12:16])) != addr.Addr() {
			t.Fatalf("refreshed PTB: %x", p)
		}
	}
}

type packetDropOnceTUN struct {
	*rawTestTUN
	dropOnce atomic.Bool
}

func (t *packetDropOnceTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if t.dropOnce.CompareAndSwap(false, true) {
		return 0, fmt.Errorf("%w: simulated single-packet virtio error", tun.ErrPacketDrop)
	}
	return t.rawTestTUN.Read(bufs, sizes, offset)
}

func TestRawDeviceIsolatesSinglePacketTUNDropErrors(t *testing.T) {
	dropTUN := &packetDropOnceTUN{rawTestTUN: newRawTestTUN(4)}
	peerTUN := newRawTestTUN(4)
	m0 := transporttest.NewManager(transporttest.Options{})
	m1 := transporttest.NewManager(transporttest.Options{})
	d0, err := NewRawDevice(dropTUN, m0, NewLogger(LogLevelSilent, ""), RawDeviceConfig{
		MaxInnerPacketSize: 1500,
		InboundQueueBytes:  8192,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d0.Close()
	d1, err := NewRawDevice(peerTUN, m1, NewLogger(LogLevelSilent, ""), RawDeviceConfig{
		MaxInnerPacketSize: 1500,
		InboundQueueBytes:  8192,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d1.Close()

	id0, id1 := rawPeerID(1), rawPeerID(2)
	if err := d0.AddPeer(id1, RawPeerConfig{
		Transport:      transport.PeerConfig{TxQueueBytes: 8192},
		OutboundRoutes: []netip.Prefix{mustPrefix("192.0.2.2/32")},
		InboundSources: []netip.Prefix{mustPrefix("192.0.2.2/32")},
		InboundRoutes:  []RawInboundRoute{{Prefix: mustPrefix("192.0.2.1/32")}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := d1.AddPeer(id0, RawPeerConfig{
		Transport:      transport.PeerConfig{TxQueueBytes: 8192},
		OutboundRoutes: []netip.Prefix{mustPrefix("192.0.2.1/32")},
		InboundSources: []netip.Prefix{mustPrefix("192.0.2.1/32")},
		InboundRoutes:  []RawInboundRoute{{Prefix: mustPrefix("192.0.2.2/32")}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := m0.LinkPeer(id1, m1, id0); err != nil {
		t.Fatal(err)
	}
	if err := d0.Up(); err != nil {
		t.Fatal(err)
	}
	if err := d1.Up(); err != nil {
		t.Fatal(err)
	}
	waitGeneration(t, d0, id1, 1)
	waitGeneration(t, d1, id0, 1)

	valid := tuntest.Ping(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1"))
	dropTUN.outbound <- valid
	if got := receiveRawPacket(t, peerTUN); !bytes.Equal(got, valid) {
		t.Fatalf("forwarded packet after ErrPacketDrop = %x, want %x", got, valid)
	}
	if d0.isClosing() || d0.deviceState() != rawDeviceUp {
		t.Fatalf("device closed after single-packet TUN drop: closing=%v state=%v", d0.isClosing(), d0.deviceState())
	}
}

type ptbCountingManager struct {
	*transporttest.Manager
	ptbCount atomic.Uint64
}

func (m *ptbCountingManager) RecordPeerICMPPacketTooBig(transport.PeerID) {
	m.ptbCount.Add(1)
}

func TestRawDeviceRejectsInboundLocalSourceSpoofAndRecordsPTBMetric(t *testing.T) {
	tunDev := newRawTestTUN(4)
	baseMgr := transporttest.NewManager(transporttest.Options{})
	mgr := &ptbCountingManager{Manager: baseMgr}
	dev, err := NewRawDevice(tunDev, mgr, NewLogger(LogLevelSilent, ""), RawDeviceConfig{
		MaxInnerPacketSize: 1500,
		InboundQueueBytes:  8192,
		InterfaceAddresses: []netip.Prefix{mustPrefix("192.0.2.2/24")},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()

	peer := rawPeerID(7)
	if err := dev.AddPeer(peer, RawPeerConfig{
		Transport:      transport.PeerConfig{TxQueueBytes: 8192},
		OutboundRoutes: []netip.Prefix{mustPrefix("0.0.0.0/0")},
		InboundSources: []netip.Prefix{mustPrefix("0.0.0.0/0")},
		InboundRoutes:  []RawInboundRoute{{Prefix: mustPrefix("192.0.2.2/32")}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	incarnation := currentIncarnation(t, dev, peer)
	injectRawEvent(t, dev, baseMgr, transport.Event{
		PeerID: peer, RunGeneration: 1, Incarnation: incarnation, Generation: 1,
		Type: transport.EventSessionUp, InnerMTU: 1280,
	})
	waitGeneration(t, dev, peer, 1)

	// Spoofed inbound packet using local TUN IP 192.0.2.2 as source must be dropped even under 0.0.0.0/0.
	spoofed := ipv4UDPPacket(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.2"), 48)
	injectRawEvent(t, dev, baseMgr, transport.Event{
		PeerID: peer, RunGeneration: 1, Incarnation: incarnation, Generation: 1,
		Type: transport.EventPacket, Packet: transport.NewPacketCopy(spoofed),
	})
	expectNoRawPacket(t, tunDev)

	// Legitimate remote source passes cleanly.
	legit := ipv4UDPPacket(netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("192.0.2.2"), 48)
	injectRawEvent(t, dev, baseMgr, transport.Event{
		PeerID: peer, RunGeneration: 1, Incarnation: incarnation, Generation: 1,
		Type: transport.EventPacket, Packet: transport.NewPacketCopy(legit),
	})
	if got := receiveRawPacket(t, tunDev); !bytes.Equal(got, legit) {
		t.Fatalf("legit packet = %x, want %x", got, legit)
	}

	// Oversized DF=1 packet emits PTB and increments peer PTB metric; DF=0 suppresses PTB and does not increment.
	dfSet := ipv4UDPPacket(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.10"), 1400)
	cb := dev.handleOutboundPacketTooLarge(peer, 1, incarnation, 1, 1280, transport.NewPacketCopy(dfSet))
	cb.Run()
	_ = receiveRawPacket(t, tunDev)
	if got := mgr.ptbCount.Load(); got != 1 {
		t.Fatalf("ptbCount after DF=1 = %d, want 1", got)
	}

	dfCleared := ipv4UDPPacket(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.10"), 1400)
	dfCleared[6] = 0
	cb2 := dev.handleOutboundPacketTooLarge(peer, 1, incarnation, 1, 1280, transport.NewPacketCopy(dfCleared))
	cb2.Run()
	expectNoRawPacket(t, tunDev)
	if got := mgr.ptbCount.Load(); got != 1 {
		t.Fatalf("ptbCount after DF=0 suppression = %d, want 1", got)
	}
}
