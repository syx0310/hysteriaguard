/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 HysteriaGuard Authors. All Rights Reserved.
 */

package device

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/transport"
	"golang.zx2c4.com/wireguard/transport/hysteria/connectip"
	"golang.zx2c4.com/wireguard/transport/hysteria/icmp"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	DefaultRawInboundQueueBytes = 4 << 20
	defaultICMPRatePerSecond    = 10
	defaultICMPBurst            = 20
	defaultICMPMaxPeers         = 4096
	defaultICMPMaxEntries       = 16_384
)

var (
	ErrRawDeviceClosed = errors.New("raw device is closed")
	ErrRawPeerExists   = errors.New("raw device peer already exists")
	ErrRawUnknownPeer  = errors.New("unknown raw device peer")
	ErrMalformedIP     = errors.New("malformed IP packet")
)

type RawDeviceConfig struct {
	MaxInnerPacketSize int
	InboundQueueBytes  int
	InterfaceAddresses []netip.Prefix
	ICMPLimiter        icmp.LimiterConfig
}

type RawPeerConfig struct {
	Transport                   transport.PeerConfig
	OutboundRoutes              []netip.Prefix
	InboundSources              []netip.Prefix
	InboundRoutes               []RawInboundRoute
	AllowLinkLocal              bool
	AllowUninspectableFragments bool
}

type rawDeviceState uint32

const (
	rawDeviceDown rawDeviceState = iota
	rawDeviceUp
	rawDeviceClosed
)

// RawDevice routes complete IP packets between TUN and a transport.Manager.
// It starts no Noise, handshake, encryption, or decryption workers.
type RawDevice struct {
	tun       tun.Device
	transport transport.Manager
	log       *Logger
	config    RawDeviceConfig
	pool      *transport.PacketPool
	inbound   *rawInboundQueue
	icmp      *icmp.Limiter
	localIPv4 netip.Addr
	localIPv6 netip.Addr
	policies  rawPolicies

	state struct {
		sync.Mutex
		value atomic.Uint32
	}
	writeGate sync.Mutex
	closing   atomic.Bool
	configMu  sync.Mutex
	peers     map[transport.PeerID]RawPeerConfig

	generationMu        sync.RWMutex
	generations         map[transport.PeerID]uint64
	innerMTUs           map[transport.PeerID]int
	nextRunGeneration   atomic.Uint64
	activeRunGeneration atomic.Uint64

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
	closed    chan struct{}
}

func NewRawDevice(tunDevice tun.Device, manager transport.Manager, logger *Logger, config RawDeviceConfig) (*RawDevice, error) {
	if tunDevice == nil {
		return nil, errors.New("nil TUN device")
	}
	if manager == nil {
		return nil, errors.New("nil transport manager")
	}
	if logger == nil {
		logger = NewLogger(LogLevelSilent, "")
	}
	if config.MaxInnerPacketSize == 0 {
		config.MaxInnerPacketSize = transport.MaxInnerPacketSize
	}
	if config.MaxInnerPacketSize < 1280 {
		return nil, fmt.Errorf("raw device maximum inner packet size must be at least 1280")
	}
	if config.InboundQueueBytes == 0 {
		config.InboundQueueBytes = DefaultRawInboundQueueBytes
	}
	config.InterfaceAddresses = append([]netip.Prefix(nil), config.InterfaceAddresses...)
	pool, err := transport.NewPacketPool(config.MaxInnerPacketSize)
	if err != nil {
		return nil, err
	}
	inbound, err := newRawInboundQueue(config.InboundQueueBytes)
	if err != nil {
		return nil, err
	}
	localIPv4, localIPv6, err := rawLocalAddresses(config.InterfaceAddresses)
	if err != nil {
		return nil, err
	}
	limiterConfig := config.ICMPLimiter
	if limiterConfig.RatePerSecond == 0 && limiterConfig.Burst == 0 && limiterConfig.MaxPeers == 0 && limiterConfig.MaxEntries == 0 && limiterConfig.Clock == nil {
		limiterConfig = icmp.LimiterConfig{
			RatePerSecond: defaultICMPRatePerSecond,
			Burst:         defaultICMPBurst,
			MaxPeers:      defaultICMPMaxPeers,
			MaxEntries:    defaultICMPMaxEntries,
		}
	}
	icmpLimiter, err := icmp.NewLimiter(limiterConfig)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	device := &RawDevice{
		tun:         tunDevice,
		transport:   manager,
		log:         logger,
		config:      config,
		pool:        pool,
		inbound:     inbound,
		icmp:        icmpLimiter,
		localIPv4:   localIPv4,
		localIPv6:   localIPv6,
		peers:       make(map[transport.PeerID]RawPeerConfig),
		generations: make(map[transport.PeerID]uint64),
		innerMTUs:   make(map[transport.PeerID]int),
		ctx:         ctx,
		cancel:      cancel,
		closed:      make(chan struct{}),
	}
	device.state.value.Store(uint32(rawDeviceDown))

	device.wg.Add(4)
	go device.readTUN()
	go device.readTUNEvents()
	go device.readTransportEvents()
	go device.writeTUN()
	return device, nil
}

func rawLocalAddresses(prefixes []netip.Prefix) (netip.Addr, netip.Addr, error) {
	var ipv4, ipv6 netip.Addr
	for _, prefix := range prefixes {
		if !prefix.IsValid() || prefix.Addr().Zone() != "" || prefix.Addr().Is4In6() || !connectip.IsValidUnicastSource(prefix.Addr()) {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid raw interface address %s", prefix)
		}
		if prefix.Addr().Is4() && !ipv4.IsValid() {
			ipv4 = prefix.Addr()
		}
		if prefix.Addr().Is6() && !ipv6.IsValid() {
			ipv6 = prefix.Addr()
		}
	}
	return ipv4, ipv6, nil
}

// BatchSize is deliberately a TUN-only capability. Raw packets never pass
// through conn.Bind, and each Manager owns its own network batching policy.
func (d *RawDevice) BatchSize() int {
	batch := d.tun.BatchSize()
	if batch < 1 {
		return 1
	}
	return batch
}

func (d *RawDevice) deviceState() rawDeviceState {
	return rawDeviceState(d.state.value.Load())
}

func (d *RawDevice) isClosing() bool {
	return d.closing.Load() || d.deviceState() == rawDeviceClosed
}

func (d *RawDevice) Up() error {
	d.state.Lock()
	defer d.state.Unlock()
	if d.closing.Load() {
		return ErrRawDeviceClosed
	}
	switch d.deviceState() {
	case rawDeviceClosed:
		return ErrRawDeviceClosed
	case rawDeviceUp:
		return nil
	}
	d.writeGate.Lock()
	runGeneration := d.nextRunGeneration.Add(1)
	d.activeRunGeneration.Store(runGeneration)
	d.state.value.Store(uint32(rawDeviceUp))
	d.writeGate.Unlock()
	err := d.transport.Start(d.ctx, transport.DeviceConfig{
		MaxInnerPacketSize: d.config.MaxInnerPacketSize,
		TUNBatchSize:       d.BatchSize(),
		RunGeneration:      runGeneration,
	})
	if err != nil {
		d.writeGate.Lock()
		d.state.value.Store(uint32(rawDeviceDown))
		d.activeRunGeneration.Store(0)
		d.clearGenerationsLocked()
		d.writeGate.Unlock()
		_ = d.transport.Stop()
		return err
	}
	return nil
}

func (d *RawDevice) Down() error {
	d.state.Lock()
	defer d.state.Unlock()
	if d.isClosing() {
		return nil
	}
	if d.deviceState() == rawDeviceDown {
		return nil
	}
	d.writeGate.Lock()
	d.state.value.Store(uint32(rawDeviceDown))
	d.activeRunGeneration.Store(0)
	d.clearGenerationsLocked()
	d.writeGate.Unlock()
	err := d.transport.Stop()
	d.inbound.drain()
	return err
}

func (d *RawDevice) SetMark(mark uint32) error {
	if d.isClosing() {
		return ErrRawDeviceClosed
	}
	return d.transport.SetMark(mark)
}

func (d *RawDevice) AddPeer(id transport.PeerID, config RawPeerConfig) error {
	d.configMu.Lock()
	defer d.configMu.Unlock()
	if d.isClosing() {
		return ErrRawDeviceClosed
	}
	if _, exists := d.peers[id]; exists {
		return ErrRawPeerExists
	}
	prepared, err := prepareRawPolicy(config)
	if err != nil {
		return err
	}
	if err := d.transport.AddPeer(id, config.Transport); err != nil {
		return err
	}
	d.policies.installPreparedPeer(id, prepared)
	d.peers[id] = cloneRawPeerConfig(config)
	return nil
}

func (d *RawDevice) UpdatePeer(id transport.PeerID, config RawPeerConfig) error {
	d.configMu.Lock()
	defer d.configMu.Unlock()
	if d.isClosing() {
		return ErrRawDeviceClosed
	}
	_, exists := d.peers[id]
	if !exists {
		return ErrRawUnknownPeer
	}
	prepared, err := prepareRawPolicy(config)
	if err != nil {
		return err
	}
	if err := d.transport.UpdatePeer(id, config.Transport); err != nil {
		return err
	}
	d.policies.installPreparedPeer(id, prepared)
	d.peers[id] = cloneRawPeerConfig(config)
	return nil
}

func (d *RawDevice) RemovePeer(id transport.PeerID) error {
	d.configMu.Lock()
	defer d.configMu.Unlock()
	if d.isClosing() {
		return ErrRawDeviceClosed
	}
	if _, exists := d.peers[id]; !exists {
		return ErrRawUnknownPeer
	}
	if err := d.transport.RemovePeer(id); err != nil {
		return err
	}
	d.policies.removePeer(id)
	d.icmp.ResetPeer(id)
	d.writeGate.Lock()
	d.generationMu.Lock()
	delete(d.generations, id)
	d.generationMu.Unlock()
	d.writeGate.Unlock()
	delete(d.peers, id)
	return nil
}

func (d *RawDevice) SetPeerRoutes(id transport.PeerID, prefixes []netip.Prefix) error {
	d.configMu.Lock()
	defer d.configMu.Unlock()
	config, exists := d.peers[id]
	if !exists {
		return ErrRawUnknownPeer
	}
	if d.isClosing() {
		return ErrRawDeviceClosed
	}
	config.OutboundRoutes = append([]netip.Prefix(nil), prefixes...)
	prepared, err := prepareRawPolicy(config)
	if err != nil {
		return err
	}
	d.policies.installPreparedPeer(id, prepared)
	d.peers[id] = config
	return nil
}

func (d *RawDevice) SetInboundSourcePolicy(id transport.PeerID, prefixes []netip.Prefix) error {
	d.configMu.Lock()
	defer d.configMu.Unlock()
	config, exists := d.peers[id]
	if !exists {
		return ErrRawUnknownPeer
	}
	if d.isClosing() {
		return ErrRawDeviceClosed
	}
	config.InboundSources = append([]netip.Prefix(nil), prefixes...)
	prepared, err := prepareRawPolicy(config)
	if err != nil {
		return err
	}
	d.policies.installPreparedPeer(id, prepared)
	d.peers[id] = config
	return nil
}

func cloneRawPeerConfig(config RawPeerConfig) RawPeerConfig {
	config.OutboundRoutes = append([]netip.Prefix(nil), config.OutboundRoutes...)
	config.InboundSources = append([]netip.Prefix(nil), config.InboundSources...)
	config.InboundRoutes = append([]RawInboundRoute(nil), config.InboundRoutes...)
	return config
}

func (d *RawDevice) readTUN() {
	defer d.wg.Done()
	batchSize := d.BatchSize()
	packets := make([]*transport.Packet, batchSize)
	bufs := make([][]byte, batchSize)
	sizes := make([]int, batchSize)

	for {
		for i := range packets {
			packet, err := d.pool.Acquire(d.config.MaxInnerPacketSize)
			if err != nil {
				d.log.Errorf("Failed to allocate TUN packet: %v", err)
				return
			}
			packets[i] = packet
			bufs[i], _ = packet.Buffer()
		}
		count, readErr := d.tun.Read(bufs, sizes, transport.PacketHeadroom)
		if count < 0 || count > batchSize {
			readErr = fmt.Errorf("TUN returned invalid packet count %d", count)
			count = 0
		}
		for i := 0; i < count; i++ {
			packet := packets[i]
			packets[i] = nil
			if sizes[i] <= 0 || sizes[i] > d.config.MaxInnerPacketSize {
				packet.Release()
				continue
			}
			if err := packet.Truncate(sizes[i]); err != nil {
				packet.Release()
				continue
			}
			_, destination, _, err := parseRawIPPacket(packet.Bytes())
			if err != nil {
				packet.Release()
				continue
			}
			peerID, ok := d.policies.route(destination)
			if !ok {
				packet.Release()
				continue
			}
			generation, innerMTU := d.activeSession(peerID)
			if innerMTU > 0 && packet.Len() > innerMTU {
				d.handleOutboundPacketTooLarge(peerID, d.activeRunGeneration.Load(), generation, innerMTU, packet)
				continue
			}
			d.transport.Send(peerID, packet)
		}
		for i := range packets {
			if packets[i] != nil {
				packets[i].Release()
				packets[i] = nil
			}
			bufs[i] = nil
			sizes[i] = 0
		}
		if readErr != nil {
			if errors.Is(readErr, tun.ErrTooManySegments) {
				continue
			}
			if !d.isClosing() && !errors.Is(readErr, os.ErrClosed) {
				d.log.Errorf("Failed to read packet from TUN device: %v", readErr)
				go d.Close()
			}
			return
		}
	}
}

func (d *RawDevice) readTUNEvents() {
	defer d.wg.Done()
	for event := range d.tun.Events() {
		if event&tun.EventUp != 0 {
			if err := d.Up(); err != nil && !errors.Is(err, ErrRawDeviceClosed) {
				d.log.Errorf("Failed to start raw device: %v", err)
			}
		}
		if event&tun.EventDown != 0 {
			if err := d.Down(); err != nil {
				d.log.Errorf("Failed to stop raw device: %v", err)
			}
		}
	}
}

func (d *RawDevice) readTransportEvents() {
	defer d.wg.Done()
	for event := range d.transport.Events() {
		if event.RunGeneration == 0 || event.RunGeneration != d.activeRunGeneration.Load() {
			if event.Packet != nil {
				event.Packet.Release()
			}
			continue
		}
		switch event.Type {
		case transport.EventSessionUp:
			if event.Packet != nil {
				event.Packet.Release()
			}
			d.writeGate.Lock()
			if event.RunGeneration == d.activeRunGeneration.Load() && d.deviceState() == rawDeviceUp {
				d.generationMu.Lock()
				if event.Generation > d.generations[event.PeerID] {
					d.generations[event.PeerID] = event.Generation
					if validInnerMTU(event.InnerMTU, d.config.MaxInnerPacketSize) {
						d.innerMTUs[event.PeerID] = event.InnerMTU
					} else {
						delete(d.innerMTUs, event.PeerID)
					}
				}
				d.generationMu.Unlock()
			}
			d.writeGate.Unlock()
		case transport.EventSessionDown:
			if event.Packet != nil {
				event.Packet.Release()
			}
			d.writeGate.Lock()
			if event.RunGeneration == d.activeRunGeneration.Load() && d.deviceState() == rawDeviceUp {
				d.generationMu.Lock()
				if d.generations[event.PeerID] == event.Generation {
					delete(d.generations, event.PeerID)
					delete(d.innerMTUs, event.PeerID)
				}
				d.generationMu.Unlock()
			}
			d.writeGate.Unlock()
		case transport.EventPacket:
			d.acceptTransportPacket(event)
		case transport.EventPathMTUChanged:
			d.acceptPathMTU(event)
		case transport.EventOutboundPacketTooLarge:
			d.acceptOutboundPacketTooLarge(event)
		default:
			if event.Packet != nil {
				event.Packet.Release()
			}
		}
	}
}

func validInnerMTU(innerMTU, maximum int) bool {
	return innerMTU >= 1280 && innerMTU <= maximum
}

func (d *RawDevice) acceptPathMTU(event transport.Event) {
	if event.Packet != nil {
		event.Packet.Release()
	}
	if !validInnerMTU(event.InnerMTU, d.config.MaxInnerPacketSize) {
		return
	}
	d.generationMu.Lock()
	if d.generations[event.PeerID] == event.Generation && event.Generation != 0 {
		d.innerMTUs[event.PeerID] = event.InnerMTU
	}
	d.generationMu.Unlock()
}

func (d *RawDevice) acceptOutboundPacketTooLarge(event transport.Event) {
	packet := event.Packet
	if packet == nil {
		return
	}
	if !validInnerMTU(event.InnerMTU, d.config.MaxInnerPacketSize) || !d.generationActive(event.PeerID, event.Generation) {
		packet.Release()
		return
	}
	d.acceptPathMTU(transport.Event{PeerID: event.PeerID, Generation: event.Generation, InnerMTU: event.InnerMTU})
	d.handleOutboundPacketTooLarge(event.PeerID, event.RunGeneration, event.Generation, event.InnerMTU, packet)
}

func (d *RawDevice) handleOutboundPacketTooLarge(id transport.PeerID, runGeneration, generation uint64, innerMTU int, packet *transport.Packet) {
	defer packet.Release()
	if packet.Released() || runGeneration == 0 || runGeneration != d.activeRunGeneration.Load() || !d.generationActive(id, generation) || packet.Len() <= innerMTU {
		return
	}
	bytes := packet.Bytes()
	if len(bytes) == 0 {
		return
	}
	localSource := d.localIPv6
	if bytes[0]>>4 == 4 {
		localSource = d.localIPv4
	}
	if !localSource.IsValid() {
		return
	}
	response, err := icmp.LimitedPacketTooBig(d.icmp, id, bytes, innerMTU, localSource)
	if err != nil {
		return
	}
	control, err := d.pool.Copy(response)
	if err != nil {
		return
	}
	d.inbound.enqueue(rawInboundPacket{
		peerID:        id,
		runGeneration: runGeneration,
		generation:    generation,
		packet:        control,
	})
}

func (d *RawDevice) acceptTransportPacket(event transport.Event) {
	packet := event.Packet
	if packet == nil {
		return
	}
	if packet.Released() {
		return
	}
	if event.RunGeneration == 0 || event.RunGeneration != d.activeRunGeneration.Load() || d.isClosing() || d.deviceState() != rawDeviceUp || !d.generationActive(event.PeerID, event.Generation) {
		packet.Release()
		return
	}
	info, err := connectip.ParseIPPacket(packet.Bytes(), connectip.IPParseLimits{
		MaxPacketBytes:      d.config.MaxInnerPacketSize,
		MaxExtensionHeaders: 16,
	})
	if err != nil || !d.policies.permitsPacket(event.PeerID, info) {
		packet.Release()
		return
	}
	if err := packet.Truncate(info.TotalLength); err != nil {
		packet.Release()
		return
	}
	if packet.Headroom() != transport.PacketHeadroom {
		copyPacket, err := d.pool.Copy(packet.Bytes())
		packet.Release()
		if err != nil {
			return
		}
		packet = copyPacket
	}
	d.inbound.enqueue(rawInboundPacket{
		peerID:        event.PeerID,
		runGeneration: event.RunGeneration,
		generation:    event.Generation,
		packet:        packet,
	})
}

func (d *RawDevice) generationActive(id transport.PeerID, generation uint64) bool {
	d.generationMu.RLock()
	active := d.generations[id] == generation && generation != 0
	d.generationMu.RUnlock()
	return active
}

func (d *RawDevice) activeSession(id transport.PeerID) (uint64, int) {
	d.generationMu.RLock()
	generation := d.generations[id]
	innerMTU := d.innerMTUs[id]
	d.generationMu.RUnlock()
	return generation, innerMTU
}

// clearGenerationsLocked invalidates packets already dequeued by the writer.
// The caller must hold writeGate.
func (d *RawDevice) clearGenerationsLocked() {
	d.generationMu.Lock()
	clear(d.generations)
	clear(d.innerMTUs)
	d.generationMu.Unlock()
}

func (d *RawDevice) writeTUN() {
	defer d.wg.Done()
	batchSize := d.BatchSize()
	items := make([]rawInboundPacket, 0, batchSize)
	bufs := make([][]byte, 0, batchSize)
	for {
		item, ok := d.inbound.dequeue(d.ctx)
		if !ok {
			return
		}
		items = append(items, item)
		for len(items) < batchSize {
			item, ok = d.inbound.tryDequeue()
			if !ok {
				break
			}
			items = append(items, item)
		}

		var writeItems []rawInboundPacket
		writeItems, bufs = d.beginTUNWrite(items, bufs)
		var err error
		if len(bufs) != 0 {
			_, err = d.tun.Write(bufs, transport.PacketHeadroom)
		}
		if err != nil && !d.isClosing() && !errors.Is(err, os.ErrClosed) {
			d.log.Errorf("Failed to write raw packet to TUN device: %v", err)
		}
		for _, item := range writeItems {
			item.packet.Release()
		}
		items = items[:0]
		bufs = bufs[:0]
	}
}

// beginTUNWrite is the TUN-write linearization point. Packets returned from
// this method were committed while the device and generation were current.
// Down and session replacement prevent later commits, but do not wait for or
// attempt to revoke a tun.Write that was already committed.
func (d *RawDevice) beginTUNWrite(items []rawInboundPacket, bufs [][]byte) ([]rawInboundPacket, [][]byte) {
	d.writeGate.Lock()
	d.generationMu.RLock()
	writeItems := items[:0]
	if !d.closing.Load() && d.deviceState() == rawDeviceUp {
		for _, item := range items {
			if item.runGeneration == d.activeRunGeneration.Load() && item.runGeneration != 0 && d.generations[item.peerID] == item.generation && item.generation != 0 {
				writeItems = append(writeItems, item)
			} else {
				item.packet.Release()
			}
		}
	} else {
		for _, item := range items {
			item.packet.Release()
		}
	}
	for _, item := range writeItems {
		buffer, offset := item.packet.Buffer()
		if offset != transport.PacketHeadroom {
			panic("raw packet reached TUN writer without required headroom")
		}
		bufs = append(bufs, buffer)
	}
	d.generationMu.RUnlock()
	d.writeGate.Unlock()
	return writeItems, bufs
}

func parseRawIPPacket(packet []byte) (source, destination netip.Addr, length int, err error) {
	if len(packet) == 0 {
		return source, destination, 0, ErrMalformedIP
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return source, destination, 0, ErrMalformedIP
		}
		headerLength := int(packet[0]&0xf) * 4
		length = int(binary.BigEndian.Uint16(packet[2:4]))
		if headerLength < 20 || length < headerLength || length > len(packet) {
			return source, destination, 0, ErrMalformedIP
		}
		source = netip.AddrFrom4([4]byte(packet[12:16]))
		destination = netip.AddrFrom4([4]byte(packet[16:20]))
		return source, destination, length, nil
	case 6:
		if len(packet) < 40 {
			return source, destination, 0, ErrMalformedIP
		}
		payloadLength := int(binary.BigEndian.Uint16(packet[4:6]))
		// IPv6 jumbograms use a zero payload length with a Jumbo Payload
		// option. This transport intentionally supports only regular IPv6
		// packets, so trailing bytes with a zero length must not be truncated
		// and accepted as an empty packet.
		if payloadLength == 0 && len(packet) > 40 {
			return source, destination, 0, ErrMalformedIP
		}
		length = 40 + payloadLength
		if length < 40 || length > len(packet) {
			return source, destination, 0, ErrMalformedIP
		}
		source = netip.AddrFrom16([16]byte(packet[8:24]))
		destination = netip.AddrFrom16([16]byte(packet[24:40]))
		return source, destination, length, nil
	default:
		return source, destination, 0, ErrMalformedIP
	}
}

func (d *RawDevice) Close() error {
	d.closeOnce.Do(func() {
		// A committed TUN write may still be blocked. Close TUN first so the
		// writer can return without coupling lifecycle locks to kernel I/O.
		d.closing.Store(true)
		if err := d.tun.Close(); err != nil {
			d.closeErr = errors.Join(d.closeErr, err)
		}
		if err := d.transport.Stop(); err != nil {
			d.closeErr = errors.Join(d.closeErr, err)
		}
		if err := d.transport.Close(); err != nil {
			d.closeErr = errors.Join(d.closeErr, err)
		}
		d.cancel()
		d.inbound.close()
		d.configMu.Lock()
		d.state.Lock()
		d.writeGate.Lock()
		d.activeRunGeneration.Store(0)
		d.state.value.Store(uint32(rawDeviceClosed))
		d.writeGate.Unlock()
		d.state.Unlock()
		d.configMu.Unlock()
		d.wg.Wait()
		close(d.closed)
	})
	return d.closeErr
}

func (d *RawDevice) Wait() <-chan struct{} { return d.closed }
