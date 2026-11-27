// SPDX-License-Identifier: MIT

package session

import (
	"fmt"
	"io"
	"sync"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"golang.zx2c4.com/wireguard/transport"
)

type datagramBatchSinkStream interface {
	RegisterDatagramBatchSink(int, http3.DatagramBatchSink) (io.Closer, error)
}

type ownedDatagramBatchSinkStream interface {
	RegisterOwnedDatagramBatchSink(int, http3.OwnedDatagramBatchSink) (io.Closer, error)
}

const MaxDirectReceiveBatch = http3.MaxDatagramBatchSinkSize

// OwnedReceivedPacket transfers one complete validated IPv4 or IPv6 packet.
// Release owns Buffer until invoked and may be transferred to the next owner.
// Attachment carries allocator provenance and is never interpreted here.
// Allocator-backed packets are rebased to exactly transport.PacketHeadroom;
// compatibility descriptors have a nil Release and must be copied by the sink.
type OwnedReceivedPacket struct {
	Buffer     []byte
	Offset     int
	Length     int
	Release    func()
	Attachment any
}

func (p OwnedReceivedPacket) Bytes() []byte {
	if p.Offset < 0 || p.Length < 0 || p.Offset > len(p.Buffer) || p.Length > len(p.Buffer)-p.Offset {
		return nil
	}
	return p.Buffer[p.Offset : p.Offset+p.Length]
}

type packetBatchSinkRegistration struct {
	once         sync.Once
	registration io.Closer
	release      func()
	err          error
}

func (r *packetBatchSinkRegistration) Close() error {
	if r == nil {
		return nil
	}
	r.once.Do(func() {
		if r.registration != nil {
			r.err = r.registration.Close()
		}
		r.release()
	})
	return r.err
}

// RegisterPacketBatchSink selects direct receive mode for this Session. The
// callback receives complete borrowed IPv4 or IPv6 packets and must not retain
// or modify them after returning. The returned registration waits for an
// in-flight callback when closed and therefore must not be closed by the
// callback itself.
func (s *Session) RegisterPacketBatchSink(maxBatch int, sink func([][]byte)) (io.Closer, error) {
	if sink == nil {
		return nil, fmt.Errorf("register packet batch sink: nil sink")
	}
	stream, ok := s.stream.(datagramBatchSinkStream)
	if !ok {
		return nil, ErrDirectReceiveUnsupported
	}
	if err := s.acquire(s.stream.Context(), s.recvDatagram); err != nil {
		return nil, err
	}
	if err := s.checkOpen(); err != nil {
		s.release(s.recvDatagram)
		return nil, err
	}

	var packets [nativeDatagramBatchSize][]byte
	registration, err := stream.RegisterDatagramBatchSink(maxBatch, func(datagrams [][]byte) {
		fecCfg := s.fecReceive.Load()
		accepted := 0
		flush := func() {
			if accepted != 0 {
				sink(packets[:accepted])
				clear(packets[:accepted])
				accepted = 0
			}
		}
		for index, datagram := range datagrams {
			if fecCfg == nil {
				packet, disposition, parseErr := s.classifyReceivedDatagram(datagram)
				switch disposition {
				case receiveDatagramFatal:
					flush()
					s.finish(fmt.Errorf("receive packet %d: %w", index, parseErr))
					return
				case receiveDatagramUnknown, receiveDatagramMalformed:
					continue
				case receiveDatagramValid:
					if accepted == len(packets) {
						flush()
					}
					packets[accepted] = packet
					accepted++
				}
				continue
			}
			packet, fecPackets, disposition, parseErr := s.classifyReceivedDatagramFEC(datagram, fecCfg)
			switch disposition {
			case receiveDatagramFatal:
				for _, pkt := range fecPackets {
					if accepted == len(packets) {
						flush()
					}
					packets[accepted] = pkt
					accepted++
				}
				flush()
				s.finish(fmt.Errorf("receive packet %d: %w", index, parseErr))
				return
			case receiveDatagramUnknown, receiveDatagramMalformed, receiveDatagramConsumed:
				continue
			case receiveDatagramValid:
				if accepted == len(packets) {
					flush()
				}
				packets[accepted] = packet
				accepted++
			case receiveDatagramFECPackets:
				for _, pkt := range fecPackets {
					if accepted == len(packets) {
						flush()
					}
					packets[accepted] = pkt
					accepted++
				}
			}
		}
		flush()
	})
	if err != nil {
		s.release(s.recvDatagram)
		if err == http3.ErrDatagramBatchSinkUnsupported {
			return nil, ErrDirectReceiveUnsupported
		}
		return nil, fmt.Errorf("register packet batch sink: %w", err)
	}
	if registration == nil {
		s.release(s.recvDatagram)
		return nil, fmt.Errorf("register packet batch sink: nil registration")
	}
	if err := s.checkOpen(); err != nil {
		_ = registration.Close()
		s.release(s.recvDatagram)
		return nil, err
	}
	return &packetBatchSinkRegistration{
		registration: registration,
		release:      func() { s.release(s.recvDatagram) },
	}, nil
}

// RegisterOwnedPacketBatchSink selects receive-owned direct mode. The slice is
// borrowed, but the sink must release or transfer every descriptor before it
// returns. Calls are serialized and registration close waits for an in-flight
// callback; the callback therefore must not close its own registration.
func (s *Session) RegisterOwnedPacketBatchSink(maxBatch int, sink func([]OwnedReceivedPacket)) (io.Closer, error) {
	if sink == nil {
		return nil, fmt.Errorf("register owned packet batch sink: nil sink")
	}
	stream, ok := s.stream.(ownedDatagramBatchSinkStream)
	if !ok {
		return nil, ErrDirectReceiveUnsupported
	}
	if err := s.acquire(s.stream.Context(), s.recvDatagram); err != nil {
		return nil, err
	}
	if err := s.checkOpen(); err != nil {
		s.release(s.recvDatagram)
		return nil, err
	}

	var packets [nativeDatagramBatchSize]OwnedReceivedPacket
	registration, err := stream.RegisterOwnedDatagramBatchSink(maxBatch, func(datagrams []quic.OwnedReceivedDatagram) {
		fecCfg := s.fecReceive.Load()
		accepted := 0
		flush := func() {
			if accepted != 0 {
				sink(packets[:accepted])
				clear(packets[:accepted])
				accepted = 0
			}
		}
		for index := range datagrams {
			datagram := &datagrams[index]
			wire := datagram.Data()
			var packet []byte
			var fecPackets [][]byte
			var disposition receiveDatagramDisposition
			var parseErr error
			if fecCfg == nil {
				packet, disposition, parseErr = s.classifyReceivedDatagram(wire)
			} else {
				packet, fecPackets, disposition, parseErr = s.classifyReceivedDatagramFEC(wire, fecCfg)
			}
			switch disposition {
			case receiveDatagramFatal:
				releaseOwnedReceivedDatagram(datagram)
				releaseOwnedReceivedDatagrams(datagrams[index+1:])
				for _, pkt := range fecPackets {
					if accepted == len(packets) {
						flush()
					}
					packets[accepted] = OwnedReceivedPacket{Buffer: pkt, Offset: 0, Length: len(pkt)}
					accepted++
				}
				flush()
				s.finish(fmt.Errorf("receive packet %d: %w", index, parseErr))
				return
			case receiveDatagramUnknown, receiveDatagramMalformed, receiveDatagramConsumed:
				releaseOwnedReceivedDatagram(datagram)
				continue
			case receiveDatagramValid:
				prefixBytes := len(wire) - len(packet)
				if prefixBytes < 0 || !datagram.StripPrefix(prefixBytes) {
					releaseOwnedReceivedDatagram(datagram)
					releaseOwnedReceivedDatagrams(datagrams[index+1:])
					flush()
					s.finish(fmt.Errorf("receive packet %d: invalid owned packet bounds", index))
					return
				}
				if accepted == len(packets) {
					flush()
				}
				buffer, offset := rebaseOwnedReceivedPacket(*datagram)
				packets[accepted] = OwnedReceivedPacket{
					Buffer: buffer, Offset: offset, Length: datagram.Length, Release: datagram.Release,
					Attachment: datagram.Attachment,
				}
				*datagram = quic.OwnedReceivedDatagram{}
				accepted++
			case receiveDatagramFECPackets:
				releaseOwnedReceivedDatagram(datagram)
				for _, pkt := range fecPackets {
					if accepted == len(packets) {
						flush()
					}
					packets[accepted] = OwnedReceivedPacket{Buffer: pkt, Offset: 0, Length: len(pkt)}
					accepted++
				}
			}
		}
		flush()
	})
	if err != nil {
		s.release(s.recvDatagram)
		if err == http3.ErrOwnedDatagramBatchSinkUnsupported {
			return nil, ErrDirectReceiveUnsupported
		}
		return nil, fmt.Errorf("register owned packet batch sink: %w", err)
	}
	if registration == nil {
		s.release(s.recvDatagram)
		return nil, fmt.Errorf("register owned packet batch sink: nil registration")
	}
	if err := s.checkOpen(); err != nil {
		_ = registration.Close()
		s.release(s.recvDatagram)
		return nil, err
	}
	return &packetBatchSinkRegistration{
		registration: registration,
		release:      func() { s.release(s.recvDatagram) },
	}, nil
}

func rebaseOwnedReceivedPacket(datagram quic.OwnedReceivedDatagram) ([]byte, int) {
	if !datagram.HasRelease() || datagram.Offset < transport.PacketHeadroom {
		return datagram.Buffer, datagram.Offset
	}
	framingBytes := datagram.Offset - transport.PacketHeadroom
	if framingBytes > len(datagram.Buffer) {
		return datagram.Buffer, datagram.Offset
	}
	end := datagram.Offset + datagram.Length
	if end < framingBytes || end > len(datagram.Buffer) {
		return datagram.Buffer, datagram.Offset
	}
	return datagram.Buffer[framingBytes:end:end], transport.PacketHeadroom
}

func releaseOwnedReceivedDatagrams(datagrams []quic.OwnedReceivedDatagram) {
	for index := range datagrams {
		releaseOwnedReceivedDatagram(&datagrams[index])
	}
	clear(datagrams)
}

func releaseOwnedReceivedDatagram(datagram *quic.OwnedReceivedDatagram) {
	if datagram == nil {
		return
	}
	if datagram.Release != nil {
		release := datagram.Release
		*datagram = quic.OwnedReceivedDatagram{}
		release()
		return
	}
	datagram.ReleasePayload()
}
