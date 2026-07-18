// SPDX-License-Identifier: MIT

package session

import (
	"fmt"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/transport/hysteria/connectip"
)

const maxConsecutiveMalformedIPPackets = 32

type receiveDatagramDisposition uint8

const (
	receiveDatagramValid receiveDatagramDisposition = iota
	receiveDatagramUnknown
	receiveDatagramMalformed
	receiveDatagramFatal
)

// CONNECTIPDatagramStats reports authenticated CONNECT-IP payload validation.
// Byte counters exclude the Context ID and cover the discarded context payload.
type CONNECTIPDatagramStats struct {
	MalformedPacketDrops       uint64
	MalformedPacketDropBytes   uint64
	UnknownContextDrops        uint64
	UnknownContextDropBytes    uint64
	MalformedPacketAbuseCloses uint64
	ProtocolViolationCloses    uint64
}

type connectIPReceiveCounters struct {
	malformedPacketDrops       atomic.Uint64
	malformedPacketDropBytes   atomic.Uint64
	unknownContextDrops        atomic.Uint64
	unknownContextDropBytes    atomic.Uint64
	malformedPacketAbuseCloses atomic.Uint64
	protocolViolationCloses    atomic.Uint64
	// Receive ownership is exclusive for the Session, so streak state stays
	// non-atomic and adds no synchronization to the valid-packet hot path.
	consecutiveMalformed uint32
	abuseClosed          bool
	protocolClosed       bool
}

func (s *Session) classifyReceivedDatagram(wire []byte) ([]byte, receiveDatagramDisposition, error) {
	if len(wire) > s.limits.MaxDatagramBytes {
		err := fmt.Errorf("%w: datagram is %d bytes, limit is %d", connectip.ErrLimitExceeded, len(wire), s.limits.MaxDatagramBytes)
		s.recordProtocolViolationClose()
		return nil, receiveDatagramFatal, err
	}
	datagram, err := connectip.ParseDatagram(wire, s.limits.MaxDatagramBytes)
	if err != nil {
		s.recordProtocolViolationClose()
		return nil, receiveDatagramFatal, err
	}
	if datagram.ContextID != connectip.IPContextID {
		s.receiveCounters.unknownContextDrops.Add(1)
		s.receiveCounters.unknownContextDropBytes.Add(uint64(len(datagram.Payload)))
		return nil, receiveDatagramUnknown, nil
	}

	packet := datagram.Payload
	if len(packet) > s.limits.MaxPacketBytes {
		err = fmt.Errorf("%w: IP packet is %d bytes, limit is %d", connectip.ErrLimitExceeded, len(packet), s.limits.MaxPacketBytes)
	} else {
		_, err = connectip.ParseIPPacket(packet, connectip.IPParseLimits{
			MaxPacketBytes:      s.limits.MaxPacketBytes,
			MaxExtensionHeaders: s.limits.MaxIPv6ExtensionHeaders,
		})
	}
	if err != nil {
		s.receiveCounters.malformedPacketDrops.Add(1)
		s.receiveCounters.malformedPacketDropBytes.Add(uint64(len(packet)))
		s.receiveCounters.consecutiveMalformed++
		streak := s.receiveCounters.consecutiveMalformed
		if streak >= maxConsecutiveMalformedIPPackets {
			if !s.receiveCounters.abuseClosed {
				s.receiveCounters.abuseClosed = true
				s.receiveCounters.malformedPacketAbuseCloses.Add(1)
			}
			return nil, receiveDatagramFatal, fmt.Errorf("malformed IP packet abuse threshold reached after %d consecutive drops: %w", streak, err)
		}
		return nil, receiveDatagramMalformed, err
	}
	s.receiveCounters.consecutiveMalformed = 0
	return packet, receiveDatagramValid, nil
}

func (s *Session) recordProtocolViolationClose() {
	if s.receiveCounters.protocolClosed {
		return
	}
	s.receiveCounters.protocolClosed = true
	s.receiveCounters.protocolViolationCloses.Add(1)
}

func (s *Session) connectIPDatagramStats() CONNECTIPDatagramStats {
	if s == nil {
		return CONNECTIPDatagramStats{}
	}
	return CONNECTIPDatagramStats{
		MalformedPacketDrops:       s.receiveCounters.malformedPacketDrops.Load(),
		MalformedPacketDropBytes:   s.receiveCounters.malformedPacketDropBytes.Load(),
		UnknownContextDrops:        s.receiveCounters.unknownContextDrops.Load(),
		UnknownContextDropBytes:    s.receiveCounters.unknownContextDropBytes.Load(),
		MalformedPacketAbuseCloses: s.receiveCounters.malformedPacketAbuseCloses.Load(),
		ProtocolViolationCloses:    s.receiveCounters.protocolViolationCloses.Load(),
	}
}
