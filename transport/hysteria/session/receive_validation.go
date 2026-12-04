// SPDX-License-Identifier: MIT

package session

import (
	"fmt"
	"sync/atomic"
	"time"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/fec"
)

const maxConsecutiveMalformedIPPackets = 32

type fecReceiveConfig struct {
	decoder        *fec.Decoder
	clock          func() time.Time
	onFeedback     func(fec.Feedback)
	onSendFeedback func([]byte)
	onRecovered    func(int)
}

func (c *fecReceiveConfig) now() time.Time {
	if c != nil && c.clock != nil {
		return c.clock()
	}
	return time.Now()
}

type receiveDatagramDisposition uint8

const (
	receiveDatagramValid receiveDatagramDisposition = iota
	receiveDatagramUnknown
	receiveDatagramMalformed
	receiveDatagramFatal
	receiveDatagramConsumed
	receiveDatagramFECPackets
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

func (s *Session) tryHandleOversizedDatagram(wire []byte) ([][]byte, receiveDatagramDisposition, bool) {
	fnPtr := s.oversizedInbound.Load()
	if fnPtr == nil || *fnPtr == nil || len(wire) == 0 || len(wire) > AbsoluteMaxDatagramBytes {
		return nil, 0, false
	}
	datagram, err := connectip.ParseDatagram(wire, AbsoluteMaxDatagramBytes)
	if err != nil || datagram.ContextID != connectip.IPContextID {
		return nil, 0, false
	}
	if len(datagram.Payload) <= s.limits.MaxPacketBytes || len(datagram.Payload) > AbsoluteMaxPacketBytes {
		return nil, 0, false
	}
	if _, err := connectip.ParseIPPacket(datagram.Payload, connectip.IPParseLimits{
		MaxPacketBytes:      AbsoluteMaxPacketBytes,
		MaxExtensionHeaders: s.limits.MaxIPv6ExtensionHeaders,
	}); err != nil {
		return nil, 0, false
	}
	frags, handled := (*fnPtr)(datagram.Payload)
	if !handled {
		return nil, 0, false
	}
	s.receiveCounters.consecutiveMalformed = 0
	if len(frags) > 0 {
		return frags, receiveDatagramFECPackets, true
	}
	return nil, receiveDatagramConsumed, true
}

func (s *Session) classifyReceivedDatagramWithOversized(wire []byte) ([]byte, [][]byte, receiveDatagramDisposition, error) {
	if frags, disp, ok := s.tryHandleOversizedDatagram(wire); ok {
		return nil, frags, disp, nil
	}
	pkt, disp, err := s.classifyReceivedDatagram(wire)
	return pkt, nil, disp, err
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
	disp, err := s.validateIPPacket(packet)
	if disp != receiveDatagramValid {
		return nil, disp, err
	}
	return packet, receiveDatagramValid, nil
}

func (s *Session) classifyReceivedDatagramFEC(wire []byte, cfg *fecReceiveConfig) ([]byte, [][]byte, receiveDatagramDisposition, error) {
	if frags, disp, ok := s.tryHandleOversizedDatagram(wire); ok {
		return nil, frags, disp, nil
	}
	wireLimit := s.limits.MaxDatagramBytes
	allowOversizedFEC := false
	if len(wire) > wireLimit && len(wire) <= AbsoluteMaxDatagramBytes && cfg != nil && cfg.decoder != nil && s.oversizedInbound.Load() != nil {
		if peek, peekErr := connectip.ParseDatagram(wire, AbsoluteMaxDatagramBytes); peekErr == nil &&
			(peek.ContextID == fec.ContextIDData || peek.ContextID == fec.ContextIDParity) {
			wireLimit = AbsoluteMaxDatagramBytes
			allowOversizedFEC = true
		}
	}
	if len(wire) > wireLimit {
		err := fmt.Errorf("%w: datagram is %d bytes, limit is %d", connectip.ErrLimitExceeded, len(wire), s.limits.MaxDatagramBytes)
		s.recordProtocolViolationClose()
		return nil, nil, receiveDatagramFatal, err
	}
	datagram, err := connectip.ParseDatagram(wire, wireLimit)
	if err != nil {
		s.recordProtocolViolationClose()
		return nil, nil, receiveDatagramFatal, err
	}
	_ = allowOversizedFEC
	if datagram.ContextID == connectip.IPContextID {
		packet := datagram.Payload
		disp, valErr := s.validateIPPacket(packet)
		if disp != receiveDatagramValid {
			return nil, nil, disp, valErr
		}
		return packet, nil, receiveDatagramValid, nil
	}
	if cfg == nil || cfg.decoder == nil || !fec.IsFECContextID(datagram.ContextID) {
		s.receiveCounters.unknownContextDrops.Add(1)
		s.receiveCounters.unknownContextDropBytes.Add(uint64(len(datagram.Payload)))
		return nil, nil, receiveDatagramUnknown, nil
	}
	if datagram.ContextID == fec.ContextIDFeedback {
		fb, fbErr := fec.ParseFeedbackPayload(datagram.Payload)
		if fbErr != nil {
			disp, malErr := s.recordMalformedPacket(len(datagram.Payload), fbErr)
			return nil, nil, disp, malErr
		}
		if cfg.onFeedback != nil {
			cfg.onFeedback(fb)
		}
		return nil, nil, receiveDatagramConsumed, nil
	}
	now := cfg.now()
	var res fec.DecodeResult
	if datagram.ContextID == fec.ContextIDData {
		res, err = cfg.decoder.HandleData(now, datagram.Payload)
	} else {
		res, err = cfg.decoder.HandleParity(now, datagram.Payload)
	}
	if err != nil {
		disp, malErr := s.recordMalformedPacket(len(datagram.Payload), err)
		return nil, nil, disp, malErr
	}
	valid, disp, valErr := s.finalizeFECDecodeResult(res, cfg)
	return nil, valid, disp, valErr
}

func (s *Session) finalizeFECDecodeResult(res fec.DecodeResult, cfg *fecReceiveConfig) ([][]byte, receiveDatagramDisposition, error) {
	if res.Recovered > 0 && cfg != nil && cfg.onRecovered != nil {
		cfg.onRecovered(res.Recovered)
	}
	if len(res.Feedback) > 0 && cfg != nil && cfg.onSendFeedback != nil {
		for _, fb := range res.Feedback {
			cfg.onSendFeedback(fec.MarshalFeedbackDatagram(fb))
		}
	}
	if len(res.Packets) == 0 {
		return nil, receiveDatagramConsumed, nil
	}
	valid := make([][]byte, 0, len(res.Packets))
	for _, ipPkt := range res.Packets {
		if len(ipPkt) > s.limits.MaxPacketBytes {
			if fnPtr := s.oversizedInbound.Load(); fnPtr != nil && *fnPtr != nil && len(ipPkt) <= AbsoluteMaxPacketBytes {
				if _, parseErr := connectip.ParseIPPacket(ipPkt, connectip.IPParseLimits{
					MaxPacketBytes:      AbsoluteMaxPacketBytes,
					MaxExtensionHeaders: s.limits.MaxIPv6ExtensionHeaders,
				}); parseErr == nil {
					if frags, handled := (*fnPtr)(ipPkt); handled {
						s.receiveCounters.consecutiveMalformed = 0
						valid = append(valid, frags...)
						continue
					}
				}
			}
		}
		disp, valErr := s.validateIPPacket(ipPkt)
		switch disp {
		case receiveDatagramFatal:
			return valid, receiveDatagramFatal, valErr
		case receiveDatagramValid:
			valid = append(valid, ipPkt)
		}
	}
	if len(valid) == 0 {
		return nil, receiveDatagramMalformed, nil
	}
	return valid, receiveDatagramFECPackets, nil
}

func (s *Session) validateIPPacket(packet []byte) (receiveDatagramDisposition, error) {
	var err error
	if len(packet) > s.limits.MaxPacketBytes {
		err = fmt.Errorf("%w: IP packet is %d bytes, limit is %d", connectip.ErrLimitExceeded, len(packet), s.limits.MaxPacketBytes)
	} else {
		_, err = connectip.ParseIPPacket(packet, connectip.IPParseLimits{
			MaxPacketBytes:      s.limits.MaxPacketBytes,
			MaxExtensionHeaders: s.limits.MaxIPv6ExtensionHeaders,
		})
	}
	if err != nil {
		return s.recordMalformedPacket(len(packet), err)
	}
	s.receiveCounters.consecutiveMalformed = 0
	return receiveDatagramValid, nil
}

func (s *Session) recordMalformedPacket(payloadBytes int, err error) (receiveDatagramDisposition, error) {
	s.receiveCounters.malformedPacketDrops.Add(1)
	s.receiveCounters.malformedPacketDropBytes.Add(uint64(payloadBytes))
	s.receiveCounters.consecutiveMalformed++
	streak := s.receiveCounters.consecutiveMalformed
	if streak >= maxConsecutiveMalformedIPPackets {
		if !s.receiveCounters.abuseClosed {
			s.receiveCounters.abuseClosed = true
			s.receiveCounters.malformedPacketAbuseCloses.Add(1)
		}
		return receiveDatagramFatal, fmt.Errorf("malformed IP packet abuse threshold reached after %d consecutive drops: %w", streak, err)
	}
	return receiveDatagramMalformed, err
}

func (s *Session) recordProtocolViolationClose() {
	if s.receiveCounters.protocolClosed {
		return
	}
	s.receiveCounters.protocolClosed = true
	s.receiveCounters.protocolViolationCloses.Add(1)
}

// DatagramStats snapshots authenticated CONNECT-IP receive counters.
func (s *Session) DatagramStats() CONNECTIPDatagramStats {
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
