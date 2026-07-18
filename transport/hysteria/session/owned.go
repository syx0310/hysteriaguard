// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"fmt"
	"io"

	"github.com/apernet/quic-go/http3"

	"golang.zx2c4.com/wireguard/transport"
	"golang.zx2c4.com/wireguard/transport/hysteria/connectip"
)

// MinimumOwnedPacketHeadroom covers the largest HTTP/3 Quarter Stream ID and
// the one-byte CONNECT-IP Context ID 0.
const MinimumOwnedPacketHeadroom = transport.PacketReceiveFramingBytes

// OwnedPacket describes one complete IP packet with writable headroom before
// Offset. Ownership of only the accepted ordered prefix transfers to Session.
// Release can run before SendOwnedPackets returns and on a QUIC goroutine.
type OwnedPacket struct {
	Buffer  []byte
	Offset  int
	Length  int
	Release func()
}

type ownedBatchDatagramStream interface {
	SendOwnedDatagramsBatch(context.Context, []http3.OwnedDatagram) (int, error)
}

// SendOwnedPackets validates complete IP packets, prepends CONNECT-IP Context
// ID 0 in caller-provided headroom, and transfers an accepted ordered prefix to
// the HTTP/3 implementation without an intermediate payload copy.
func (s *Session) SendOwnedPackets(ctx context.Context, packets []OwnedPacket) (int, error) {
	sent := 0
	if ctx == nil {
		return 0, fmt.Errorf("send owned packets: nil context")
	}
	if len(packets) == 0 {
		return 0, nil
	}
	stream, ok := s.stream.(ownedBatchDatagramStream)
	if !ok {
		return 0, ErrOwnedDatagramsUnsupported
	}
	if err := s.acquire(ctx, s.sendDatagram); err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return 0, cause
		}
		return 0, err
	}
	defer s.release(s.sendDatagram)
	if err := s.checkOpen(); err != nil {
		return 0, err
	}
	datagrams := s.ownedBatch[:]
	defer clear(datagrams)

	parseLimits := connectip.IPParseLimits{
		MaxPacketBytes:      s.limits.MaxPacketBytes,
		MaxExtensionHeaders: s.limits.MaxIPv6ExtensionHeaders,
	}
	for chunkStart := 0; chunkStart < len(packets); {
		chunkEnd := min(chunkStart+len(datagrams), len(packets))
		validEnd := chunkStart
		var validationErr error
		for ; validEnd < chunkEnd; validEnd++ {
			packet := packets[validEnd]
			if packet.Offset < MinimumOwnedPacketHeadroom || packet.Length < 0 || packet.Offset > len(packet.Buffer) || packet.Length > len(packet.Buffer)-packet.Offset {
				validationErr = outboundPacketValidationError(validEnd, fmt.Errorf("%w: invalid owned packet bounds", connectip.ErrMalformed))
				break
			}
			payload := packet.Buffer[packet.Offset : packet.Offset+packet.Length]
			if _, err := connectip.ParseIPPacket(payload, parseLimits); err != nil {
				validationErr = outboundPacketValidationError(validEnd, err)
				break
			}
			wireBytes := packet.Length + 1
			if wireBytes > s.limits.MaxDatagramBytes {
				err := fmt.Errorf("%w: datagram is %d bytes, limit is %d", connectip.ErrLimitExceeded, wireBytes, s.limits.MaxDatagramBytes)
				validationErr = outboundPacketValidationError(validEnd, err)
				break
			}
			packet.Buffer[packet.Offset-1] = byte(connectip.IPContextID)
			datagrams[validEnd-chunkStart] = http3.OwnedDatagram{
				Buffer:  packet.Buffer,
				Offset:  packet.Offset - 1,
				Length:  wireBytes,
				Release: packet.Release,
			}
		}

		validCount := validEnd - chunkStart
		if validCount == 0 {
			if cause := context.Cause(ctx); cause != nil {
				s.finish(cause)
				return sent, cause
			}
			if s.closed.Load() {
				return sent, s.checkOpen()
			}
			return sent, validationErr
		}

		accepted, err := stream.SendOwnedDatagramsBatch(ctx, datagrams[:validCount])
		clear(datagrams[:validCount])
		if accepted < 0 || accepted > validCount {
			return sent, fmt.Errorf("send owned packets: batch accepted %d of %d packets", accepted, validCount)
		}
		sent += accepted
		if cause := context.Cause(ctx); cause != nil {
			s.finish(cause)
			return sent, cause
		}
		if s.closed.Load() {
			return sent, s.checkOpen()
		}
		if err != nil {
			return sent, fmt.Errorf("send packet %d: %w", sent, err)
		}
		if accepted != validCount {
			return sent, fmt.Errorf("send packet %d: %w", sent, io.ErrShortWrite)
		}
		if validationErr != nil {
			return sent, validationErr
		}
		chunkStart = validEnd
	}
	return sent, nil
}
