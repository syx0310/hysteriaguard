package connectip

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	IPProtocolICMP   = 1
	IPProtocolIPv6   = 41
	IPProtocolESP    = 50
	IPProtocolAH     = 51
	IPProtocolICMPv6 = 58
	IPProtocolNone   = 59
)

type IPParseLimits struct {
	MaxPacketBytes      int
	MaxExtensionHeaders int
}

func DefaultIPParseLimits() IPParseLimits {
	return IPParseLimits{MaxPacketBytes: 65575, MaxExtensionHeaders: 16}
}

type PacketInfo struct {
	Version                   uint8
	Source                    netip.Addr
	Destination               netip.Addr
	Protocol                  uint8
	OuterProtocol             uint8
	HeaderLength              int
	TotalLength               int
	HopLimit                  uint8
	Fragmented                bool
	ProtocolHeaderInspectable bool
}

func ParseIPPacket(packet []byte, limits IPParseLimits) (PacketInfo, error) {
	if limits.MaxPacketBytes <= 0 || limits.MaxExtensionHeaders < 0 {
		return PacketInfo{}, fmt.Errorf("%w: invalid IP parser limits", ErrLimitExceeded)
	}
	if len(packet) > limits.MaxPacketBytes {
		return PacketInfo{}, fmt.Errorf("%w: IP packet is %d bytes, limit is %d", ErrLimitExceeded, len(packet), limits.MaxPacketBytes)
	}
	if len(packet) == 0 {
		return PacketInfo{}, fmt.Errorf("%w: empty IP packet", ErrMalformed)
	}
	switch packet[0] >> 4 {
	case 4:
		return parseIPv4Packet(packet)
	case 6:
		return parseIPv6Packet(packet, limits.MaxExtensionHeaders)
	default:
		return PacketInfo{}, fmt.Errorf("%w: unknown IP version %d", ErrMalformed, packet[0]>>4)
	}
}

func parseIPv4Packet(packet []byte) (PacketInfo, error) {
	if len(packet) < 20 {
		return PacketInfo{}, fmt.Errorf("%w: IPv4 packet shorter than 20-byte header", ErrMalformed)
	}
	headerLength := int(packet[0]&0x0f) * 4
	if headerLength < 20 || headerLength > len(packet) {
		return PacketInfo{}, fmt.Errorf("%w: invalid IPv4 header length %d", ErrMalformed, headerLength)
	}
	totalLength := int(binary.BigEndian.Uint16(packet[2:4]))
	if totalLength < headerLength || totalLength != len(packet) {
		return PacketInfo{}, fmt.Errorf("%w: IPv4 total length %d does not match datagram length %d", ErrMalformed, totalLength, len(packet))
	}
	var source, destination [4]byte
	copy(source[:], packet[12:16])
	copy(destination[:], packet[16:20])
	fragment := binary.BigEndian.Uint16(packet[6:8])
	if fragment&0x8000 != 0 {
		return PacketInfo{}, fmt.Errorf("%w: IPv4 reserved flag is set", ErrMalformed)
	}
	return PacketInfo{
		Version:                   4,
		Source:                    netip.AddrFrom4(source),
		Destination:               netip.AddrFrom4(destination),
		Protocol:                  packet[9],
		OuterProtocol:             packet[9],
		HeaderLength:              headerLength,
		TotalLength:               totalLength,
		HopLimit:                  packet[8],
		Fragmented:                fragment&0x3fff != 0,
		ProtocolHeaderInspectable: true,
	}, nil
}

func parseIPv6Packet(packet []byte, maxExtensions int) (PacketInfo, error) {
	if len(packet) < 40 {
		return PacketInfo{}, fmt.Errorf("%w: IPv6 packet shorter than 40-byte header", ErrMalformed)
	}
	payloadLength := int(binary.BigEndian.Uint16(packet[4:6]))
	if payloadLength == 0 && len(packet) > 40 {
		return PacketInfo{}, fmt.Errorf("%w: IPv6 jumbograms are not supported", ErrMalformed)
	}
	if totalLength := 40 + payloadLength; totalLength != len(packet) {
		return PacketInfo{}, fmt.Errorf("%w: IPv6 payload length %d does not match datagram length %d", ErrMalformed, payloadLength, len(packet))
	}
	var source, destination [16]byte
	copy(source[:], packet[8:24])
	copy(destination[:], packet[24:40])
	outerProtocol := packet[6]
	protocol := outerProtocol
	offset := 40
	fragmented := false
	inspectable := true
	seenHopByHop := false
	seenFragment := false

	for extensionCount := 0; isIPv6WalkableExtension(protocol); extensionCount++ {
		if extensionCount >= maxExtensions {
			return PacketInfo{}, fmt.Errorf("%w: too many IPv6 extension headers", ErrLimitExceeded)
		}
		if protocol == 0 {
			if seenHopByHop || offset != 40 {
				return PacketInfo{}, fmt.Errorf("%w: misplaced or duplicate IPv6 Hop-by-Hop header", ErrMalformed)
			}
			seenHopByHop = true
		}
		if protocol == 44 {
			if seenFragment {
				return PacketInfo{}, fmt.Errorf("%w: duplicate IPv6 Fragment header", ErrMalformed)
			}
			seenFragment = true
		}
		headerLength, err := ipv6ExtensionLength(protocol, packet[offset:])
		if err != nil {
			return PacketInfo{}, err
		}
		nextProtocol := packet[offset]
		if protocol == 44 {
			if packet[offset+1] != 0 {
				return PacketInfo{}, fmt.Errorf("%w: IPv6 Fragment reserved byte is non-zero", ErrMalformed)
			}
			fragmentField := binary.BigEndian.Uint16(packet[offset+2 : offset+4])
			if fragmentField&0x6 != 0 {
				return PacketInfo{}, fmt.Errorf("%w: IPv6 Fragment reserved bits are non-zero", ErrMalformed)
			}
			fragmentOffset := fragmentField >> 3
			moreFragments := fragmentField&1 != 0
			fragmented = fragmentOffset != 0 || moreFragments
			if fragmentOffset != 0 {
				// The rest is fragment payload, not necessarily a complete next
				// extension header. Its advertised protocol is still useful, but
				// cannot safely satisfy a protocol-specific policy.
				protocol = nextProtocol
				offset += headerLength
				inspectable = !isIPv6WalkableExtension(protocol) && protocol != IPProtocolESP
				break
			}
		}
		protocol = nextProtocol
		offset += headerLength
	}
	if protocol == IPProtocolESP {
		// ESP encrypts its next-header field, so a protocol-specific policy
		// cannot determine the outermost non-extension protocol.
		inspectable = false
	}
	if protocol == IPProtocolNone && offset != len(packet) {
		return PacketInfo{}, fmt.Errorf("%w: bytes follow IPv6 No Next Header", ErrMalformed)
	}
	return PacketInfo{
		Version:                   6,
		Source:                    netip.AddrFrom16(source),
		Destination:               netip.AddrFrom16(destination),
		Protocol:                  protocol,
		OuterProtocol:             outerProtocol,
		HeaderLength:              offset,
		TotalLength:               len(packet),
		HopLimit:                  packet[7],
		Fragmented:                fragmented,
		ProtocolHeaderInspectable: inspectable,
	}, nil
}

func isIPv6WalkableExtension(protocol uint8) bool {
	switch protocol {
	case 0, 43, 44, IPProtocolAH, 60, 135, 139, 140:
		return true
	default:
		// ESP is terminal because its next-header field is encrypted.
		return false
	}
}

func ipv6ExtensionLength(protocol uint8, data []byte) (int, error) {
	if len(data) < 2 {
		return 0, fmt.Errorf("%w: truncated IPv6 extension header", ErrMalformed)
	}
	var length int
	switch protocol {
	case 44:
		length = 8
	case IPProtocolAH:
		length = (int(data[1]) + 2) * 4
	default:
		length = (int(data[1]) + 1) * 8
	}
	if length < 8 || protocol == IPProtocolAH && length < 12 || length > len(data) {
		return 0, fmt.Errorf("%w: invalid or truncated IPv6 extension header length %d", ErrMalformed, length)
	}
	return length, nil
}
