// SPDX-License-Identifier: MIT

package icmp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
)

const (
	defaultHopLimit       = 64
	minimumIPv4MTU        = 68
	minimumIPv6MTU        = 1280
	maximumInnerPacket    = 65535
	maximumICMPv6Packet   = 1280
	maximumExtensionCount = 16
)

var (
	ErrInvalidMTU         = errors.New("invalid advertised inner MTU")
	ErrInvalidLocalSource = errors.New("invalid local ICMP source address")
	ErrRateLimited        = errors.New("ICMP error response rate limited")
	ErrSuppressed         = errors.New("ICMP error response suppressed")
)

// PacketTooBig returns an IPv4 Destination Unreachable / Fragmentation Needed
// or an ICMPv6 Packet Too Big packet addressed back to the original source.
// The returned packet is newly allocated. ErrSuppressed means that replying
// would violate ICMP error suppression rules or create an unsafe reflection.
func PacketTooBig(packet []byte, innerMTU int, localSource netip.Addr) ([]byte, error) {
	return packetTooBig(packet, innerMTU, localSource, nil, [32]byte{})
}

// LimitedPacketTooBig applies suppression before consuming a limiter token,
// then allocates the response only after admission succeeds.
func LimitedPacketTooBig(limiter *Limiter, peer [32]byte, packet []byte, innerMTU int, localSource netip.Addr) ([]byte, error) {
	if limiter == nil {
		return nil, ErrRateLimited
	}
	return packetTooBig(packet, innerMTU, localSource, limiter, peer)
}

func packetTooBig(packet []byte, innerMTU int, localSource netip.Addr, limiter *Limiter, peer [32]byte) ([]byte, error) {
	limits := connectip.IPParseLimits{
		MaxPacketBytes:      maximumInnerPacket,
		MaxExtensionHeaders: maximumExtensionCount,
	}
	info, err := connectip.ParseIPPacket(packet, limits)
	if err != nil {
		return nil, err
	}
	if err := validateLocalSource(info.Version, localSource); err != nil {
		return nil, err
	}
	if err := suppressUnsafeResponse(packet, info); err != nil {
		return nil, err
	}
	if err := validateInnerMTU(info.Version, innerMTU); err != nil {
		return nil, err
	}
	if limiter != nil && !limiter.Allow(peer, info.Source) {
		return nil, ErrRateLimited
	}

	switch info.Version {
	case 4:
		return buildIPv4FragmentationNeeded(packet, info, localSource, uint16(innerMTU)), nil
	case 6:
		return buildIPv6PacketTooBig(packet, info, localSource, uint32(innerMTU)), nil
	default:
		panic("connectip parser returned an unsupported IP version")
	}
}

func validateInnerMTU(version uint8, innerMTU int) error {
	minimum := minimumIPv6MTU
	if version == 4 {
		minimum = minimumIPv4MTU
	}
	if innerMTU < minimum || innerMTU > maximumInnerPacket {
		return fmt.Errorf("%w: IPv%d MTU %d is outside [%d, %d]", ErrInvalidMTU, version, innerMTU, minimum, maximumInnerPacket)
	}
	return nil
}

func validateLocalSource(version uint8, source netip.Addr) error {
	if !connectip.IsValidUnicastSource(source) || source.Is4In6() {
		return fmt.Errorf("%w: %s", ErrInvalidLocalSource, source)
	}
	if version == 4 && !source.Is4() || version == 6 && !source.Is6() {
		return fmt.Errorf("%w: address family does not match IPv%d", ErrInvalidLocalSource, version)
	}
	return nil
}

func suppressUnsafeResponse(packet []byte, info connectip.PacketInfo) error {
	if !connectip.IsValidUnicastSource(info.Source) || info.Source.Is4In6() {
		return fmt.Errorf("%w: invalid original source %s", ErrSuppressed, info.Source)
	}
	if info.Version == 4 && !connectip.IsValidUnicastSource(info.Destination) {
		return fmt.Errorf("%w: unsafe original IPv4 destination %s", ErrSuppressed, info.Destination)
	}
	if info.Version == 6 && (info.Destination.IsUnspecified() || info.Destination.IsLoopback() || info.Destination.Is4In6()) {
		return fmt.Errorf("%w: unsafe original IPv6 destination %s", ErrSuppressed, info.Destination)
	}

	switch info.Version {
	case 4:
		fragment := binary.BigEndian.Uint16(packet[6:8])
		if fragment&0x4000 == 0 {
			return fmt.Errorf("%w: IPv4 DF bit not set", ErrSuppressed)
		}
		if fragment&0x1fff != 0 {
			return fmt.Errorf("%w: non-initial IPv4 fragment", ErrSuppressed)
		}
		if info.Protocol == connectip.IPProtocolICMP {
			if info.HeaderLength >= len(packet) {
				return fmt.Errorf("%w: truncated ICMPv4 message", connectip.ErrMalformed)
			}
			if isICMPv4Error(packet[info.HeaderLength]) {
				return fmt.Errorf("%w: response to an ICMPv4 error", ErrSuppressed)
			}
		}
	case 6:
		protocol, offset, nonInitial, err := ipv6UpperLayer(packet)
		if err != nil {
			return err
		}
		if nonInitial {
			return fmt.Errorf("%w: non-initial IPv6 fragment", ErrSuppressed)
		}
		if protocol == connectip.IPProtocolICMPv6 {
			if offset >= len(packet) {
				return fmt.Errorf("%w: truncated ICMPv6 message", connectip.ErrMalformed)
			}
			messageType := packet[offset]
			if messageType < 128 || messageType == 137 {
				return fmt.Errorf("%w: response to an ICMPv6 error or redirect", ErrSuppressed)
			}
		}
	}
	return nil
}

func isICMPv4Error(messageType byte) bool {
	switch messageType {
	case 3, 4, 5, 11, 12:
		return true
	default:
		return false
	}
}

func buildIPv4FragmentationNeeded(packet []byte, info connectip.PacketInfo, localSource netip.Addr, mtu uint16) []byte {
	quoteLength := info.HeaderLength + 8
	if quoteLength > len(packet) {
		quoteLength = len(packet)
	}
	response := make([]byte, 20+8+quoteLength)
	response[0] = 0x45
	binary.BigEndian.PutUint16(response[2:4], uint16(len(response)))
	response[8] = defaultHopLimit
	response[9] = connectip.IPProtocolICMP
	copy(response[12:16], localSource.AsSlice())
	copy(response[16:20], info.Source.AsSlice())
	binary.BigEndian.PutUint16(response[10:12], internetChecksum(response[:20]))

	icmpMessage := response[20:]
	icmpMessage[0] = 3
	icmpMessage[1] = 4
	binary.BigEndian.PutUint16(icmpMessage[6:8], mtu)
	copy(icmpMessage[8:], packet[:quoteLength])
	binary.BigEndian.PutUint16(icmpMessage[2:4], internetChecksum(icmpMessage))
	return response
}

func buildIPv6PacketTooBig(packet []byte, info connectip.PacketInfo, localSource netip.Addr, mtu uint32) []byte {
	quoteLength := len(packet)
	if maximum := maximumICMPv6Packet - 40 - 8; quoteLength > maximum {
		quoteLength = maximum
	}
	response := make([]byte, 40+8+quoteLength)
	response[0] = 0x60
	binary.BigEndian.PutUint16(response[4:6], uint16(len(response)-40))
	response[6] = connectip.IPProtocolICMPv6
	response[7] = defaultHopLimit
	copy(response[8:24], localSource.AsSlice())
	copy(response[24:40], info.Source.AsSlice())

	icmpMessage := response[40:]
	icmpMessage[0] = 2
	binary.BigEndian.PutUint32(icmpMessage[4:8], mtu)
	copy(icmpMessage[8:], packet[:quoteLength])
	binary.BigEndian.PutUint16(icmpMessage[2:4], icmpv6Checksum(response[8:24], response[24:40], icmpMessage))
	return response
}

func ipv6UpperLayer(packet []byte) (protocol byte, offset int, nonInitial bool, err error) {
	protocol = packet[6]
	offset = 40
	seenHopByHop := false
	seenFragment := false
	for extensionCount := 0; isIPv6Extension(protocol); extensionCount++ {
		if extensionCount >= maximumExtensionCount {
			return 0, 0, false, fmt.Errorf("%w: too many IPv6 extension headers", connectip.ErrLimitExceeded)
		}
		if offset+2 > len(packet) {
			return 0, 0, false, fmt.Errorf("%w: truncated IPv6 extension header", connectip.ErrMalformed)
		}
		if protocol == 0 {
			if seenHopByHop || offset != 40 {
				return 0, 0, false, fmt.Errorf("%w: misplaced or duplicate IPv6 Hop-by-Hop header", connectip.ErrMalformed)
			}
			seenHopByHop = true
		}
		if protocol == 44 {
			if seenFragment {
				return 0, 0, false, fmt.Errorf("%w: duplicate IPv6 Fragment header", connectip.ErrMalformed)
			}
			seenFragment = true
		}

		headerLength := 0
		switch protocol {
		case 44:
			headerLength = 8
		case connectip.IPProtocolAH:
			headerLength = (int(packet[offset+1]) + 2) * 4
		default:
			headerLength = (int(packet[offset+1]) + 1) * 8
		}
		if headerLength < 8 || protocol == connectip.IPProtocolAH && headerLength < 12 || headerLength > len(packet)-offset {
			return 0, 0, false, fmt.Errorf("%w: invalid or truncated IPv6 extension header length %d", connectip.ErrMalformed, headerLength)
		}
		nextProtocol := packet[offset]
		if protocol == 44 {
			fragmentField := binary.BigEndian.Uint16(packet[offset+2 : offset+4])
			if packet[offset+1] != 0 || fragmentField&0x6 != 0 {
				return 0, 0, false, fmt.Errorf("%w: invalid IPv6 Fragment reserved field", connectip.ErrMalformed)
			}
			if fragmentField>>3 != 0 {
				return nextProtocol, offset + headerLength, true, nil
			}
		}
		protocol = nextProtocol
		offset += headerLength
	}
	return protocol, offset, false, nil
}

func isIPv6Extension(protocol byte) bool {
	switch protocol {
	case 0, 43, 44, connectip.IPProtocolAH, 60, 135, 139, 140:
		return true
	default:
		return false
	}
}

func internetChecksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) != 0 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func icmpv6Checksum(source, destination, message []byte) uint16 {
	pseudoHeader := make([]byte, 40+len(message))
	copy(pseudoHeader[:16], source)
	copy(pseudoHeader[16:32], destination)
	binary.BigEndian.PutUint32(pseudoHeader[32:36], uint32(len(message)))
	pseudoHeader[39] = connectip.IPProtocolICMPv6
	copy(pseudoHeader[40:], message)
	return internetChecksum(pseudoHeader)
}
