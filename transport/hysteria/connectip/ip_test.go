package connectip

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"testing"
)

func TestParseIPv4Packet(t *testing.T) {
	packet := makeIPv4Packet(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("192.0.2.1"), 17, []byte{1, 2, 3, 4})
	info, err := ParseIPPacket(packet, DefaultIPParseLimits())
	if err != nil {
		t.Fatal(err)
	}
	if info.Version != 4 || info.Source.String() != "10.0.0.1" || info.Destination.String() != "192.0.2.1" ||
		info.Protocol != 17 || info.HeaderLength != 20 || info.TotalLength != len(packet) || info.HopLimit != 64 || !info.ProtocolHeaderInspectable {
		t.Fatalf("unexpected IPv4 info: %#v", info)
	}
	packet[6] = 0x20 // more fragments
	info, err = ParseIPPacket(packet, DefaultIPParseLimits())
	if err != nil || !info.Fragmented {
		t.Fatalf("fragment parsing: %#v, %v", info, err)
	}
	packet = make([]byte, 24)
	packet[0] = 0x46 // 24-byte header with four bytes of options.
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8], packet[9] = 64, 6
	copy(packet[12:16], []byte{10, 0, 0, 1})
	copy(packet[16:20], []byte{10, 0, 0, 2})
	info, err = ParseIPPacket(packet, DefaultIPParseLimits())
	if err != nil || info.HeaderLength != 24 {
		t.Fatalf("IPv4 options parsing: %#v, %v", info, err)
	}
}

func TestParseIPv6ExtensionChain(t *testing.T) {
	// Hop-by-Hop -> Routing -> Destination -> Fragment -> UDP.
	extensions := make([]byte, 0, 40)
	extensions = append(extensions, extensionHeader(43)...)
	extensions = append(extensions, extensionHeader(60)...)
	extensions = append(extensions, extensionHeader(44)...)
	fragment := make([]byte, 8)
	fragment[0] = 17
	fragment[3] = 1 // more fragments
	extensions = append(extensions, fragment...)
	extensions = append(extensions, make([]byte, 8)...)
	packet := makeIPv6Packet(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 0, extensions)
	info, err := ParseIPPacket(packet, DefaultIPParseLimits())
	if err != nil {
		t.Fatal(err)
	}
	if info.Version != 6 || info.Protocol != 17 || info.OuterProtocol != 0 || info.HeaderLength != 72 ||
		!info.Fragmented || !info.ProtocolHeaderInspectable || info.HopLimit != 64 {
		t.Fatalf("unexpected IPv6 info: %#v", info)
	}
}

func TestIPv6SupportedExtensionHeaders(t *testing.T) {
	for _, protocol := range []uint8{0, 43, 44, 60, 135, 139, 140, IPProtocolAH} {
		t.Run(fmt.Sprintf("protocol-%d", protocol), func(t *testing.T) {
			length := 8
			if protocol == IPProtocolAH {
				length = 12
			}
			header := make([]byte, length)
			header[0] = 17
			if protocol == IPProtocolAH {
				header[1] = 1
			}
			packet := makeIPv6Packet(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), protocol, header)
			info, err := ParseIPPacket(packet, DefaultIPParseLimits())
			if err != nil {
				t.Fatal(err)
			}
			if info.Protocol != 17 || info.HeaderLength != 40+length || !info.ProtocolHeaderInspectable {
				t.Fatalf("unexpected extension result: %#v", info)
			}
		})
	}
}

func TestIPv6NonInitialFragmentCannotBypassProtocolPolicy(t *testing.T) {
	fragment := make([]byte, 16)
	fragment[0] = 60 // the fragment claims a Destination header follows
	binary.BigEndian.PutUint16(fragment[2:4], 1<<3)
	packet := makeIPv6Packet(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 44, fragment)
	info, err := ParseIPPacket(packet, DefaultIPParseLimits())
	if err != nil {
		t.Fatal(err)
	}
	if info.ProtocolHeaderInspectable || !info.Fragmented || info.Protocol != 60 {
		t.Fatalf("unexpected fragment info: %#v", info)
	}
	policy := PacketPolicy{
		EnforceDestination: true,
		AllowedDestinations: []Route{{
			Start: netip.MustParseAddr("2001:db8::"), End: netip.MustParseAddr("2001:db8::ffff"), Protocol: 0,
		}},
	}
	if err := CheckPacketPolicy(info, policy); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("uninspectable fragment got %v", err)
	}
	policy.AllowUninspectableFragment = true
	if err := CheckPacketPolicy(info, policy); err != nil {
		t.Fatalf("explicitly allowed fragment rejected: %v", err)
	}
}

func TestIPv6ESPCannotSatisfyUpperProtocolPolicy(t *testing.T) {
	packet := makeIPv6Packet(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), IPProtocolESP, make([]byte, 8))
	info, err := ParseIPPacket(packet, DefaultIPParseLimits())
	if err != nil {
		t.Fatal(err)
	}
	if info.Protocol != IPProtocolESP || info.ProtocolHeaderInspectable {
		t.Fatalf("unexpected ESP info: %#v", info)
	}
	if RouteAllowsPacket(info, []Route{{
		Start: netip.MustParseAddr("2001:db8::"), End: netip.MustParseAddr("2001:db8::ffff"), Protocol: IPProtocolESP,
	}}) {
		t.Fatal("ESP satisfied a protocol-specific route without an inspectable next header")
	}
	if !RouteAllowsPacket(info, []Route{{
		Start: netip.MustParseAddr("2001:db8::"), End: netip.MustParseAddr("2001:db8::ffff"), Protocol: 0,
	}}) {
		t.Fatal("ESP did not satisfy an all-protocol route")
	}
}

func TestIPParserRejectsMalformedLengthsAndExtensions(t *testing.T) {
	limits := DefaultIPParseLimits()
	tests := [][]byte{
		nil,
		{0x45},
		makeIPv4Packet(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), 17, nil),
		makeIPv6Packet(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), IPProtocolNone, make([]byte, 8)),
	}
	// Corrupt the otherwise valid IPv4 total length.
	tests[2][3]++
	for i, packet := range tests {
		if _, err := ParseIPPacket(packet, limits); !errors.Is(err, ErrMalformed) {
			t.Fatalf("case %d got %v, want ErrMalformed", i, err)
		}
	}

	truncatedExtension := makeIPv6Packet(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 0, []byte{17, 1, 0, 0})
	if _, err := ParseIPPacket(truncatedExtension, limits); !errors.Is(err, ErrMalformed) {
		t.Fatalf("truncated extension got %v", err)
	}

	chain := append(extensionHeader(60), extensionHeader(17)...)
	packet := makeIPv6Packet(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 0, chain)
	limits.MaxExtensionHeaders = 1
	if _, err := ParseIPPacket(packet, limits); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("extension limit got %v", err)
	}

	badFragment := make([]byte, 8)
	badFragment[0] = 17
	badFragment[1] = 1
	if _, err := ParseIPPacket(makeIPv6Packet(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 44, badFragment), DefaultIPParseLimits()); !errors.Is(err, ErrMalformed) {
		t.Fatalf("fragment reserved byte got %v", err)
	}

	badAH := make([]byte, 8)
	badAH[0] = 17
	if _, err := ParseIPPacket(makeIPv6Packet(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), IPProtocolAH, badAH), DefaultIPParseLimits()); !errors.Is(err, ErrMalformed) {
		t.Fatalf("short AH got %v", err)
	}
}

func TestPacketPolicy(t *testing.T) {
	info, err := ParseIPPacket(
		makeIPv4Packet(netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("192.0.2.5"), IPProtocolICMP, nil),
		DefaultIPParseLimits(),
	)
	if err != nil {
		t.Fatal(err)
	}
	policy := PacketPolicy{
		EnforceSource:       true,
		AllowedSources:      []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		EnforceDestination:  true,
		RejectInvalidSource: true,
		RejectLinkLocal:     true,
		AllowedDestinations: []Route{{
			Start: netip.MustParseAddr("192.0.2.0"), End: netip.MustParseAddr("192.0.2.255"), Protocol: 6,
		}},
	}
	// ICMP is always allowed for an otherwise matching advertised range.
	if err := CheckPacketPolicy(info, policy); err != nil {
		t.Fatalf("ICMP rejected: %v", err)
	}
	info.Source = netip.MustParseAddr("11.0.0.1")
	if err := CheckPacketPolicy(info, policy); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("source spoof got %v", err)
	}
	info.Source = netip.MustParseAddr("10.1.2.3")
	info.Destination = netip.MustParseAddr("198.51.100.1")
	if err := CheckPacketPolicy(info, policy); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("destination escape got %v", err)
	}
}

func TestValidUnicastSource(t *testing.T) {
	for _, address := range []string{"0.0.0.0", "255.255.255.255", "127.0.0.1", "::", "::1", "ff02::1", "::ffff:192.0.2.1"} {
		if IsValidUnicastSource(netip.MustParseAddr(address)) {
			t.Fatalf("accepted invalid source %s", address)
		}
	}
	for _, address := range []string{"10.0.0.1", "2001:db8::1"} {
		if !IsValidUnicastSource(netip.MustParseAddr(address)) {
			t.Fatalf("rejected valid source %s", address)
		}
	}
}

func makeIPv4Packet(source, destination netip.Addr, protocol uint8, payload []byte) []byte {
	packet := make([]byte, 20+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = protocol
	source4 := source.As4()
	destination4 := destination.As4()
	copy(packet[12:16], source4[:])
	copy(packet[16:20], destination4[:])
	copy(packet[20:], payload)
	return packet
}

func makeIPv6Packet(source, destination netip.Addr, nextHeader uint8, payload []byte) []byte {
	packet := make([]byte, 40+len(payload))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(payload)))
	packet[6] = nextHeader
	packet[7] = 64
	source16 := source.As16()
	destination16 := destination.As16()
	copy(packet[8:24], source16[:])
	copy(packet[24:40], destination16[:])
	copy(packet[40:], payload)
	return packet
}

func extensionHeader(next uint8) []byte {
	header := make([]byte, 8)
	header[0] = next
	return header
}

func FuzzParseIPPacket(f *testing.F) {
	f.Add(makeIPv4Packet(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), 17, nil))
	f.Add(makeIPv6Packet(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 17, nil))
	f.Add(makeIPv6Packet(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 0, extensionHeader(17)))
	f.Add([]byte{0xff})
	limits := DefaultIPParseLimits()
	f.Fuzz(func(t *testing.T, packet []byte) {
		info, err := ParseIPPacket(packet, limits)
		if err != nil {
			return
		}
		wantBits := 32
		if info.Version == 6 {
			wantBits = 128
		}
		if info.TotalLength != len(packet) || info.Source.BitLen() != wantBits || info.Destination.BitLen() != wantBits {
			t.Fatalf("inconsistent parse result: %#v for %d bytes", info, len(packet))
		}
	})
}
