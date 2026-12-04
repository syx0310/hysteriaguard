// SPDX-License-Identifier: MIT

package icmp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
)

func TestIPv4FragmentationNeeded(t *testing.T) {
	original := ipv4Packet(t, 17, make([]byte, 1480))
	before := append([]byte(nil), original...)
	response, err := PacketTooBig(original, 1280, netip.MustParseAddr("203.0.113.9"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, before) {
		t.Fatal("PacketTooBig modified the original packet")
	}
	if len(response) != 20+8+28 {
		t.Fatalf("response length = %d, want 56", len(response))
	}
	if response[0] != 0x45 || response[8] != defaultHopLimit || response[9] != connectip.IPProtocolICMP {
		t.Fatalf("unexpected IPv4 response header: %x", response[:20])
	}
	if got := netip.AddrFrom4([4]byte(response[12:16])); got.String() != "203.0.113.9" {
		t.Fatalf("response source = %s", got)
	}
	if got := netip.AddrFrom4([4]byte(response[16:20])); got.String() != "192.0.2.1" {
		t.Fatalf("response destination = %s", got)
	}
	if internetChecksum(response[:20]) != 0 {
		t.Fatal("invalid generated IPv4 header checksum")
	}
	icmpMessage := response[20:]
	if icmpMessage[0] != 3 || icmpMessage[1] != 4 {
		t.Fatalf("ICMP type/code = %d/%d", icmpMessage[0], icmpMessage[1])
	}
	if got := binary.BigEndian.Uint16(icmpMessage[6:8]); got != 1280 {
		t.Fatalf("advertised MTU = %d", got)
	}
	if internetChecksum(icmpMessage) != 0 {
		t.Fatal("invalid generated ICMPv4 checksum")
	}
	if !bytes.Equal(icmpMessage[8:], original[:28]) {
		t.Fatal("ICMPv4 quote does not contain the IP header and first 8 payload bytes")
	}
}

func TestIPv6PacketTooBig(t *testing.T) {
	original := ipv6Packet(t, 17, make([]byte, 1360))
	response, err := PacketTooBig(original, 1280, netip.MustParseAddr("2001:db8:ffff::1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(response) != maximumICMPv6Packet {
		t.Fatalf("response length = %d, want %d", len(response), maximumICMPv6Packet)
	}
	if response[0] != 0x60 || response[6] != connectip.IPProtocolICMPv6 || response[7] != defaultHopLimit {
		t.Fatalf("unexpected IPv6 response header: %x", response[:40])
	}
	if got := netip.AddrFrom16([16]byte(response[8:24])); got.String() != "2001:db8:ffff::1" {
		t.Fatalf("response source = %s", got)
	}
	if got := netip.AddrFrom16([16]byte(response[24:40])); got.String() != "2001:db8:1::1" {
		t.Fatalf("response destination = %s", got)
	}
	icmpMessage := response[40:]
	if icmpMessage[0] != 2 || icmpMessage[1] != 0 {
		t.Fatalf("ICMPv6 type/code = %d/%d", icmpMessage[0], icmpMessage[1])
	}
	if got := binary.BigEndian.Uint32(icmpMessage[4:8]); got != 1280 {
		t.Fatalf("advertised MTU = %d", got)
	}
	if icmpv6Checksum(response[8:24], response[24:40], icmpMessage) != 0 {
		t.Fatal("invalid generated ICMPv6 checksum")
	}
	if !bytes.Equal(icmpMessage[8:], original[:len(icmpMessage)-8]) {
		t.Fatal("ICMPv6 quote differs from the original packet")
	}
}

func TestPacketTooBigSuppression(t *testing.T) {
	tests := map[string][]byte{
		"IPv4 DF bit not set": func() []byte {
			packet := ipv4Packet(t, 17, make([]byte, 8))
			packet[6] = 0
			binary.BigEndian.PutUint16(packet[10:12], 0)
			binary.BigEndian.PutUint16(packet[10:12], internetChecksum(packet[:20]))
			return packet
		}(),
		"IPv4 ICMP error": func() []byte {
			packet := ipv4Packet(t, connectip.IPProtocolICMP, []byte{3, 0, 0, 0, 0, 0, 0, 0})
			return packet
		}(),
		"IPv4 non-initial fragment": func() []byte {
			packet := ipv4Packet(t, 17, make([]byte, 8))
			binary.BigEndian.PutUint16(packet[6:8], 1)
			binary.BigEndian.PutUint16(packet[10:12], 0)
			binary.BigEndian.PutUint16(packet[10:12], internetChecksum(packet[:20]))
			return packet
		}(),
		"IPv4 multicast destination": func() []byte {
			packet := ipv4Packet(t, 17, make([]byte, 8))
			copy(packet[16:20], netip.MustParseAddr("224.0.0.1").AsSlice())
			binary.BigEndian.PutUint16(packet[10:12], 0)
			binary.BigEndian.PutUint16(packet[10:12], internetChecksum(packet[:20]))
			return packet
		}(),
		"IPv6 ICMP error":           ipv6Packet(t, connectip.IPProtocolICMPv6, []byte{1, 0, 0, 0, 0, 0, 0, 0}),
		"IPv6 redirect":             ipv6Packet(t, connectip.IPProtocolICMPv6, []byte{137, 0, 0, 0, 0, 0, 0, 0}),
		"IPv6 non-initial fragment": ipv6Fragment(t, 1, 17),
	}
	for name, packet := range tests {
		t.Run(name, func(t *testing.T) {
			localSource := netip.MustParseAddr("203.0.113.9")
			if packet[0]>>4 == 6 {
				localSource = netip.MustParseAddr("2001:db8:ffff::1")
			}
			if _, err := PacketTooBig(packet, 1280, localSource); !errors.Is(err, ErrSuppressed) {
				t.Fatalf("error = %v, want ErrSuppressed", err)
			}
		})
	}
}

func TestPacketTooBigAllowsICMPEcho(t *testing.T) {
	if _, err := PacketTooBig(ipv4Packet(t, connectip.IPProtocolICMP, []byte{8, 0, 0, 0, 0, 0, 0, 0}), 1280, netip.MustParseAddr("203.0.113.9")); err != nil {
		t.Fatalf("IPv4 echo request suppressed: %v", err)
	}
	if _, err := PacketTooBig(ipv6Packet(t, connectip.IPProtocolICMPv6, []byte{128, 0, 0, 0, 0, 0, 0, 0}), 1280, netip.MustParseAddr("2001:db8:ffff::1")); err != nil {
		t.Fatalf("IPv6 echo request suppressed: %v", err)
	}
}

func TestPacketTooBigSuppressesMappedIPv6Source(t *testing.T) {
	packet := ipv6Packet(t, 17, make([]byte, 1280))
	copy(packet[8:24], netip.MustParseAddr("::ffff:192.0.2.1").AsSlice())
	if _, err := PacketTooBig(packet, 1280, netip.MustParseAddr("2001:db8:ffff::1")); !errors.Is(err, ErrSuppressed) {
		t.Fatalf("error = %v, want ErrSuppressed", err)
	}
}

func TestPacketTooBigFindsICMPv6AfterExtensionHeader(t *testing.T) {
	payload := append([]byte{connectip.IPProtocolICMPv6, 0, 0, 0, 0, 0, 0, 0}, []byte{1, 0, 0, 0, 0, 0, 0, 0}...)
	packet := ipv6Packet(t, 0, payload)
	if _, err := PacketTooBig(packet, 1280, netip.MustParseAddr("2001:db8:ffff::1")); !errors.Is(err, ErrSuppressed) {
		t.Fatalf("error = %v, want ErrSuppressed", err)
	}
}

func TestIPv6MulticastPacketTooBigUsesLocalSource(t *testing.T) {
	packet := ipv6Packet(t, 17, make([]byte, 1300))
	copy(packet[24:40], netip.MustParseAddr("ff05::1234").AsSlice())
	localSource := netip.MustParseAddr("2001:db8:ffff::1")
	response, err := PacketTooBig(packet, 1280, localSource)
	if err != nil {
		t.Fatal(err)
	}
	if got := netip.AddrFrom16([16]byte(response[8:24])); got != localSource {
		t.Fatalf("response source = %s, want %s", got, localSource)
	}
	if got := netip.AddrFrom16([16]byte(response[24:40])); got.String() != "2001:db8:1::1" {
		t.Fatalf("response destination = %s", got)
	}
}

func TestPacketTooBigRequiresMatchingLocalSource(t *testing.T) {
	packet := ipv4Packet(t, 17, make([]byte, 8))
	for _, source := range []netip.Addr{
		{},
		netip.IPv4Unspecified(),
		netip.MustParseAddr("224.0.0.1"),
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("::ffff:203.0.113.9"),
	} {
		if _, err := PacketTooBig(packet, 1280, source); !errors.Is(err, ErrInvalidLocalSource) {
			t.Fatalf("source %s error = %v", source, err)
		}
	}
}

func TestPacketTooBigRejectsInvalidMTUAndMalformedPacket(t *testing.T) {
	if _, err := PacketTooBig(ipv4Packet(t, 17, make([]byte, 8)), 67, netip.MustParseAddr("203.0.113.9")); !errors.Is(err, ErrInvalidMTU) {
		t.Fatalf("IPv4 MTU error = %v", err)
	}
	if _, err := PacketTooBig(ipv6Packet(t, 17, make([]byte, 8)), 1279, netip.MustParseAddr("2001:db8:ffff::1")); !errors.Is(err, ErrInvalidMTU) {
		t.Fatalf("IPv6 MTU error = %v", err)
	}
	if _, err := PacketTooBig([]byte{0x45}, 1280, netip.MustParseAddr("203.0.113.9")); !errors.Is(err, connectip.ErrMalformed) {
		t.Fatalf("malformed packet error = %v", err)
	}
}

func TestLimitedPacketTooBigSuppressesBeforeConsumingToken(t *testing.T) {
	now := time.Unix(100, 0)
	limiter, err := NewLimiter(LimiterConfig{
		RatePerSecond: 1,
		Burst:         1,
		MaxPeers:      1,
		MaxEntries:    1,
		Clock:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	peer := [32]byte{1}
	suppressed := ipv4Packet(t, connectip.IPProtocolICMP, []byte{3, 0, 0, 0, 0, 0, 0, 0})
	if _, err := LimitedPacketTooBig(limiter, peer, suppressed, 1280, netip.MustParseAddr("203.0.113.9")); !errors.Is(err, ErrSuppressed) {
		t.Fatalf("suppressed error = %v", err)
	}
	valid := ipv4Packet(t, 17, make([]byte, 1400))
	if _, err := LimitedPacketTooBig(limiter, peer, valid, 1280, netip.MustParseAddr("203.0.113.9")); err != nil {
		t.Fatalf("suppressed packet consumed limiter token: %v", err)
	}
	if _, err := LimitedPacketTooBig(limiter, peer, valid, 1280, netip.MustParseAddr("203.0.113.9")); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("second response error = %v", err)
	}
}

func FuzzPacketTooBig(f *testing.F) {
	f.Add(ipv4Packet(f, 17, make([]byte, 64)), 1280)
	f.Add(ipv6Packet(f, 17, make([]byte, 64)), 1280)
	f.Fuzz(func(t *testing.T, packet []byte, mtu int) {
		localSource := netip.MustParseAddr("203.0.113.9")
		if len(packet) > 0 && packet[0]>>4 == 6 {
			localSource = netip.MustParseAddr("2001:db8:ffff::1")
		}
		response, err := PacketTooBig(packet, mtu, localSource)
		if err == nil && len(response) > maximumICMPv6Packet && response[0]>>4 == 6 {
			t.Fatalf("oversized ICMPv6 response: %d", len(response))
		}
	})
}

type testingTB interface {
	Helper()
	Fatalf(string, ...any)
}

func ipv4Packet(t testingTB, protocol byte, payload []byte) []byte {
	t.Helper()
	if len(payload) > maximumInnerPacket-20 {
		t.Fatalf("payload too large: %d", len(payload))
	}
	packet := make([]byte, 20+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[6] = 0x40 // DF set
	packet[8] = 64
	packet[9] = protocol
	copy(packet[12:16], netip.MustParseAddr("192.0.2.1").AsSlice())
	copy(packet[16:20], netip.MustParseAddr("198.51.100.2").AsSlice())
	copy(packet[20:], payload)
	binary.BigEndian.PutUint16(packet[10:12], internetChecksum(packet[:20]))
	return packet
}

func ipv6Packet(t testingTB, protocol byte, payload []byte) []byte {
	t.Helper()
	if len(payload) > maximumInnerPacket-40 {
		t.Fatalf("payload too large: %d", len(payload))
	}
	packet := make([]byte, 40+len(payload))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(payload)))
	packet[6] = protocol
	packet[7] = 64
	copy(packet[8:24], netip.MustParseAddr("2001:db8:1::1").AsSlice())
	copy(packet[24:40], netip.MustParseAddr("2001:db8:2::2").AsSlice())
	copy(packet[40:], payload)
	return packet
}

func ipv6Fragment(t testingTB, fragmentOffset uint16, nextHeader byte) []byte {
	t.Helper()
	fragment := make([]byte, 16)
	fragment[0] = nextHeader
	binary.BigEndian.PutUint16(fragment[2:4], fragmentOffset<<3)
	return ipv6Packet(t, 44, fragment)
}
