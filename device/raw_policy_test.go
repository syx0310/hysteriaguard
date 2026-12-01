/* SPDX-License-Identifier: MIT */

package device

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
)

func rawPeerID(value byte) (id transport.PeerID) {
	id[0] = value
	return id
}

func mustPrefix(value string) netip.Prefix { return netip.MustParsePrefix(value) }

func TestRawPoliciesSeparateRoutesFromSources(t *testing.T) {
	var policies rawPolicies
	first, second := rawPeerID(1), rawPeerID(2)
	if err := policies.setPeer(first, RawPeerConfig{OutboundRoutes: []netip.Prefix{mustPrefix("10.0.0.0/8")}, InboundSources: []netip.Prefix{mustPrefix("192.0.2.1/32")}}); err != nil {
		t.Fatal(err)
	}
	if err := policies.setPeer(second, RawPeerConfig{OutboundRoutes: []netip.Prefix{mustPrefix("10.1.0.0/16")}, InboundSources: []netip.Prefix{mustPrefix("192.0.2.1/32")}}); err != nil {
		t.Fatal(err)
	}
	if got, ok := policies.route(netip.MustParseAddr("10.1.2.3")); !ok || got != second {
		t.Fatalf("longest-prefix route = %x, %v; want second peer", got[0], ok)
	}
	if !policies.permitsSource(first, netip.MustParseAddr("192.0.2.1")) || !policies.permitsSource(second, netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("same source prefix should be independently permitted for both peers")
	}
	if policies.permitsSource(first, netip.MustParseAddr("10.1.2.3")) {
		t.Fatal("outbound route incorrectly expanded inbound source policy")
	}
	if err := policies.setPeer(first, RawPeerConfig{
		OutboundRoutes: []netip.Prefix{mustPrefix("203.0.113.0/24")},
		InboundSources: []netip.Prefix{mustPrefix("192.0.2.1/32")},
	}); err != nil {
		t.Fatal(err)
	}
	if !policies.permitsSource(first, netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("route replacement changed inbound source policy")
	}
}

func TestRawPoliciesRejectMappedIPv6Family(t *testing.T) {
	var policies rawPolicies
	ipv4Peer, mappedIPv6Peer := rawPeerID(1), rawPeerID(2)
	if err := policies.setPeer(ipv4Peer, RawPeerConfig{OutboundRoutes: []netip.Prefix{mustPrefix("192.0.2.0/24")}, InboundSources: []netip.Prefix{mustPrefix("192.0.2.0/24")}}); err != nil {
		t.Fatal(err)
	}
	mapped := netip.MustParseAddr("::ffff:192.0.2.4")
	if _, ok := policies.route(mapped); ok {
		t.Fatal("IPv4 outbound route matched an IPv4-mapped IPv6 destination")
	}
	if policies.permitsSource(ipv4Peer, mapped) {
		t.Fatal("IPv4 inbound policy authorized an IPv4-mapped IPv6 source")
	}
	if err := policies.setPeer(mappedIPv6Peer, RawPeerConfig{OutboundRoutes: []netip.Prefix{mustPrefix("::ffff:192.0.2.0/120")}, InboundSources: []netip.Prefix{mustPrefix("::ffff:192.0.2.0/120")}}); !errors.Is(err, ErrInvalidPrefix) {
		t.Fatalf("mapped prefix error = %v", err)
	}
	if got, ok := policies.route(netip.MustParseAddr("192.0.2.4")); !ok || got != ipv4Peer {
		t.Fatalf("IPv4 route changed after mapped IPv6 insert: peer=%x ok=%v", got[0], ok)
	}
}

func TestRawInboundPolicyChecksDestinationProtocolAndLinkLocal(t *testing.T) {
	var policies rawPolicies
	id := rawPeerID(1)
	config := RawPeerConfig{
		InboundSources: []netip.Prefix{mustPrefix("192.0.2.0/24")},
		InboundRoutes: []RawInboundRoute{{
			Prefix:   mustPrefix("198.51.100.2/32"),
			Protocol: 17,
		}},
	}
	if err := policies.setPeer(id, config); err != nil {
		t.Fatal(err)
	}
	base := connectip.PacketInfo{
		Version:                   4,
		Source:                    netip.MustParseAddr("192.0.2.1"),
		Destination:               netip.MustParseAddr("198.51.100.2"),
		Protocol:                  17,
		ProtocolHeaderInspectable: true,
	}
	if !policies.permitsPacket(id, base) {
		t.Fatal("valid inbound packet was denied")
	}
	wrongDestination := base
	wrongDestination.Destination = netip.MustParseAddr("198.51.100.3")
	if policies.permitsPacket(id, wrongDestination) {
		t.Fatal("unauthorized destination was accepted")
	}
	wrongProtocol := base
	wrongProtocol.Protocol = 6
	if policies.permitsPacket(id, wrongProtocol) {
		t.Fatal("unauthorized upper-layer protocol was accepted")
	}
	linkLocal := base
	linkLocal.Source = netip.MustParseAddr("169.254.1.1")
	config.InboundSources = []netip.Prefix{mustPrefix("169.254.0.0/16")}
	if err := policies.setPeer(id, config); err != nil {
		t.Fatal(err)
	}
	if policies.permitsPacket(id, linkLocal) {
		t.Fatal("link-local source was accepted by default")
	}
	config.AllowLinkLocal = true
	if err := policies.setPeer(id, config); err != nil {
		t.Fatal(err)
	}
	if !policies.permitsPacket(id, linkLocal) {
		t.Fatal("explicitly allowed link-local source was denied")
	}
}

func TestPrefixRange(t *testing.T) {
	for _, value := range []string{"0.0.0.0/0", "192.0.2.0/24", "192.0.2.1/32", "::/0", "2001:db8::/64", "2001:db8::1/128"} {
		prefix := mustPrefix(value)
		start, end := prefixRange(prefix)
		if !prefix.Contains(start) || !prefix.Contains(end) {
			t.Fatalf("range %s-%s escapes %s", start, end, prefix)
		}
		if prefix.Bits() == prefix.Addr().BitLen() && start != end {
			t.Fatalf("host prefix %s produced range %s-%s", prefix, start, end)
		}
	}
}

func TestRawPolicyHasHardEntryLimit(t *testing.T) {
	prefixes := make([]netip.Prefix, maxRawPolicyEntries+1)
	for index := range prefixes {
		prefixes[index] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(index >> 8), byte(index), 1}), 32)
	}
	if _, err := prepareRawPolicy(RawPeerConfig{InboundSources: prefixes}); !errors.Is(err, ErrPolicyLimit) {
		t.Fatalf("oversized policy error = %v", err)
	}
}

func TestBidirectionalAllowedIPsUsesLongestSourceRoute(t *testing.T) {
	var policies rawPolicies
	fallback, specific := rawPeerID(1), rawPeerID(2)
	config := RawPeerConfig{
		RequireSourceRoute: true,
		OutboundRoutes:     []netip.Prefix{mustPrefix("0.0.0.0/0")},
		InboundRoutes:      []RawInboundRoute{{Prefix: mustPrefix("0.0.0.0/0")}},
	}
	if err := policies.setPeer(fallback, config); err != nil {
		t.Fatal(err)
	}
	config.OutboundRoutes = []netip.Prefix{mustPrefix("192.0.2.0/24")}
	if err := policies.setPeer(specific, config); err != nil {
		t.Fatal(err)
	}
	packet := connectip.PacketInfo{Version: 4, Protocol: 17, ProtocolHeaderInspectable: true, Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("198.51.100.5")}
	if policies.permitsPacket(fallback, packet) || !policies.permitsPacket(specific, packet) {
		t.Fatal("the more specific peer must exclusively own the source")
	}
	policies.removePeer(specific)
	if !policies.permitsPacket(fallback, packet) || policies.permitsPacket(specific, packet) {
		t.Fatal("removing the more specific peer failed to restore the fallback route")
	}
	packet.ProtocolHeaderInspectable = false
	if policies.permitsPacket(fallback, packet) {
		t.Fatal("uninspectable fragment passed")
	}
	packet.ProtocolHeaderInspectable = true
	for _, invalid := range []string{"0.0.0.0", "224.0.0.1", "169.254.1.1", "2001:db8::1"} {
		packet.Source = netip.MustParseAddr(invalid)
		if policies.permitsPacket(fallback, packet) {
			t.Errorf("source %s passed", invalid)
		}
	}
}

func TestBidirectionalAllowedIPsBudget(t *testing.T) {
	prefixes := make([]netip.Prefix, maxRawPolicyEntries+1)
	for i := range prefixes {
		prefixes[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}), 32)
	}
	config := RawPeerConfig{RequireSourceRoute: true, OutboundRoutes: prefixes[:maxRawPolicyEntries], InboundRoutes: []RawInboundRoute{{Prefix: mustPrefix("0.0.0.0/0")}, {Prefix: mustPrefix("::/0")}}}
	if _, err := prepareRawPolicy(config); err != nil {
		t.Fatal(err)
	}
	config.OutboundRoutes = prefixes
	if _, err := prepareRawPolicy(config); !errors.Is(err, ErrPolicyLimit) {
		t.Fatalf("over-budget policy: %v", err)
	}
}
