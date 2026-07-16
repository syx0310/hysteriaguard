/* SPDX-License-Identifier: MIT */

package device

import (
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/transport"
)

func rawPeerID(value byte) (id transport.PeerID) {
	id[0] = value
	return id
}

func mustPrefix(value string) netip.Prefix { return netip.MustParsePrefix(value) }

func TestRawPoliciesSeparateRoutesFromSources(t *testing.T) {
	var policies rawPolicies
	first, second := rawPeerID(1), rawPeerID(2)
	if err := policies.setPeer(first, []netip.Prefix{mustPrefix("10.0.0.0/8")}, []netip.Prefix{mustPrefix("192.0.2.1/32")}); err != nil {
		t.Fatal(err)
	}
	if err := policies.setPeer(second, []netip.Prefix{mustPrefix("10.1.0.0/16")}, []netip.Prefix{mustPrefix("192.0.2.1/32")}); err != nil {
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
	if err := policies.setOutbound(first, []netip.Prefix{mustPrefix("203.0.113.0/24")}); err != nil {
		t.Fatal(err)
	}
	if !policies.permitsSource(first, netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("route replacement changed inbound source policy")
	}
}

func TestRawPoliciesPreserveMappedIPv6Family(t *testing.T) {
	var policies rawPolicies
	ipv4Peer, mappedIPv6Peer := rawPeerID(1), rawPeerID(2)
	if err := policies.setPeer(ipv4Peer, []netip.Prefix{mustPrefix("192.0.2.0/24")}, []netip.Prefix{mustPrefix("192.0.2.0/24")}); err != nil {
		t.Fatal(err)
	}
	mapped := netip.MustParseAddr("::ffff:192.0.2.4")
	if _, ok := policies.route(mapped); ok {
		t.Fatal("IPv4 outbound route matched an IPv4-mapped IPv6 destination")
	}
	if policies.permitsSource(ipv4Peer, mapped) {
		t.Fatal("IPv4 inbound policy authorized an IPv4-mapped IPv6 source")
	}
	if err := policies.setPeer(mappedIPv6Peer, []netip.Prefix{mustPrefix("::ffff:192.0.2.0/120")}, []netip.Prefix{mustPrefix("::ffff:192.0.2.0/120")}); err != nil {
		t.Fatal(err)
	}
	if got, ok := policies.route(mapped); !ok || got != mappedIPv6Peer {
		t.Fatalf("mapped IPv6 route = %x, %v; want mapped IPv6 peer", got[0], ok)
	}
	if !policies.permitsSource(mappedIPv6Peer, mapped) {
		t.Fatal("mapped IPv6 source did not match mapped IPv6 policy")
	}
	if got, ok := policies.route(netip.MustParseAddr("192.0.2.4")); !ok || got != ipv4Peer {
		t.Fatalf("IPv4 route changed after mapped IPv6 insert: peer=%x ok=%v", got[0], ok)
	}
}
