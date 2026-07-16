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

func TestPrefixTableMappedIPv4Prefix(t *testing.T) {
	var table prefixTable[int]
	if err := table.Insert(mustPrefix("::ffff:192.0.2.0/120"), 7); err != nil {
		t.Fatal(err)
	}
	if got, ok := table.lookup(netip.MustParseAddr("192.0.2.4")); !ok || got != 7 {
		t.Fatalf("mapped IPv4 lookup = %d, %v", got, ok)
	}
	if err := table.Insert(mustPrefix("::ffff:0:0/80"), 8); err == nil {
		t.Fatal("mapped prefix broader than IPv4 space unexpectedly accepted")
	}
}
