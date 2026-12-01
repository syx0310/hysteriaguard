// SPDX-License-Identifier: MIT

package daemon

import (
	"bytes"
	"encoding/base64"
	"net/netip"
	"reflect"
	"runtime"
	"testing"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/device"
	"github.com/syx0310/hysteriaguard/transport"
)

func TestMapPeersKeepsPolicyDirectionsSeparate(t *testing.T) {
	resolved := mappingResolvedConfig(t)
	catalog, err := MapPeers(resolved)
	if err != nil {
		t.Fatal(err)
	}
	peerID := transport.PeerID(resolved.Peers()[0].PeerID())
	peer, ok := catalog[peerID]
	if !ok {
		t.Fatal("mapped catalog omitted peer")
	}
	tests := []struct {
		name string
		got  any
		want any
	}{
		{name: "queue", got: peer.Transport.TxQueueBytes, want: 8 << 20},
		{name: "AllowedIPs only select outbound", got: peer.OutboundRoutes, want: prefixes("0.0.0.0/0", "2001:db8:100::/48")},
		{name: "SourceIPs narrowed by AssignedToPeer", got: peer.InboundSources, want: prefixes("10.20.1.0/24", "2001:db8:20:1::/64")},
		{name: "RoutesToPeer only authorize inbound destinations", got: peer.InboundRoutes, want: []device.RawInboundRoute{{Prefix: netip.MustParsePrefix("192.0.2.10/32")}, {Prefix: netip.MustParsePrefix("2001:db8:ffff::/64")}}},
		{name: "link local flag", got: peer.AllowLinkLocal, want: true},
		{name: "fragment flag", got: peer.AllowUninspectableFragments, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if !reflect.DeepEqual(test.got, test.want) {
				t.Fatalf("got %#v, want %#v", test.got, test.want)
			}
		})
	}
	for _, forbidden := range []netip.Prefix{
		netip.MustParsePrefix("10.30.1.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
	} {
		if slicesContainPrefix(peer.OutboundRoutes, forbidden) || slicesContainPrefix(peer.InboundSources, forbidden) || routesContainPrefix(peer.InboundRoutes, forbidden) {
			t.Fatalf("peer-advertised ceiling %s leaked into static raw policy", forbidden)
		}
	}
}

func TestIntersectPrefixSets(t *testing.T) {
	got := intersectPrefixSets(
		prefixes("10.0.0.0/8", "192.0.2.0/24", "2001:db8::/32"),
		prefixes("10.1.0.0/16", "192.0.2.64/26", "198.51.100.0/24", "2001:db8:1::/48"),
	)
	want := prefixes("10.1.0.0/16", "192.0.2.64/26", "2001:db8:1::/48")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("intersection = %v, want %v", got, want)
	}
}

func mappingResolvedConfig(t *testing.T) *config.ResolvedConfig {
	t.Helper()
	localID := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	peerID := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	pin := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	name := "tun0"
	if runtime.GOOS == "darwin" {
		name = "utun0"
	}
	data := []byte(`
Version = 1

[Interface]
Name = "` + name + `"
Address = ["10.0.0.1/24", "2001:db8::1/64"]
MTU = 1280
PeerID = "` + localID + `"

[Transport]
MetricsListenAddress = "127.0.0.1:9090"

[[Peer]]
PeerID = "` + peerID + `"
Role = "dial"
AuthProfile = "masquerade-token"
Endpoint = "192.0.2.1:443"
ServerName = "vpn.example.test"
SPKIPin = "sha256:` + pin + `"
Token = "env:HG_MAPPING_TOKEN"
AllowedIPs = ["0.0.0.0/0", "2001:db8:100::/48"]
SourceIPs = ["10.20.0.0/16", "2001:db8:20::/48"]
AssignedToPeer = ["10.20.1.0/24", "2001:db8:20:1::/64"]
AssignedByPeer = ["10.30.1.0/24"]
RoutesToPeer = ["192.0.2.10/32", "2001:db8:ffff::/64"]
RoutesByPeer = ["203.0.113.0/24"]
AllowLinkLocal = true
AllowUninspectableFragments = true
QueueBytes = 8388608
`)
	resolved, err := config.LoadAndResolve(data, config.ResolveOptions{LookupEnv: func(name string) (string, bool) {
		if name != "HG_MAPPING_TOKEN" {
			return "", false
		}
		return base64.RawURLEncoding.EncodeToString(make([]byte, 32)), true
	}})
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func prefixes(values ...string) []netip.Prefix {
	result := make([]netip.Prefix, len(values))
	for index, value := range values {
		result[index] = netip.MustParsePrefix(value)
	}
	return result
}

func slicesContainPrefix(values []netip.Prefix, expected netip.Prefix) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func routesContainPrefix(values []device.RawInboundRoute, expected netip.Prefix) bool {
	for _, value := range values {
		if value.Prefix == expected {
			return true
		}
	}
	return false
}
