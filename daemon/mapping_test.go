// SPDX-License-Identifier: MIT

package daemon

import (
	"net/netip"
	"reflect"
	"runtime"
	"testing"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport"
)

func TestMapAllowedIPs(t *testing.T) {
	for _, tt := range []struct {
		allowed  string
		families []netip.Prefix
	}{
		{"10.0.0.2/32, 10.0.1.0/24", prefixes("0.0.0.0/0")},
		{"2001:db8:1::/64", prefixes("::/0")},
		{"10.0.0.2/32, 2001:db8:1::/64", prefixes("0.0.0.0/0", "::/0")},
	} {
		t.Run(tt.allowed, func(t *testing.T) {
			cfg := resolveMappingFixture(t, tt.allowed)
			catalog, err := MapPeers(cfg)
			if err != nil {
				t.Fatal(err)
			}
			spec := cfg.Peers()[0]
			p := catalog[transport.PeerID(spec.PeerID())]
			if !p.AllowLinkLocal || !p.AllowUninspectableFragments || !p.RequireSourceRoute || !reflect.DeepEqual(p.OutboundRoutes, spec.AllowedIPs()) || p.Transport.TxQueueBytes != 4<<20 {
				t.Fatalf("wrong routing or source verification: %+v", p)
			}
			var routes []netip.Prefix
			for _, r := range p.InboundRoutes {
				if r.Protocol != 0 {
					t.Fatalf("unexpected protocol restriction %d", r.Protocol)
				}
				routes = append(routes, r.Prefix)
			}
			if !reflect.DeepEqual(routes, tt.families) {
				t.Fatalf("destinations = %v, want %v", routes, tt.families)
			}
		})
	}
}

func mappingResolvedConfig(t *testing.T) *config.ResolvedConfig {
	return resolveMappingFixture(t, "10.0.0.2/32, 2001:db8:1::/64")
}

func resolveMappingFixture(t *testing.T, allowed string) *config.ResolvedConfig {
	t.Helper()
	name := "tun0"
	if runtime.GOOS == "darwin" {
		name = "utun0"
	}
	data := []byte(`[Interface]
Name = ` + name + `
Address = 10.0.0.1/24, 2001:db8::1/64
MetricsListenAddress = 127.0.0.1:9090
[Peer]
Endpoint = vpn.example.test:443
Token = mapping-fixture
AllowedIPs = ` + allowed)
	cfg, err := config.LoadAndResolve(data, config.ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func prefixes(values ...string) []netip.Prefix {
	result := make([]netip.Prefix, len(values))
	for index, value := range values {
		result[index] = netip.MustParsePrefix(value)
	}
	return result
}
