// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
)

func TestRuntimeContractInterfaceAddresses(t *testing.T) {
	for _, value := range []string{
		"0.0.0.0/0",
		"255.255.255.255/32",
		"127.0.0.1/8",
		"224.0.0.1/32",
		"::/0",
		"::1/128",
		"ff02::1/128",
	} {
		t.Run(value, func(t *testing.T) {
			config := twoDialPeerConfig()
			config.Interface.Address = []string{value}
			if err := config.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "unicast") {
				t.Fatalf("unsafe interface address error = %v", err)
			}
		})
	}

	config := twoDialPeerConfig()
	config.Interface.Address = []string{"192.0.2.9/24", "2001:db8::9/64", "fe80::9/64"}
	if err := config.NormalizeAndValidate(); err != nil {
		t.Fatalf("usable interface addresses rejected: %v", err)
	}
}

func TestRuntimeContractMTUAndQueueBounds(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"maximum MTU": func(c *Config) { c.Interface.MTU = MaxMTU + 1 },
		"default TX queue": func(c *Config) {
			c.Interface.MTU = 1500
			c.Transport.QueueBytes = 1499
		},
		"inbound queue": func(c *Config) {
			c.Interface.MTU = 1500
			c.Transport.InboundQueueBytes = 1499
		},
		"peer TX queue": func(c *Config) {
			c.Interface.MTU = 1500
			c.Peers[0].QueueBytes = 1499
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := twoDialPeerConfig()
			mutate(config)
			if err := config.NormalizeAndValidate(); err == nil {
				t.Fatal("invalid runtime bound was accepted")
			}
		})
	}

	exact := twoDialPeerConfig()
	exact.Interface.MTU = MaxMTU
	exact.Transport.QueueBytes = MaxMTU
	exact.Transport.InboundQueueBytes = MaxMTU
	for index := range exact.Peers {
		exact.Peers[index].QueueBytes = MaxMTU
	}
	if err := exact.NormalizeAndValidate(); err != nil {
		t.Fatalf("exact runtime bounds rejected: %v", err)
	}

	empty := twoDialPeerConfig()
	empty.Peers = nil
	if err := empty.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "at least one peer") {
		t.Fatalf("empty peer catalog error = %v", err)
	}
}

func TestRuntimeContractAggregatePeerQueueBudget(t *testing.T) {
	config := twoDialPeerConfig()
	config.Peers = config.Peers[:1]
	config.Peers[0].QueueBytes = MaxQueueBytes
	for index := 1; index < MaxTotalPeerQueueBytes/MaxQueueBytes; index++ {
		peer := config.Peers[0]
		peer.PeerID = peerID(byte(60 + index))
		peer.AllowedIPs = []string{fmt.Sprintf("10.%d.0.0/16", 10+index)}
		config.Peers = append(config.Peers, peer)
	}
	if err := config.NormalizeAndValidate(); err != nil {
		t.Fatalf("exact aggregate peer queue budget rejected: %v", err)
	}

	over := cloneConfig(config)
	peer := over.Peers[0]
	peer.PeerID = peerID(80)
	peer.AllowedIPs = []string{"10.80.0.0/16"}
	over.Peers = append(over.Peers, peer)
	if err := over.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "combined Peer.QueueBytes") {
		t.Fatalf("aggregate peer queue budget error = %v", err)
	}
}

func TestRuntimeContractDirectionalPolicies(t *testing.T) {
	missingRoute := twoDialPeerConfig()
	missingRoute.Peers[0].SourceIPs = []string{"10.20.0.0/16"}
	if err := missingRoute.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "RoutesToPeer") {
		t.Fatalf("missing inbound destination policy error = %v", err)
	}

	outside := twoDialPeerConfig()
	outside.Peers[0].SourceIPs = []string{"10.20.0.0/16"}
	outside.Peers[0].RoutesToPeer = []string{"0.0.0.0/0"}
	outside.Peers[0].AssignedToPeer = []string{"10.21.0.1/32"}
	if err := outside.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "outside SourceIPs") {
		t.Fatalf("assignment outside source ceiling error = %v", err)
	}

	broader := cloneConfig(outside)
	broader.Peers[0].SourceIPs = []string{"10.20.0.0/24"}
	broader.Peers[0].AssignedToPeer = []string{"10.20.0.0/16"}
	if err := broader.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "outside SourceIPs") {
		t.Fatalf("broader assignment error = %v", err)
	}

	inside := cloneConfig(outside)
	inside.Peers[0].AssignedToPeer = []string{"10.20.0.1/32"}
	if err := inside.NormalizeAndValidate(); err != nil {
		t.Fatalf("assignment inside source ceiling rejected: %v", err)
	}
}

func TestRuntimeContractBandwidthBound(t *testing.T) {
	maximum := strconv.FormatUint(MaxBandwidthBytesPerSecond, 10) + " Bps"
	if got, err := ParseBandwidth(maximum); err != nil || got != MaxBandwidthBytesPerSecond {
		t.Fatalf("maximum bandwidth = %d, %v", got, err)
	}
	over := strconv.FormatUint(MaxBandwidthBytesPerSecond+1, 10) + " Bps"
	if _, err := ParseBandwidth(over); err == nil {
		t.Fatal("bandwidth above Brutal hard limit was accepted")
	}

	config := twoDialPeerConfig()
	config.Peers[0].MaxTx = Bandwidth(MaxBandwidthBytesPerSecond + 1)
	if err := config.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "bandwidth") {
		t.Fatalf("programmatic bandwidth limit error = %v", err)
	}
}

func TestMetricsListenAddressValidation(t *testing.T) {
	for _, value := range []string{"127.0.0.1:9090", "0.0.0.0:9090", "[::1]:9090", "[::]:9090"} {
		config := twoDialPeerConfig()
		config.Transport.MetricsListenAddress = value
		if err := config.NormalizeAndValidate(); err != nil {
			t.Errorf("numeric metrics address %q rejected: %v", value, err)
		}
	}
	for _, value := range []string{"localhost:9090", ":9090", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:http", "127.0.0.1"} {
		config := twoDialPeerConfig()
		config.Transport.MetricsListenAddress = value
		if err := config.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "MetricsListenAddress") {
			t.Errorf("invalid metrics address %q error = %v", value, err)
		}
	}
	unknown := strings.Replace(minimalConfig(), "[[Peer]]", "[Transport]\nMetricsAddress = \"127.0.0.1:9090\"\n\n[[Peer]]", 1)
	if _, err := Load([]byte(unknown)); err == nil {
		t.Fatalf("unknown metrics field error = %v", err)
	}
}

func TestCapsuleStateLimitDefaultsAndBounds(t *testing.T) {
	if DefaultMaxCapsuleStateBytes != connectip.DefaultCapsuleLimits().MaxStateBytes {
		t.Fatalf("config and CONNECT-IP capsule state defaults diverged")
	}
	config := twoDialPeerConfig()
	config.Transport.MaxCapsuleStateBytes = 0
	if err := config.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	if config.Transport.MaxCapsuleStateBytes != DefaultMaxCapsuleStateBytes {
		t.Fatalf("default capsule state limit = %d", config.Transport.MaxCapsuleStateBytes)
	}
	config.Transport.MaxCapsuleStateBytes = -1
	if err := config.NormalizeAndValidate(); err == nil {
		t.Fatal("negative capsule state limit was accepted")
	}
	config.Transport.MaxCapsuleStateBytes = MaxConfiguredCapsuleStateBytes
	if err := config.NormalizeAndValidate(); err != nil {
		t.Fatalf("maximum capsule state limit rejected: %v", err)
	}
	config.Transport.MaxCapsuleStateBytes++
	if err := config.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "MaxCapsuleStateBytes") {
		t.Fatalf("oversize capsule state limit error = %v", err)
	}
}
