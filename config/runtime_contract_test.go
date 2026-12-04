// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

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
	cfg := twoDialPeerConfig()
	for _, mtu := range []int{1279, 65535} {
		cfg.Interface.MTU = mtu
		if err := cfg.NormalizeAndValidate(); err == nil {
			t.Fatalf("invalid MTU %d accepted", mtu)
		}
	}
	for _, mtu := range []int{1280, 65534} {
		cfg.Interface.MTU = mtu
		if err := cfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("MTU %d: %v", mtu, err)
		}
	}
	cfg.Peers = nil
	if err := cfg.NormalizeAndValidate(); err == nil {
		t.Fatal("empty peer catalog accepted")
	}
}

func TestRuntimeContractAggregatePeerQueueBudget(t *testing.T) {
	cfg := twoDialPeerConfig()
	peer := cfg.Peers[0]
	cfg.Peers = nil
	for n := 0; n < MaxTotalPeerQueueBytes/DefaultQueueBytes; n++ {
		p := peer
		p.AllowedIPs = []string{fmt.Sprintf("10.%d.0.0/16", n)}
		if err := p.Token.UnmarshalText([]byte(fmt.Sprintf("peer-%d-token", n))); err != nil {
			t.Fatal(err)
		}
		cfg.Peers = append(cfg.Peers, p)
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("catalog at aggregate budget: %v", err)
	}
	peer.AllowedIPs = []string{"192.0.2.0/24"}
	cfg.Peers = append(cfg.Peers, peer)
	if err := cfg.NormalizeAndValidate(); err == nil {
		t.Fatal("catalog above aggregate queue budget accepted")
	}
}

func TestRuntimeContractTransportDefaults(t *testing.T) {
	cfg, err := LoadAndResolve([]byte(tokenDialConfig("default values")), ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tr := cfg.Transport()
	if tr.HandshakeTimeout() != 10*time.Second || tr.IdleTimeout() != 90*time.Second || tr.DatagramGSO() ||
		tr.InboundQueueBytes() != 4<<20 || tr.MaxCapsuleStateBytes() != connectip.DefaultCapsuleLimits().MaxStateBytes ||
		tr.MaxUnauthenticatedConnections() != 256 || tr.AuthAttemptsPerSecond() != 128 || tr.AuthBurst() != 256 ||
		tr.ConnectIPPath() != connectip.DefaultPath {
		t.Fatalf("default transport = %v", tr)
	}
	p := cfg.Peers()[0]
	if p.PersistentKeepalive() != 0 || p.QueueBytes() != 4<<20 || p.BBRProfile() != "standard" || p.FECWarmup() || p.FallbackCongestion() != "bbr" ||
		p.DisableLossCompensation() || p.ReconnectMin() != time.Second || p.ReconnectMax() != 30*time.Second ||
		p.DuplicateSessionPolicy() != "replace-old" || !p.AllowLinkLocal() || !p.AllowUninspectableFragments() {
		t.Fatalf("default peer = %v", p)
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
		config.Interface.MetricsListenAddress = value
		if err := config.NormalizeAndValidate(); err != nil {
			t.Errorf("numeric metrics address %q rejected: %v", value, err)
		}
	}
	for _, value := range []string{"localhost:9090", ":9090", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:http", "127.0.0.1"} {
		config := twoDialPeerConfig()
		config.Interface.MetricsListenAddress = value
		if err := config.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "MetricsListenAddress") {
			t.Errorf("invalid metrics address %q error = %v", value, err)
		}
	}
}
