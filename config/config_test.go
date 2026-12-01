// SPDX-License-Identifier: MIT

package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func minimalConfig() string {
	return "[Interface]\nName = hg0\n[Peer]\nEndpoint = vpn.example:443\nToken = env:TOKEN\nAllowedIPs = 10.1.0.0/16\n"
}

func testSPKIPin(value byte) string {
	var pin [32]byte
	for i := range pin {
		pin[i] = value
	}
	return "sha256:" + base64.RawStdEncoding.EncodeToString(pin[:])
}

func TestWGConfigKeysAndRoundTrip(t *testing.T) {
	input := `
    ; full-line comment
[Interface]
Name = hg0
Address = 10.0.0.1/24, 2001:db8::1/64
Address = 10.10.10.1/32
MTU = 1380
ListenPort = 8443
TLSCert = /cert
TLSKey = /key
ClientCA = /clients
Salamander = PSK#before;after
MasqueradeURL = https://example.test/path
FwMark = 0x1a
PreUp = printf '%s' '#text;value = 1' >> /tmp/out
PreUp = echo second
PostUp = one
PostUp = two
PreDown = three
PreDown = four
PostDown = five
PostDown = six
BindInterface = eth0
MetricsListenAddress = 127.0.0.1:9090
IgnoreClientBandwidth = true
IdleTimeout = 40s
DisablePMTUD = true
QLogDirectory = /logs
    # also a full-line comment
[Peer]
AllowedIPs = 10.1.0.0/24,2001:db8:1::/64
AllowedIPs = 10.2.0.0/24
Token = my;token#part=x
MaxTx = 80 Mbps
MaxRx = 24 Mbps
[Peer]
AllowedIPs = 10.3.0.0/24
SPKIPin = ` + testSPKIPin(1) + `
[Peer]
Endpoint = vpn.example:443
ServerName = public.example
CAFile = /ca
SPKIPin = ` + testSPKIPin(2) + `
Insecure = true
TLSCert = /client-cert
TLSKey = /client-key
AllowedIPs = ::/0
PersistentKeepalive = 25
Salamander = none
BBRProfile = aggressive
`
	cfg, err := Load([]byte(strings.ReplaceAll(input, "\n", "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	i := cfg.Interface
	if i.Name != "hg0" || i.ListenAddress != ":8443" || i.FwMark != 26 || i.MTU != 1380 || i.IdleTimeout.Duration() != 40*time.Second || !i.DisablePMTUD || !i.IgnoreClientBandwidth || i.Salamander != "PSK#before;after" || len(i.Address) != 3 {
		t.Fatal("interface fields changed during parsing")
	}
	if !reflect.DeepEqual(i.PreUp, []string{"printf '%s' '#text;value = 1' >> /tmp/out", "echo second"}) || !reflect.DeepEqual(i.PostUp, []string{"one", "two"}) || !reflect.DeepEqual(i.PreDown, []string{"three", "four"}) || !reflect.DeepEqual(i.PostDown, []string{"five", "six"}) {
		t.Fatal("hooks changed during parsing")
	}
	literal, _ := cfg.Peers[0].Token.MarshalText()
	if string(literal) != "my;token#part=x" || cfg.Peers[0].MaxTx != 10_000_000 || cfg.Peers[0].MaxRx != 3_000_000 || len(cfg.Peers[0].AllowedIPs) != 3 {
		t.Fatal("incorrect peer metadata")
	}
	dial := cfg.Peers[2]
	if dial.TLSCert != "/client-cert" || dial.TLSKey != "/client-key" || !dial.Insecure || dial.PersistentKeepalive.Duration() != 25*time.Second || dial.BBRProfile != "aggressive" {
		t.Fatal("incorrect dialing peer metadata")
	}
	encoded, err := Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Load(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, parsed) {
		t.Fatal("configuration changed across round trip")
	}
}

func TestWGFileNameAndDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tunnel12.conf")
	data := strings.Replace(minimalConfig(), "Name = hg0\n", "", 1)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "tunnel12"
	switch runtime.GOOS {
	case "darwin":
		want = "utun"
	case "openbsd":
		want = "tun"
	}
	if cfg.Interface.Name != want || cfg.Interface.MTU != 1280 || cfg.Interface.IdleTimeout.Duration() != 90*time.Second {
		t.Fatalf("unexpected defaults: %s", cfg)
	}
	if p := cfg.Peers[0]; p.ServerName != "vpn.example" || p.PersistentKeepalive != 0 || p.BBRProfile != "standard" {
		t.Fatal("unexpected peer defaults")
	}
}

func TestWGConfigRejectsInvalidEntries(t *testing.T) {
	base := minimalConfig()
	for _, test := range []struct{ name, input string }{
		{"duplicate interface", base + "[Interface]\n"},
		{"missing interface", strings.TrimPrefix(base, "[Interface]\nName = hg0\n")},
		{"missing peer", "[Interface]\nName = hg0"},
		{"duplicate scalar", base + "Token = do-not-leak\n"},
		{"unknown", base + "Unknown = do-not-leak\n"},
		{"empty hook", strings.Replace(base, "[Peer]", "PostUp = \t\n[Peer]", 1)},
		{"listen conflict", strings.Replace(base, "[Peer]", "ListenAddress = :99\nListenPort = 99\n[Peer]", 1)},
		{"bad endpoint", strings.Replace(base, "vpn.example:443", "invalid", 1)},
		{"duplicate allowed IP", base + "AllowedIPs = 10.1.0.0/16\n"},
		{"missing allowed IP", strings.Replace(base, "AllowedIPs = 10.1.0.0/16", "", 1)},
		{"invalid MTU", strings.Replace(base, "Name = hg0", "MTU = 65535", 1)},
		{"invalid hook interface", strings.Replace(base, "hg0", "hg;touch", 1)},
		{"absent TLS pin", base + "Insecure = true\n"},
		{"negative keepalive", base + "PersistentKeepalive = -2s\n"},
		{"keepalive overflow", base + "PersistentKeepalive = 9223372037\n"},
		{"short PSK", base + "Salamander = x\n"},
		{"bad BBR profile", base + "BBRProfile = default\n"},
		{"unterminated field", base + "do-not-leak\n"},
		{"legacy transport", base + "[Transport]\n"},
		{"legacy peers", strings.Replace(base, "[Peer]", "[[Peer]]", 1)},
		{"legacy version", "Version = 1\n" + base},
		{"empty CIDR", base + "AllowedIPs = ,\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := Load([]byte(test.input))
			if err == nil || strings.Contains(err.Error(), "do-not-leak") {
				t.Fatalf("unsafe or missing error: %v", err)
			}
		})
	}
}

func TestWGPreviouslySupportedKeysRejected(t *testing.T) {
	keys := strings.Fields("Version PeerID AuthProfile Role SourceIPs RoutesToPeer RoutesByPeer AssignedToPeer AssignedByPeer AcceptDynamicAddressCapsules AcceptDynamicRouteCapsules DisableKeepAlive QueueBytes InboundQueueBytes SocketReceiveBytes SocketSendBytes MaxCapsuleBytes MaxCapsuleStateBytes ConnectIPPath HandshakeTimeout MaxUnauthenticatedConnections AuthAttemptsPerSecond AuthBurst FallbackCongestion DisableLossCompensation ReconnectMin ReconnectMax DuplicateSessionPolicy AllowLinkLocal AllowUninspectableFragments KeepAlive TLSCertificate TLSPrivateKey")
	for _, key := range keys {
		for _, section := range []string{"Interface", "Peer"} {
			cfg := strings.Replace(minimalConfig(), "["+section+"]", "["+section+"]\n"+key+" = value", 1)
			if _, err := Load([]byte(cfg)); err == nil || !strings.Contains(err.Error(), key) {
				t.Errorf("expected %s.%s error; got %v", section, key, err)
			}
		}
	}
}

func TestWGPersistentKeepaliveAndFwMark(t *testing.T) {
	for _, value := range []string{"25", "25s", "0", "0s", "500ms"} {
		input := strings.Replace(minimalConfig(), "[Peer]", "FwMark = 026\n[Peer]", 1) + "PersistentKeepalive = " + value
		cfg, err := Load([]byte(input))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Interface.FwMark != 26 {
			t.Fatal("decimal mark parsed as octal")
		}
		want, _ := time.ParseDuration(value)
		if value == "25" {
			want = 25 * time.Second
		}
		if got := cfg.Peers[0].PersistentKeepalive.Duration(); got != want {
			t.Fatalf("%s gave %v, want %v", value, got, want)
		}
	}
}

func FuzzWGConfig(f *testing.F) {
	f.Add([]byte(minimalConfig()))
	f.Add([]byte("[Interface]\n\n# comment\n[Peer]\nToken = x;y\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Load(data)
		if err != nil {
			return
		}
		serialized, err := Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip, err := Load(serialized)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(cfg, roundTrip) {
			t.Fatal("parse/serialize round trip changed the configuration")
		}
	})
}

func TestSecretRefResolveAndRedact(t *testing.T) {
	t.Setenv("HG_TEST_SECRET", "environment-value")
	var env SecretRef
	if err := env.UnmarshalText([]byte("env:HG_TEST_SECRET")); err != nil {
		t.Fatal(err)
	}
	got, err := env.Resolve()
	if err != nil || string(got) != "environment-value" {
		t.Fatalf("Resolve = %q, %v", got, err)
	}
	if strings.Contains(env.String(), "HG_TEST_SECRET") {
		t.Fatal("String leaked secret locator")
	}

	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("file-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var file SecretRef
	if err := file.UnmarshalText([]byte("file:" + path)); err != nil {
		t.Fatal(err)
	}
	got, err = file.Resolve()
	if err != nil || string(got) != "file-value" {
		t.Fatalf("Resolve = %q, %v", got, err)
	}
}

func TestParseBandwidth(t *testing.T) {
	tests := map[string]uint64{
		"auto":     0,
		"0":        0,
		"1 Bps":    1,
		"80 Mbps":  10_000_000,
		"1.5 MBps": 1_500_000,
	}
	for input, want := range tests {
		got, err := ParseBandwidth(input)
		if err != nil || got != want {
			t.Errorf("ParseBandwidth(%q) = %d, %v; want %d", input, got, err, want)
		}
	}
	for _, input := range []string{"-1 Mbps", "1.1 bps", "10 mbps", "NaN Bps"} {
		if _, err := ParseBandwidth(input); err == nil {
			t.Errorf("ParseBandwidth(%q) succeeded", input)
		}
	}
}
