// SPDX-License-Identifier: MIT

package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadWireGuardShapedTOML(t *testing.T) {
	data := `
Version = 1

[Interface]
Name = "hg0"
Address = ["10.0.0.1/24"]
PeerID = "` + peerID(0) + `"
ListenAddress = ":8443"
AuthProfile = "masquerade-token"
TLSCertificate = "/cert.pem"
TLSPrivateKey = "/key.pem"
MasqueradeURL = "https://example.test/"

[Transport]
HandshakeTimeout = "5s"
QueueBytes = 65536

[[Peer]]
PeerID = "` + peerID(1) + `"
Role = "accept"
AuthProfile = "masquerade-token"
Token = "env:HG_TOKEN"
AllowedIPs = ["10.1.0.0/16"]
SourceIPs = ["10.2.0.0/16"]
RoutesToPeer = ["10.0.0.0/8"]
MaxTx = "80 Mbps"

[[Peer]]
PeerID = "` + peerID(2) + `"
Role = "dial"
AuthProfile = "masquerade-token"
Endpoint = "server.example:443"
ServerName = "server.example"
SPKIPin = "` + testSPKIPin(2) + `"
Token = "file:/run/secrets/hg"
AllowedIPs = ["fd00::/64"]
SourceIPs = []
`
	cfg, err := Load([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Interface.MTU != 1280 || cfg.Transport.IdleTimeout.Duration() != 30*time.Second {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	if cfg.Peers[0].BBRProfile != "standard" || cfg.Peers[1].BBRProfile != "standard" {
		t.Fatalf("default BBR profiles were not normalized: %q, %q", cfg.Peers[0].BBRProfile, cfg.Peers[1].BBRProfile)
	}
	if got := uint64(cfg.Peers[0].MaxTx); got != 10_000_000 {
		t.Fatalf("MaxTx = %d", got)
	}
	if strings.Contains(RedactedSummary(cfg), "HG_TOKEN") {
		t.Fatal("redacted summary contains secret reference")
	}
	encoded, err := Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(encoded); err != nil {
		t.Fatalf("round trip failed: %v\n%s", err, encoded)
	}
}

func TestLoadValidatesBBRProfile(t *testing.T) {
	valid := strings.Replace(minimalConfig(), "SourceIPs = []", "SourceIPs = []\nBBRProfile = \"aggressive\"", 1)
	if _, err := Load([]byte(valid)); err != nil {
		t.Fatalf("valid BBR profile rejected: %v", err)
	}
	invalid := strings.Replace(minimalConfig(), "SourceIPs = []", "SourceIPs = []\nBBRProfile = \"default\"", 1)
	if _, err := Load([]byte(invalid)); err == nil || !strings.Contains(err.Error(), "BBRProfile") {
		t.Fatalf("invalid BBR profile error = %v", err)
	}
}

func TestLoadRejectsUnknownField(t *testing.T) {
	if _, err := Load([]byte(minimalConfig() + "\nUnknown = true\n")); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestLoadRejectsProxyPayloadModes(t *testing.T) {
	for _, field := range []string{
		`PayloadMode = "hybrid-tcp-split"`,
		`TCPProxy = true`,
		`UDPProxy = true`,
	} {
		t.Run(strings.Fields(field)[0], func(t *testing.T) {
			data := strings.Replace(minimalConfig(), "[[Peer]]", "[Transport]\n"+field+"\n\n[[Peer]]", 1)
			if _, err := Load([]byte(data)); err == nil {
				t.Fatalf("non-L3 transport field accepted: %s", field)
			}
		})
	}
}

func TestLoadRejectsMixedAcceptProfiles(t *testing.T) {
	data := minimalConfig() + `

[[Peer]]
PeerID = "` + peerID(2) + `"
Role = "accept"
AuthProfile = "secure-mtls"
AllowedIPs = ["10.1.0.0/24"]
SourceIPs = []
`
	if _, err := Load([]byte(data)); err == nil {
		t.Fatal("mixed listener profiles accepted")
	}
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

func TestAllowedAndSourceIPsRemainIndependent(t *testing.T) {
	cfg, err := Load([]byte(minimalConfig()))
	if err != nil {
		t.Fatal(err)
	}
	peer := cfg.Peers[0]
	if len(peer.AllowedIPs) != 1 || len(peer.SourceIPs) != 0 {
		t.Fatalf("policies were coupled: %+v", peer)
	}
}

func TestMTLSConfigurationRoundTripOmitsToken(t *testing.T) {
	data := `
Version = 1

[Interface]
Name = "hg0"
PeerID = "` + peerID(0) + `"

[[Peer]]
PeerID = "` + peerID(1) + `"
Role = "dial"
AuthProfile = "secure-mtls"
Endpoint = "server.example:443"
ServerName = "server.example"
SPKIPin = "` + testSPKIPin(1) + `"
TLSCertificate = "/client.crt"
TLSPrivateKey = "/client.key"
AllowedIPs = ["0.0.0.0/0"]
SourceIPs = []
`
	cfg, err := Load([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "Token") {
		t.Fatalf("zero token was encoded:\n%s", encoded)
	}
	if _, err := Load(encoded); err != nil {
		t.Fatalf("round trip failed: %v\n%s", err, encoded)
	}
}

func minimalConfig() string {
	return `
Version = 1

[Interface]
Name = "hg0"
PeerID = "` + peerID(0) + `"
ListenAddress = ":443"
AuthProfile = "masquerade-token"
TLSCertificate = "/cert"
TLSPrivateKey = "/key"

[[Peer]]
PeerID = "` + peerID(1) + `"
Role = "accept"
AuthProfile = "masquerade-token"
Token = "env:TOKEN"
AllowedIPs = ["10.0.0.0/24"]
SourceIPs = []
`
}

func peerID(value byte) string {
	b := make([]byte, 32)
	for index := range b {
		b[index] = value
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func testSPKIPin(value byte) string {
	b := make([]byte, 32)
	for index := range b {
		b[index] = value
	}
	return "sha256:" + base64.RawStdEncoding.EncodeToString(b)
}
