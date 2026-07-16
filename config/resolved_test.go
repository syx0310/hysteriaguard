// SPDX-License-Identifier: MIT

package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestResolvedTokenReloadIsImmutable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private-token-location")
	firstToken, secondToken := strongToken(0), strongToken(11)
	writeFile(t, path, []byte(firstToken+"\n"))
	data := tokenDialConfig("file:" + path)

	first, err := LoadAndResolve([]byte(data), ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	firstFingerprint := first.Fingerprint()
	peers := first.Peers()
	if len(peers) != 1 || string(peers[0].Token()) != firstToken || !peers[0].MatchesToken([]byte(firstToken)) {
		t.Fatalf("unexpected first resolved peer: %v", peers)
	}
	tokenCopy := peers[0].Token()
	tokenCopy[0] ^= 0xff
	allowedCopy := peers[0].AllowedIPs()
	allowedCopy[0] = netip.MustParsePrefix("192.0.2.0/24")
	if got := first.Peers()[0]; string(got.Token()) != firstToken || got.AllowedIPs()[0] != netip.MustParsePrefix("10.0.0.0/24") {
		t.Fatal("resolved peer getters exposed mutable state")
	}

	writeFile(t, path, []byte(secondToken))
	second, err := LoadAndResolve([]byte(data), ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if second.Fingerprint() == firstFingerprint {
		t.Fatal("secret rotation did not change the resolved fingerprint")
	}
	if !first.Peers()[0].MatchesToken([]byte(firstToken)) || first.Peers()[0].MatchesToken([]byte(secondToken)) {
		t.Fatal("secret rotation mutated the old snapshot")
	}
	if !second.Peers()[0].MatchesToken([]byte(secondToken)) {
		t.Fatal("new snapshot did not contain the rotated secret")
	}

	writeFile(t, path, []byte("weak"))
	if failed, err := LoadAndResolve([]byte(data), ResolveOptions{}); err == nil || failed != nil {
		t.Fatalf("invalid reload = %v, %v", failed, err)
	}
	if first.Fingerprint() != firstFingerprint || !first.Peers()[0].MatchesToken([]byte(firstToken)) {
		t.Fatal("failed reload changed the previous snapshot")
	}

	for _, rendered := range []string{
		fmt.Sprintf("%v", first),
		fmt.Sprintf("%#v", first),
		fmt.Sprintf("%#v", first.Peers()[0]),
	} {
		if strings.Contains(rendered, path) || strings.Contains(rendered, firstToken) || strings.Contains(rendered, secondToken) {
			t.Fatalf("resolved formatting leaked credentials: %q", rendered)
		}
	}
}

func TestResolvedEnvironmentSecretIsSnapshotted(t *testing.T) {
	firstToken, secondToken := strongToken(17), strongToken(23)
	t.Setenv("ROTATING_TOKEN", firstToken)
	data := tokenDialConfig("env:ROTATING_TOKEN")
	first, err := LoadAndResolve([]byte(data), ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROTATING_TOKEN", secondToken)
	if !first.Peers()[0].MatchesToken([]byte(firstToken)) || first.Peers()[0].MatchesToken([]byte(secondToken)) {
		t.Fatal("environment mutation changed an existing snapshot")
	}
	second, err := LoadAndResolve([]byte(data), ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if first.Fingerprint() == second.Fingerprint() || !second.Peers()[0].MatchesToken([]byte(secondToken)) {
		t.Fatal("environment rotation was not captured by the new snapshot")
	}
}

func TestResolveAcceptTokensUsesDigestAndRejectsDuplicates(t *testing.T) {
	certificate := newTestCertificate(t)
	t.Setenv("TOKEN_A", strongToken(1))
	t.Setenv("TOKEN_B", strongToken(2))
	data := tokenAcceptConfig(certificate, "env:TOKEN_A", "env:TOKEN_B")
	config, err := Load([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := Resolve(config, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	peers := resolved.Peers()
	if serverTLS, ok := resolved.Interface().ServerTLSConfig(); !ok || len(serverTLS.Certificates) != 1 || serverTLS.MinVersion != tls.VersionTLS13 {
		t.Fatal("resolved server TLS configuration is missing")
	}
	if len(peers) != 2 || len(peers[0].Token()) != 0 || len(peers[1].Token()) != 0 {
		t.Fatal("accept peers retained plaintext tokens")
	}
	matched, ok := resolved.MatchAcceptToken([]byte(strongToken(2)))
	if !ok || matched.PeerID() != peers[1].PeerID() {
		t.Fatalf("accept token matched %v, %t", matched, ok)
	}
	if _, ok := resolved.MatchAcceptToken([]byte(strongToken(3))); ok {
		t.Fatal("unknown token matched")
	}

	t.Setenv("TOKEN_B", strongToken(1))
	if _, err := Resolve(config, ResolveOptions{}); err == nil || !strings.Contains(err.Error(), "duplicates") {
		t.Fatalf("duplicate token error = %v", err)
	}
}

func TestResolveRejectsUnsafeWeakAndOversizedTokensWithoutLeaks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "do-not-leak-this-token-path")
	data := tokenDialConfig("file:" + path)
	tests := []struct {
		name  string
		value string
	}{
		{name: "short", value: "too-short"},
		{name: "low entropy", value: strings.Repeat("a", 64)},
		{name: "newline", value: strongToken(0) + "\ninside"},
		{name: "nul", value: strongToken(0) + "\x00"},
		{name: "delete", value: strongToken(0) + "\x7f"},
		{name: "oversized", value: strings.Repeat(strongToken(0), MaxTokenBytes/64+1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			writeFile(t, path, []byte(test.value))
			_, err := LoadAndResolve([]byte(data), ResolveOptions{})
			if err == nil {
				t.Fatal("unsafe token resolved")
			}
			if strings.Contains(err.Error(), path) || strings.Contains(err.Error(), test.value) {
				t.Fatalf("error leaked token material: %v", err)
			}
		})
	}

	config, err := Load([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	rendered := fmt.Sprintf("%#v %#v %#v", *config, config.Interface, config.Peers[0])
	if strings.Contains(rendered, path) || strings.Contains(rendered, "file:") {
		t.Fatalf("raw config formatting leaked a credential locator: %s", rendered)
	}
}

func TestResolveMTLSParsesTLSAndBindsLocalIdentity(t *testing.T) {
	identity := newTestCertificate(t)
	config, err := Load([]byte(mtlsDialConfig(identity)))
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := Resolve(config, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	peer := resolved.Peers()[0]
	if clientTLS, ok := peer.ClientTLSConfig(); !ok || clientTLS.ServerName != "server.example" ||
		len(clientTLS.Certificates) != 1 || clientTLS.RootCAs == nil || clientTLS.VerifyConnection == nil {
		t.Fatal("resolved client TLS configuration is incomplete")
	}
	certificate, ok := peer.TLSCertificate()
	if !ok || certificate.Leaf == nil {
		t.Fatal("resolved client certificate is missing")
	}
	firstByte := certificate.Certificate[0][0]
	certificate.Certificate[0][0] ^= 0xff
	certificateAgain, _ := peer.TLSCertificate()
	if certificateAgain.Certificate[0][0] != firstByte {
		t.Fatal("TLS certificate getter exposed mutable state")
	}
	if roots, ok := peer.RootCAs(); !ok || len(roots.Subjects()) != 1 {
		t.Fatal("resolved root CA is missing")
	}
	if pin, ok := peer.SPKIPin(); !ok || pin != identity.spkiDigest {
		t.Fatal("resolved SPKI pin is incorrect")
	}

	mismatch := cloneConfig(config)
	mismatch.Interface.PeerID = peerID(99)
	if _, err := Resolve(&mismatch, ResolveOptions{}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("certificate identity mismatch error = %v", err)
	}

	badPath := filepath.Join(t.TempDir(), "sensitive-bad-pem")
	writeFile(t, badPath, []byte("not pem"))
	for name, mutate := range map[string]func(*Config){
		"certificate": func(c *Config) { c.Peers[0].TLSCertificate = badPath },
		"private key": func(c *Config) { c.Peers[0].TLSPrivateKey = badPath },
		"CA":          func(c *Config) { c.Peers[0].CAFile = badPath },
		"SPKI":        func(c *Config) { c.Peers[0].SPKIPin = "sha256:not-base64" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := cloneConfig(config)
			mutate(&invalid)
			_, err := Resolve(&invalid, ResolveOptions{})
			if err == nil {
				t.Fatal("invalid TLS material resolved")
			}
			if strings.Contains(err.Error(), badPath) || strings.Contains(err.Error(), "not pem") {
				t.Fatalf("TLS error leaked a path or content: %v", err)
			}
		})
	}

	secureWithToken := cloneConfig(config)
	if err := secureWithToken.Peers[0].Token.UnmarshalText([]byte("env:FORBIDDEN_TOKEN")); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(&secureWithToken, ResolveOptions{}); err == nil {
		t.Fatal("secure-mtls peer accepted token material")
	}
	tokenConfig, err := Load([]byte(tokenDialConfig("env:FORBIDDEN_TOKEN")))
	if err != nil {
		t.Fatal(err)
	}
	tokenConfig.Peers[0].TLSCertificate = identity.certificatePath
	tokenConfig.Peers[0].TLSPrivateKey = identity.privateKeyPath
	if _, err := Resolve(tokenConfig, ResolveOptions{}); err == nil {
		t.Fatal("masquerade-token peer accepted mTLS client material")
	}
}

func TestSchemaRoundTripAndRuntimeFields(t *testing.T) {
	data := fmt.Sprintf(`
Version = 1

[Interface]
Name = "hg0"
Address = ["10.0.0.1/24"]
PeerID = %q

[Transport]
DisableKeepAlive = true
DisablePMTUD = true
IgnoreClientBandwidth = true
QueueBytes = 65536
InboundQueueBytes = 131072
MaxCapsuleBytes = 32768
MaxUnauthenticatedConnections = 12
AuthAttemptsPerSecond = 7
AuthBurst = 9
ConnectIPPath = "/custom/connect-ip/"

[[Peer]]
PeerID = %q
Role = "dial"
AuthProfile = "masquerade-token"
Endpoint = "server.example:443"
ServerName = "server.example"
Token = "env:ROUND_TRIP_TOKEN"
AllowedIPs = ["10.1.0.0/16"]
SourceIPs = ["10.2.0.0/16"]
AssignedToPeer = ["10.3.0.1/32"]
AssignedByPeer = ["10.4.0.1/32"]
RoutesToPeer = ["10.5.0.0/16"]
RoutesByPeer = ["10.6.0.0/16"]
AcceptDynamicAddressCapsules = true
AcceptDynamicRouteCapsules = true
MaxTx = "80 Mbps"
MaxRx = "40 Mbps"
`, peerID(7), peerID(8))
	t.Setenv("ROUND_TRIP_TOKEN", strongToken(5))
	config, err := Load([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip, err := Load(encoded)
	if err != nil {
		t.Fatalf("strict round trip failed: %v\n%s", err, encoded)
	}
	if !reflect.DeepEqual(config, roundTrip) {
		t.Fatalf("round trip changed config:\n%#v\n%#v", config, roundTrip)
	}
	resolved, err := Resolve(roundTrip, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	transport := resolved.Transport()
	if !transport.DisableKeepAlive() || transport.KeepAlive() != 0 || !transport.IgnoreClientBandwidth() ||
		transport.InboundQueueBytes() != 131072 || transport.MaxUnauthenticatedConnections() != 12 ||
		transport.AuthAttemptsPerSecond() != 7 || transport.AuthBurst() != 9 || transport.ConnectIPPath() != "/custom/connect-ip/" {
		t.Fatalf("unexpected resolved transport: %+v", transport)
	}
	peer := resolved.Peers()[0]
	if len(peer.AssignedToPeer()) != 1 || len(peer.AssignedByPeer()) != 1 || len(peer.RoutesToPeer()) != 1 ||
		len(peer.RoutesByPeer()) != 1 || !peer.AcceptDynamicAddressCapsules() || !peer.AcceptDynamicRouteCapsules() {
		t.Fatalf("directional capsule fields were lost: %v", peer)
	}
	if _, err := Load([]byte(data + "\nAssignedIPs = [\"192.0.2.1/32\"]\n")); err == nil {
		t.Fatal("legacy ambiguous AssignedIPs field was accepted")
	}
}

func TestSchemaRejectsDuplicateRoutesKeepAliveAndNonNumericPorts(t *testing.T) {
	base := twoDialPeerConfig()
	overlapping := cloneConfig(base)
	overlapping.Peers[0].AllowedIPs = []string{"10.0.0.0/8"}
	overlapping.Peers[1].AllowedIPs = []string{"10.1.0.0/16"}
	if err := overlapping.NormalizeAndValidate(); err != nil {
		t.Fatalf("longest-prefix route overlap was rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"AllowedIPs": func(c *Config) { c.Peers[1].AllowedIPs = append([]string(nil), c.Peers[0].AllowedIPs...) },
		"RoutesToPeer": func(c *Config) {
			c.Peers[0].RoutesToPeer = []string{"192.0.2.0/24"}
			c.Peers[1].RoutesToPeer = []string{"192.0.2.0/24"}
		},
		"RoutesByPeer": func(c *Config) {
			c.Peers[0].RoutesByPeer = []string{"198.51.100.0/24"}
			c.Peers[1].RoutesByPeer = []string{"198.51.100.0/24"}
		},
		"assigned address": func(c *Config) {
			c.Peers[0].AssignedToPeer = []string{"203.0.113.1/32"}
			c.Peers[1].AssignedByPeer = []string{"203.0.113.1/32"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := cloneConfig(base)
			mutate(&config)
			if err := config.NormalizeAndValidate(); err == nil ||
				(!strings.Contains(err.Error(), "duplicate") && !strings.Contains(err.Error(), "overlap")) {
				t.Fatalf("duplicate config error = %v", err)
			}
		})
	}

	keepAlive := cloneConfig(base)
	keepAlive.Transport.DisableKeepAlive = true
	keepAlive.Transport.KeepAlive = Duration(time.Second)
	if err := keepAlive.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("keepalive conflict error = %v", err)
	}

	for _, endpoint := range []string{"server.example:https", "server.example:0", "server.example:65536", "server.example:-1"} {
		config := cloneConfig(base)
		config.Peers[0].Endpoint = endpoint
		if err := config.NormalizeAndValidate(); err == nil {
			t.Errorf("endpoint %q was accepted", endpoint)
		}
	}

	listener := minimalConfig()
	for _, address := range []string{":https", ":0", ":65536"} {
		invalid := strings.Replace(listener, ":443", address, 1)
		if _, err := Load([]byte(invalid)); err == nil {
			t.Errorf("listen address %q was accepted", address)
		}
	}
}

type testCertificate struct {
	certificatePath string
	privateKeyPath  string
	caPath          string
	peerID          string
	spkiPin         string
	spkiDigest      [32]byte
}

func newTestCertificate(t *testing.T) testCertificate {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hysteriaguard.test"},
		NotBefore:             time.Unix(1, 0),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	certificatePath := filepath.Join(directory, "certificate.pem")
	privateKeyPath := filepath.Join(directory, "private-key.pem")
	caPath := filepath.Join(directory, "ca.pem")
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	writeFile(t, certificatePath, certificatePEM)
	writeFile(t, privateKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	writeFile(t, caPath, certificatePEM)
	digest := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return testCertificate{
		certificatePath: certificatePath,
		privateKeyPath:  privateKeyPath,
		caPath:          caPath,
		peerID:          base64.RawURLEncoding.EncodeToString(digest[:]),
		spkiPin:         "sha256:" + base64.RawStdEncoding.EncodeToString(digest[:]),
		spkiDigest:      digest,
	}
}

func tokenDialConfig(reference string) string {
	return fmt.Sprintf(`
Version = 1

[Interface]
Name = "hg0"
PeerID = %q

[[Peer]]
PeerID = %q
Role = "dial"
AuthProfile = "masquerade-token"
Endpoint = "server.example:443"
ServerName = "server.example"
Token = %q
AllowedIPs = ["10.0.0.0/24"]
SourceIPs = []
`, peerID(40), peerID(41), reference)
}

func tokenAcceptConfig(certificate testCertificate, firstToken, secondToken string) string {
	return fmt.Sprintf(`
Version = 1

[Interface]
Name = "hg0"
PeerID = %q
ListenAddress = ":443"
AuthProfile = "masquerade-token"
TLSCertificate = %q
TLSPrivateKey = %q

[[Peer]]
PeerID = %q
Role = "accept"
AuthProfile = "masquerade-token"
Token = %q
AllowedIPs = ["10.1.0.0/24"]
SourceIPs = []

[[Peer]]
PeerID = %q
Role = "accept"
AuthProfile = "masquerade-token"
Token = %q
AllowedIPs = ["10.2.0.0/24"]
SourceIPs = []
`, peerID(42), certificate.certificatePath, certificate.privateKeyPath, peerID(43), firstToken, peerID(44), secondToken)
}

func mtlsDialConfig(identity testCertificate) string {
	return fmt.Sprintf(`
Version = 1

[Interface]
Name = "hg0"
PeerID = %q

[[Peer]]
PeerID = %q
Role = "dial"
AuthProfile = "secure-mtls"
Endpoint = "server.example:443"
ServerName = "server.example"
CAFile = %q
SPKIPin = %q
TLSCertificate = %q
TLSPrivateKey = %q
AllowedIPs = ["0.0.0.0/0"]
SourceIPs = []
`, identity.peerID, peerID(45), identity.caPath, identity.spkiPin, identity.certificatePath, identity.privateKeyPath)
}

func twoDialPeerConfig() *Config {
	var first, second SecretRef
	_ = first.UnmarshalText([]byte("env:FIRST_TOKEN"))
	_ = second.UnmarshalText([]byte("env:SECOND_TOKEN"))
	config := &Config{
		Version: CurrentVersion,
		Interface: InterfaceConfig{
			Name:   "hg0",
			PeerID: peerID(50),
		},
		Peers: []PeerConfig{
			{
				PeerID:      peerID(51),
				Role:        RoleDial,
				AuthProfile: ProfileMasqueradeToken,
				Endpoint:    "one.example:443",
				ServerName:  "one.example",
				Token:       first,
				AllowedIPs:  []string{"10.1.0.0/24"},
			},
			{
				PeerID:      peerID(52),
				Role:        RoleDial,
				AuthProfile: ProfileMasqueradeToken,
				Endpoint:    "two.example:443",
				ServerName:  "two.example",
				Token:       second,
				AllowedIPs:  []string{"10.2.0.0/24"},
			},
		},
	}
	if err := config.NormalizeAndValidate(); err != nil {
		panic(err)
	}
	return config
}

func strongToken(offset int) string {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_"
	var builder strings.Builder
	for index := range len(alphabet) {
		builder.WriteByte(alphabet[(index+offset)%len(alphabet)])
	}
	return builder.String()
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
