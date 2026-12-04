// SPDX-License-Identifier: MIT

package config

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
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

	writeFile(t, path, nil)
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

func TestSalamanderInheritanceAndRotation(t *testing.T) {
	cfg := twoDialPeerConfig()
	cfg.Interface.Salamander = "env:INTERFACE_PSK"
	path := filepath.Join(t.TempDir(), "peer-psk")
	cfg.Peers[1].Salamander = SalamanderPassword("file:" + path)
	t.Setenv("FIRST_TOKEN", strongToken(1))
	t.Setenv("SECOND_TOKEN", strongToken(2))
	t.Setenv("INTERFACE_PSK", "interface password")
	writeFile(t, path, []byte("peer password\n"))
	encoded, err := Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := func(data []byte) *ResolvedConfig {
		t.Helper()
		resolved, err := LoadAndResolve(data, ResolveOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return resolved
	}
	first := snapshot(encoded)
	if string(first.Interface().Salamander()) != "interface password" ||
		string(first.Peers()[0].Salamander()) != "interface password" ||
		string(first.Peers()[1].Salamander()) != "peer password" {
		t.Fatal("listener default or dial override was lost")
	}
	cloned := first.Clone()
	cloned.Interface().Salamander()[0] = 0
	cloned.Peers()[0].Salamander()[0] = 0
	cloned.Peers()[1].Salamander()[0] = 0
	writeFile(t, path, []byte("rotated peer password"))
	rotated := snapshot(encoded)
	if rotated.Fingerprint() == first.Fingerprint() || string(rotated.Peers()[1].Salamander()) != "rotated peer password" {
		t.Fatal("file rotation was not detected")
	}
	t.Setenv("INTERFACE_PSK", "rotated default")
	next := snapshot(encoded)
	if next.Fingerprint() == rotated.Fingerprint() || string(next.Peers()[0].Salamander()) != "rotated default" {
		t.Fatal("default rotation was not detected")
	}
	if string(first.Interface().Salamander()) != "interface password" || string(first.Peers()[0].Salamander()) != "interface password" ||
		string(first.Peers()[1].Salamander()) != "peer password" {
		t.Fatal("previous snapshot changed")
	}

	cfg.Interface.Salamander = "literal password"
	cfg.Peers[1].Salamander = "none"
	encoded, err = Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	disabled := snapshot(encoded)
	if string(disabled.Peers()[0].Salamander()) != "literal password" || disabled.Peers()[1].Salamander() != nil {
		t.Fatal("literal PSK or explicit opt-out was lost")
	}
}

func TestSalamanderValidationAndRedaction(t *testing.T) {
	cfg := twoDialPeerConfig()
	cfg.Interface.Salamander = "bad"
	if err := cfg.NormalizeAndValidate(); err == nil || strings.Contains(err.Error(), "bad") {
		t.Fatal("invalid interface PSK was accepted or disclosed")
	}
	cfg.Interface.Salamander = ""
	cfg.Peers[0].Salamander = "file:relative"
	if err := cfg.NormalizeAndValidate(); err == nil || strings.Contains(err.Error(), "relative") {
		t.Fatal("invalid peer reference was accepted or disclosed")
	}
	t.Setenv("SHORT_PSK", "bad")
	cfg.Peers[0].Salamander = "env:SHORT_PSK"
	if _, err := Resolve(cfg, ResolveOptions{}); err == nil || strings.Contains(err.Error(), "bad") {
		t.Fatal("invalid referenced PSK was accepted or disclosed")
	}
	cfg.Peers[0].Endpoint = ""
	if err := cfg.NormalizeAndValidate(); err == nil {
		t.Fatal("per-peer setting applied to a shared listener")
	}
	cfg.Interface.Salamander = "sensitive plain text"
	for _, value := range []any{cfg.Interface.Salamander, cfg.Peers[0].Salamander, cfg.Interface, cfg.Peers[0], cfg} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		slog.New(slog.NewJSONHandler(&output, nil)).Info("config", "value", value)
		rendered := fmt.Sprintf("%s %s %#v", encoded, output.String(), value)
		assertNoCredentialLeak(t, rendered, "sensitive plain text", "SHORT_PSK")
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

func TestResolvedTLSReloadSnapshotsKeyPairsAndFingerprint(t *testing.T) {
	identity := newTestCertificate(t)
	replacement := newTestCertificate(t)
	t.Setenv("TLS_RELOAD_A", strongToken(31))
	t.Setenv("TLS_RELOAD_B", strongToken(32))
	config, err := Load([]byte(tokenAcceptConfig(identity, "env:TLS_RELOAD_A", "env:TLS_RELOAD_B")))
	if err != nil {
		t.Fatal(err)
	}
	first, err := Resolve(config, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	firstFingerprint := first.Fingerprint()
	firstCertificate, _ := first.Interface().TLSCertificate()
	copyTestFile(t, replacement.certificatePath, identity.certificatePath)
	copyTestFile(t, replacement.privateKeyPath, identity.privateKeyPath)
	second, err := Resolve(config, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if second.Fingerprint() == firstFingerprint {
		t.Fatal("TLS key-pair rotation did not change the fingerprint")
	}
	firstCertificateAgain, _ := first.Interface().TLSCertificate()
	secondCertificate, _ := second.Interface().TLSCertificate()
	if !bytes.Equal(firstCertificate.Certificate[0], firstCertificateAgain.Certificate[0]) {
		t.Fatal("TLS rotation mutated the old snapshot")
	}
	if bytes.Equal(firstCertificate.Certificate[0], secondCertificate.Certificate[0]) {
		t.Fatal("new TLS snapshot retained the old certificate")
	}

	writeFile(t, identity.privateKeyPath, []byte("invalid private key"))
	if failed, err := Resolve(config, ResolveOptions{}); err == nil || failed != nil {
		t.Fatalf("invalid TLS reload = %v, %v", failed, err)
	}
	if first.Fingerprint() != firstFingerprint {
		t.Fatal("failed TLS reload changed the old fingerprint")
	}
}

func TestResolvedCAReloadSnapshotsTrustRootsAndFingerprint(t *testing.T) {
	identity := newTestCertificate(t)
	replacement := newTestCertificate(t)
	config, err := Load([]byte(mtlsDialConfig(identity)))
	if err != nil {
		t.Fatal(err)
	}
	first, err := Resolve(config, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	firstFingerprint := first.Fingerprint()
	firstRoots, _ := first.Peers()[0].RootCAs()
	copyTestFile(t, replacement.caPath, identity.caPath)
	second, err := Resolve(config, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	secondRoots, _ := second.Peers()[0].RootCAs()
	if second.Fingerprint() == firstFingerprint || firstRoots.Equal(secondRoots) {
		t.Fatal("CA rotation was not captured by the new snapshot")
	}
	firstRootsAgain, _ := first.Peers()[0].RootCAs()
	if !firstRoots.Equal(firstRootsAgain) {
		t.Fatal("CA rotation mutated the old snapshot")
	}
	writeFile(t, identity.caPath, []byte("invalid CA"))
	if failed, err := Resolve(config, ResolveOptions{}); err == nil || failed != nil {
		t.Fatalf("invalid CA reload = %v, %v", failed, err)
	}
	if first.Fingerprint() != firstFingerprint {
		t.Fatal("failed CA reload changed the old fingerprint")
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
	if _, err := Resolve(config, ResolveOptions{}); err == nil {
		t.Fatalf("duplicate token error = %v", err)
	}
}

func TestResolveTokenBoundsWithoutLeaks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "do-not-leak-this-token-path")
	data := tokenDialConfig("file:" + path)
	for _, value := range []string{"x", "has # and ; and = characters", "非ASCII", strings.Repeat("x", 256)} {
		writeFile(t, path, []byte(value+"\n"))
		snap, err := LoadAndResolve([]byte(data), ResolveOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !snap.Peers()[0].MatchesToken([]byte(value)) {
			t.Fatal("resolved valid token changed")
		}
	}
	for _, value := range []string{"", strings.Repeat("over-limit", 26)} {
		writeFile(t, path, []byte(value))
		_, err := LoadAndResolve([]byte(data), ResolveOptions{})
		if err == nil {
			t.Fatal("out-of-bounds token resolved")
		}
		assertNoCredentialLeak(t, err.Error(), path)
		if len(value) > 0 {
			assertNoCredentialLeak(t, err.Error(), value)
		}
	}
	config, err := Load([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	rendered := fmt.Sprintf("%#v %#v %#v", *config, config.Interface, config.Peers[0])
	if strings.Contains(rendered, path) || strings.Contains(rendered, "file:") {
		t.Fatal("raw config formatting leaked a credential locator")
	}
}

func TestGenerateTokenAndCanonicalFormat(t *testing.T) {
	raw := make([]byte, TokenRawBytes)
	for index := range raw {
		raw[index] = byte(index)
	}
	generated, err := GenerateToken(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if want := base64.RawURLEncoding.EncodeToString(raw); generated != want {
		t.Fatalf("GenerateToken = %q, want %q", generated, want)
	}
	if len(generated) != TokenEncodedBytes {
		t.Fatal("generated token is not canonical")
	}
	if _, err := GenerateToken(io.LimitReader(strings.NewReader("short"), 5)); err == nil {
		t.Fatal("short randomness source succeeded")
	}
	generated, err = GenerateToken(nil)
	if err != nil || len(generated) != TokenEncodedBytes {
		t.Fatalf("crypto/rand token = %q, %v", generated, err)
	}

	// genkey output is also a valid external token.
	zeroToken := base64.RawURLEncoding.EncodeToString(make([]byte, TokenRawBytes))
	t.Setenv("FORMAT_ONLY_TOKEN", zeroToken)
	if _, err := LoadAndResolve([]byte(tokenDialConfig("env:FORMAT_ONLY_TOKEN")), ResolveOptions{}); err != nil {
		t.Fatalf("canonical external token was rejected: %v", err)
	}
}

func TestStructuredAndJSONFormattingRedactsCredentialLocators(t *testing.T) {
	const locator = "/do-not-log/token-location"
	const privateKey = "/do-not-log/private-key.pem"
	var secret SecretRef
	if err := secret.UnmarshalText([]byte("file:" + locator)); err != nil {
		t.Fatal(err)
	}
	peer := PeerConfig{Endpoint: "server.example:443", CAFile: "/do-not-log/ca.pem", TLSKey: privateKey, Token: secret}
	iface := InterfaceConfig{Name: "hg0", TLSKey: privateKey, ClientCA: "/do-not-log/client-ca.pem"}
	raw := Config{Interface: iface, Peers: []PeerConfig{peer}}

	for _, value := range []any{secret, peer, iface, raw} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		assertNoCredentialLeak(t, string(encoded), locator, privateKey, "do-not-log/ca.pem", "do-not-log/client-ca.pem")
		var output bytes.Buffer
		slog.New(slog.NewJSONHandler(&output, nil)).Info("config", "value", value)
		assertNoCredentialLeak(t, output.String(), locator, privateKey, "do-not-log/ca.pem", "do-not-log/client-ca.pem")
	}

	t.Setenv("LOG_TOKEN", strongToken(7))
	config, err := Load([]byte(tokenDialConfig("env:LOG_TOKEN")))
	if err != nil {
		t.Fatal(err)
	}
	encodedConfig, err := Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(encodedConfig, []byte("env:LOG_TOKEN")) {
		t.Fatal("Configuration round trip removed the secret locator")
	}
	resolved, err := Resolve(config, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{resolved, *resolved, resolved.Interface(), resolved.Transport(), resolved.Peers()[0]} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		assertNoCredentialLeak(t, string(encoded), "LOG_TOKEN", strongToken(7))
		var output bytes.Buffer
		slog.New(slog.NewJSONHandler(&output, nil)).Info("resolved", "value", value)
		assertNoCredentialLeak(t, output.String(), "LOG_TOKEN", strongToken(7))
	}
	rendered := fmt.Sprintf("%#v", *resolved)
	assertNoCredentialLeak(t, rendered, "token:[]uint8", "privateKeyPEM", "certificatePEM")
}

func assertNoCredentialLeak(t *testing.T, rendered string, forbidden ...string) {
	t.Helper()
	for _, value := range forbidden {
		if strings.Contains(rendered, value) {
			t.Fatalf("credential material leaked in %q", rendered)
		}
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

	if peer.PeerID() != identity.spkiDigest {
		t.Fatal("mTLS dial identity differs from client certificate SPKI")
	}
	badPath := filepath.Join(t.TempDir(), "sensitive-bad-pem")
	writeFile(t, badPath, []byte("not pem"))
	for name, mutate := range map[string]func(*Config){
		"certificate": func(c *Config) { c.Peers[0].TLSCert = badPath },
		"private key": func(c *Config) { c.Peers[0].TLSKey = badPath },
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
	tokenConfig.Peers[0].TLSCert = identity.certificatePath
	tokenConfig.Peers[0].TLSKey = identity.privateKeyPath
	if _, err := Resolve(tokenConfig, ResolveOptions{}); err == nil {
		t.Fatal("masquerade-token peer accepted mTLS client material")
	}
}

func TestResolveServerTrustMatrix(t *testing.T) {
	ca := newTestCertificate(t)
	identity := newTestServerCertificate(t, &ca)
	selfSigned := newTestServerCertificate(t, nil)
	selfSignedPair, err := tls.LoadX509KeyPair(selfSigned.certificatePath, selfSigned.privateKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(identity.certificatePath, identity.privateKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	other := newTestCertificate(t)
	const host = "server.example"
	for _, tc := range []struct {
		name, ca, pin, hostname    string
		insecure, invalid, success bool
	}{
		{name: "system roots", hostname: host},
		{name: "custom roots", ca: ca.caPath, hostname: host, success: true},
		{name: "custom roots and matching pin", ca: ca.caPath, pin: identity.spkiPin, hostname: host, success: true},
		{name: "custom roots and wrong pin", ca: ca.caPath, pin: other.spkiPin, hostname: host},
		{name: "custom roots and wrong hostname", ca: ca.caPath, pin: identity.spkiPin, hostname: "wrong.example"},
		{name: "system roots and matching pin still require trusted chain", pin: identity.spkiPin, hostname: host},
		{name: "pin only accepts self-signed certificate without matching IP SAN", pin: selfSigned.spkiPin, hostname: "192.0.2.9", insecure: true, success: true},
		{name: "pin only rejects wrong leaf", pin: other.spkiPin, hostname: "192.0.2.9", insecure: true},
		{name: "insecure without pin", hostname: host, insecure: true, invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load([]byte(tokenDialConfig("matrix token")))
			if err != nil {
				t.Fatal(err)
			}
			p := &cfg.Peers[0]
			p.CAFile, p.SPKIPin, p.ServerName, p.Insecure = tc.ca, tc.pin, tc.hostname, tc.insecure
			resolved, err := Resolve(cfg, ResolveOptions{})
			if tc.invalid {
				if err == nil {
					t.Fatal("insecure configuration resolved without a pin")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			clientTLS, ok := resolved.Peers()[0].ClientTLSConfig()
			if !ok || clientTLS.InsecureSkipVerify != tc.insecure || (clientTLS.RootCAs == nil) != (tc.ca == "") || clientTLS.ServerName != tc.hostname {
				t.Fatal("incorrect TLS trust configuration")
			}
			cert := pair
			if tc.insecure {
				cert = selfSignedPair
			}
			server, client := net.Pipe()
			defer client.Close()
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = tls.Server(server, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}).HandshakeContext(ctx)
				_ = server.Close()
			}()
			err = tls.Client(client, clientTLS).HandshakeContext(ctx)
			_ = client.Close()
			<-done
			if (err == nil) != tc.success {
				t.Fatalf("handshake err = %v, want success %v", err, tc.success)
			}
			if tc.insecure && !tc.success && !errors.Is(err, ErrSPKIPinMismatch) {
				t.Fatalf("wrong pin error = %v", err)
			}
		})
	}
}

func TestResolveMixedListenerAndDerivedIdentities(t *testing.T) {
	clientCert := newTestCertificate(t)
	serverCert := newTestCertificate(t)
	input := fmt.Sprintf(`
[Interface]
Name = hg0
ListenPort = 443
TLSCert = %s
TLSKey = %s
ClientCA = %s
[Peer]
SPKIPin = %s
AllowedIPs = 10.0.0.0/24
`, serverCert.certificatePath, serverCert.privateKeyPath, clientCert.caPath, clientCert.spkiPin)
	pure, err := LoadAndResolve([]byte(input), ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, ok := pure.Interface().ServerTLSConfig()
	if !ok || serverTLS.ClientAuth != tls.RequireAndVerifyClientCert || serverTLS.ClientCAs == nil {
		t.Fatal("mTLS-only listener did not require a verified certificate")
	}
	token := "mixed#listener;token"
	mixedConfig, err := Load([]byte(input + "\n[Peer]\nAllowedIPs = 10.1.0.0/24\nToken = " + token))
	if err != nil {
		t.Fatal(err)
	}
	mixed, err := Resolve(mixedConfig, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	mixedTLS, ok := mixed.Interface().ServerTLSConfig()
	if !ok || mixedTLS.ClientAuth != tls.VerifyClientCertIfGiven || mixedTLS.ClientCAs == nil {
		t.Fatal("mixed listener did not request and verify optional client credentials")
	}
	dial, err := LoadAndResolve([]byte(mtlsDialConfig(clientCert)), ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := mixed.Peers()[0].PeerID(); got != clientCert.spkiDigest || got != dial.Peers()[0].PeerID() {
		t.Fatal("mTLS dial and accept identities do not agree on the client leaf SPKI")
	}
	tokenDial, err := LoadAndResolve([]byte(tokenDialConfig(token)), ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte("hysteriaguard-v1-token-peer-id\x00" + token))
	if mixed.Peers()[1].PeerID() != want || tokenDial.Peers()[0].PeerID() != want {
		t.Fatal("token dial and accept identities differ from the versioned token digest")
	}
	duplicate := mixedConfig.Peers[0]
	duplicate.AllowedIPs = []string{"10.2.0.0/24"}
	mixedConfig.Peers = append(mixedConfig.Peers, duplicate)
	if _, err := Resolve(mixedConfig, ResolveOptions{}); err == nil {
		t.Fatal("duplicate accept peer SPKI was allowed")
	}
}

func TestSchemaRoundTripAndRuntimeFields(t *testing.T) {
	data := `
[Interface]
Name = hg0
Address = 10.0.0.1/24
DisablePMTUD = true
DatagramGSO = true
IgnoreClientBandwidth = true
MetricsListenAddress = 127.0.0.1:9090
PostDown = delete interface %i
[Peer]
Endpoint = server.example:443
Token = env:ROUND_TRIP_TOKEN
AllowedIPs = 10.1.0.0/16,2001:db8::/64
MaxTx = 80 Mbps
MaxRx = 40 Mbps
FECWarmup = true
`
	t.Setenv("ROUND_TRIP_TOKEN", strongToken(5))
	cfg, err := Load([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip, err := Load(encoded)
	if err != nil {
		t.Fatal(err)
	}
	original, err := Resolve(cfg, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := Resolve(roundTrip, ResolveOptions{})
	if err != nil || resolved.Fingerprint() != original.Fingerprint() {
		t.Fatal("round trip changed normalized configuration", err)
	}
	transport := resolved.Transport()
	if !transport.IgnoreClientBandwidth() || !transport.DisablePMTUD() || !transport.DatagramGSO() || transport.MetricsListenAddress() != "127.0.0.1:9090" {
		t.Fatalf("unexpected transport: %+v", transport)
	}
	peer := resolved.Peers()[0]
	if peer.PersistentKeepalive() != 0 || peer.ServerName() != "server.example" || peer.MaxTx() != 10_000_000 || peer.MaxRx() != 5_000_000 || !peer.FECWarmup() {
		t.Fatalf("unexpected peer: %+v", peer)
	}
	changes := cloneConfig(roundTrip)
	changes.Peers[0].PersistentKeepalive = Duration(25 * time.Second)
	updated, err := Resolve(&changes, ResolveOptions{})
	if err != nil || updated.Fingerprint() == resolved.Fingerprint() || !resolved.EqualExceptKeepAlive(updated) {
		t.Fatalf("keepalive fingerprint failed: %v", err)
	}
	changes.Interface.PostDown[0] = "different"
	updated, err = Resolve(&changes, ResolveOptions{})
	if err != nil || resolved.EqualExceptKeepAlive(updated) {
		t.Fatalf("hook fingerprint failed: %v", err)
	}
	hooks := resolved.Interface().PostDown()
	hooks[0] = "mutated"
	if resolved.Interface().PostDown()[0] != "delete interface %i" {
		t.Fatal("mutable hook getter")
	}
	if !slices.Equal(resolved.Interface().Addresses(), []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}) {
		t.Fatal("resolved interface addresses lost host bits")
	}
}

func TestSchemaRejectsMappedIPv6WithoutChangingPolicyFamily(t *testing.T) {
	base := twoDialPeerConfig()
	for name, mutate := range map[string]func(*Config){
		"interface address": func(c *Config) { c.Interface.Address = []string{"::ffff:192.0.2.1/120"} },
		"allowed IP":        func(c *Config) { c.Peers[0].AllowedIPs = []string{"::ffff:192.0.2.0/120"} },
	} {
		t.Run(name, func(t *testing.T) {
			config := cloneConfig(base)
			mutate(&config)
			if err := config.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "IPv4-mapped") {
				t.Fatalf("mapped IPv6 configuration error = %v", err)
			}
		})
	}
	config := cloneConfig(base)
	config.Peers[0].AllowedIPs = []string{"192.0.2.1/24"}
	if err := config.NormalizeAndValidate(); err != nil || config.Peers[0].AllowedIPs[0] != "192.0.2.0/24" {
		t.Fatalf("unmasked policy prefix error = %v", err)
	}
}

func TestSchemaEnforcesImplementationResourceCeilings(t *testing.T) {
	base := twoDialPeerConfig()
	tooManyPeers := cloneConfig(base)
	tooManyPeers.Peers = make([]PeerConfig, MaxPeers+1)
	if err := tooManyPeers.NormalizeAndValidate(); err == nil {
		t.Fatal("peer count ceiling was not enforced")
	}
	tooManyAddresses := cloneConfig(base)
	tooManyAddresses.Interface.Address = make([]string, MaxInterfaceAddresses+1)
	if err := tooManyAddresses.NormalizeAndValidate(); err == nil {
		t.Fatal("interface address ceiling was not enforced")
	}
	tooManyPrefixes := cloneConfig(base)
	tooManyPrefixes.Peers[0].AllowedIPs = make([]string, MaxPrefixesPerPeer+1)
	if err := tooManyPrefixes.NormalizeAndValidate(); err == nil {
		t.Fatal("per-peer prefix ceiling was not enforced")
	}
}

func TestCredentialResolverCachesAbsolutePathsAndEnforcesTotalBudget(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "credential")
	writeFile(t, path, []byte("first-version"))
	resolver := newCredentialResolver()
	resolver.remaining = len("first-version")
	first, err := resolver.readFile(path, 64)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, []byte("second-version"))
	second, err := resolver.readFile(filepath.Join(directory, ".", "credential"), 64)
	if err != nil {
		t.Fatal(err)
	}
	if first != second || string(second.data) != "first-version" || resolver.remaining != 0 {
		t.Fatal("credential path was reread or counted twice")
	}
	other := filepath.Join(directory, "other")
	writeFile(t, other, []byte("x"))
	if _, err := resolver.readFile(other, 64); err == nil || strings.Contains(err.Error(), other) {
		t.Fatalf("aggregate credential budget error = %v", err)
	}
}

func TestSchemaRejectsDuplicateRoutesAndNonNumericPorts(t *testing.T) {
	base := twoDialPeerConfig()
	overlapping := cloneConfig(base)
	overlapping.Peers[0].AllowedIPs = []string{"10.0.0.0/8"}
	overlapping.Peers[1].AllowedIPs = []string{"10.1.0.0/16"}
	if err := overlapping.NormalizeAndValidate(); err != nil {
		t.Fatalf("longest-prefix route overlap was rejected: %v", err)
	}
	duplicate := cloneConfig(base)
	duplicate.Peers[1].AllowedIPs = slices.Clone(duplicate.Peers[0].AllowedIPs)
	if err := duplicate.NormalizeAndValidate(); err == nil {
		t.Fatal("duplicate route was accepted")
	}
	for _, endpoint := range []string{"server.example:https", "server.example:0", "server.example:65536", "server.example:-1"} {
		config := cloneConfig(base)
		config.Peers[0].Endpoint = endpoint
		if err := config.NormalizeAndValidate(); err == nil {
			t.Errorf("endpoint %q was accepted", endpoint)
		}
	}

	listener := mtlsAcceptConfig(newTestCertificate(t))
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
	spkiPin         string
	spkiDigest      [32]byte
}

func newTestCertificate(t *testing.T) testCertificate {
	t.Helper()
	return newTestCertificateFromTemplate(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hysteriaguard.test"},
		NotBefore:             time.Unix(1, 0),
		NotAfter:              time.Now().Add(24 * time.Hour),
		DNSNames:              []string{"server.example"},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, nil)
}

func newTestServerCertificate(t *testing.T, ca *testCertificate) testCertificate {
	t.Helper()
	return newTestCertificateFromTemplate(t, &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "server.example"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		DNSNames:              []string{"server.example"},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}, ca)
}

func newTestCertificateFromTemplate(t *testing.T, template *x509.Certificate, ca *testCertificate) testCertificate {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var signingKey any = privateKey
	issuer := template
	if ca != nil {
		pair, err := tls.LoadX509KeyPair(ca.certificatePath, ca.privateKeyPath)
		if err != nil {
			t.Fatal(err)
		}
		issuer, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		signingKey = pair.PrivateKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, publicKey, signingKey)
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
	if ca != nil {
		caPath = ca.caPath
	} else {
		writeFile(t, caPath, certificatePEM)
	}
	digest := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return testCertificate{
		certificatePath: certificatePath,
		privateKeyPath:  privateKeyPath,
		caPath:          caPath,
		spkiPin:         "sha256:" + base64.RawStdEncoding.EncodeToString(digest[:]),
		spkiDigest:      digest,
	}
}

func tokenDialConfig(token string) string {
	return fmt.Sprintf(`
[Interface]
Name = hg0

[Peer]
Endpoint = server.example:443
Token = %s
AllowedIPs = 10.0.0.0/24
`, token)
}

func tokenAcceptConfig(certificate testCertificate, firstToken, secondToken string) string {
	return fmt.Sprintf(`
[Interface]
Name = hg0
ListenAddress = :443
TLSCert = %s
TLSKey = %s
[Peer]
Token = %s
AllowedIPs = 10.1.0.0/24
[Peer]
Token = %s
AllowedIPs = 10.2.0.0/24
`, certificate.certificatePath, certificate.privateKeyPath, firstToken, secondToken)
}

func mtlsDialConfig(identity testCertificate) string {
	return fmt.Sprintf(`
[Interface]
Name = hg0
[Peer]
Endpoint = server.example:443
CAFile = %s
SPKIPin = %s
TLSCert = %s
TLSKey = %s
AllowedIPs = 0.0.0.0/0
`, identity.caPath, identity.spkiPin, identity.certificatePath, identity.privateKeyPath)
}

func mtlsAcceptConfig(identity testCertificate) string {
	return fmt.Sprintf(`
[Interface]
Name = hg0
ListenAddress = :443
TLSCert = %s
TLSKey = %s
ClientCA = %s
[Peer]
SPKIPin = %s
AllowedIPs = 10.9.0.0/24
`, identity.certificatePath, identity.privateKeyPath, identity.caPath, identity.spkiPin)
}

func twoDialPeerConfig() *Config {
	var first, second SecretRef
	_ = first.UnmarshalText([]byte("env:FIRST_TOKEN"))
	_ = second.UnmarshalText([]byte("env:SECOND_TOKEN"))
	return &Config{
		Interface: InterfaceConfig{Name: "hg0"},
		Peers: []PeerConfig{
			{Endpoint: "one.example:443", Token: first, AllowedIPs: []string{"10.1.0.0/24"}},
			{Endpoint: "two.example:443", Token: second, AllowedIPs: []string{"10.2.0.0/24"}},
		},
	}
}

func strongToken(offset int) string {
	raw := make([]byte, TokenRawBytes)
	for index := range raw {
		raw[index] = byte(index + offset)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestInterfaceSalamanderNoneAndCommentedCABundle(t *testing.T) {
	// [Interface] Salamander = none disables obfuscation instead of using literal "none" as a PSK.
	raw := fmt.Sprintf("[Interface]\nName = hg0\nSalamander = none\n[Peer]\nEndpoint = server.example:443\nToken = %s\nAllowedIPs = 10.0.0.0/24\n", strongToken(3))
	resolved, err := LoadAndResolve([]byte(raw), ResolveOptions{})
	if err != nil {
		t.Fatalf("LoadAndResolve(Salamander = none) error = %v", err)
	}
	if len(resolved.Interface().Salamander()) != 0 || len(resolved.Peers()[0].Salamander()) != 0 {
		t.Fatalf("Salamander = none produced non-empty key: iface=%x peer=%x", resolved.Interface().Salamander(), resolved.Peers()[0].Salamander())
	}

	// Commented CA bundle + legacy self-signed X.509v1 root anchor.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v1Tmpl := &x509.Certificate{
		Version:      1,
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: "legacy-v1-root"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	v1DER, err := x509.CreateCertificate(rand.Reader, v1Tmpl, v1Tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(t.TempDir(), "commented-ca.pem")
	var bundle bytes.Buffer
	bundle.WriteString("# Enterprise Root Bundle\nSubject: CN=legacy-v1-root\n")
	bundle.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: v1DER}))
	bundle.WriteString("\n# Trailing note\n")
	writeFile(t, bundlePath, bundle.Bytes())

	caRaw := fmt.Sprintf("[Interface]\nName = hg0\n[Peer]\nEndpoint = server.example:443\nCAFile = %s\nToken = %s\nAllowedIPs = 10.0.0.0/24\n", bundlePath, strongToken(9))
	if _, err := LoadAndResolve([]byte(caRaw), ResolveOptions{}); err != nil {
		t.Fatalf("commented X.509v1 CA bundle rejected: %v", err)
	}
}

func BenchmarkTLSCertificateGetter(b *testing.B) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "bench.example"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		b.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		b.Fatal(err)
	}
	dir := b.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	raw := fmt.Sprintf("[Interface]\nName = hg0\nListenAddress = :443\nTLSCert = %s\nTLSKey = %s\n[Peer]\nToken = %s\nAllowedIPs = 10.0.0.0/24\n", certPath, keyPath, strongToken(1))
	resolved, err := LoadAndResolve([]byte(raw), ResolveOptions{})
	if err != nil {
		b.Fatal(err)
	}
	iface := resolved.Interface()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = iface.ServerTLSConfig()
	}
}

func copyTestFile(t *testing.T, source, destination string) {
	t.Helper()
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, destination, data)
}
