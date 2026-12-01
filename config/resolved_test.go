// SPDX-License-Identifier: MIT

package config

import (
	"bytes"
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
	if _, err := Resolve(cfg, ResolveOptions{}); err == nil || !strings.Contains(err.Error(), "Peer[0].Salamander") || strings.Contains(err.Error(), "bad") {
		t.Fatal("invalid referenced PSK was accepted or disclosed")
	}
	cfg.Peers[0].Role = RoleAccept
	if err := cfg.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "Salamander") {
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
	if _, err := Resolve(config, ResolveOptions{}); err == nil || !strings.Contains(err.Error(), "duplicates") {
		t.Fatalf("duplicate token error = %v", err)
	}
}

func TestResolveRejectsMalformedAndOversizedTokensWithoutLeaks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "do-not-leak-this-token-path")
	data := tokenDialConfig("file:" + path)
	tests := []struct {
		name  string
		value string
	}{
		{name: "short", value: "too-short"},
		{name: "wrong length", value: strings.Repeat("a", TokenEncodedBytes+1)},
		{name: "invalid alphabet", value: strings.Repeat("A", TokenEncodedBytes-1) + "*"},
		{name: "padding", value: strongToken(0) + "="},
		{name: "noncanonical", value: strings.Repeat("A", TokenEncodedBytes-1) + "B"},
		{name: "newline", value: strongToken(0) + "\ninside"},
		{name: "nul", value: strongToken(0) + "\x00"},
		{name: "delete", value: strongToken(0) + "\x7f"},
		{name: "oversized", value: strongToken(0) + "A"},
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
	if len(generated) != TokenEncodedBytes || validateToken([]byte(generated)) != nil {
		t.Fatal("generated token is not canonical")
	}
	if _, err := GenerateToken(io.LimitReader(strings.NewReader("short"), 5)); err == nil {
		t.Fatal("short randomness source succeeded")
	}
	generated, err = GenerateToken(nil)
	if err != nil || validateToken([]byte(generated)) != nil {
		t.Fatalf("crypto/rand token = %q, %v", generated, err)
	}

	// Canonical encoding is enforceable; the origin entropy of externally
	// supplied bytes is not. Generation is the secure default API.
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
	peer := PeerConfig{PeerID: peerID(70), Role: RoleDial, CAFile: "/do-not-log/ca.pem", TLSPrivateKey: privateKey, Token: secret}
	iface := InterfaceConfig{Name: "hg0", TLSPrivateKey: privateKey, ClientCA: "/do-not-log/client-ca.pem"}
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
	tomlData, err := Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(tomlData, []byte("env:LOG_TOKEN")) {
		t.Fatal("TOML round trip removed the secret locator")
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

func TestResolveExplicitCAAndPinOnlyTrustModes(t *testing.T) {
	identity := newTestCertificate(t)
	server := newTestPinnedServerCertificate(t)
	config, err := Load([]byte(mtlsDialConfig(identity)))
	if err != nil {
		t.Fatal(err)
	}

	caOnly := cloneConfig(config)
	caOnly.Peers[0].SPKIPin = ""
	resolved, err := Resolve(&caOnly, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	caTLS, ok := resolved.Peers()[0].ClientTLSConfig()
	if !ok || caTLS.RootCAs == nil || caTLS.InsecureSkipVerify || caTLS.VerifyConnection != nil {
		t.Fatal("CA-only trust mode was not configured for standard verification")
	}

	pinOnly := cloneConfig(config)
	pinOnly.Peers[0].CAFile = ""
	pinOnly.Peers[0].SPKIPin = server.spkiPin
	resolved, err = Resolve(&pinOnly, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pinTLS, ok := resolved.Peers()[0].ClientTLSConfig()
	if !ok || pinTLS.RootCAs != nil || !pinTLS.InsecureSkipVerify || pinTLS.VerifyConnection == nil {
		t.Fatal("pin-only trust mode is incomplete")
	}
	serverCertificate := readLeafCertificate(t, server.certificatePath)
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{serverCertificate}}
	if err := pinTLS.VerifyConnection(state); err != nil {
		t.Fatalf("valid pinned self-signed leaf failed verification: %v", err)
	}

	wrongPin := state
	wrongPin.PeerCertificates = []*x509.Certificate{readLeafCertificate(t, identity.certificatePath)}
	if err := pinTLS.VerifyConnection(wrongPin); !errors.Is(err, ErrSPKIPinMismatch) {
		t.Fatalf("wrong pin error = %v", err)
	}
	expired := *serverCertificate
	expired.NotAfter = time.Now().Add(-time.Second)
	if err := pinTLS.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{&expired}}); !errors.Is(err, ErrPinnedCertificate) {
		t.Fatalf("expired pin-only certificate error = %v", err)
	}
	wrongUsage := *serverCertificate
	wrongUsage.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if err := pinTLS.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{&wrongUsage}}); !errors.Is(err, ErrPinnedCertificate) {
		t.Fatalf("wrong EKU pin-only certificate error = %v", err)
	}
	wrongName := cloneConfig(&pinOnly)
	wrongName.Peers[0].ServerName = "other.example"
	resolved, err = Resolve(&wrongName, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wrongNameTLS, _ := resolved.Peers()[0].ClientTLSConfig()
	if err := wrongNameTLS.VerifyConnection(state); !errors.Is(err, ErrPinnedCertificate) {
		t.Fatalf("wrong DNS name pin-only certificate error = %v", err)
	}

	missingTrust := cloneConfig(config)
	missingTrust.Peers[0].CAFile = ""
	missingTrust.Peers[0].SPKIPin = ""
	if err := missingTrust.NormalizeAndValidate(); err == nil {
		t.Fatal("dial peer without CA or pin was accepted")
	}
}

func TestResolveMTLSListenerBindsServerCertificateIdentity(t *testing.T) {
	identity := newTestCertificate(t)
	config, err := Load([]byte(mtlsAcceptConfig(identity)))
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := Resolve(config, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, ok := resolved.Interface().ServerTLSConfig()
	if !ok || serverTLS.ClientAuth != tls.RequireAndVerifyClientCert || serverTLS.ClientCAs == nil {
		t.Fatal("mTLS listener TLS configuration is incomplete")
	}
	mismatch := cloneConfig(config)
	mismatch.Interface.PeerID = peerID(99)
	if _, err := Resolve(&mismatch, ResolveOptions{}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("listener certificate identity mismatch error = %v", err)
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
MaxCapsuleStateBytes = 524288
MaxUnauthenticatedConnections = 12
AuthAttemptsPerSecond = 7
AuthBurst = 9
ConnectIPPath = "/custom/connect-ip/"
MetricsListenAddress = "127.0.0.1:9090"

[[Peer]]
PeerID = %q
Role = "dial"
AuthProfile = "masquerade-token"
Endpoint = "server.example:443"
ServerName = "server.example"
SPKIPin = %q
Token = "env:ROUND_TRIP_TOKEN"
AllowedIPs = ["10.1.0.0/16"]
SourceIPs = ["10.2.0.0/16", "10.3.0.0/16"]
AssignedToPeer = ["10.3.0.1/32"]
AssignedByPeer = ["10.4.0.1/32"]
RoutesToPeer = ["10.5.0.0/16"]
RoutesByPeer = ["10.6.0.0/16"]
AcceptDynamicAddressCapsules = true
AcceptDynamicRouteCapsules = true
AllowLinkLocal = true
AllowUninspectableFragments = true
MaxTx = "80 Mbps"
MaxRx = "40 Mbps"
`, peerID(7), peerID(8), testSPKIPin(8))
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
		transport.InboundQueueBytes() != 131072 || transport.MaxCapsuleStateBytes() != 524288 || transport.MaxUnauthenticatedConnections() != 12 ||
		transport.AuthAttemptsPerSecond() != 7 || transport.AuthBurst() != 9 || transport.ConnectIPPath() != "/custom/connect-ip/" ||
		transport.MetricsListenAddress() != "127.0.0.1:9090" {
		t.Fatalf("unexpected resolved transport: %+v", transport)
	}
	changed := cloneConfig(roundTrip)
	changed.Transport.MetricsListenAddress = "127.0.0.1:9091"
	changedResolved, err := Resolve(&changed, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if changedResolved.Fingerprint() == resolved.Fingerprint() {
		t.Fatal("metrics listen address did not change the resolved fingerprint")
	}
	changedState := cloneConfig(roundTrip)
	changedState.Transport.MaxCapsuleStateBytes++
	changedStateResolved, err := Resolve(&changedState, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if changedStateResolved.Fingerprint() == resolved.Fingerprint() {
		t.Fatal("capsule state limit did not change the resolved fingerprint")
	}
	peer := resolved.Peers()[0]
	if len(peer.AssignedToPeer()) != 1 || len(peer.AssignedByPeer()) != 1 || len(peer.RoutesToPeer()) != 1 ||
		len(peer.RoutesByPeer()) != 1 || !peer.AcceptDynamicAddressCapsules() || !peer.AcceptDynamicRouteCapsules() ||
		!peer.AllowLinkLocal() || !peer.AllowUninspectableFragments() {
		t.Fatalf("directional capsule fields were lost: %v", peer)
	}
	if _, err := Load([]byte(data + "\nAssignedIPs = [\"192.0.2.1/32\"]\n")); err == nil {
		t.Fatal("legacy ambiguous AssignedIPs field was accepted")
	}
	addresses := resolved.Interface().Addresses()
	if len(addresses) != 1 || addresses[0] != netip.MustParsePrefix("10.0.0.1/24") {
		t.Fatalf("resolved interface addresses lost host bits: %v", addresses)
	}
}

func TestSchemaRejectsMappedIPv6WithoutChangingPolicyFamily(t *testing.T) {
	base := twoDialPeerConfig()
	for name, mutate := range map[string]func(*Config){
		"interface address": func(c *Config) { c.Interface.Address = []string{"::ffff:192.0.2.1/120"} },
		"allowed IP":        func(c *Config) { c.Peers[0].AllowedIPs = []string{"::ffff:192.0.2.0/120"} },
		"source IP":         func(c *Config) { c.Peers[0].SourceIPs = []string{"::ffff:192.0.2.0/120"} },
		"assigned":          func(c *Config) { c.Peers[0].AssignedToPeer = []string{"::ffff:192.0.2.1/128"} },
		"route":             func(c *Config) { c.Peers[0].RoutesByPeer = []string{"::ffff:192.0.2.0/120"} },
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
	if err := config.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "masked") {
		t.Fatalf("unmasked policy prefix error = %v", err)
	}
}

func TestSchemaEnforcesImplementationResourceCeilings(t *testing.T) {
	base := twoDialPeerConfig()
	for name, mutate := range map[string]func(*Config){
		"queue":                func(c *Config) { c.Transport.QueueBytes = MaxQueueBytes + 1 },
		"inbound queue":        func(c *Config) { c.Transport.InboundQueueBytes = MaxQueueBytes + 1 },
		"capsule":              func(c *Config) { c.Transport.MaxCapsuleBytes = MaxConfiguredCapsuleBytes + 1 },
		"capsule state":        func(c *Config) { c.Transport.MaxCapsuleStateBytes = MaxConfiguredCapsuleStateBytes + 1 },
		"unauthenticated":      func(c *Config) { c.Transport.MaxUnauthenticatedConnections = MaxUnauthenticatedConnections + 1 },
		"authentication rate":  func(c *Config) { c.Transport.AuthAttemptsPerSecond = MaxAuthAttemptsPerSecond + 1 },
		"authentication burst": func(c *Config) { c.Transport.AuthBurst = MaxAuthBurst + 1 },
		"receive socket":       func(c *Config) { c.Transport.SocketReceiveBytes = MaxSocketBufferBytes + 1 },
		"send socket":          func(c *Config) { c.Transport.SocketSendBytes = MaxSocketBufferBytes + 1 },
		"peer queue":           func(c *Config) { c.Peers[0].QueueBytes = MaxQueueBytes + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			config := cloneConfig(base)
			mutate(&config)
			if err := config.NormalizeAndValidate(); err == nil {
				t.Fatal("resource ceiling was not enforced")
			}
		})
	}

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

func TestSchemaRejectsDuplicateRoutesKeepAliveAndNonNumericPorts(t *testing.T) {
	base := twoDialPeerConfig()
	overlapping := cloneConfig(base)
	overlapping.Peers[0].AllowedIPs = []string{"10.0.0.0/8"}
	overlapping.Peers[1].AllowedIPs = []string{"10.1.0.0/16"}
	if err := overlapping.NormalizeAndValidate(); err != nil {
		t.Fatalf("longest-prefix route overlap was rejected: %v", err)
	}
	duplicateRoutesToPeer := cloneConfig(base)
	duplicateRoutesToPeer.Peers[0].RoutesToPeer = []string{"192.0.2.0/24"}
	duplicateRoutesToPeer.Peers[1].RoutesToPeer = []string{"192.0.2.0/24"}
	if err := duplicateRoutesToPeer.NormalizeAndValidate(); err != nil {
		t.Fatalf("same route advertised to multiple peers was rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"AllowedIPs": func(c *Config) { c.Peers[1].AllowedIPs = append([]string(nil), c.Peers[0].AllowedIPs...) },
		"RoutesByPeer": func(c *Config) {
			c.Peers[0].RoutesByPeer = []string{"198.51.100.0/24"}
			c.Peers[1].RoutesByPeer = []string{"198.51.100.0/24"}
		},
		"assigned address": func(c *Config) {
			c.Peers[0].SourceIPs = []string{"203.0.113.0/24"}
			c.Peers[0].RoutesToPeer = []string{"0.0.0.0/0"}
			c.Peers[0].AssignedToPeer = []string{"203.0.113.1/32"}
			c.Peers[1].SourceIPs = []string{"203.0.113.0/24"}
			c.Peers[1].RoutesToPeer = []string{"0.0.0.0/0"}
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
	})
}

func newTestPinnedServerCertificate(t *testing.T) testCertificate {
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
	})
}

func newTestCertificateFromTemplate(t *testing.T, template *x509.Certificate) testCertificate {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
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

func readLeafCertificate(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("test certificate is not PEM")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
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
SPKIPin = %q
Token = %q
AllowedIPs = ["10.0.0.0/24"]
SourceIPs = []
`, peerID(40), peerID(41), testSPKIPin(41), reference)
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

func mtlsAcceptConfig(identity testCertificate) string {
	return fmt.Sprintf(`
Version = 1

[Interface]
Name = "hg0"
PeerID = %q
ListenAddress = ":443"
AuthProfile = "secure-mtls"
TLSCertificate = %q
TLSPrivateKey = %q
ClientCA = %q

[[Peer]]
PeerID = %q
Role = "accept"
AuthProfile = "secure-mtls"
AllowedIPs = ["10.9.0.0/24"]
SourceIPs = []
`, identity.peerID, identity.certificatePath, identity.privateKeyPath, identity.caPath, peerID(46))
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
				SPKIPin:     testSPKIPin(51),
				Token:       first,
				AllowedIPs:  []string{"10.1.0.0/24"},
			},
			{
				PeerID:      peerID(52),
				Role:        RoleDial,
				AuthProfile: ProfileMasqueradeToken,
				Endpoint:    "two.example:443",
				ServerName:  "two.example",
				SPKIPin:     testSPKIPin(52),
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

func copyTestFile(t *testing.T, source, destination string) {
	t.Helper()
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, destination, data)
}
