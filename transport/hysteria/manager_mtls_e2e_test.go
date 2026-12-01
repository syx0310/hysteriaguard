// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria/pmtu"
)

type managerMTLSIdentity struct {
	certificate string
	privateKey  string
	peerID      transport.PeerID
}

func TestManagerMTLSUnknownSameCAIdentityFailsBeforeHTTP(t *testing.T) {
	ca, caKey, caPath := managerTestCA(t)
	serverIdentity := managerIssueIdentity(t, ca, caKey, "server", true)
	knownClient := managerIssueIdentity(t, ca, caKey, "known-client", false)
	unknownClient := managerIssueIdentity(t, ca, caKey, "unknown-client", false)
	packetConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := packetConn.LocalAddr().(*net.UDPAddr).Port
	serverResolved := managerResolveMTLSConfig(t, true, port, caPath, serverIdentity, knownClient)
	clientResolved := managerResolveMTLSConfig(t, false, port, caPath, serverIdentity, unknownClient)
	probeConfig := pmtu.Config{
		MinimumInnerMTU: 1280, MaximumInnerMTU: 1280,
		RetryInterval: 50 * time.Millisecond, ProbeTimeout: 3 * time.Second, MaxAttempts: 60,
	}
	var masqueradeCalls atomic.Int32
	server, err := NewManager(serverResolved, Options{
		EventBuffer: 16, PMTUConfig: probeConfig, ReprobeInterval: time.Hour,
		Masquerade: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { masqueradeCalls.Add(1) }),
		ListenPacket: func(context.Context, string, string) (net.PacketConn, error) {
			return packetConn, nil
		},
	})
	if err != nil {
		_ = packetConn.Close()
		t.Fatal(err)
	}
	client, err := NewManager(clientResolved, Options{EventBuffer: 16, PMTUConfig: probeConfig, ReprobeInterval: time.Hour})
	if err != nil {
		_ = server.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	queueBytes := config.DefaultQueueBytes
	if err := server.AddPeer(knownClient.peerID, transport.PeerConfig{TxQueueBytes: queueBytes, Incarnation: 1}); err != nil {
		t.Fatal(err)
	}
	if err := client.AddPeer(unknownClient.peerID, transport.PeerConfig{TxQueueBytes: queueBytes, Incarnation: 1}); err != nil {
		t.Fatal(err)
	}
	device := transport.DeviceConfig{MaxInnerPacketSize: 1280, TUNBatchSize: 1, RunGeneration: 1}
	if err := server.Start(context.Background(), device); err != nil {
		t.Fatal(err)
	}
	if err := client.Start(context.Background(), device); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if managerPeerSnapshot(t, client.Metrics(), unknownClient.peerID).SessionFailures != 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if failures := managerPeerSnapshot(t, client.Metrics(), unknownClient.peerID).SessionFailures; failures == 0 {
		t.Fatal("unknown same-CA client did not fail its TLS handshake")
	}
	if snapshot := server.Metrics().Snapshot(); snapshot.AuthFailures != 0 || snapshot.AuthLimited != 0 {
		t.Fatalf("unknown certificate reached HTTP authentication: %+v", snapshot)
	}
	if masqueradeCalls.Load() != 0 {
		t.Fatalf("unknown certificate reached masquerade handler %d times", masqueradeCalls.Load())
	}
	select {
	case event := <-server.Events():
		event.Release()
		t.Fatalf("unknown certificate produced server event %+v", event)
	default:
	}
}

func TestManagerMTLSAndTokenOnOneListener(t *testing.T) {
	ca, caKey, caPath := managerTestCA(t)
	serverIdentity := managerIssueIdentity(t, ca, caKey, "server", true)
	identity := managerIssueIdentity(t, ca, caKey, "client", false)
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	port := udp.LocalAddr().(*net.UDPAddr).Port
	const tokenPeer = `
[Peer]
Token = mixed;literal#PSK
AllowedIPs = 10.13.0.0/24
`
	serverConfig := managerLoadWG(t, managerMTLSConfigText(true, port, caPath, serverIdentity, identity)+tokenPeer)
	clientConfig := managerLoadWG(t, managerMTLSConfigText(false, port, caPath, serverIdentity, identity)+fmt.Sprintf(`
[Peer]
Endpoint = 127.0.0.1:%d
CAFile = %s
Token = mixed;literal#PSK
AllowedIPs = 10.14.0.0/24
PersistentKeepalive = 25s
`, port, caPath))

	start := func(cfg *config.ResolvedConfig, opts Options) *Manager {
		t.Helper()
		m, err := NewManager(cfg, opts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		for _, p := range cfg.Peers() {
			if err := m.AddPeer(transport.PeerID(p.PeerID()), transport.PeerConfig{TxQueueBytes: p.QueueBytes(), Incarnation: 1}); err != nil {
				t.Fatal(err)
			}
		}
		if err := m.Start(context.Background(), transport.DeviceConfig{MaxInnerPacketSize: 1280, TUNBatchSize: 1, RunGeneration: 1}); err != nil {
			t.Fatal(err)
		}
		return m
	}
	server := start(serverConfig, Options{ListenPacket: func(context.Context, string, string) (net.PacketConn, error) { return udp, nil }})
	client := start(clientConfig, Options{})
	for _, peer := range clientConfig.Peers() {
		id := transport.PeerID(peer.PeerID())
		for _, m := range []*Manager{client, server} {
			managerWaitPeerMetrics(t, m.Metrics(), id, func(s PeerMetricsSnapshot) bool { return s.Active })
		}
		wantInterval := 25 * time.Second
		if id == identity.peerID {
			wantInterval = 0
		}
		conn := managerCurrentActive(t, client, id).session.QUICConn()
		if got := conn.Config().KeepAlivePeriod; got != wantInterval {
			t.Fatalf("peer %x keepalive = %v, want %v", id, got, wantInterval)
		}
		if got := managerCurrentActive(t, server, id).session.QUICConn().Config().KeepAlivePeriod; got != 0 {
			t.Fatalf("listener keepalive = %v", got)
		}
		packet := managerIPv4Packet([4]byte{10, 12, 0, 1}, [4]byte{10, 11, 0, 1}, []byte("authenticated datagram"))
		if r := managerSendCurrent(client, id, managerPacketFromBytes(t, packet, nil)); !r.Accepted() {
			t.Fatalf("send: %+v", r)
		}
		ev := managerWaitEvent(t, server, managerEventIsPacket)
		got := bytes.Clone(managerSingleEventPacket(t, ev).Bytes())
		ev.Release()
		if ev.PeerID != id || !bytes.Equal(got, packet) {
			t.Fatalf("packet on peer %x, wanted %x with original payload", ev.PeerID, id)
		}
	}
}

func managerLoadWG(t *testing.T, conf string) *config.ResolvedConfig {
	t.Helper()
	resolved, err := config.LoadAndResolve([]byte(conf), config.ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func managerResolveMTLSConfig(t *testing.T, server bool, port int, caPath string, serverIdentity, clientIdentity managerMTLSIdentity) *config.ResolvedConfig {
	t.Helper()
	return managerLoadWG(t, managerMTLSConfigText(server, port, caPath, serverIdentity, clientIdentity))
}

func managerMTLSConfigText(server bool, port int, caPath string, serverIdentity, clientIdentity managerMTLSIdentity) string {
	if server {
		return fmt.Sprintf(`[Interface]
Name = hgs-mtls
ListenPort = %d
TLSCert = %s
TLSKey = %s
ClientCA = %s

[Peer]
SPKIPin = sha256:%s
AllowedIPs = 10.12.0.0/24
`, port, serverIdentity.certificate, serverIdentity.privateKey, caPath, base64.RawStdEncoding.EncodeToString(clientIdentity.peerID[:]))
	}
	return fmt.Sprintf(`[Interface]
Name = hgc-mtls

[Peer]
Endpoint = 127.0.0.1:%d
CAFile = %s
TLSCert = %s
TLSKey = %s
AllowedIPs = 10.11.0.0/24
`, port, caPath, clientIdentity.certificate, clientIdentity.privateKey)
}

func managerTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: "Manager Test CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return parsed, key, path
}

func managerIssueIdentity(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, name string, server bool) managerMTLSIdentity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	extendedUsage := x509.ExtKeyUsageClientAuth
	if server {
		extendedUsage = x509.ExtKeyUsageServerAuth
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{extendedUsage},
	}
	if server {
		template.DNSNames = []string{"localhost"}
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	certificatePath := filepath.Join(directory, name+".crt")
	privateKeyPath := filepath.Join(directory, name+".key")
	if err := os.WriteFile(certificatePath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privateKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
	return managerMTLSIdentity{certificate: certificatePath, privateKey: privateKeyPath, peerID: transport.PeerID(digest)}
}
