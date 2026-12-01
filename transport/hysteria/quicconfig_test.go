// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"
)

func TestQUICConfigUsesStandardDatagramNegotiation(t *testing.T) {
	cfg := (QUICConfig{
		HandshakeIdleTimeout: 3 * time.Second,
		MaxIdleTimeout:       30 * time.Second,
		KeepAlivePeriod:      10 * time.Second,
	}).Build()
	if !cfg.EnableDatagrams {
		t.Fatal("DATAGRAM support is disabled")
	}
	if cfg.MaxDatagramFrameSize != advertisedMaxDatagramFrameSize {
		t.Fatalf("MaxDatagramFrameSize = %d", cfg.MaxDatagramFrameSize)
	}
	if cfg.InitialPacketSize != 0 {
		t.Fatalf("InitialPacketSize overrides the upstream default: %d", cfg.InitialPacketSize)
	}
	if cfg.OmitMaxDatagramFrameSize {
		t.Fatal("max_datagram_frame_size must be advertised")
	}
	if cfg.AssumePeerMaxDatagramFrameSize != 0 {
		t.Fatal("non-standard peer DATAGRAM assumption is enabled")
	}
	if cfg.Allow0RTT {
		t.Fatal("0-RTT must be disabled")
	}
}

func TestQUICDatagramLoopback(t *testing.T) {
	serverTLS, clientTLS := testTLSConfigs(t)
	listener, err := quic.ListenAddr("127.0.0.1:0", serverTLS, (QUICConfig{}).Build())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverConn := make(chan *quic.Conn, 1)
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept(ctx)
		if err != nil {
			serverErr <- err
			return
		}
		serverConn <- conn
	}()

	client, err := quic.DialAddr(ctx, listener.Addr().String(), clientTLS, (QUICConfig{}).Build())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.CloseWithError(0, "test complete") })
	if initialPacketSize := client.InitialPacketSize(); initialPacketSize != 1280 {
		t.Fatalf("effective initial packet size = %d, want loopback default 1280", initialPacketSize)
	}

	var server *quic.Conn
	select {
	case err := <-serverErr:
		t.Fatal(err)
	case server = <-serverConn:
	}
	t.Cleanup(func() { _ = server.CloseWithError(0, "test complete") })

	if err := ValidateDatagramState(client.ConnectionState()); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDatagramState(server.ConnectionState()); err != nil {
		t.Fatal(err)
	}

	// A 1200-byte application payload fits without relying on path MTU
	// discovery. Larger CONNECT-IP payloads are verified by Session probes.
	want := make([]byte, 1200)
	if _, err := rand.Read(want); err != nil {
		t.Fatal(err)
	}
	for {
		err = client.SendDatagram(want)
		if err == nil {
			break
		}
		var tooLarge *quic.DatagramTooLargeError
		if !errors.As(err, &tooLarge) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("PMTU discovery never allowed a 1200-byte DATAGRAM: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	got, err := server.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("received DATAGRAM payload differs")
	}
}

func TestValidateDatagramState(t *testing.T) {
	var state quic.ConnectionState
	if !errors.Is(ValidateDatagramState(state), ErrDatagramsNotNegotiated) {
		t.Fatal("missing DATAGRAM negotiation was accepted")
	}
	state.SupportsDatagrams.Local = true
	state.SupportsDatagrams.Remote = true
	if err := ValidateDatagramState(state); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkQUICDatagramLoopback(b *testing.B) {
	serverTLS, clientTLS := testTLSConfigs(b)
	listener, err := quic.ListenAddr("127.0.0.1:0", serverTLS, (QUICConfig{}).Build())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = listener.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	accepted := make(chan *quic.Conn, 1)
	go func() {
		conn, acceptErr := listener.Accept(ctx)
		if acceptErr == nil {
			accepted <- conn
		}
	}()
	client, err := quic.DialAddr(ctx, listener.Addr().String(), clientTLS, (QUICConfig{}).Build())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = client.CloseWithError(0, "benchmark complete") })
	server := <-accepted
	b.Cleanup(func() { _ = server.CloseWithError(0, "benchmark complete") })

	for _, size := range []int{64, 512, 1280, 1400} {
		b.Run(big.NewInt(int64(size)).String(), func(b *testing.B) {
			payload := make([]byte, size)
			for {
				err = client.SendDatagram(payload)
				if err == nil {
					break
				}
				var tooLarge *quic.DatagramTooLargeError
				if !errors.As(err, &tooLarge) {
					b.Fatal(err)
				}
				select {
				case <-ctx.Done():
					b.Fatalf("PMTU discovery never allowed a %d-byte DATAGRAM", size)
				case <-time.After(10 * time.Millisecond):
				}
			}
			if _, err := server.ReceiveDatagram(ctx); err != nil {
				b.Fatal(err)
			}

			received := make(chan error, 1)
			go func() {
				for range b.N {
					if _, recvErr := server.ReceiveDatagram(ctx); recvErr != nil {
						received <- recvErr
						return
					}
				}
				received <- nil
			}()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for range b.N {
				if err := client.SendDatagram(payload); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			if err := <-received; err != nil {
				b.Fatal(err)
			}
		})
	}
}

func testTLSConfigs(t testing.TB) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	roots := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(parsed)
	return &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"hysteriaguard-test"},
			MinVersion:   tls.VersionTLS13,
		}, &tls.Config{
			ServerName: "localhost",
			RootCAs:    roots,
			NextProtos: []string{"hysteriaguard-test"},
			MinVersion: tls.VersionTLS13,
		}
}
