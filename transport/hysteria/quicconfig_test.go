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
	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport"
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

func TestDatagramQueueLimitsRespectPerPeerAndAggregateBudgets(t *testing.T) {
	single := computeDatagramQueueLimits(1, 1500)
	if single.quicSendLen != 64 || single.quicSendBytes != 128<<10 {
		t.Fatalf("single peer send limits = %+v", single)
	}
	if single.quicRcvLen != 1024 || single.quicRcvBytes != 1536<<10 {
		t.Fatalf("single peer QUIC receive limits = %+v", single)
	}
	if single.h3StreamLen != 512 || single.h3StreamBytes != 768<<10 {
		t.Fatalf("single peer HTTP/3 stream limits = %+v", single)
	}

	many := computeDatagramQueueLimits(4096, 1500)
	if totalQUIC := int64(many.quicRcvBytes) * 4096; totalQUIC > maximumAggregateQUICDatagramReceiveBytes {
		t.Fatalf("4096-peer QUIC receive budget %d exceeds aggregate cap %d", totalQUIC, maximumAggregateQUICDatagramReceiveBytes)
	}
	if totalH3 := int64(many.h3StreamBytes) * 4096; totalH3 > maximumAggregateH3StreamDatagramBytes {
		t.Fatalf("4096-peer HTTP/3 stream budget %d exceeds aggregate cap %d", totalH3, maximumAggregateH3StreamDatagramBytes)
	}
	if many.quicRcvLen > 64 || many.h3StreamLen > 32 {
		t.Fatalf("slot counts did not scale down under aggregate pressure: %+v", many)
	}

	jumbo := computeDatagramQueueLimits(4096, 65551)
	if totalJumboH3 := int64(jumbo.h3StreamBytes) * 4096; totalJumboH3 > maximumAggregateH3StreamDatagramBytes {
		t.Fatalf("4096-peer jumbo HTTP/3 stream budget %d exceeds aggregate cap %d", totalJumboH3, maximumAggregateH3StreamDatagramBytes)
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
			subCtx, subCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer subCancel()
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
				case <-subCtx.Done():
					b.Fatalf("PMTU discovery never allowed a %d-byte DATAGRAM", size)
				case <-time.After(10 * time.Millisecond):
				}
			}
			if _, err := server.ReceiveDatagram(subCtx); err != nil {
				b.Fatal(err)
			}

			// Bound in-flight unreliable UDP datagrams within default OS rmem_max
			// so loopback socket buffer drops cannot hang an exact-count drain.
			credits := make(chan struct{}, 64)
			stopRecv := make(chan struct{})
			recvDone := make(chan struct{})
			go func() {
				defer close(recvDone)
				for {
					recvCtx, recvCancel := context.WithTimeout(subCtx, 25*time.Millisecond)
					_, recvErr := server.ReceiveDatagram(recvCtx)
					recvCancel()
					if recvErr == nil {
						select {
						case <-credits:
						default:
						}
						continue
					}
					select {
					case <-stopRecv:
						return
					default:
						if subCtx.Err() != nil {
							return
						}
					}
				}
			}()
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				select {
				case credits <- struct{}{}:
				case <-time.After(5 * time.Millisecond):
				}
				if err := client.SendDatagram(payload); err != nil {
					close(stopRecv)
					<-recvDone
					b.Fatal(err)
				}
			}
			b.StopTimer()
			close(stopRecv)
			<-recvDone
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

func TestManagerWiresInterfaceDatagramGSOAndPeerFECWarmup(t *testing.T) {
	baseConf := `[Interface]
Name = hg0
Address = 10.70.0.2/24

[Peer]
Endpoint = 127.0.0.1:4433
ServerName = localhost
Token = MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY
AllowedIPs = 10.70.0.1/32
`
	defResolved, err := config.LoadAndResolve([]byte(baseConf), config.ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defMgr, err := NewManager(defResolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = defMgr.Close() })
	defRun := &managerRun{spec: defMgr.spec, device: transport.DeviceConfig{MaxInnerPacketSize: 1500}}
	if defMgr.quicConfig(defRun, 0).EnableDatagramGSOBatching {
		t.Fatal("DatagramGSO must default to false")
	}
	if defResolved.Peers()[0].FECWarmup() {
		t.Fatal("FECWarmup must default to false")
	}

	optConf := `[Interface]
Name = hg0
Address = 10.70.0.2/24
DatagramGSO = true

[Peer]
Endpoint = 127.0.0.1:4433
ServerName = localhost
Token = MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY
AllowedIPs = 10.70.0.1/32
FECWarmup = true
`
	optResolved, err := config.LoadAndResolve([]byte(optConf), config.ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	optMgr, err := NewManager(optResolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = optMgr.Close() })
	optRun := &managerRun{spec: optMgr.spec, device: transport.DeviceConfig{MaxInnerPacketSize: 1500}}
	if !optMgr.quicConfig(optRun, 0).EnableDatagramGSOBatching {
		t.Fatal("Interface.DatagramGSO = true did not enable QUIC datagram GSO batching")
	}
	if !optResolved.Peers()[0].FECWarmup() {
		t.Fatal("Peer.FECWarmup = true did not propagate to ResolvedPeer")
	}
}
