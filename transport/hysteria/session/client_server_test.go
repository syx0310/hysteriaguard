package session

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"golang.zx2c4.com/wireguard/transport/hysteria/connectip"
)

const testAuthority = "localhost"

func TestConnectIPEndToEnd(t *testing.T) {
	stack := newTestStack(t, DefaultLimits(), testAuthenticator, nil)
	client := stack.dialClient(t)
	markers, err := connectip.NewSessionMarkerSet(64)
	if err != nil {
		t.Fatal(err)
	}
	peerID := testPeerID(1)
	request := testRequest(peerID, "good", markers)
	clientSession, err := client.OpenSession(testContext(t), request)
	if err != nil {
		t.Fatal(err)
	}
	serverSession, err := stack.server.Accept(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	if clientSession.PeerID() != peerID || serverSession.PeerID() != peerID {
		t.Fatal("authenticated peer ID was not preserved")
	}
	if retained := serverSession.Request(); retained.Auth != "" || retained.Padding != "" || retained.ReceiveBandwidth != request.Auth.ReceiveBandwidth {
		t.Fatalf("active session retained credentials or lost transport metadata: %#v", retained)
	}
	if clientSession.Info().Conn != client.QUICConn() || clientSession.StreamID() != clientSession.Info().StreamID {
		t.Fatal("session did not expose its underlying QUIC connection and stream ID")
	}
	if client.ConnectionState().Used0RTT || serverSession.ConnectionState().Used0RTT {
		t.Fatal("CONNECT-IP session used 0-RTT")
	}
	if err := clientSession.ProbeDatagram(testContext(t), 64); err != nil {
		t.Fatalf("small PMTU probe: %v", err)
	}
	probeContext, cancelProbe := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelProbe()
	if packet, err := serverSession.ReceivePacket(probeContext); packet != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("probe was injected as an IP packet: packet=%x err=%v", packet, err)
	}
	var tooLarge *quic.DatagramTooLargeError
	if err := clientSession.ProbeDatagram(testContext(t), DefaultMaxDatagramBytes); !errors.As(err, &tooLarge) {
		t.Fatalf("oversized PMTU probe error = %v, want DatagramTooLargeError", err)
	}

	packets := [][]byte{
		testIPv4Packet([]byte("v4 payload")),
		testIPv6Packet([]byte("v6 payload")),
	}
	for _, packet := range packets {
		if err := clientSession.SendPacket(testContext(t), packet); err != nil {
			t.Fatal(err)
		}
		got, err := serverSession.ReceivePacket(testContext(t))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, packet) {
			t.Fatalf("client to server packet = %x, want %x", got, packet)
		}
		if err := serverSession.SendPacket(testContext(t), packet); err != nil {
			t.Fatal(err)
		}
		got, err = clientSession.ReceivePacket(testContext(t))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, packet) {
			t.Fatalf("server to client packet = %x, want %x", got, packet)
		}
	}

	clientCapsule := &connectip.AddressRequest{Addresses: []connectip.Address{{
		RequestID: 7,
		Prefix:    netip.MustParsePrefix("192.0.2.0/24"),
	}}}
	if err := clientSession.SendCapsule(testContext(t), clientCapsule); err != nil {
		t.Fatal(err)
	}
	gotCapsule, err := serverSession.ReceiveCapsule(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotCapsule, clientCapsule) {
		t.Fatalf("client capsule = %#v, want %#v", gotCapsule, clientCapsule)
	}
	serverCapsule := &connectip.RouteAdvertisement{Routes: []connectip.Route{{
		Start: netip.MustParseAddr("2001:db8::"),
		End:   netip.MustParseAddr("2001:db8::ffff"),
	}}}
	if err := serverSession.SendCapsule(testContext(t), serverCapsule); err != nil {
		t.Fatal(err)
	}
	gotCapsule, err = clientSession.ReceiveCapsule(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotCapsule, serverCapsule) {
		t.Fatalf("server capsule = %#v, want %#v", gotCapsule, serverCapsule)
	}

	if err := clientSession.Close(); err != nil {
		t.Fatal(err)
	}
	waitDone(t, serverSession.Done())

	// A connection remains bound to its PeerID, but may open a replacement
	// stream after the previous stream has closed.
	replacement, err := client.OpenSession(testContext(t), request)
	if err != nil {
		t.Fatal(err)
	}
	replacementServer, err := stack.server.Accept(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = replacement.Close()
	waitDone(t, replacementServer.Done())
}

func TestAuthenticationContextExposesMTLSAndRemoteAddress(t *testing.T) {
	seen := make(chan AuthenticationContext, 1)
	authenticate := func(ctx context.Context, connection AuthenticationContext, request connectip.AuthRequest) (Authentication, error) {
		seen <- connection
		return testAuthenticator(ctx, connection, request)
	}
	stack := newTestStack(t, DefaultLimits(), authenticate, nil)
	client := stack.dialClient(t)
	markers, err := connectip.NewSessionMarkerSet(4)
	if err != nil {
		t.Fatal(err)
	}
	clientSession, err := client.OpenSession(testContext(t), testRequest(testPeerID(9), "good", markers))
	if err != nil {
		t.Fatal(err)
	}
	serverSession, err := stack.server.Accept(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	connection := <-seen
	tlsState := connection.TLSConnectionState()
	if len(tlsState.PeerCertificates) != 1 || len(tlsState.PeerCertificates[0].RawSubjectPublicKeyInfo) == 0 {
		t.Fatalf("authentication callback TLS peer certificates = %#v", tlsState.PeerCertificates)
	}
	if remote := connection.RemoteAddr(); !remote.IsValid() || !remote.Addr().IsLoopback() || remote.Port() == 0 {
		t.Fatalf("authentication callback remote address = %v", remote)
	}
	if local := connection.LocalAddr(); !local.IsValid() || !local.Addr().IsLoopback() || local.Port() == 0 {
		t.Fatalf("authentication callback local address = %v", local)
	}
	quicState := connection.ConnectionState()
	if quicState.Used0RTT || !quicState.SupportsDatagrams.Local || !quicState.SupportsDatagrams.Remote {
		t.Fatalf("authentication callback QUIC state = %#v", quicState)
	}
	_ = clientSession.Close()
	waitDone(t, serverSession.Done())
}

func TestServerRejectsDuplicateAndIdentitySwitch(t *testing.T) {
	stack := newTestStack(t, DefaultLimits(), testAuthenticator, nil)
	client := stack.dialClient(t)
	markers, err := connectip.NewSessionMarkerSet(64)
	if err != nil {
		t.Fatal(err)
	}
	firstRequest := testRequest(testPeerID(2), "good", markers)
	first, err := client.OpenSession(testContext(t), firstRequest)
	if err != nil {
		t.Fatal(err)
	}
	serverFirst, err := stack.server.Accept(testContext(t))
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.OpenSession(testContext(t), firstRequest)
	assertResponseStatus(t, err, http.StatusConflict)

	secondRequest := testRequest(testPeerID(3), "good", markers)
	_, err = client.OpenSession(testContext(t), secondRequest)
	assertResponseStatus(t, err, http.StatusForbidden)

	_ = first.Close()
	waitDone(t, serverFirst.Done())
	_, err = client.OpenSession(testContext(t), secondRequest)
	assertResponseStatus(t, err, http.StatusForbidden)
}

func TestServerBoundsPendingSessionQueue(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxPendingSessions = 1
	stack := newTestStack(t, limits, testAuthenticator, nil)
	firstClient := stack.dialClient(t)
	firstMarkers, err := connectip.NewSessionMarkerSet(4)
	if err != nil {
		t.Fatal(err)
	}
	first, err := firstClient.OpenSession(testContext(t), testRequest(testPeerID(6), "good", firstMarkers))
	if err != nil {
		t.Fatal(err)
	}

	secondClient := stack.dialClient(t)
	secondMarkers, err := connectip.NewSessionMarkerSet(4)
	if err != nil {
		t.Fatal(err)
	}
	_, err = secondClient.OpenSession(testContext(t), testRequest(testPeerID(7), "good", secondMarkers))
	assertResponseStatus(t, err, http.StatusServiceUnavailable)

	serverFirst, err := stack.server.Accept(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	waitDone(t, serverFirst.Done())
}

func TestOpenSessionCancellationAbortsRequestStream(t *testing.T) {
	entered := make(chan struct{})
	authenticate := func(ctx context.Context, _ AuthenticationContext, _ connectip.AuthRequest) (Authentication, error) {
		close(entered)
		<-ctx.Done()
		return Authentication{}, ctx.Err()
	}
	stack := newTestStack(t, DefaultLimits(), authenticate, nil)
	client := stack.dialClient(t)
	markers, err := connectip.NewSessionMarkerSet(4)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := client.OpenSession(ctx, testRequest(testPeerID(8), "good", markers))
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("authenticator was not called")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("OpenSession cancellation error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OpenSession remained blocked after cancellation")
	}
	acceptContext, cancelAccept := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelAccept()
	if accepted, err := stack.server.Accept(acceptContext); accepted != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled request was accepted: session=%v err=%v", accepted, err)
	}
}

func TestFailedAuthenticationUsesMasqueradeWithout233(t *testing.T) {
	var calls atomic.Int32
	headers := make(chan http.Header, 1)
	masquerade := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		headers <- request.Header.Clone()
		w.WriteHeader(connectip.SuccessStatus)
		_, _ = w.Write([]byte("not a CONNECT-IP success"))
	})
	stack := newTestStack(t, DefaultLimits(), testAuthenticator, masquerade)
	client := stack.dialClient(t)
	markers, err := connectip.NewSessionMarkerSet(64)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.OpenSession(testContext(t), testRequest(testPeerID(4), "bad", markers))
	assertResponseStatus(t, err, http.StatusNotFound)
	if calls.Load() != 1 {
		t.Fatalf("masquerade calls = %d, want 1", calls.Load())
	}
	masqueradeHeaders := <-headers
	for name := range masqueradeHeaders {
		if strings.HasPrefix(strings.ToLower(name), "hysteriaguard-") {
			t.Fatalf("masquerade received sensitive header %q", name)
		}
	}
	if value := masqueradeHeaders.Get(connectip.HeaderCapsuleProtocol); value != "" {
		t.Fatalf("masquerade received Capsule-Protocol %q", value)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if session, err := stack.server.Accept(ctx); !errors.Is(err, context.DeadlineExceeded) || session != nil {
		t.Fatalf("bad authentication reached accept queue: session=%v err=%v", session, err)
	}
}

func TestClientRequiresHTTPDatagramSetting(t *testing.T) {
	serverTLS, clientTLS := testTLSConfigs(t)
	udp := listenUDP(t)
	transport := &quic.Transport{Conn: udp}
	t.Cleanup(func() {
		_ = transport.Close()
		_ = udp.Close()
	})
	listener, err := transport.Listen(http3.ConfigureTLSConfig(serverTLS), &quic.Config{EnableDatagrams: false})
	if err != nil {
		t.Fatal(err)
	}
	h3server := &http3.Server{Handler: http.NotFoundHandler(), EnableDatagrams: false}
	serveDone := make(chan struct{})
	go func() {
		_ = h3server.ServeListener(listener)
		close(serveDone)
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		_ = h3server.Close()
		<-serveDone
	})

	clientUDP := listenUDP(t)
	clientTransport := &quic.Transport{Conn: clientUDP}
	t.Cleanup(func() {
		_ = clientTransport.Close()
		_ = clientUDP.Close()
	})
	_, err = DialClient(testContext(t), clientTransport, listener.Addr(), ClientConfig{TLSConfig: clientTLS})
	if !errors.Is(err, ErrDatagramsDisabled) {
		t.Fatalf("DialClient error = %v, want %v", err, ErrDatagramsDisabled)
	}
}

func TestClientStrictlyValidatesSuccessMetadata(t *testing.T) {
	serverTLS, clientTLS := testTLSConfigs(t)
	listener, transport, udp := rawHTTP3Server(t, serverTLS, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(connectip.SuccessStatus)
	}))
	defer func() {
		_ = transport.Close()
		_ = udp.Close()
	}()
	clientUDP := listenUDP(t)
	clientTransport := &quic.Transport{Conn: clientUDP}
	defer func() {
		_ = clientTransport.Close()
		_ = clientUDP.Close()
	}()
	client, err := DialClient(testContext(t), clientTransport, listener.Addr(), ClientConfig{TLSConfig: clientTLS})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	markers, err := connectip.NewSessionMarkerSet(4)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.OpenSession(testContext(t), testRequest(testPeerID(5), "good", markers))
	var responseErr *ResponseError
	if !errors.As(err, &responseErr) || responseErr.StatusCode != connectip.SuccessStatus || !errors.Is(err, connectip.ErrMalformed) {
		t.Fatalf("malformed success error = %v", err)
	}
}

type testStack struct {
	server     *Server
	clientTLS  *tls.Config
	serverUDP  *net.UDPConn
	serverQUIC *quic.Transport
}

func newTestStack(t *testing.T, limits Limits, authenticate AuthenticateFunc, masquerade http.Handler) *testStack {
	t.Helper()
	serverTLS, clientTLS := testTLSConfigs(t)
	udp := listenUDP(t)
	transport := &quic.Transport{Conn: udp}
	server, err := ListenServer(transport, ServerConfig{
		TLSConfig:    serverTLS,
		Authority:    testAuthority,
		Limits:       limits,
		Authenticate: authenticate,
		Masquerade:   masquerade,
	})
	if err != nil {
		t.Fatal(err)
	}
	stack := &testStack{server: server, clientTLS: clientTLS, serverUDP: udp, serverQUIC: transport}
	t.Cleanup(func() {
		_ = server.Close()
		_ = transport.Close()
		_ = udp.Close()
	})
	return stack
}

func (s *testStack) dialClient(t *testing.T) *Client {
	t.Helper()
	udp := listenUDP(t)
	transport := &quic.Transport{Conn: udp}
	client, err := DialClient(testContext(t), transport, s.server.Addr(), ClientConfig{TLSConfig: s.clientTLS})
	if err != nil {
		_ = transport.Close()
		_ = udp.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = transport.Close()
		_ = udp.Close()
	})
	return client
}

func rawHTTP3Server(t *testing.T, tlsConfig *tls.Config, handler http.Handler) (*quic.Listener, *quic.Transport, *net.UDPConn) {
	t.Helper()
	udp := listenUDP(t)
	transport := &quic.Transport{Conn: udp}
	listener, err := transport.Listen(http3.ConfigureTLSConfig(tlsConfig), &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	server := &http3.Server{Handler: handler, EnableDatagrams: true}
	done := make(chan struct{})
	go func() {
		_ = server.ServeListener(listener)
		close(done)
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		_ = server.Close()
		<-done
	})
	return listener, transport, udp
}

func testAuthenticator(_ context.Context, _ AuthenticationContext, request connectip.AuthRequest) (Authentication, error) {
	if request.Auth != "good" {
		return Authentication{}, ErrAuthentication
	}
	return Authentication{PeerID: request.PeerID, ReceiveBandwidth: connectip.BandwidthResponse{Auto: true}}, nil
}

func testRequest(peerID connectip.PeerID, token string, markers connectip.SessionMarkerClaimer) RequestConfig {
	return RequestConfig{
		Authority: testAuthority,
		Auth: connectip.AuthRequest{
			PeerID:           peerID,
			Auth:             token,
			ReceiveBandwidth: 1_000_000,
		},
		SessionMarkers: markers,
	}
}

func testPeerID(seed byte) connectip.PeerID {
	var peerID connectip.PeerID
	for index := range peerID {
		peerID[index] = seed + byte(index)
	}
	return peerID
}

func assertResponseStatus(t *testing.T, err error, status int) {
	t.Helper()
	var responseErr *ResponseError
	if !errors.As(err, &responseErr) || responseErr.StatusCode != status {
		t.Fatalf("response error = %v, want status %d", err, status)
	}
}

func waitDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for close")
	}
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func listenUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func testTLSConfigs(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: testAuthority},
		DNSNames:     []string{testAuthority},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	server := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: privateKey}},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    roots,
	}
	client := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      roots,
		ServerName:   testAuthority,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: privateKey}},
	}
	return server, client
}
