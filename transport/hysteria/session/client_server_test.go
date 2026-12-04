package session

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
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
	if err := clientSession.ProbeInnerPacketSize(testContext(t), 63); err != nil {
		t.Fatalf("small PMTU probe: %v", err)
	}
	probeContext, cancelProbe := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelProbe()
	if packet, err := serverSession.ReceivePacket(probeContext); packet != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("probe was injected as an IP packet: packet=%x err=%v", packet, err)
	}
	var tooLarge *quic.DatagramTooLargeError
	if err := clientSession.ProbeInnerPacketSize(testContext(t), DefaultMaxPacketBytes-probePackerSafetyMargin); !errors.As(err, &tooLarge) {
		t.Fatalf("oversized PMTU probe error = %v, want DatagramTooLargeError", err)
	}

	packets := [][]byte{
		testIPv4Packet([]byte("v4 payload")),
		testIPv6Packet([]byte("v6 payload")),
		testIPv4PacketProtocol(connectip.IPProtocolICMP, []byte("icmpv4 payload")),
		testIPv6PacketProtocol(connectip.IPProtocolICMPv6, []byte("icmpv6 payload")),
		testIPv4PacketProtocol(253, []byte("experimental v4 payload")),
		testIPv6PacketProtocol(253, []byte("experimental v6 payload")),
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

	// Sessions exclusively own their QUIC connection. Replacement sessions
	// are established on a freshly dialed connection.
	replacementClient := stack.dialClient(t)
	replacement, err := replacementClient.OpenSession(testContext(t), request)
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

func TestProbeCeilingIsDeliverableWithMaximumConnectionID(t *testing.T) {
	stack := newTestStackWithTransportConfig(t, 20, &quic.Config{
		InitialPacketSize:       1452,
		DisablePathMTUDiscovery: true,
	})
	client := stack.dialClient(t)
	markers, err := connectip.NewSessionMarkerSet(4)
	if err != nil {
		t.Fatal(err)
	}
	clientSession, err := client.OpenSession(testContext(t), testRequest(testPeerID(19), "good", markers))
	if err != nil {
		t.Fatal(err)
	}
	serverSession, err := stack.server.Accept(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	sizeError, err := clientSession.CurrentDatagramSizeError()
	if err != nil {
		t.Fatal(err)
	}
	if outer := clientSession.ProbeOuterPacketCeiling(sizeError); outer != 1452 {
		t.Fatalf("current outer packet estimate = %d, want 1452", outer)
	}

	var tooLarge *quic.DatagramTooLargeError
	if err := clientSession.ProbeInnerPacketSize(testContext(t), DefaultMaxPacketBytes-probePackerSafetyMargin); !errors.As(err, &tooLarge) {
		t.Fatalf("oversized probe error = %v, want DatagramTooLargeError", err)
	}
	innerCeiling := clientSession.ProbeInnerPacketCeiling(tooLarge)
	if innerCeiling <= 0 {
		t.Fatalf("inner probe ceiling = %d", innerCeiling)
	}
	if err := clientSession.ProbeInnerPacketSize(testContext(t), innerCeiling); err != nil {
		t.Fatalf("safe ceiling probe: %v", err)
	}

	packet := testIPv6Packet(make([]byte, innerCeiling-40))
	if len(packet) != innerCeiling {
		t.Fatalf("test packet length = %d, want %d", len(packet), innerCeiling)
	}
	if err := clientSession.SendPacket(testContext(t), packet); err != nil {
		t.Fatalf("send real packet at conservative ceiling: %v", err)
	}
	wire, err := serverSession.ReceivePacket(testContext(t))
	if err != nil {
		t.Fatalf("receive real packet at conservative ceiling: %v", err)
	}
	if !reflect.DeepEqual(wire, packet) {
		t.Fatalf("packet at conservative ceiling differs: got len %d, want len %d", len(wire), len(packet))
	}
	minimumIPv6 := testIPv6Packet(make([]byte, 1280-40))
	if err := clientSession.SendPacket(testContext(t), minimumIPv6); err != nil {
		t.Fatalf("send 1280-byte Context ID 0 packet: %v", err)
	}
	if got, err := serverSession.ReceivePacket(testContext(t)); err != nil || !reflect.DeepEqual(got, minimumIPv6) {
		t.Fatalf("1280-byte Context ID 0 loopback: got len %d, err %v", len(got), err)
	}
	_ = clientSession.Close()
	waitDone(t, serverSession.Done())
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
	originalRaw := append([]byte(nil), tlsState.PeerCertificates[0].Raw...)
	originalSPKI := append([]byte(nil), tlsState.PeerCertificates[0].RawSubjectPublicKeyInfo...)
	originalName := tlsState.PeerCertificates[0].Subject.CommonName
	tlsState.PeerCertificates[0].Raw[0] ^= 0xff
	tlsState.PeerCertificates[0].RawSubjectPublicKeyInfo[0] ^= 0xff
	tlsState.PeerCertificates[0].Subject.CommonName = "mutated"
	if len(tlsState.VerifiedChains) == 0 || len(tlsState.VerifiedChains[0]) == 0 {
		t.Fatal("authentication callback did not expose verified client chain")
	}
	tlsState.VerifiedChains[0][0].Subject.CommonName = "mutated-chain"
	secondSnapshot := connection.TLSConnectionState()
	if !reflect.DeepEqual(secondSnapshot.PeerCertificates[0].Raw, originalRaw) ||
		!reflect.DeepEqual(secondSnapshot.PeerCertificates[0].RawSubjectPublicKeyInfo, originalSPKI) ||
		secondSnapshot.PeerCertificates[0].Subject.CommonName != originalName ||
		secondSnapshot.VerifiedChains[0][0].Subject.CommonName != originalName ||
		secondSnapshot.PeerCertificates[0] != secondSnapshot.VerifiedChains[0][0] {
		t.Fatal("AuthenticationContext certificate snapshot aliases caller mutations")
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

func TestMasqueradeRoutesOrdinaryAndInvalidRequests(t *testing.T) {
	var authCalls atomic.Int32
	authenticate := func(ctx context.Context, connection AuthenticationContext, request connectip.AuthRequest) (Authentication, error) {
		authCalls.Add(1)
		return testAuthenticator(ctx, connection, request)
	}
	headers := make(chan http.Header, 5)
	masquerade := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		headers <- request.Header.Clone()
		w.WriteHeader(connectip.SuccessStatus)
	})
	stack := newTestStack(t, DefaultLimits(), authenticate, masquerade)

	h3transport := &http3.Transport{TLSClientConfig: stack.clientTLS.Clone(), EnableDatagrams: false}
	t.Cleanup(func() { _ = h3transport.Close() })
	ordinary, err := http.NewRequestWithContext(testContext(t), http.MethodGet, "https://"+stack.server.Addr().String()+"/ordinary", nil)
	if err != nil {
		t.Fatal(err)
	}
	addSensitiveTestHeaders(ordinary.Header)
	response, err := h3transport.RoundTrip(ordinary)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("ordinary masquerade status = %d, want %d", response.StatusCode, http.StatusNotFound)
	}
	_ = response.Body.Close()

	for _, test := range []struct {
		name            string
		enableDatagrams bool
		path            string
		protocol        string
		contentType     bool
	}{
		{name: "missing DATAGRAM settings", path: connectip.DefaultPath},
		{name: "unknown path", enableDatagrams: true, path: "/unknown"},
		{name: "forbidden request content header", enableDatagrams: true, path: connectip.DefaultPath, contentType: true},
		{name: "different extended CONNECT protocol", path: connectip.DefaultPath, protocol: "connect-udp"},
	} {
		t.Run(test.name, func(t *testing.T) {
			status := rawConnectStatus(t, stack, test.enableDatagrams, test.path, test.protocol, test.contentType)
			if status != http.StatusNotFound {
				t.Fatalf("masquerade status = %d, want %d", status, http.StatusNotFound)
			}
		})
	}
	if authCalls.Load() != 0 {
		t.Fatalf("invalid or ordinary requests invoked authenticator %d times", authCalls.Load())
	}
	for range 5 {
		masqueradeHeaders := <-headers
		for name := range masqueradeHeaders {
			if isSensitiveMasqueradeHeader(name) {
				t.Fatalf("masquerade received sensitive header %q", name)
			}
		}
		for _, name := range []string{
			connectip.HeaderAuth, connectip.HeaderPeerID, connectip.HeaderCapsuleProtocol,
			"Authorization", "Proxy-Authorization", "Cookie", "X-API-Key",
		} {
			if values := masqueradeHeaders.Values(name); len(values) != 0 {
				t.Fatalf("masquerade received %s: %q", name, values)
			}
		}
	}
}

func TestServerAllowsUnpinnedAuthority(t *testing.T) {
	stack := newTestStackWithAuthority(t, "", DefaultLimits(), testAuthenticator, nil)
	client := stack.dialClient(t)
	markers, err := connectip.NewSessionMarkerSet(4)
	if err != nil {
		t.Fatal(err)
	}
	clientSession, err := client.OpenSession(testContext(t), testRequest(testPeerID(10), "good", markers))
	if err != nil {
		t.Fatal(err)
	}
	serverSession, err := stack.server.Accept(testContext(t))
	if err != nil {
		t.Fatal(err)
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
	if !errors.Is(err, ErrClosed) {
		t.Fatalf("reusing an exclusively owned connection: %v", err)
	}
}

func TestConnectionAttemptReservationPrecedesAuthentication(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	authenticate := func(ctx context.Context, connection AuthenticationContext, request connectip.AuthRequest) (Authentication, error) {
		if calls.Add(1) == 1 {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return Authentication{}, ctx.Err()
			}
		}
		return testAuthenticator(ctx, connection, request)
	}
	stack := newTestStack(t, DefaultLimits(), authenticate, nil)
	client := stack.dialClient(t)
	markers, err := connectip.NewSessionMarkerSet(8)
	if err != nil {
		t.Fatal(err)
	}
	request := testRequest(testPeerID(12), "good", markers)
	firstResult := make(chan struct {
		session *Session
		err     error
	}, 1)
	go func() {
		session, err := client.OpenSession(testContext(t), request)
		firstResult <- struct {
			session *Session
			err     error
		}{session: session, err: err}
	}()
	waitDone(t, entered)
	_, err = client.OpenSession(testContext(t), request)
	assertResponseStatus(t, err, http.StatusNotFound)
	if calls.Load() != 1 {
		t.Fatalf("duplicate attempt invoked authenticator %d times", calls.Load())
	}
	close(release)
	first := <-firstResult
	if first.err != nil {
		t.Fatal(first.err)
	}
	serverSession, err := stack.server.Accept(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = first.session.Close()
	waitDone(t, serverSession.Done())
}

func TestGlobalAuthenticationConcurrencyBound(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxConcurrentAuthentications = 1
	entered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var calls atomic.Int32
	authenticate := func(ctx context.Context, connection AuthenticationContext, request connectip.AuthRequest) (Authentication, error) {
		call := calls.Add(1)
		if call == 1 {
			close(entered)
			select {
			case <-releaseFirst:
			case <-ctx.Done():
				return Authentication{}, ctx.Err()
			}
		}
		return testAuthenticator(ctx, connection, request)
	}
	type masqueradeObservation struct {
		header             http.Header
		bodyIsEmpty        bool
		getBodyIsNil       bool
		contentLength      int64
		transferEncodings  int
		hasTrailer         bool
		hasParsedBodyState bool
	}
	const (
		churnConnections = 3
		streamsPerConn   = 4
		churnRequests    = churnConnections * streamsPerConn
	)
	observations := make(chan masqueradeObservation, churnRequests)
	masquerade := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		observations <- masqueradeObservation{
			header:             request.Header.Clone(),
			bodyIsEmpty:        request.Body == http.NoBody,
			getBodyIsNil:       request.GetBody == nil,
			contentLength:      request.ContentLength,
			transferEncodings:  len(request.TransferEncoding),
			hasTrailer:         request.Trailer != nil,
			hasParsedBodyState: request.Form != nil || request.PostForm != nil || request.MultipartForm != nil,
		}
		w.WriteHeader(connectip.SuccessStatus)
	})
	stack := newTestStack(t, limits, authenticate, masquerade)
	firstClient := stack.dialClient(t)
	churnClients := make([]*Client, 0, churnConnections)
	for range churnConnections {
		churnClients = append(churnClients, stack.dialClient(t))
	}
	type openResult struct {
		session *Session
		err     error
	}
	firstMarkers, err := connectip.NewSessionMarkerSet(4)
	if err != nil {
		t.Fatal(err)
	}
	firstResult := make(chan openResult, 1)
	go func() {
		session, err := firstClient.OpenSession(testContext(t), testRequest(testPeerID(13), "good", firstMarkers))
		firstResult <- openResult{session: session, err: err}
	}()
	waitDone(t, entered)

	churnMarkers, err := connectip.NewSessionMarkerSet(64)
	if err != nil {
		t.Fatal(err)
	}
	churnResults := make(chan error, churnRequests)
	for connectionIndex, client := range churnClients {
		request := testRequest(testPeerID(byte(20+connectionIndex)), "good", churnMarkers)
		for range streamsPerConn {
			go func() {
				_, err := client.OpenSession(testContext(t), request)
				churnResults <- err
			}()
		}
	}
	for range churnRequests {
		select {
		case err := <-churnResults:
			assertResponseStatus(t, err, http.StatusNotFound)
		case <-time.After(time.Second):
			t.Fatal("full authentication slot left a request waiting")
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("full authentication slot invoked authenticator %d times", calls.Load())
	}
	for range churnRequests {
		observation := <-observations
		for name := range observation.header {
			if isSensitiveMasqueradeHeader(name) {
				t.Fatalf("full-slot masquerade received sensitive header %q", name)
			}
		}
		if !observation.bodyIsEmpty || !observation.getBodyIsNil || observation.contentLength != 0 ||
			observation.transferEncodings != 0 || observation.hasTrailer || observation.hasParsedBodyState {
			t.Fatalf("full-slot masquerade retained tunnel body state: %#v", observation)
		}
	}

	close(releaseFirst)
	first := <-firstResult
	if first.err != nil {
		t.Fatal(first.err)
	}
	serverFirst, err := stack.server.Accept(testContext(t))
	if err != nil {
		t.Fatal(err)
	}

	retryRequest := testRequest(testPeerID(20), "good", churnMarkers)
	retry, err := churnClients[0].OpenSession(testContext(t), retryRequest)
	if err != nil {
		t.Fatalf("authentication resources did not recover after churn: %v", err)
	}
	serverRetry, err := stack.server.Accept(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("authenticator calls after recovery = %d, want 2", calls.Load())
	}
	_ = first.session.Close()
	_ = retry.Close()
	waitDone(t, serverFirst.Done())
	waitDone(t, serverRetry.Done())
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

func TestAcceptSkipsSessionClosedWhileQueued(t *testing.T) {
	stack := newTestStack(t, DefaultLimits(), testAuthenticator, nil)
	client := stack.dialClient(t)
	markers, err := connectip.NewSessionMarkerSet(4)
	if err != nil {
		t.Fatal(err)
	}
	clientSession, err := client.OpenSession(testContext(t), testRequest(testPeerID(15), "good", markers))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(stack.server.accepted) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(stack.server.accepted) == 0 {
		t.Fatal("server session was not queued")
	}
	stack.server.mu.Lock()
	var serverSession *Session
	for session := range stack.server.sessions {
		serverSession = session
		break
	}
	stack.server.mu.Unlock()
	_ = clientSession.Close()
	if serverSession != nil {
		waitDone(t, serverSession.Done())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if session, err := stack.server.Accept(ctx); session != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Accept returned closed queued session: session=%v err=%v", session, err)
	}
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
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		headers <- request.Header.Clone()
		w.WriteHeader(connectip.SuccessStatus)
		_, _ = w.Write([]byte("not a CONNECT-IP success"))
	}))
	t.Cleanup(backend.Close)
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	stack := newTestStack(t, DefaultLimits(), testAuthenticator, httputil.NewSingleHostReverseProxy(target))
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
	good, err := client.OpenSession(testContext(t), testRequest(testPeerID(4), "good", markers))
	if err != nil {
		t.Fatalf("retry after failed authentication: %v", err)
	}
	serverGood, err := stack.server.Accept(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = good.Close()
	waitDone(t, serverGood.Done())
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
	marker, err := connectip.NewSessionMarker()
	if err != nil {
		t.Fatal(err)
	}
	validHeaders, err := connectip.BuildSuccessResponseHeaders(connectip.AuthResponse{
		ReceiveBandwidth: connectip.BandwidthResponse{Auto: true},
		SessionMarker:    marker,
	}, connectip.CurrentVersion, connectip.DefaultMetadataLimits())
	if err != nil {
		t.Fatal(err)
	}
	listener, transport, udp := rawHTTP3Server(t, serverTLS, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for name, values := range validHeaders {
			w.Header()[name] = append([]string(nil), values...)
		}
		w.Header().Set("Content-Type", "application/octet-stream")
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
	server             *Server
	clientTLS          *tls.Config
	serverUDP          *net.UDPConn
	serverQUIC         *quic.Transport
	connectionIDLength int
	quicConfig         *quic.Config
}

func newTestStack(t *testing.T, limits Limits, authenticate AuthenticateFunc, masquerade http.Handler) *testStack {
	return newTestStackWithAuthority(t, testAuthority, limits, authenticate, masquerade)
}

func newTestStackWithTransportConfig(t *testing.T, connectionIDLength int, quicConfig *quic.Config) *testStack {
	return newTestStackWithOptions(t, testAuthority, DefaultLimits(), testAuthenticator, nil, connectionIDLength, quicConfig)
}

func newTestStackWithAuthority(t *testing.T, authority string, limits Limits, authenticate AuthenticateFunc, masquerade http.Handler) *testStack {
	return newTestStackWithOptions(t, authority, limits, authenticate, masquerade, 0, nil)
}

func newTestStackWithOptions(t *testing.T, authority string, limits Limits, authenticate AuthenticateFunc, masquerade http.Handler, connectionIDLength int, quicConfig *quic.Config) *testStack {
	t.Helper()
	serverTLS, clientTLS := testTLSConfigs(t)
	udp := listenUDP(t)
	transport := &quic.Transport{Conn: udp, ConnectionIDLength: connectionIDLength}
	server, err := ListenServer(transport, ServerConfig{
		TLSConfig:    serverTLS,
		QUICConfig:   quicConfig,
		Authority:    authority,
		Limits:       limits,
		Authenticate: authenticate,
		Masquerade:   masquerade,
	})
	if err != nil {
		t.Fatal(err)
	}
	stack := &testStack{server: server, clientTLS: clientTLS, serverUDP: udp, serverQUIC: transport, connectionIDLength: connectionIDLength, quicConfig: quicConfig}
	t.Cleanup(func() {
		_ = server.Close()
		_ = transport.Close()
		_ = udp.Close()
	})
	return stack
}

func addSensitiveTestHeaders(header http.Header) {
	if header.Get(connectip.HeaderAuth) == "" {
		header.Set(connectip.HeaderAuth, "secret")
	}
	if header.Get(connectip.HeaderPeerID) == "" {
		header.Set(connectip.HeaderPeerID, "secret-peer")
	}
	if header.Get(connectip.HeaderCapsuleProtocol) == "" {
		header.Set(connectip.HeaderCapsuleProtocol, connectip.CapsuleProtocolValue)
	}
	header.Set("Authorization", "Bearer secret")
	header.Set("Proxy-Authorization", "Basic secret")
	header.Set("Cookie", "session=secret")
	header.Set("X-API-Key", "secret")
}

func rawConnectStatus(t *testing.T, stack *testStack, enableDatagrams bool, path, protocol string, contentType bool) int {
	t.Helper()
	udp := listenUDP(t)
	transport := &quic.Transport{Conn: udp}
	defer func() {
		_ = transport.Close()
		_ = udp.Close()
	}()
	config := &quic.Config{EnableDatagrams: enableDatagrams, Allow0RTT: false}
	conn, err := transport.Dial(testContext(t), stack.server.Addr(), http3.ConfigureTLSConfig(stack.clientTLS), config)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
	h3conn := (&http3.Transport{EnableDatagrams: enableDatagrams}).NewClientConn(conn)
	select {
	case <-h3conn.ReceivedSettings():
	case <-testContext(t).Done():
		t.Fatal("timed out waiting for HTTP/3 settings")
	}
	requestHeaders, err := connectip.BuildRequestHeaders(connectip.AuthRequest{
		PeerID: testPeerID(11), Auth: "good", ReceiveBandwidth: 1_000_000,
	}, connectip.CurrentVersion, connectip.DefaultMetadataLimits())
	if err != nil {
		t.Fatal(err)
	}
	addSensitiveTestHeaders(requestHeaders)
	if contentType {
		requestHeaders.Set("Content-Type", "application/octet-stream")
	}
	if protocol == "" {
		protocol = connectip.Protocol
	}
	request := (&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: testAuthority, Path: path},
		Host:   testAuthority,
		Proto:  protocol,
		Header: requestHeaders,
	}).WithContext(testContext(t))
	stream, err := h3conn.OpenRequestStream(request.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.SendRequestHeader(request); err != nil {
		t.Fatal(err)
	}
	response, err := stream.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	return response.StatusCode
}

func (s *testStack) dialClient(t *testing.T) *Client {
	t.Helper()
	udp := listenUDP(t)
	transport := &quic.Transport{Conn: udp, ConnectionIDLength: s.connectionIDLength}
	client, err := DialClient(testContext(t), transport, s.server.Addr(), ClientConfig{TLSConfig: s.clientTLS, QUICConfig: s.quicConfig})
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

func TestPlainConnectMasqueradeStripsBody(t *testing.T) {
	bodyBytes := make(chan int, 1)
	s := &Server{
		config: ServerConfig{
			Masquerade: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				data, _ := io.ReadAll(r.Body)
				bodyBytes <- len(data)
				w.WriteHeader(http.StatusForbidden)
			}),
		},
	}
	req, err := http.NewRequest(http.MethodConnect, "https://example.com:443", strings.NewReader("tunnel-payload-must-not-leak"))
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.serveMasquerade(rec, req)
	if got := <-bodyBytes; got != 0 {
		t.Fatalf("plain CONNECT masquerade read %d body bytes, want 0", got)
	}
}
