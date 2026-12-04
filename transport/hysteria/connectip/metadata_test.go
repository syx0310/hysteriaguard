package connectip

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func testPeerID() PeerID {
	var id PeerID
	for i := range id {
		id[i] = byte(i)
	}
	return id
}

func testMarker(v byte) string {
	return base64.RawURLEncoding.EncodeToString(bytesRepeat(v, 32))
}

func bytesRepeat(v byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = v
	}
	return b
}

func TestRequestMetadataRoundTrip(t *testing.T) {
	limits := DefaultMetadataLimits()
	want := AuthRequest{
		PeerID:              testPeerID(),
		Auth:                "high-entropy-token",
		ReceiveBandwidth:    12_345_678,
		Padding:             "padding",
		MaxInnerPacketBytes: 1380,
	}
	header, err := BuildRequestHeaders(want, CurrentVersion, limits)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseRequestMetadata(RequestMetadata{
		Method:    http.MethodConnect,
		Protocol:  Protocol,
		Scheme:    "https",
		Path:      DefaultPath,
		Authority: "vpn.example",
		Header:    header,
	}, RequestExpectation{Authority: "vpn.example", Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("request mismatch: got %#v, want %#v", got, want)
	}
}

func TestRequestMetadataStrict(t *testing.T) {
	limits := DefaultMetadataLimits()
	header, err := BuildRequestHeaders(AuthRequest{PeerID: testPeerID()}, CurrentVersion, limits)
	if err != nil {
		t.Fatal(err)
	}
	valid := RequestMetadata{
		Method: http.MethodConnect, Protocol: Protocol, Scheme: "https",
		Path: DefaultPath, Authority: "vpn.example", Header: header,
	}
	expected := RequestExpectation{Authority: "vpn.example", Limits: limits}
	tests := map[string]func(*RequestMetadata){
		"method":        func(m *RequestMetadata) { m.Method = http.MethodGet },
		"protocol":      func(m *RequestMetadata) { m.Protocol = "connect-udp" },
		"scheme":        func(m *RequestMetadata) { m.Scheme = "http" },
		"path":          func(m *RequestMetadata) { m.Path = "/auth" },
		"authority":     func(m *RequestMetadata) { m.Authority = "other.example" },
		"capsule false": func(m *RequestMetadata) { m.Header.Set(HeaderCapsuleProtocol, "?0") },
		"version":       func(m *RequestMetadata) { m.Header.Set(HeaderVersion, "2") },
		"leading zero":  func(m *RequestMetadata) { m.Header.Set(HeaderCCRX, "01") },
		"duplicate": func(m *RequestMetadata) {
			m.Header[http.CanonicalHeaderKey(HeaderVersion)] = []string{CurrentVersion, CurrentVersion}
		},
		"duplicate auth": func(m *RequestMetadata) {
			m.Header[http.CanonicalHeaderKey(HeaderAuth)] = []string{"token-a", "token-b"}
		},
		"content length":    func(m *RequestMetadata) { m.Header.Set("Content-Length", "0") },
		"content type":      func(m *RequestMetadata) { m.Header.Set("Content-Type", "application/octet-stream") },
		"content encoding":  func(m *RequestMetadata) { m.Header.Set("Content-Encoding", "identity") },
		"transfer encoding": func(m *RequestMetadata) { m.Header.Set("Transfer-Encoding", "chunked") },
		"trailer":           func(m *RequestMetadata) { m.Header.Set("Trailer", "X-Foo") },
		"te":                func(m *RequestMetadata) { m.Header.Set("Te", "trailers") },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			m := valid
			m.Header = valid.Header.Clone()
			mutate(&m)
			if _, err := ParseRequestMetadata(m, expected); !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %v, want ErrMalformed", err)
			}
		})
	}
}

func TestRequestMetadataLimits(t *testing.T) {
	limits := DefaultMetadataLimits()
	limits.MaxAuthBytes = 3
	limits.MaxPaddingBytes = 3
	base := AuthRequest{PeerID: testPeerID()}
	for _, mutate := range []func(*AuthRequest){
		func(r *AuthRequest) { r.Auth = "four" },
		func(r *AuthRequest) { r.Padding = "four" },
	} {
		req := base
		mutate(&req)
		if _, err := BuildRequestHeaders(req, CurrentVersion, limits); !errors.Is(err, ErrLimitExceeded) {
			t.Fatalf("got %v, want ErrLimitExceeded", err)
		}
	}
}

func TestMetadataLimitsAbsoluteBounds(t *testing.T) {
	maximum := MetadataLimits{
		MaxAuthBytes:      AbsoluteMaxAuthBytes,
		MaxPaddingBytes:   AbsoluteMaxPaddingBytes,
		MaxSessionMarkers: AbsoluteMaxSessionMarkers,
	}
	if err := maximum.Validate(); err != nil {
		t.Fatalf("absolute metadata limits rejected: %v", err)
	}
	for name, limits := range map[string]MetadataLimits{
		"auth":    {MaxAuthBytes: AbsoluteMaxAuthBytes + 1, MaxSessionMarkers: 1},
		"padding": {MaxPaddingBytes: AbsoluteMaxPaddingBytes + 1, MaxSessionMarkers: 1},
		"markers": {MaxSessionMarkers: AbsoluteMaxSessionMarkers + 1},
	} {
		t.Run(name, func(t *testing.T) {
			if err := limits.Validate(); !errors.Is(err, ErrLimitExceeded) {
				t.Fatalf("Validate() error = %v, want ErrLimitExceeded", err)
			}
		})
	}
	if _, err := NewSessionMarkerSet(AbsoluteMaxSessionMarkers); err != nil {
		t.Fatalf("absolute marker set limit rejected: %v", err)
	}
	if _, err := NewSessionMarkerSet(AbsoluteMaxSessionMarkers + 1); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("oversized marker set error = %v, want ErrLimitExceeded", err)
	}
}

func FuzzMetadataLimitsValidate(f *testing.F) {
	f.Add(0, 0, 1)
	f.Add(AbsoluteMaxAuthBytes, AbsoluteMaxPaddingBytes, AbsoluteMaxSessionMarkers)
	f.Add(AbsoluteMaxAuthBytes+1, AbsoluteMaxPaddingBytes+1, AbsoluteMaxSessionMarkers+1)
	f.Add(-1, -1, -1)
	f.Fuzz(func(t *testing.T, auth, padding, markers int) {
		limits := MetadataLimits{MaxAuthBytes: auth, MaxPaddingBytes: padding, MaxSessionMarkers: markers}
		err := limits.Validate()
		valid := auth >= 0 && auth <= AbsoluteMaxAuthBytes && padding >= 0 && padding <= AbsoluteMaxPaddingBytes &&
			markers > 0 && markers <= AbsoluteMaxSessionMarkers
		if (err == nil) != valid {
			t.Fatalf("Validate() error = %v, valid = %t, limits = %#v", err, valid, limits)
		}
	})
}

func TestUnpinnedAuthorityStillRequiresRequestAuthority(t *testing.T) {
	header, err := BuildRequestHeaders(AuthRequest{PeerID: testPeerID()}, CurrentVersion, DefaultMetadataLimits())
	if err != nil {
		t.Fatal(err)
	}
	_, err = ParseRequestMetadata(RequestMetadata{
		Method: http.MethodConnect, Protocol: Protocol, Scheme: "https",
		Path: DefaultPath, Authority: "", Header: header,
	}, RequestExpectation{Authority: "", Limits: DefaultMetadataLimits()})
	if !errors.Is(err, ErrMalformed) {
		t.Fatalf("missing request authority error = %v", err)
	}
}

func TestSuccessResponsePredicateAndReplay(t *testing.T) {
	limits := DefaultMetadataLimits()
	marker := testMarker(1)
	header, err := BuildSuccessResponseHeaders(AuthResponse{
		ReceiveBandwidth: BandwidthResponse{BytesPerSecond: 1_000_000},
		SessionMarker:    marker,
	}, CurrentVersion, limits)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := NewSessionMarkerSet(2)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ValidateSuccessResponse(ResponseMetadata{Status: SuccessStatus, Header: header}, CurrentVersion, limits, sessions)
	if err != nil {
		t.Fatal(err)
	}
	if got.SessionMarker != marker || got.ReceiveBandwidth.BytesPerSecond != 1_000_000 {
		t.Fatalf("unexpected response: %#v", got)
	}
	if _, err := ValidateSuccessResponse(ResponseMetadata{Status: SuccessStatus, Header: header}, CurrentVersion, limits, sessions); !errors.Is(err, ErrSessionReplay) {
		t.Fatalf("replay got %v, want ErrSessionReplay", err)
	}
	if _, err := ValidateSuccessResponse(ResponseMetadata{Status: http.StatusOK, Header: header}, CurrentVersion, limits, sessions); !errors.Is(err, ErrMalformed) {
		t.Fatalf("ordinary 200 got %v, want ErrMalformed", err)
	}
}

func TestSuccessResponseRequiresEveryPredicate(t *testing.T) {
	limits := DefaultMetadataLimits()
	header, err := BuildSuccessResponseHeaders(AuthResponse{
		ReceiveBandwidth: BandwidthResponse{Auto: true},
		SessionMarker:    testMarker(2),
	}, CurrentVersion, limits)
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(http.Header){
		"capsule":   func(h http.Header) { h.Del(HeaderCapsuleProtocol) },
		"version":   func(h http.Header) { h.Set(HeaderVersion, "2") },
		"bandwidth": func(h http.Header) { h.Set(HeaderCCRX, "AUTO") },
		"session":   func(h http.Header) { h.Set(HeaderSession, "not_base64!") },
		"duplicate": func(h http.Header) {
			key := http.CanonicalHeaderKey(HeaderSession)
			h[key] = append(h[key], testMarker(3))
		},
		"content length":    func(h http.Header) { h.Set("Content-Length", "0") },
		"content type":      func(h http.Header) { h.Set("Content-Type", "application/octet-stream") },
		"content encoding":  func(h http.Header) { h.Set("Content-Encoding", "identity") },
		"transfer encoding": func(h http.Header) { h.Set("Transfer-Encoding", "chunked") },
		"trailer":           func(h http.Header) { h.Set("Trailer", "X-Foo") },
		"te":                func(h http.Header) { h.Set("Te", "trailers") },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			h := header.Clone()
			mutate(h)
			sessions, _ := NewSessionMarkerSet(1)
			if _, err := ValidateSuccessResponse(ResponseMetadata{Status: SuccessStatus, Header: h}, CurrentVersion, limits, sessions); !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %v, want ErrMalformed", err)
			}
		})
	}
}

func TestSessionMarkerSetBoundedAndConcurrent(t *testing.T) {
	sessions, err := NewSessionMarkerSet(1)
	if err != nil {
		t.Fatal(err)
	}
	marker := testMarker(4)
	const workers = 32
	var wg sync.WaitGroup
	results := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- sessions.ClaimSessionMarker(marker)
		}()
	}
	wg.Wait()
	close(results)
	success, replay := 0, 0
	for err := range results {
		switch {
		case err == nil:
			success++
		case errors.Is(err, ErrSessionReplay):
			replay++
		default:
			t.Fatalf("unexpected claim result: %v", err)
		}
	}
	if success != 1 || replay != workers-1 {
		t.Fatalf("success=%d replay=%d", success, replay)
	}
	if err := sessions.ClaimSessionMarker(testMarker(5)); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("full set got %v, want ErrLimitExceeded", err)
	}
}

func TestSessionMarkerSetExpiresPastCapacity(t *testing.T) {
	now := time.Unix(1_000, 0)
	sessions, err := NewSessionMarkerSetWithOptions(SessionMarkerSetOptions{
		MaxEntries: 2,
		TTL:        time.Minute,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sessions.ClaimSessionMarker(testMarker(10)); err != nil {
		t.Fatal(err)
	}
	if err := sessions.ClaimSessionMarker(testMarker(11)); err != nil {
		t.Fatal(err)
	}
	if err := sessions.ClaimSessionMarker(testMarker(12)); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("unexpired full set got %v, want ErrLimitExceeded", err)
	}
	now = now.Add(time.Minute)
	for _, marker := range []string{testMarker(12), testMarker(13), testMarker(14), testMarker(15)} {
		if err := sessions.ClaimSessionMarker(marker); err != nil {
			t.Fatalf("claim after expiry: %v", err)
		}
		now = now.Add(time.Minute)
	}
}

func TestSessionMarkerSetUnexpiredReplayAndClockRollback(t *testing.T) {
	now := time.Unix(2_000, 0)
	sessions, err := NewSessionMarkerSetWithOptions(SessionMarkerSetOptions{
		MaxEntries: 2,
		TTL:        time.Minute,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	marker := testMarker(20)
	if err := sessions.ClaimSessionMarker(marker); err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Second)
	if err := sessions.ClaimSessionMarker(marker); !errors.Is(err, ErrSessionReplay) {
		t.Fatalf("unexpired replay got %v, want ErrSessionReplay", err)
	}
	now = now.Add(-time.Hour)
	if err := sessions.ClaimSessionMarker(marker); !errors.Is(err, ErrSessionReplay) {
		t.Fatalf("replay after clock rollback got %v, want ErrSessionReplay", err)
	}
	if err := sessions.ClaimSessionMarker(testMarker(21)); err != nil {
		t.Fatalf("new marker after clock rollback: %v", err)
	}
	now = time.Unix(2_000, 0).Add(59 * time.Second)
	if err := sessions.ClaimSessionMarker(marker); !errors.Is(err, ErrSessionReplay) {
		t.Fatalf("early replay after clock recovery got %v, want ErrSessionReplay", err)
	}
	now = time.Unix(2_000, 0).Add(time.Minute)
	if err := sessions.ClaimSessionMarker(marker); err != nil {
		t.Fatalf("claim at expiry: %v", err)
	}
}

func TestSessionMarkerSetZeroClockStillClampsRollback(t *testing.T) {
	now := time.Time{}
	sessions, err := NewSessionMarkerSetWithOptions(SessionMarkerSetOptions{
		MaxEntries: 2,
		TTL:        time.Minute,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sessions.ClaimSessionMarker(testMarker(22)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(-time.Hour)
	if err := sessions.ClaimSessionMarker(testMarker(23)); err != nil {
		t.Fatal(err)
	}
	if !sessions.clockSet || !sessions.lastNow.Equal(time.Time{}) {
		t.Fatalf("effective clock moved backward from zero: set=%t now=%v", sessions.clockSet, sessions.lastNow)
	}
	if err := sessions.ClaimSessionMarker(testMarker(22)); !errors.Is(err, ErrSessionReplay) {
		t.Fatalf("replay after zero-clock rollback got %v, want ErrSessionReplay", err)
	}
}

func TestSessionMarkerShape(t *testing.T) {
	marker, err := NewSessionMarker()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(marker)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("invalid generated marker %q: %v", marker, err)
	}
	for _, marker := range []string{"", base64.RawURLEncoding.EncodeToString(bytesRepeat(1, 15)), strings.Repeat("!", 32)} {
		if err := validateSessionMarker(marker); !errors.Is(err, ErrMalformed) {
			t.Fatalf("marker %q got %v", marker, err)
		}
	}
}
