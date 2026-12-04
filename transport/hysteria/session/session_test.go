package session

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/fec"
)

func TestLimits(t *testing.T) {
	defaults, err := normalizeLimits(Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if defaults != DefaultLimits() {
		t.Fatalf("zero limits normalized to %#v, want %#v", defaults, DefaultLimits())
	}

	valid := DefaultLimits()
	valid.MaxPacketBytes = 20
	valid.MaxDatagramBytes = 21
	if err := valid.Validate(); err != nil {
		t.Fatalf("exact Context ID boundary rejected: %v", err)
	}
	absolute := DefaultLimits()
	absolute.MaxDatagramBytes = AbsoluteMaxDatagramBytes
	absolute.MaxPacketBytes = AbsoluteMaxPacketBytes
	absolute.MaxIPv6ExtensionHeaders = AbsoluteMaxIPv6ExtensionHeaders
	absolute.MaxHeaderBytes = AbsoluteMaxHeaderBytes
	absolute.MaxPendingSessions = AbsoluteMaxPendingSessions
	absolute.MaxPendingCapsules = AbsoluteMaxPendingCapsules
	absolute.MaxConcurrentAuthentications = AbsoluteMaxConcurrentAuthentications
	if err := absolute.Validate(); err != nil {
		t.Fatalf("absolute session limits rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*Limits)
	}{
		{"packet exceeds datagram", func(l *Limits) { l.MaxPacketBytes = l.MaxDatagramBytes }},
		{"zero datagram", func(l *Limits) { l.MaxDatagramBytes = 0 }},
		{"negative extensions", func(l *Limits) { l.MaxIPv6ExtensionHeaders = -1 }},
		{"zero headers", func(l *Limits) { l.MaxHeaderBytes = 0 }},
		{"zero pending", func(l *Limits) { l.MaxPendingSessions = 0 }},
		{"zero pending capsules", func(l *Limits) { l.MaxPendingCapsules = 0 }},
		{"zero authentication concurrency", func(l *Limits) { l.MaxConcurrentAuthentications = 0 }},
		{"invalid metadata", func(l *Limits) { l.Metadata.MaxSessionMarkers = 0 }},
		{"invalid capsules", func(l *Limits) { l.Capsule.MaxUnknownPayload = l.Capsule.MaxPayloadBytes + 1 }},
		{"datagram absolute maximum", func(l *Limits) { l.MaxDatagramBytes = AbsoluteMaxDatagramBytes + 1 }},
		{"extension absolute maximum", func(l *Limits) { l.MaxIPv6ExtensionHeaders = AbsoluteMaxIPv6ExtensionHeaders + 1 }},
		{"header absolute maximum", func(l *Limits) { l.MaxHeaderBytes = AbsoluteMaxHeaderBytes + 1 }},
		{"pending session absolute maximum", func(l *Limits) { l.MaxPendingSessions = AbsoluteMaxPendingSessions + 1 }},
		{"pending capsule absolute maximum", func(l *Limits) { l.MaxPendingCapsules = AbsoluteMaxPendingCapsules + 1 }},
		{"authentication absolute maximum", func(l *Limits) { l.MaxConcurrentAuthentications = AbsoluteMaxConcurrentAuthentications + 1 }},
		{"metadata absolute maximum", func(l *Limits) { l.Metadata.MaxAuthBytes = connectip.AbsoluteMaxAuthBytes + 1 }},
		{"capsule absolute maximum", func(l *Limits) { l.Capsule.MaxPayloadBytes = connectip.AbsoluteMaxCapsulePayloadBytes + 1 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			limits := DefaultLimits()
			test.mutate(&limits)
			if err := limits.Validate(); err == nil {
				t.Fatal("invalid limits accepted")
			}
		})
	}
}

func FuzzLimitsValidate(f *testing.F) {
	f.Add(DefaultMaxDatagramBytes, DefaultMaxPacketBytes, DefaultMaxIPv6ExtensionHeaders, DefaultMaxHeaderBytes, DefaultMaxPendingSessions, DefaultMaxPendingCapsules, DefaultMaxConcurrentAuthentications)
	f.Add(AbsoluteMaxDatagramBytes, AbsoluteMaxPacketBytes, AbsoluteMaxIPv6ExtensionHeaders, AbsoluteMaxHeaderBytes, AbsoluteMaxPendingSessions, AbsoluteMaxPendingCapsules, AbsoluteMaxConcurrentAuthentications)
	f.Add(AbsoluteMaxDatagramBytes+1, AbsoluteMaxPacketBytes+1, AbsoluteMaxIPv6ExtensionHeaders+1, AbsoluteMaxHeaderBytes+1, AbsoluteMaxPendingSessions+1, AbsoluteMaxPendingCapsules+1, AbsoluteMaxConcurrentAuthentications+1)
	f.Add(-1, -1, -1, -1, -1, -1, -1)
	f.Fuzz(func(t *testing.T, datagram, packet, extensions, headers, pendingSessions, pendingCapsules, concurrentAuth int) {
		limits := DefaultLimits()
		limits.MaxDatagramBytes = datagram
		limits.MaxPacketBytes = packet
		limits.MaxIPv6ExtensionHeaders = extensions
		limits.MaxHeaderBytes = headers
		limits.MaxPendingSessions = pendingSessions
		limits.MaxPendingCapsules = pendingCapsules
		limits.MaxConcurrentAuthentications = concurrentAuth
		err := limits.Validate()
		valid := datagram > 0 && datagram <= AbsoluteMaxDatagramBytes &&
			packet > 0 && packet <= AbsoluteMaxPacketBytes && packet <= datagram-1 &&
			extensions >= 0 && extensions <= AbsoluteMaxIPv6ExtensionHeaders &&
			headers > 0 && headers <= AbsoluteMaxHeaderBytes &&
			pendingSessions > 0 && pendingSessions <= AbsoluteMaxPendingSessions &&
			pendingCapsules > 0 && pendingCapsules <= AbsoluteMaxPendingCapsules &&
			concurrentAuth > 0 && concurrentAuth <= AbsoluteMaxConcurrentAuthentications
		if (err == nil) != valid {
			t.Fatalf("Validate() error = %v, valid = %t, limits = %#v", err, valid, limits)
		}
	})
}

func TestQUICConfigDisablesZeroRTTWithoutMutatingCaller(t *testing.T) {
	original := &quic.Config{Allow0RTT: true, EnableDatagrams: false}
	cloned := cloneQUICConfig(original)
	if !original.Allow0RTT || original.EnableDatagrams {
		t.Fatalf("caller QUIC config mutated: %#v", original)
	}
	if cloned.Allow0RTT || !cloned.EnableDatagrams {
		t.Fatalf("session QUIC config = %#v", cloned)
	}
}

func TestMasqueradeWriterNeverEmits233(t *testing.T) {
	recorder := &statusRecorder{header: make(http.Header)}
	writer := &noSuccessResponseWriter{ResponseWriter: recorder}
	writer.WriteHeader(http.StatusEarlyHints)
	writer.WriteHeader(connectip.SuccessStatus)
	writer.WriteHeader(http.StatusOK)
	if !reflect.DeepEqual(recorder.statuses, []int{http.StatusEarlyHints, http.StatusNotFound}) {
		t.Fatalf("masquerade statuses = %v", recorder.statuses)
	}
}

func TestSessionPacketValidationAndOwnership(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxPacketBytes = 128
	limits.MaxDatagramBytes = 129
	stream := newFakeStream()
	session, err := newSession(nil, stream, limits, connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	session.start()

	packet := testIPv4Packet([]byte{1, 2, 3, 4})
	original := append([]byte(nil), packet...)
	if err := session.SendPacket(context.Background(), packet); err != nil {
		t.Fatal(err)
	}
	packet[0] = 0
	if got := <-stream.sent; string(got[1:]) != string(original) {
		t.Fatalf("send buffer aliases caller: got %x, want %x", got[1:], original)
	}

	unknown, err := connectip.AppendDatagram(nil, 7, []byte("ignored"), 16)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := connectip.AppendIPDatagram(nil, original, limits.MaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	stream.received <- unknown
	stream.received <- valid
	received, err := session.ReceivePacket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	valid[1] ^= 0xff
	if string(received) != string(original) {
		t.Fatalf("receive buffer aliases transport: got %x, want %x", received, original)
	}

	malformed, err := connectip.AppendIPDatagram(nil, []byte{0x45}, limits.MaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	validAfterMalformed, err := connectip.AppendIPDatagram(nil, original, limits.MaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	stream.received <- malformed
	stream.received <- validAfterMalformed
	if got, err := session.ReceivePacket(context.Background()); err != nil || !reflect.DeepEqual(got, original) {
		t.Fatalf("packet after malformed drop = (%x, %v), want %x", got, err, original)
	}
	stats := session.DatagramStats()
	if stats.MalformedPacketDrops != 1 || stats.MalformedPacketDropBytes != 1 || stats.UnknownContextDrops != 1 || stats.UnknownContextDropBytes != uint64(len("ignored")) {
		t.Fatalf("CONNECT-IP receive stats = %+v", stats)
	}

	stream.received <- make([]byte, limits.MaxDatagramBytes+1)
	if _, err := session.ReceivePacket(context.Background()); !errors.Is(err, connectip.ErrLimitExceeded) {
		t.Fatalf("oversized datagram error = %v", err)
	}
	_ = session.Close()
}

// Filling the first gap releases all three shards at once. A caller with
// a one-packet destination must receive the remainder on subsequent reads.
func TestSessionDrainsReorderedFECGroupAcrossReceives(t *testing.T) {
	stream := newFakeStream()
	s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	now := time.Now()
	s.EnableFECReceive(fec.NewDecoder(), func() time.Time { return now }, nil, nil, nil)
	packets := [][]byte{testIPv4Packet([]byte{1}), testIPv4Packet([]byte{2}), testIPv4Packet([]byte{3})}
	for _, index := range []int{1, 2, 0} {
		stream.received <- fec.MarshalDataDatagram(nil, 42, 0, uint8(index), packets[index])
	}
	ctx := testContext(t)
	for index, want := range packets {
		got, err := s.ReceivePacket(ctx)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("packet %d = %x, %v; want %x", index, got, err, want)
		}
	}
}

// When shard 0 is lost and traffic goes silent after shard 1 arrives, the
// receive loop must actively wake on the FEC decoder's 25ms hold deadline and
// deliver shard 1 without waiting for another datagram.
func TestSessionFlushesHeldFECShardOnSilence(t *testing.T) {
	stream := newFakeStream()
	s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	var feedbackSent atomic.Int32
	s.EnableFECReceive(fec.NewDecoder(), time.Now, nil, func([]byte) {
		feedbackSent.Add(1)
	}, nil)

	want := testIPv4Packet([]byte("tail-after-missing-shard-0"))
	stream.received <- fec.MarshalDataDatagram(nil, 77, 0, 1, want)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	got, err := s.ReceivePacket(ctx)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ReceivePacket after silent FEC hold = %v (elapsed %s)", err, elapsed)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("received %x, want %x", got, want)
	}
	if elapsed < 15*time.Millisecond || elapsed > 150*time.Millisecond {
		t.Fatalf("silent FEC flush elapsed = %s, want ~25ms", elapsed)
	}
	if feedbackSent.Load() != 1 {
		t.Fatalf("feedbackSent = %d, want 1", feedbackSent.Load())
	}
}

func TestSessionSendPacketsStopsAtFirstError(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxPacketBytes = 128
	limits.MaxDatagramBytes = 129
	stream := newFakeStream()
	session, err := newSession(nil, stream, limits, connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	session.start()
	t.Cleanup(func() { _ = session.Close() })

	first := testIPv4Packet([]byte{1})
	second := testIPv4Packet([]byte{2})
	malformed := []byte{0x45}
	sent, err := session.SendPackets(context.Background(), [][]byte{first, second, malformed, first})
	if sent != 2 || !errors.Is(err, ErrPacketValidation) || !errors.Is(err, connectip.ErrMalformed) {
		t.Fatalf("SendPackets = (%d, %v), want (2, malformed)", sent, err)
	}
	for index, want := range [][]byte{first, second} {
		wire := <-stream.sent
		if !reflect.DeepEqual(wire[1:], want) {
			t.Fatalf("packet %d = %x, want %x", index, wire[1:], want)
		}
	}
	select {
	case wire := <-stream.sent:
		t.Fatalf("packet after first error was sent: %x", wire)
	default:
	}
	oversized := testIPv4Packet(make([]byte, limits.MaxPacketBytes-19))
	if sent, err := session.SendPackets(context.Background(), [][]byte{oversized}); sent != 0 ||
		!errors.Is(err, ErrPacketValidation) || !errors.Is(err, connectip.ErrLimitExceeded) {
		t.Fatalf("oversized SendPackets = (%d, %v), want packet validation and limit errors", sent, err)
	}
	if sent, err := session.SendPackets(context.Background(), nil); sent != 0 || err != nil {
		t.Fatalf("empty SendPackets = (%d, %v)", sent, err)
	}
	if sent, err := session.SendPackets(nil, [][]byte{first}); sent != 0 || err == nil {
		t.Fatalf("nil-context SendPackets = (%d, %v)", sent, err)
	}
}

func TestSessionReceivePacketBorrowedAvoidsCopy(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxPacketBytes = 128
	limits.MaxDatagramBytes = 129
	stream := newFakeStream()
	session, err := newSession(nil, stream, limits, connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	session.start()
	t.Cleanup(func() { _ = session.Close() })

	packet := testIPv4Packet([]byte{1, 2, 3, 4})
	wire, err := connectip.AppendIPDatagram(nil, packet, limits.MaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	stream.received <- wire
	borrowed, err := session.ReceivePacketBorrowed(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wire[1] ^= 0x0f
	if borrowed[0] != wire[1] {
		t.Fatal("borrowed receive unexpectedly copied the transport buffer")
	}
}

func TestSessionReceivePacketsBorrowedBatchDropsMalformedAndKeepsValidOrder(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxPacketBytes = 128
	limits.MaxDatagramBytes = 129
	stream := newFakeStream()
	session, err := newSession(nil, stream, limits, connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })

	valid := testIPv4Packet([]byte{1})
	validWire, err := connectip.AppendIPDatagram(nil, valid, limits.MaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	malformedWire, err := connectip.AppendIPDatagram(nil, []byte{0x45}, limits.MaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	stream.received <- validWire
	stream.received <- malformedWire
	stream.received <- validWire
	dst := make([][]byte, 3)
	for range 2 {
		received, err := session.ReceivePacketsBorrowedBatch(context.Background(), dst)
		if received != 1 || err != nil || !reflect.DeepEqual(dst[0], valid) {
			t.Fatalf("ReceivePacketsBorrowedBatch = (%d, %v, %x), want next valid packet", received, err, dst[:received])
		}
	}
	stats := session.DatagramStats()
	if stats.MalformedPacketDrops != 1 || stats.MalformedPacketDropBytes != 1 {
		t.Fatalf("CONNECT-IP malformed stats = %+v", stats)
	}
}

func TestSessionMalformedPacketAbuseResetsAfterValidPacket(t *testing.T) {
	stream := newFakeStream()
	stream.received = make(chan []byte, 2*maxConsecutiveMalformedIPPackets)
	session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	packet := testIPv4Packet(nil)
	for range maxConsecutiveMalformedIPPackets - 1 {
		stream.received <- []byte{0, 0x45}
	}
	stream.received <- append([]byte{0}, packet...)
	for range maxConsecutiveMalformedIPPackets {
		stream.received <- []byte{0, 0x45}
	}
	if got, err := session.ReceivePacket(t.Context()); !reflect.DeepEqual(got, packet) || err != nil {
		t.Fatalf("valid packet below abuse threshold = (%x, %v)", got, err)
	}
	if _, err := session.ReceivePacket(t.Context()); !errors.Is(err, connectip.ErrMalformed) {
		t.Fatalf("abuse threshold error = %v", err)
	}
	wantDrops := uint64(2*maxConsecutiveMalformedIPPackets - 1)
	stats := session.DatagramStats()
	if stats.MalformedPacketDrops != wantDrops || stats.MalformedPacketDropBytes != wantDrops || stats.MalformedPacketAbuseCloses != 1 {
		t.Fatalf("malformed datagram stats = %+v", stats)
	}
}

func TestSessionReceivePacketsBorrowedBatchTreatsContextEnvelopeAsFatal(t *testing.T) {
	stream := newFakeStream()
	stream.received <- []byte{0x40}
	session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })

	if received, err := session.ReceivePacketsBorrowedBatch(context.Background(), make([][]byte, 1)); received != 0 || !errors.Is(err, connectip.ErrMalformed) {
		t.Fatalf("fatal Context envelope = (%d, %v)", received, err)
	}
	stats := session.DatagramStats()
	if stats.ProtocolViolationCloses != 1 || stats.MalformedPacketDrops != 0 {
		t.Fatalf("CONNECT-IP fatal envelope stats = %+v", stats)
	}
}

func TestSessionReceivePacketsBorrowedBatchReturnsFirstPacket(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxPacketBytes = 128
	limits.MaxDatagramBytes = 129
	stream := newFakeStream()
	session, err := newSession(nil, stream, limits, connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	packet := testIPv4Packet([]byte{1})
	wire, err := connectip.AppendIPDatagram(nil, packet, limits.MaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	stream.received <- wire
	dst := make([][]byte, 4)
	received, err := session.ReceivePacketsBorrowedBatch(context.Background(), dst)
	if err != nil || received != 1 || !reflect.DeepEqual(dst[0], packet) {
		t.Fatalf("ReceivePacketsBorrowedBatch = (%d, %v)", received, err)
	}
}

func TestSessionReceivePacketsBorrowedBatchCancellationCauseAndClose(t *testing.T) {
	t.Run("custom cancellation cause", func(t *testing.T) {
		stream := newFakeStream()
		session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = session.Close() })
		cause := errors.New("receive batch canceled")
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(cause)
		if _, err := session.ReceivePacketsBorrowedBatch(ctx, make([][]byte, 1)); !errors.Is(err, cause) {
			t.Fatalf("ReceivePacketsBorrowedBatch error = %v, want custom cause", err)
		}
	})

	t.Run("session close", func(t *testing.T) {
		stream := newFakeStream()
		stream.receiveStarted = make(chan struct{})
		session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		session.start()
		result := make(chan error, 1)
		go func() {
			_, err := session.ReceivePacketsBorrowedBatch(context.Background(), make([][]byte, 1))
			result <- err
		}()
		waitDone(t, stream.receiveStarted)
		_ = session.Close()
		select {
		case err := <-result:
			if !errors.Is(err, ErrClosed) {
				t.Fatalf("receive after close error = %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("receive remained blocked after Close")
		}
	})
}

func TestProbeDatagramBoundariesAndError(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxDatagramBytes = 32
	limits.MaxPacketBytes = 31
	stream := newFakeStream()
	session, err := newSession(nil, stream, limits, connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	session.start()
	for _, size := range []int{1, limits.MaxDatagramBytes} {
		if err := session.ProbeDatagram(context.Background(), size); err != nil {
			t.Fatalf("ProbeDatagram(%d): %v", size, err)
		}
		wire := <-stream.sent
		if len(wire) != size || wire[0] != probeContextID {
			t.Fatalf("probe wire = %x (len %d), want Context ID %d and len %d", wire, len(wire), probeContextID, size)
		}
		for _, value := range wire[1:] {
			if value != 0 {
				t.Fatalf("probe contains caller-controlled payload: %x", wire)
			}
		}
	}
	if err := session.WakePathMTUDiscovery(context.Background()); err != nil {
		t.Fatal(err)
	}
	if wire := <-stream.sent; len(wire) != 1 || wire[0] != probeContextID {
		t.Fatalf("wake datagram = %x, want one reserved context byte", wire)
	}
	probeCeiling := limits.MaxDatagramBytes - 1 - probePackerSafetyMargin
	if got := session.MaximumProbeInnerPacketSize(); got != probeCeiling {
		t.Fatalf("MaximumProbeInnerPacketSize = %d, want %d", got, probeCeiling)
	}
	if err := session.ProbeInnerPacketSize(context.Background(), probeCeiling); err != nil {
		t.Fatalf("ProbeInnerPacketSize(safe max): %v", err)
	}
	if wire := <-stream.sent; len(wire) != limits.MaxDatagramBytes || wire[0] != probeContextID {
		t.Fatalf("inner-size probe wire length = %d, Context ID = %d", len(wire), wire[0])
	}
	for _, size := range []int{-1, probeCeiling + 1, limits.MaxPacketBytes + 1} {
		if err := session.ProbeInnerPacketSize(context.Background(), size); !errors.Is(err, connectip.ErrLimitExceeded) {
			t.Fatalf("ProbeInnerPacketSize(%d) error = %v", size, err)
		}
	}
	for _, size := range []int{-1, 0, limits.MaxDatagramBytes + 1} {
		if err := session.ProbeDatagram(context.Background(), size); !errors.Is(err, connectip.ErrLimitExceeded) {
			t.Fatalf("ProbeDatagram(%d) error = %v", size, err)
		}
	}

	tooLarge := &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 20}
	stream.sendErr = tooLarge
	err = session.ProbeDatagram(context.Background(), 21)
	if err != tooLarge {
		t.Fatalf("DatagramTooLargeError not returned unchanged: %v", err)
	}
	if ceiling := session.ProbePayloadCeiling(tooLarge); ceiling != 19 {
		t.Fatalf("ProbePayloadCeiling = %d, want 19 after one-byte Quarter Stream ID", ceiling)
	}
	stream.streamID = 256 // Quarter Stream ID 64 uses a two-byte QUIC varint.
	if ceiling := session.ProbePayloadCeiling(tooLarge); ceiling != 18 {
		t.Fatalf("ProbePayloadCeiling = %d, want 18 after two-byte Quarter Stream ID", ceiling)
	}
	if ceiling := session.ProbeInnerPacketCeiling(tooLarge); ceiling != 10 {
		t.Fatalf("ProbeInnerPacketCeiling = %d, want 10 after transport framing", ceiling)
	}
	if ceiling := session.ProbeOuterPacketCeiling(tooLarge); ceiling != 57 {
		t.Fatalf("ProbeOuterPacketCeiling = %d, want 57", ceiling)
	}
	if session.ProbeOuterPacketCeiling(nil) != 0 {
		t.Fatal("nil size error produced an outer packet ceiling")
	}
	stream.sendErr = nil
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := session.ProbeDatagram(canceled, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled probe error = %v", err)
	}
	_ = session.Close()
	if err := session.ProbeDatagram(context.Background(), 1); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed probe error = %v", err)
	}
}

func TestCapsuleReaderTerminatesOnProtocolErrorsAndFIN(t *testing.T) {
	tests := []struct {
		name string
		wire []byte
		want error
	}{
		{name: "oversized", wire: []byte{byte(connectip.CapsuleTypeAddressAssign), 5}, want: connectip.ErrLimitExceeded},
		{name: "truncated", wire: []byte{byte(connectip.CapsuleTypeAddressAssign), 2, 0}, want: connectip.ErrMalformed},
		{name: "malformed", wire: []byte{byte(connectip.CapsuleTypeAddressAssign), 1, 0xff}, want: connectip.ErrMalformed},
		{name: "empty FIN", want: io.EOF},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			limits := DefaultLimits()
			limits.Capsule.MaxPayloadBytes = 4
			limits.Capsule.MaxUnknownPayload = 4
			stream := newFakeStream()
			session, err := newSession(nil, stream, limits, connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			session.start()
			if len(test.wire) > 0 {
				if _, err := stream.capsuleWriter.Write(test.wire); err != nil {
					t.Fatal(err)
				}
			}
			_ = stream.capsuleWriter.Close()
			waitDone(t, session.Done())
			if !errors.Is(session.Err(), test.want) {
				t.Fatalf("terminal error = %v, want %v", session.Err(), test.want)
			}
			if _, err := session.ReceiveCapsule(context.Background()); !errors.Is(err, test.want) {
				t.Fatalf("ReceiveCapsule error = %v, want %v", err, test.want)
			}
			_ = session.Close()
		})
	}
}

func TestCapsuleReaderDeliversQueuedCapsuleBeforeFIN(t *testing.T) {
	stream := newFakeStream()
	session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	session.start()
	want := &connectip.AddressRequest{Addresses: []connectip.Address{{RequestID: 1, Prefix: netip.MustParsePrefix("192.0.2.0/24")}}}
	wire, err := connectip.MarshalCapsule(want, connectip.DefaultCapsuleLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.capsuleWriter.Write(wire); err != nil {
		t.Fatal(err)
	}
	_ = stream.capsuleWriter.Close()
	waitDone(t, session.Done())
	got, err := session.ReceiveCapsule(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("capsule = %#v, want %#v", got, want)
	}
	if _, err := session.ReceiveCapsule(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("post-FIN ReceiveCapsule error = %v", err)
	}
	_ = session.Close()
}

func TestReceiveCapsuleCancellationKeepsReaderAlive(t *testing.T) {
	stream := newFakeStream()
	session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	session.start()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := session.ReceiveCapsule(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ReceiveCapsule error = %v", err)
	}
	want := &connectip.AddressRequest{Addresses: []connectip.Address{{RequestID: 1, Prefix: netip.MustParsePrefix("192.0.2.0/24")}}}
	wire, err := connectip.MarshalCapsule(want, connectip.DefaultCapsuleLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.capsuleWriter.Write(wire); err != nil {
		t.Fatal(err)
	}
	got, err := session.ReceiveCapsule(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("capsule after canceled waiter = %#v", got)
	}
	_ = session.Close()
}

func TestCapsuleReaderTerminatesWhenPendingQueueIsFull(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxPendingCapsules = 1
	stream := newFakeStream()
	session, err := newSession(nil, stream, limits, connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	session.start()
	capsule := &connectip.AddressRequest{Addresses: []connectip.Address{{RequestID: 1, Prefix: netip.MustParsePrefix("192.0.2.0/24")}}}
	wire, err := connectip.MarshalCapsule(capsule, limits.Capsule)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.capsuleWriter.Write(append(append([]byte(nil), wire...), wire...)); err != nil {
		t.Fatal(err)
	}
	waitDone(t, session.Done())
	if !errors.Is(session.Err(), connectip.ErrLimitExceeded) {
		t.Fatalf("terminal error = %v", session.Err())
	}
	if _, err := session.ReceiveCapsule(context.Background()); err != nil {
		t.Fatalf("first queued capsule: %v", err)
	}
	if _, err := session.ReceiveCapsule(context.Background()); !errors.Is(err, connectip.ErrLimitExceeded) {
		t.Fatalf("post-overflow ReceiveCapsule error = %v", err)
	}
	_ = session.Close()
}

func TestCapsuleSendErrorTerminatesSession(t *testing.T) {
	t.Run("framing", func(t *testing.T) {
		stream := newFakeStream()
		session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		session.start()
		payload := make([]byte, connectip.DefaultCapsuleLimits().MaxUnknownPayload+1)
		err = session.SendCapsule(context.Background(), &connectip.UnknownCapsule{CapsuleType: 63, Payload: payload})
		if !errors.Is(err, connectip.ErrLimitExceeded) {
			t.Fatalf("SendCapsule error = %v", err)
		}
		waitDone(t, session.Done())
		_ = session.Close()
	})
	t.Run("write", func(t *testing.T) {
		stream := newFakeStream()
		stream.writeErr = io.ErrClosedPipe
		session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		session.start()
		err = session.SendCapsule(context.Background(), &connectip.AddressRequest{Addresses: []connectip.Address{{RequestID: 1, Prefix: netip.MustParsePrefix("192.0.2.0/24")}}})
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("SendCapsule error = %v", err)
		}
		waitDone(t, session.Done())
		_ = session.Close()
	})
}

func TestBlockedDatagramSendExitsBeforeCancellationReturns(t *testing.T) {
	stream := newBlockingFakeStream()
	session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	session.start()
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- session.SendPacket(ctx, testIPv4Packet(nil)) }()
	waitDone(t, stream.sendStarted)
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("SendPacket error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled SendPacket remained blocked")
	}
	waitDone(t, session.Done())
	select {
	case <-stream.sendFinished:
	default:
		t.Fatal("SendPacket returned with an old sender still blocked")
	}
	_ = session.Close()
}

func TestCloseWaitsForBlockedDatagramSend(t *testing.T) {
	stream := newBlockingFakeStream()
	session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	session.start()
	result := make(chan error, 1)
	go func() { result <- session.SendPacket(context.Background(), testIPv4Packet(nil)) }()
	waitDone(t, stream.sendStarted)
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stream.sendFinished:
	default:
		t.Fatal("Close returned with DATAGRAM sender still blocked")
	}
	select {
	case err := <-result:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("blocked sender error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked SendPacket caller did not exit")
	}
}

func TestSessionConcurrentClose(t *testing.T) {
	stream := newFakeStream()
	session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	session.start()
	packet := testIPv4Packet(nil)
	var wait sync.WaitGroup
	for range 32 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_ = session.SendPacket(context.Background(), packet)
			_ = session.Close()
		}()
	}
	wait.Wait()
	select {
	case <-session.Done():
	case <-time.After(time.Second):
		t.Fatal("session did not close")
	}
	if got := stream.closeCalls.Load(); got != 1 {
		t.Fatalf("underlying stream Close called %d times, want 1", got)
	}
	if err := session.SendPacket(context.Background(), packet); !errors.Is(err, ErrClosed) {
		t.Fatalf("send after close error = %v", err)
	}
}

func TestSessionCloseUnblocksCapsuleRead(t *testing.T) {
	stream := newFakeStream()
	session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	session.start()
	result := make(chan error, 1)
	go func() {
		_, err := session.ReceiveCapsule(context.Background())
		result <- err
	}()
	_ = session.Close()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("capsule read succeeded after close")
		}
	case <-time.After(time.Second):
		t.Fatal("capsule read remained blocked after close")
	}
}

type fakeStream struct {
	ctx            context.Context
	cancel         context.CancelFunc
	received       chan []byte
	receiveStarted chan struct{}
	sent           chan []byte
	sendErr        error
	writeErr       error
	capsuleReader  *io.PipeReader
	capsuleWriter  *io.PipeWriter
	blockSend      bool
	streamID       quic.StreamID
	sendStarted    chan struct{}
	sendFinished   chan struct{}
	closeCalls     atomic.Int32
	batchRecvCalls atomic.Int32
}

type statusRecorder struct {
	header   http.Header
	statuses []int
}

func (r *statusRecorder) Header() http.Header            { return r.header }
func (r *statusRecorder) Write(data []byte) (int, error) { return len(data), nil }
func (r *statusRecorder) WriteHeader(status int)         { r.statuses = append(r.statuses, status) }

func newFakeStream() *fakeStream {
	ctx, cancel := context.WithCancel(context.Background())
	reader, writer := io.Pipe()
	return &fakeStream{ctx: ctx, cancel: cancel, received: make(chan []byte, 8), sent: make(chan []byte, 64), capsuleReader: reader, capsuleWriter: writer, streamID: 4}
}

func newBlockingFakeStream() *fakeStream {
	stream := newFakeStream()
	stream.blockSend = true
	stream.sendStarted = make(chan struct{})
	stream.sendFinished = make(chan struct{})
	return stream
}

func (s *fakeStream) Read(data []byte) (int, error) { return s.capsuleReader.Read(data) }
func (s *fakeStream) Write(b []byte) (int, error) {
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	return len(b), nil
}
func (s *fakeStream) Close() error {
	s.closeCalls.Add(1)
	s.cancel()
	_ = s.capsuleReader.Close()
	_ = s.capsuleWriter.Close()
	return nil
}
func (s *fakeStream) CancelRead(quic.StreamErrorCode)  { s.cancel() }
func (s *fakeStream) CancelWrite(quic.StreamErrorCode) { s.cancel() }
func (s *fakeStream) Context() context.Context         { return s.ctx }
func (s *fakeStream) SetReadDeadline(time.Time) error  { return nil }
func (s *fakeStream) SetWriteDeadline(time.Time) error { return nil }
func (s *fakeStream) StreamID() quic.StreamID          { return s.streamID }
func (s *fakeStream) SendDatagram(data []byte) error {
	if s.blockSend {
		close(s.sendStarted)
		<-s.ctx.Done()
		close(s.sendFinished)
		return io.ErrClosedPipe
	}
	if s.sendErr != nil {
		return s.sendErr
	}
	s.sent <- append([]byte(nil), data...)
	return nil
}
func (s *fakeStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	if s.receiveStarted != nil {
		close(s.receiveStarted)
	}
	select {
	case data := <-s.received:
		return data, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, io.EOF
	}
}

type batchFakeStream struct {
	*fakeStream
}

func newBatchFakeStream(buf int) *batchFakeStream {
	fs := newFakeStream()
	if buf > 0 {
		fs.received = make(chan []byte, buf)
	}
	return &batchFakeStream{fakeStream: fs}
}

func (s *batchFakeStream) ReceiveDatagramBatch(ctx context.Context, dst [][]byte) (int, error) {
	s.batchRecvCalls.Add(1)
	if len(dst) == 0 {
		return 0, nil
	}
	first, err := s.ReceiveDatagram(ctx)
	if err != nil {
		return 0, err
	}
	dst[0] = first
	n := 1
	for n < len(dst) {
		select {
		case data := <-s.received:
			dst[n] = data
			n++
		default:
			return n, nil
		}
	}
	return n, nil
}

func TestSessionReceivePacketsBorrowedBatchDrainsContext0AndFEC(t *testing.T) {
	t.Run("context0 batch single wakeup", func(t *testing.T) {
		stream := newBatchFakeStream(16)
		sess, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		sess.start()
		defer sess.Close()

		for i := range 6 {
			pkt := testIPv4Packet([]byte{byte(i + 1), 9, 9, 9})
			wire, err := connectip.AppendIPDatagram(nil, pkt, DefaultMaxPacketBytes)
			if err != nil {
				t.Fatal(err)
			}
			stream.received <- wire
		}

		var dst [8][]byte
		n, err := sess.ReceivePacketsBorrowedBatch(context.Background(), dst[:])
		if err != nil {
			t.Fatalf("ReceivePacketsBorrowedBatch error = %v", err)
		}
		if n != 6 {
			t.Fatalf("received %d packets, want 6", n)
		}
		if calls := stream.batchRecvCalls.Load(); calls != 1 {
			t.Fatalf("batchRecvCalls = %d, want 1", calls)
		}
		for i := range 6 {
			if dst[i][20] != byte(i+1) {
				t.Fatalf("packet %d tag = %d, want %d", i, dst[i][20], i+1)
			}
		}
	})

	t.Run("fec data parity recovery and spillover", func(t *testing.T) {
		stream := newBatchFakeStream(32)
		req := connectip.AuthRequest{FEC: connectip.FECProtocolRSv1}
		resp := connectip.AuthResponse{FEC: connectip.FECProtocolRSv1}
		sess, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, req, resp, nil)
		if err != nil {
			t.Fatal(err)
		}
		var feedbackCount atomic.Int32
		var recoveredTotal atomic.Int32
		sess.EnableFECReceive(
			fec.NewDecoder(),
			time.Now,
			func(fec.Feedback) { feedbackCount.Add(1) },
			nil,
			func(r int) { recoveredTotal.Add(int32(r)) },
		)
		sess.start()
		defer sess.Close()

		ctrl := fec.NewController(4)
		// Force parity > 0 by initializing baseline then observing simulated loss.
		ctrl.ObserveTransport(0, 0)
		ctrl.ObserveTransport(100, 15)
		enc := fec.NewEncoder(4, ctrl)

		// Interleave a feedback frame first to verify consumed frames don't abort batching.
		stream.received <- fec.MarshalFeedbackDatagram(fec.Feedback{GroupID: 1, Total: 4})

		for i := range 4 {
			pkt := testIPv4Packet([]byte{byte(10 + i), 1, 2, 3})
			frames, _, err := enc.Add(pkt)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range frames {
				// Drop data shard index 0 (tag 10), let parity reconstruct it!
				if i == 0 && f[0] == byte(fec.ContextIDData) {
					continue
				}
				stream.received <- f
			}
		}
		parities, _, err := enc.Flush()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range parities {
			stream.received <- p
		}

		// Request with small dst (len 2) to exercise s.fecPending spillover in FIFO order.
		var smallDst [2][]byte
		n1, err := sess.ReceivePacketsBorrowedBatch(context.Background(), smallDst[:])
		if err != nil || n1 != 2 {
			t.Fatalf("first batch = (%d, %v), want (2, nil)", n1, err)
		}
		if smallDst[0][20] != 10 || smallDst[1][20] != 11 {
			t.Fatalf("first batch tags = [%d, %d], want [10, 11]", smallDst[0][20], smallDst[1][20])
		}
		n2, err := sess.ReceivePacketsBorrowedBatch(context.Background(), smallDst[:])
		if err != nil || n2 != 2 {
			t.Fatalf("spillover batch = (%d, %v), want (2, nil)", n2, err)
		}
		if smallDst[0][20] != 12 || smallDst[1][20] != 13 {
			t.Fatalf("spillover batch tags = [%d, %d], want [12, 13]", smallDst[0][20], smallDst[1][20])
		}
		if feedbackCount.Load() != 1 || recoveredTotal.Load() != 1 {
			t.Fatalf("feedback=%d recovered=%d, want 1 and 1", feedbackCount.Load(), recoveredTotal.Load())
		}
	})
}

func testIPv4Packet(payload []byte) []byte {
	return testIPv4PacketProtocol(17, payload)
}

func testIPv4PacketProtocol(protocol byte, payload []byte) []byte {
	packet := make([]byte, 20+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = protocol
	copy(packet[12:16], []byte{192, 0, 2, 1})
	copy(packet[16:20], []byte{198, 51, 100, 2})
	copy(packet[20:], payload)
	return packet
}

func testIPv6Packet(payload []byte) []byte {
	return testIPv6PacketProtocol(17, payload)
}

func testIPv6PacketProtocol(protocol byte, payload []byte) []byte {
	packet := make([]byte, 40+len(payload))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(payload)))
	packet[6] = protocol
	packet[7] = 64
	packet[8] = 0x20
	packet[9] = 0x01
	packet[10] = 0x0d
	packet[11] = 0xb8
	packet[24] = 0x20
	packet[25] = 0x01
	packet[26] = 0x0d
	packet[27] = 0xb8
	packet[39] = 1
	copy(packet[40:], payload)
	return packet
}
