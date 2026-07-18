package session

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"

	"golang.zx2c4.com/wireguard/transport/hysteria/connectip"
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
	stats := session.DatagramStats().CONNECTIP
	if stats.MalformedPacketDrops != 1 || stats.MalformedPacketDropBytes != 1 || stats.UnknownContextDrops != 1 || stats.UnknownContextDropBytes != uint64(len("ignored")) {
		t.Fatalf("CONNECT-IP receive stats = %+v", stats)
	}

	stream.received <- make([]byte, limits.MaxDatagramBytes+1)
	if _, err := session.ReceivePacket(context.Background()); !errors.Is(err, connectip.ErrLimitExceeded) {
		t.Fatalf("oversized datagram error = %v", err)
	}
	_ = session.Close()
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

func TestSessionSendPacketsNativeBatchChunksAndCopies(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxPacketBytes = 128
	limits.MaxDatagramBytes = 129
	stream := newNativeBatchFakeStream()
	var calls [][][]byte
	stream.sendBatch = func(_ context.Context, payloads [][]byte) (int, error) {
		call := make([][]byte, len(payloads))
		for index, payload := range payloads {
			if cap(payload) != len(payload) {
				t.Fatalf("payload %d has writable capacity beyond its boundary", index)
			}
			call[index] = append([]byte(nil), payload...)
		}
		calls = append(calls, call)
		return len(payloads), nil
	}
	session, err := newSession(nil, stream, limits, connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	session.start()
	t.Cleanup(func() { _ = session.Close() })

	packets := make([][]byte, nativeDatagramBatchSize+3)
	want := make([][]byte, len(packets))
	for index := range packets {
		packets[index] = testIPv4Packet([]byte{byte(index)})
		want[index] = append([]byte(nil), packets[index]...)
	}
	sent, err := session.SendPackets(context.Background(), packets)
	if err != nil || sent != len(packets) {
		t.Fatalf("SendPackets = (%d, %v), want (%d, nil)", sent, err, len(packets))
	}
	if len(calls) != 2 || len(calls[0]) != nativeDatagramBatchSize || len(calls[1]) != 3 {
		t.Fatalf("native batch call sizes = %d/%d/%d", len(calls), len(calls[0]), len(calls[1]))
	}
	for index := range packets {
		packets[index][0] = 0
		callIndex := index / nativeDatagramBatchSize
		batchIndex := index % nativeDatagramBatchSize
		wire := calls[callIndex][batchIndex]
		if len(wire) == 0 || wire[0] != byte(connectip.IPContextID) || !reflect.DeepEqual(wire[1:], want[index]) {
			t.Fatalf("wire packet %d = %x, want Context ID 0 and %x", index, wire, want[index])
		}
	}
}

func TestNativeBatchWireBufferRetentionBoundary(t *testing.T) {
	for _, test := range []struct {
		name       string
		capacity   int
		wantRetain bool
	}{
		{name: "retain exact boundary", capacity: nativeBatchRetainedWireBytes, wantRetain: true},
		{name: "drop above boundary", capacity: nativeBatchRetainedWireBytes + 1, wantRetain: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			buffer := &nativeBatchWireBuffer{data: make([]byte, 1, test.capacity)}
			backing := &buffer.data[:cap(buffer.data)][0]
			for index := range buffer.payloads {
				buffer.payloads[index] = buffer.data[:1]
			}

			resetNativeBatchWireBuffer(buffer)
			for index, payload := range buffer.payloads {
				if payload != nil {
					t.Fatalf("payload header %d retains the old backing", index)
				}
			}
			if test.wantRetain {
				if len(buffer.data) != 0 || cap(buffer.data) != test.capacity {
					t.Fatalf("retained data = len %d cap %d, want len 0 cap %d", len(buffer.data), cap(buffer.data), test.capacity)
				}
				if &buffer.data[:cap(buffer.data)][0] != backing {
					t.Fatal("boundary-sized backing was not reused")
				}
			} else if buffer.data != nil {
				t.Fatalf("oversized backing retained with capacity %d", cap(buffer.data))
			}
		})
	}
}

func TestReleaseNativeBatchWireBuffer(t *testing.T) {
	session := &Session{}
	buffer := &nativeBatchWireBuffer{data: make([]byte, 1, nativeBatchRetainedWireBytes+1)}
	buffer.payloads[0] = buffer.data
	session.releaseNativeBatchWireBuffer(buffer)
}

func TestSessionSendPacketsNativeSubmitsValidPrefix(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxPacketBytes = 128
	limits.MaxDatagramBytes = 129
	stream := newNativeBatchFakeStream()
	var received [][]byte
	stream.sendBatch = func(_ context.Context, payloads [][]byte) (int, error) {
		for _, payload := range payloads {
			received = append(received, append([]byte(nil), payload...))
		}
		return len(payloads), nil
	}
	session, err := newSession(nil, stream, limits, connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })

	first := testIPv4Packet([]byte{1})
	second := testIPv4Packet([]byte{2})
	sent, err := session.SendPackets(context.Background(), [][]byte{first, second, {0x45}, first})
	if sent != 2 || !errors.Is(err, ErrPacketValidation) || !errors.Is(err, connectip.ErrMalformed) {
		t.Fatalf("SendPackets = (%d, %v), want valid prefix and malformed error", sent, err)
	}
	if len(received) != 2 || !reflect.DeepEqual(received[0][1:], first) || !reflect.DeepEqual(received[1][1:], second) {
		t.Fatalf("submitted prefix = %x", received)
	}
}

func TestSessionSendPacketsNativePartialErrorIndex(t *testing.T) {
	stream := newNativeBatchFakeStream()
	tooLarge := &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1200}
	stream.sendBatch = func(context.Context, [][]byte) (int, error) { return 1, tooLarge }
	session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })

	packet := testIPv4Packet(nil)
	sent, err := session.SendPackets(context.Background(), [][]byte{packet, packet, packet})
	var gotTooLarge *quic.DatagramTooLargeError
	if sent != 1 || !errors.As(err, &gotTooLarge) || gotTooLarge != tooLarge {
		t.Fatalf("SendPackets = (%d, %v), want one accepted and original size error", sent, err)
	}
	if !strings.Contains(err.Error(), "send packet 1:") {
		t.Fatalf("partial error lacks failed packet index: %v", err)
	}

	stream.sendBatch = func(context.Context, [][]byte) (int, error) { return 1, nil }
	sent, err = session.SendPackets(context.Background(), [][]byte{packet, packet, packet})
	if sent != 1 || !errors.Is(err, io.ErrShortWrite) || !strings.Contains(err.Error(), "send packet 1:") {
		t.Fatalf("short native SendPackets = (%d, %v), want indexed short write", sent, err)
	}
}

func TestSessionSendPacketsNativeTerminalCloseOverridesLocalBatchErrors(t *testing.T) {
	for _, test := range []struct {
		name     string
		packets  func([]byte) [][]byte
		result   func(int) (int, error)
		wantSent int
	}{
		{
			name: "validation after accepted prefix",
			packets: func(packet []byte) [][]byte {
				return [][]byte{packet, packet, {0x45}}
			},
			result:   func(count int) (int, error) { return count, nil },
			wantSent: 2,
		},
		{
			name:     "short write",
			packets:  func(packet []byte) [][]byte { return [][]byte{packet, packet} },
			result:   func(int) (int, error) { return 1, nil },
			wantSent: 1,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			stream := newNativeBatchFakeStream()
			var session *Session
			terminalCause := errors.New("transport closed during batch")
			stream.sendBatch = func(_ context.Context, payloads [][]byte) (int, error) {
				session.finish(terminalCause)
				return test.result(len(payloads))
			}
			var err error
			session, err = newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			packet := testIPv4Packet(nil)
			sent, err := session.SendPackets(context.Background(), test.packets(packet))
			if sent != test.wantSent {
				t.Fatalf("accepted count = %d, want %d", sent, test.wantSent)
			}
			if !errors.Is(err, ErrClosed) || !errors.Is(err, terminalCause) {
				t.Fatalf("SendPackets error = %v, want terminal close cause", err)
			}
			_ = session.Close()
		})
	}
}

func TestSessionSendPacketsNativeCancellationCause(t *testing.T) {
	stream := newNativeBatchFakeStream()
	started := make(chan struct{})
	stream.sendBatch = func(ctx context.Context, _ [][]byte) (int, error) {
		close(started)
		<-ctx.Done()
		return 0, context.Cause(ctx)
	}
	session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	session.start()
	cause := errors.New("batch canceled by caller")
	ctx, cancel := context.WithCancelCause(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := session.SendPackets(ctx, [][]byte{testIPv4Packet(nil)})
		result <- err
	}()
	waitDone(t, started)
	cancel(cause)
	select {
	case err := <-result:
		if !errors.Is(err, cause) {
			t.Fatalf("SendPackets error = %v, want custom cause", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled native batch send remained blocked")
	}
	waitDone(t, session.Done())
	if !errors.Is(session.Err(), cause) {
		t.Fatalf("terminal error = %v, want custom cause", session.Err())
	}
	_ = session.Close()
}

func TestSessionCloseUnblocksNativeBatchSend(t *testing.T) {
	stream := newNativeBatchFakeStream()
	started := make(chan struct{})
	stream.sendBatch = func(context.Context, [][]byte) (int, error) {
		close(started)
		<-stream.Context().Done()
		return 0, io.ErrClosedPipe
	}
	session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	session.start()
	result := make(chan error, 1)
	go func() {
		_, err := session.SendPackets(context.Background(), [][]byte{testIPv4Packet(nil)})
		result <- err
	}()
	waitDone(t, started)
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("blocked native sender error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("native batch sender remained blocked after Close")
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

func TestSessionReceivePacketsBorrowedBatchCompactsKnownContexts(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxPacketBytes = 128
	limits.MaxDatagramBytes = 129
	stream := newNativeBatchFakeStream()
	session, err := newSession(nil, stream, limits, connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })

	first := testIPv4Packet([]byte{1})
	second := testIPv4Packet([]byte{2})
	unknown, err := connectip.AppendDatagram(nil, 7, []byte("ignored"), limits.MaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	firstWire, err := connectip.AppendIPDatagram(nil, first, limits.MaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	secondWire, err := connectip.AppendIPDatagram(nil, second, limits.MaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	stream.received <- unknown
	stream.received <- firstWire
	stream.received <- unknown
	stream.received <- secondWire
	dst := make([][]byte, 4)
	received, err := session.ReceivePacketsBorrowedBatch(context.Background(), dst)
	if err != nil || received != 2 || !reflect.DeepEqual(dst[0], first) || !reflect.DeepEqual(dst[1], second) {
		t.Fatalf("ReceivePacketsBorrowedBatch = (%d, %v, %x), want two compacted packets", received, err, dst[:received])
	}
	firstWire[1] ^= 0x0f
	if dst[0][0] != firstWire[1] {
		t.Fatal("borrowed batch unexpectedly copied the transport buffer")
	}
}

func TestSessionReceivePacketsBorrowedBatchDropsMalformedAndKeepsValidOrder(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxPacketBytes = 128
	limits.MaxDatagramBytes = 129
	stream := newNativeBatchFakeStream()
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
	received, err := session.ReceivePacketsBorrowedBatch(context.Background(), dst)
	if received != 2 || err != nil || !reflect.DeepEqual(dst[0], valid) || !reflect.DeepEqual(dst[1], valid) {
		t.Fatalf("ReceivePacketsBorrowedBatch = (%d, %v, %x), want two valid packets", received, err, dst[:received])
	}
	stats := session.DatagramStats().CONNECTIP
	if stats.MalformedPacketDrops != 1 || stats.MalformedPacketDropBytes != 1 {
		t.Fatalf("CONNECT-IP malformed stats = %+v", stats)
	}
}

func TestSessionReceivePacketsBorrowedBatchTreatsContextEnvelopeAsFatal(t *testing.T) {
	stream := newNativeBatchFakeStream()
	stream.received <- []byte{0x40}
	session, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })

	if received, err := session.ReceivePacketsBorrowedBatch(context.Background(), make([][]byte, 1)); received != 0 || !errors.Is(err, connectip.ErrMalformed) {
		t.Fatalf("fatal Context envelope = (%d, %v)", received, err)
	}
	stats := session.DatagramStats().CONNECTIP
	if stats.ProtocolViolationCloses != 1 || stats.MalformedPacketDrops != 0 {
		t.Fatalf("CONNECT-IP fatal envelope stats = %+v", stats)
	}
}

func TestSessionReceivePacketsBorrowedBatchSkipsUnknownOnlyBatch(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxPacketBytes = 128
	limits.MaxDatagramBytes = 129
	stream := newNativeBatchFakeStream()
	unknown, err := connectip.AppendDatagram(nil, 7, []byte("ignored"), limits.MaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	packet := testIPv4Packet([]byte{1})
	valid, err := connectip.AppendIPDatagram(nil, packet, limits.MaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	stream.receiveBatch = func(_ context.Context, dst [][]byte) (int, error) {
		calls++
		if calls == 1 {
			dst[0] = unknown
			return 1, nil
		}
		dst[0] = valid
		return 1, nil
	}
	session, err := newSession(nil, stream, limits, connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })

	dst := make([][]byte, 4)
	received, err := session.ReceivePacketsBorrowedBatch(context.Background(), dst)
	if err != nil || received != 1 || calls != 2 || !reflect.DeepEqual(dst[0], packet) {
		t.Fatalf("ReceivePacketsBorrowedBatch = (%d, %v), calls = %d", received, err, calls)
	}
}

func TestSessionReceivePacketsBorrowedBatchFallback(t *testing.T) {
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
	dst := make([][]byte, nativeDatagramBatchSize)
	received, err := session.ReceivePacketsBorrowedBatch(context.Background(), dst)
	if err != nil || received != 1 || !reflect.DeepEqual(dst[0], packet) {
		t.Fatalf("fallback ReceivePacketsBorrowedBatch = (%d, %v)", received, err)
	}
}

func TestSessionReceivePacketsBorrowedBatchCancellationCauseAndClose(t *testing.T) {
	t.Run("custom cancellation cause", func(t *testing.T) {
		stream := newNativeBatchFakeStream()
		stream.receiveBatch = func(ctx context.Context, _ [][]byte) (int, error) {
			<-ctx.Done()
			return 0, context.Cause(ctx)
		}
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
		stream := newNativeBatchFakeStream()
		started := make(chan struct{})
		stream.receiveBatch = func(context.Context, [][]byte) (int, error) {
			close(started)
			<-stream.Context().Done()
			return 0, io.EOF
		}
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
		waitDone(t, started)
		_ = session.Close()
		select {
		case err := <-result:
			if !errors.Is(err, ErrClosed) {
				t.Fatalf("receive after close error = %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("native batch receive remained blocked after Close")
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
	ctx           context.Context
	cancel        context.CancelFunc
	received      chan []byte
	sent          chan []byte
	sendErr       error
	writeErr      error
	capsuleReader *io.PipeReader
	capsuleWriter *io.PipeWriter
	blockSend     bool
	streamID      quic.StreamID
	sendStarted   chan struct{}
	sendFinished  chan struct{}
	closeCalls    atomic.Int32
}

type nativeBatchFakeStream struct {
	*fakeStream
	sendBatch    func(context.Context, [][]byte) (int, error)
	receiveBatch func(context.Context, [][]byte) (int, error)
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

func newNativeBatchFakeStream() *nativeBatchFakeStream {
	return &nativeBatchFakeStream{fakeStream: newFakeStream()}
}

func (s *nativeBatchFakeStream) SendDatagramsBatch(ctx context.Context, payloads [][]byte) (int, error) {
	if s.sendBatch != nil {
		return s.sendBatch(ctx, payloads)
	}
	for index, payload := range payloads {
		if cause := context.Cause(ctx); cause != nil {
			return index, cause
		}
		if err := s.SendDatagram(payload); err != nil {
			return index, err
		}
	}
	return len(payloads), nil
}

func (s *nativeBatchFakeStream) ReceiveDatagramsBatch(ctx context.Context, dst [][]byte) (int, error) {
	if s.receiveBatch != nil {
		return s.receiveBatch(ctx, dst)
	}
	if len(dst) == 0 {
		return 0, nil
	}
	first, err := s.ReceiveDatagram(ctx)
	if err != nil {
		return 0, err
	}
	dst[0] = first
	count := 1
	for count < len(dst) {
		select {
		case datagram := <-s.received:
			dst[count] = datagram
			count++
		default:
			return count, nil
		}
	}
	return count, nil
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
	select {
	case data := <-s.received:
		return data, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, io.EOF
	}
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
