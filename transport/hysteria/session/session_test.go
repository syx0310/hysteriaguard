package session

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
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

	tests := []struct {
		name   string
		mutate func(*Limits)
	}{
		{"packet exceeds datagram", func(l *Limits) { l.MaxPacketBytes = l.MaxDatagramBytes }},
		{"zero datagram", func(l *Limits) { l.MaxDatagramBytes = 0 }},
		{"negative extensions", func(l *Limits) { l.MaxIPv6ExtensionHeaders = -1 }},
		{"zero headers", func(l *Limits) { l.MaxHeaderBytes = 0 }},
		{"zero pending", func(l *Limits) { l.MaxPendingSessions = 0 }},
		{"invalid metadata", func(l *Limits) { l.Metadata.MaxSessionMarkers = 0 }},
		{"invalid capsules", func(l *Limits) { l.Capsule.MaxUnknownPayload = l.Capsule.MaxPayloadBytes + 1 }},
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

func TestSessionPacketValidationAndOwnership(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxPacketBytes = 128
	limits.MaxDatagramBytes = 129
	stream := newFakeStream()
	session, err := newSession(nil, stream, limits, connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}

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
	stream.received <- malformed
	if _, err := session.ReceivePacket(context.Background()); !errors.Is(err, connectip.ErrMalformed) {
		t.Fatalf("malformed packet error = %v", err)
	}

	stream.received <- make([]byte, limits.MaxDatagramBytes+1)
	if _, err := session.ReceivePacket(context.Background()); !errors.Is(err, connectip.ErrLimitExceeded) {
		t.Fatalf("oversized datagram error = %v", err)
	}
	_ = session.Close()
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
	ctx        context.Context
	cancel     context.CancelFunc
	received   chan []byte
	sent       chan []byte
	sendErr    error
	closeCalls atomic.Int32
}

func newFakeStream() *fakeStream {
	ctx, cancel := context.WithCancel(context.Background())
	return &fakeStream{ctx: ctx, cancel: cancel, received: make(chan []byte, 8), sent: make(chan []byte, 64)}
}

func (s *fakeStream) Read([]byte) (int, error)    { <-s.ctx.Done(); return 0, io.EOF }
func (s *fakeStream) Write(b []byte) (int, error) { return len(b), nil }
func (s *fakeStream) Close() error {
	s.closeCalls.Add(1)
	s.cancel()
	return nil
}
func (s *fakeStream) CancelRead(quic.StreamErrorCode)  { s.cancel() }
func (s *fakeStream) CancelWrite(quic.StreamErrorCode) { s.cancel() }
func (s *fakeStream) Context() context.Context         { return s.ctx }
func (s *fakeStream) SetReadDeadline(time.Time) error  { return nil }
func (s *fakeStream) SetWriteDeadline(time.Time) error { return nil }
func (s *fakeStream) StreamID() quic.StreamID          { return 4 }
func (s *fakeStream) SendDatagram(data []byte) error {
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
	packet := make([]byte, 20+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = 17
	copy(packet[12:16], []byte{192, 0, 2, 1})
	copy(packet[16:20], []byte{198, 51, 100, 2})
	copy(packet[20:], payload)
	return packet
}

func testIPv6Packet(payload []byte) []byte {
	packet := make([]byte, 40+len(payload))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(payload)))
	packet[6] = 17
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
