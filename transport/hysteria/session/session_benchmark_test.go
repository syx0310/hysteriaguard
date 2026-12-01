package session

import (
	"context"
	"io"
	"strconv"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
)

type discardDatagramStream struct {
	ctx    context.Context
	cancel context.CancelFunc
	recv   []byte
}

func newDiscardDatagramStream() *discardDatagramStream {
	ctx, cancel := context.WithCancel(context.Background())
	return &discardDatagramStream{ctx: ctx, cancel: cancel}
}

func (s *discardDatagramStream) Read([]byte) (int, error) {
	<-s.ctx.Done()
	return 0, io.EOF
}

func (*discardDatagramStream) Write(data []byte) (int, error) { return len(data), nil }
func (s *discardDatagramStream) Close() error                 { s.cancel(); return nil }
func (s *discardDatagramStream) CancelRead(quic.StreamErrorCode) {
	s.cancel()
}
func (s *discardDatagramStream) CancelWrite(quic.StreamErrorCode) {
	s.cancel()
}
func (s *discardDatagramStream) Context() context.Context       { return s.ctx }
func (*discardDatagramStream) SetReadDeadline(time.Time) error  { return nil }
func (*discardDatagramStream) SetWriteDeadline(time.Time) error { return nil }
func (*discardDatagramStream) StreamID() quic.StreamID          { return 4 }
func (*discardDatagramStream) SendDatagram([]byte) error        { return nil }
func (s *discardDatagramStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	if s.recv != nil {
		return s.recv, nil
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, io.EOF
	}
}

func benchmarkReceiveSession(b *testing.B) *Session {
	b.Helper()
	stream := newDiscardDatagramStream()
	packet := testIPv4Packet(make([]byte, 1180))
	var err error
	stream.recv, err = connectip.AppendIPDatagram(nil, packet, DefaultLimits().MaxPacketBytes)
	if err != nil {
		b.Fatal(err)
	}
	s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = s.Close() })
	return s
}

func BenchmarkSessionReceivePacket1200(b *testing.B) {
	s := benchmarkReceiveSession(b)
	ctx, cancel := context.WithCancel(context.Background())
	b.Cleanup(cancel)
	b.ReportAllocs()
	b.SetBytes(1200)
	b.ResetTimer()
	for range b.N {
		if _, err := s.ReceivePacket(ctx); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSessionReceivePacketBorrowed1200(b *testing.B) {
	s := benchmarkReceiveSession(b)
	ctx, cancel := context.WithCancel(context.Background())
	b.Cleanup(cancel)
	b.ReportAllocs()
	b.SetBytes(1200)
	b.ResetTimer()
	for range b.N {
		if _, err := s.ReceivePacketBorrowed(ctx); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkSessionReceivePacketsBorrowedBatch(b *testing.B, batchSize int) {
	b.Helper()
	s := benchmarkReceiveSession(b)
	ctx, cancel := context.WithCancel(context.Background())
	b.Cleanup(cancel)
	dst := make([][]byte, batchSize)
	b.ReportAllocs()
	b.SetBytes(int64(1200 * batchSize))
	b.ResetTimer()
	for range b.N {
		received := 0
		for received < batchSize {
			count, err := s.ReceivePacketsBorrowedBatch(ctx, dst[received:])
			if err != nil {
				b.Fatal(err)
			}
			received += count
		}
	}
}

func BenchmarkSessionReceivePacketsBorrowedBatch(b *testing.B) {
	for _, batchSize := range []int{1, 16, 32} {
		b.Run(strconv.Itoa(batchSize), func(b *testing.B) {
			benchmarkSessionReceivePacketsBorrowedBatch(b, batchSize)
		})
	}
}

func BenchmarkSessionSendPacket1200(b *testing.B) {
	stream := newDiscardDatagramStream()
	s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		b.Fatal(err)
	}
	s.start()
	b.Cleanup(func() { _ = s.Close() })
	packet := testIPv4Packet(make([]byte, 1180))
	ctx, cancel := context.WithCancel(context.Background())
	b.Cleanup(cancel)

	b.ReportAllocs()
	b.SetBytes(int64(len(packet)))
	b.ResetTimer()
	for range b.N {
		if err := s.SendPacket(ctx, packet); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSessionSendPackets16x1200(b *testing.B) {
	stream := newDiscardDatagramStream()
	s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		b.Fatal(err)
	}
	s.start()
	b.Cleanup(func() { _ = s.Close() })
	packet := testIPv4Packet(make([]byte, 1180))
	packets := make([][]byte, 16)
	for index := range packets {
		packets[index] = packet
	}
	ctx, cancel := context.WithCancel(context.Background())
	b.Cleanup(cancel)

	b.ReportAllocs()
	b.SetBytes(int64(len(packet) * len(packets)))
	b.ResetTimer()
	for range b.N {
		if sent, err := s.SendPackets(ctx, packets); err != nil || sent != len(packets) {
			b.Fatalf("SendPackets = (%d, %v)", sent, err)
		}
	}
}

func benchmarkSessionSendPackets(b *testing.B, batchSize int) {
	b.Helper()
	stream := newDiscardDatagramStream()
	s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		b.Fatal(err)
	}
	s.start()
	b.Cleanup(func() { _ = s.Close() })
	packet := testIPv4Packet(make([]byte, 1180))
	packets := make([][]byte, batchSize)
	for index := range packets {
		packets[index] = packet
	}
	ctx, cancel := context.WithCancel(context.Background())
	b.Cleanup(cancel)

	b.ReportAllocs()
	b.SetBytes(int64(len(packet) * len(packets)))
	b.ResetTimer()
	for range b.N {
		if sent, err := s.SendPackets(ctx, packets); err != nil || sent != len(packets) {
			b.Fatalf("SendPackets = (%d, %v)", sent, err)
		}
	}
}

func BenchmarkSessionSendPackets(b *testing.B) {
	for _, batchSize := range []int{1, 16, 32} {
		b.Run(strconv.Itoa(batchSize), func(b *testing.B) {
			benchmarkSessionSendPackets(b, batchSize)
		})
	}
}
