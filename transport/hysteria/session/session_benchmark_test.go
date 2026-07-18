package session

import (
	"context"
	"io"
	"strconv"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"golang.zx2c4.com/wireguard/transport/hysteria/connectip"
)

type discardDatagramStream struct {
	ctx    context.Context
	cancel context.CancelFunc
	recv   []byte
}

type nativeDiscardDatagramStream struct {
	*discardDatagramStream
}

type ownedDiscardDatagramStream struct {
	*discardDatagramStream
}

type directDiscardDatagramStream struct {
	*discardDatagramStream
	sink http3.DatagramBatchSink
}

type benchmarkRegistration struct{}

func (benchmarkRegistration) Close() error { return nil }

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

func (s *nativeDiscardDatagramStream) SendDatagramsBatch(ctx context.Context, payloads [][]byte) (int, error) {
	if cause := context.Cause(ctx); cause != nil {
		return 0, cause
	}
	return len(payloads), nil
}

func (s *nativeDiscardDatagramStream) ReceiveDatagramsBatch(ctx context.Context, dst [][]byte) (int, error) {
	if cause := context.Cause(ctx); cause != nil {
		return 0, cause
	}
	for index := range dst {
		dst[index] = s.recv
	}
	return len(dst), nil
}

func (s *ownedDiscardDatagramStream) SendOwnedDatagramsBatch(ctx context.Context, datagrams []http3.OwnedDatagram) (int, error) {
	if cause := context.Cause(ctx); cause != nil {
		return 0, cause
	}
	for _, datagram := range datagrams {
		if datagram.Release != nil {
			datagram.Release()
		}
	}
	return len(datagrams), nil
}

func (s *directDiscardDatagramStream) RegisterDatagramBatchSink(_ int, sink http3.DatagramBatchSink) (io.Closer, error) {
	s.sink = sink
	return benchmarkRegistration{}, nil
}

func benchmarkReceiveSession(b *testing.B, nativeBatch bool) *Session {
	b.Helper()
	baseStream := newDiscardDatagramStream()
	packet := testIPv4Packet(make([]byte, 1180))
	var err error
	baseStream.recv, err = connectip.AppendIPDatagram(nil, packet, DefaultLimits().MaxPacketBytes)
	if err != nil {
		b.Fatal(err)
	}
	var stream sessionStream = baseStream
	if nativeBatch {
		stream = &nativeDiscardDatagramStream{discardDatagramStream: baseStream}
	}
	s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = s.Close() })
	return s
}

func BenchmarkSessionReceivePacket1200(b *testing.B) {
	s := benchmarkReceiveSession(b, false)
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
	s := benchmarkReceiveSession(b, false)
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

func benchmarkSessionReceivePacketsBorrowedBatch(b *testing.B, nativeBatch bool, batchSize int) {
	b.Helper()
	s := benchmarkReceiveSession(b, nativeBatch)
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

func BenchmarkSessionReceivePacketsBorrowedBatchFallback(b *testing.B) {
	for _, batchSize := range []int{1, 16, 32} {
		b.Run(strconv.Itoa(batchSize), func(b *testing.B) {
			benchmarkSessionReceivePacketsBorrowedBatch(b, false, batchSize)
		})
	}
}

func BenchmarkSessionReceivePacketsBorrowedBatchNative(b *testing.B) {
	for _, batchSize := range []int{1, 16, 32} {
		b.Run(strconv.Itoa(batchSize), func(b *testing.B) {
			benchmarkSessionReceivePacketsBorrowedBatch(b, true, batchSize)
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

func benchmarkSessionSendPackets(b *testing.B, nativeBatch bool, batchSize int) {
	b.Helper()
	baseStream := newDiscardDatagramStream()
	var stream sessionStream = baseStream
	if nativeBatch {
		stream = &nativeDiscardDatagramStream{discardDatagramStream: baseStream}
	}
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

func BenchmarkSessionSendPacketsFallback(b *testing.B) {
	for _, batchSize := range []int{1, 16, 32} {
		b.Run(strconv.Itoa(batchSize), func(b *testing.B) {
			benchmarkSessionSendPackets(b, false, batchSize)
		})
	}
}

func BenchmarkSessionSendPacketsNative(b *testing.B) {
	for _, batchSize := range []int{1, 16, 32} {
		b.Run(strconv.Itoa(batchSize), func(b *testing.B) {
			benchmarkSessionSendPackets(b, true, batchSize)
		})
	}
}

func BenchmarkSessionSendOwnedPackets(b *testing.B) {
	for _, batchSize := range []int{1, 16, 32} {
		b.Run(strconv.Itoa(batchSize), func(b *testing.B) {
			stream := &ownedDiscardDatagramStream{discardDatagramStream: newDiscardDatagramStream()}
			s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
			if err != nil {
				b.Fatal(err)
			}
			s.start()
			b.Cleanup(func() { _ = s.Close() })
			packet := testIPv4Packet(make([]byte, 1180))
			packets := make([]OwnedPacket, batchSize)
			for index := range packets {
				buffer := make([]byte, MinimumOwnedPacketHeadroom+len(packet))
				copy(buffer[MinimumOwnedPacketHeadroom:], packet)
				packets[index] = OwnedPacket{Buffer: buffer, Offset: MinimumOwnedPacketHeadroom, Length: len(packet)}
			}
			ctx, cancel := context.WithCancel(context.Background())
			b.Cleanup(cancel)
			b.ReportAllocs()
			b.SetBytes(int64(len(packet) * batchSize))
			b.ResetTimer()
			for b.Loop() {
				if sent, err := s.SendOwnedPackets(ctx, packets); err != nil || sent != len(packets) {
					b.Fatalf("SendOwnedPackets = (%d, %v)", sent, err)
				}
			}
		})
	}
}

func BenchmarkSessionDirectPacketSink(b *testing.B) {
	for _, batchSize := range []int{1, 16, 32} {
		b.Run(strconv.Itoa(batchSize), func(b *testing.B) {
			stream := &directDiscardDatagramStream{discardDatagramStream: newDiscardDatagramStream()}
			s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
			if err != nil {
				b.Fatal(err)
			}
			s.start()
			b.Cleanup(func() { _ = s.Close() })
			packet := testIPv4Packet(make([]byte, 1180))
			datagrams := make([][]byte, batchSize)
			for index := range datagrams {
				datagrams[index], err = connectip.AppendIPDatagram(nil, packet, DefaultMaxPacketBytes)
				if err != nil {
					b.Fatal(err)
				}
			}
			registration, err := s.RegisterPacketBatchSink(batchSize, func(packets [][]byte) {
				if len(packets) != batchSize {
					b.Fatalf("direct packets = %d, want %d", len(packets), batchSize)
				}
			})
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = registration.Close() })
			b.ReportAllocs()
			b.SetBytes(int64(len(packet) * batchSize))
			b.ResetTimer()
			for b.Loop() {
				stream.sink(datagrams)
			}
		})
	}
}
