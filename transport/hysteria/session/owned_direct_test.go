// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"errors"
	"io"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/apernet/quic-go/http3"

	"golang.zx2c4.com/wireguard/transport/hysteria/connectip"
)

type ownedFakeStream struct {
	*fakeStream
	send func(context.Context, []http3.OwnedDatagram) (int, error)
}

func (s *ownedFakeStream) SendOwnedDatagramsBatch(ctx context.Context, datagrams []http3.OwnedDatagram) (int, error) {
	return s.send(ctx, datagrams)
}

type directFakeStream struct {
	*fakeStream
	register func(int, http3.DatagramBatchSink) (io.Closer, error)
}

func (s *directFakeStream) RegisterDatagramBatchSink(maxBatch int, sink http3.DatagramBatchSink) (io.Closer, error) {
	return s.register(maxBatch, sink)
}

type closeFunc struct {
	once sync.Once
	fn   func()
}

func (c *closeFunc) Close() error {
	c.once.Do(func() {
		if c.fn != nil {
			c.fn()
		}
	})
	return nil
}

func TestSessionSendOwnedPacketsTransfersOnlyAcceptedPrefix(t *testing.T) {
	var releases [3]atomic.Int32
	packets := [][]byte{
		testIPv4PacketProtocol(connectip.IPProtocolICMP, []byte("icmp")),
		testIPv6PacketProtocol(connectip.IPProtocolICMPv6, []byte("icmp6")),
		testIPv4PacketProtocol(253, []byte("experimental")),
	}
	descriptors := make([]OwnedPacket, len(packets))
	for index, packet := range packets {
		buffer := make([]byte, MinimumOwnedPacketHeadroom+len(packet))
		copy(buffer[MinimumOwnedPacketHeadroom:], packet)
		releaseIndex := index
		descriptors[index] = OwnedPacket{
			Buffer: buffer, Offset: MinimumOwnedPacketHeadroom, Length: len(packet),
			Release: func() { releases[releaseIndex].Add(1) },
		}
	}
	wantErr := errors.New("partial admission")
	stream := &ownedFakeStream{fakeStream: newFakeStream()}
	stream.send = func(_ context.Context, datagrams []http3.OwnedDatagram) (int, error) {
		if len(datagrams) != len(packets) {
			t.Fatalf("owned batch length = %d, want %d", len(datagrams), len(packets))
		}
		for index, datagram := range datagrams {
			wire := datagram.Buffer[datagram.Offset : datagram.Offset+datagram.Length]
			if len(wire) != len(packets[index])+1 || wire[0] != byte(connectip.IPContextID) || !reflect.DeepEqual(wire[1:], packets[index]) {
				t.Fatalf("owned datagram %d = %x, want context 0 + %x", index, wire, packets[index])
			}
		}
		// Release before returning to exercise the documented synchronous case.
		datagrams[0].Release()
		datagrams[1].Release()
		return 2, wantErr
	}
	s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.start()
	t.Cleanup(func() { _ = s.Close() })

	accepted, err := s.SendOwnedPackets(context.Background(), descriptors)
	if accepted != 2 || !errors.Is(err, wantErr) {
		t.Fatalf("SendOwnedPackets = (%d, %v), want (2, partial admission)", accepted, err)
	}
	if got := [3]int32{releases[0].Load(), releases[1].Load(), releases[2].Load()}; got != [3]int32{1, 1, 0} {
		t.Fatalf("release counts = %v, want [1 1 0]", got)
	}
	if !reflect.DeepEqual(descriptors[2].Buffer[descriptors[2].Offset:], packets[2]) {
		t.Fatal("unaccepted suffix payload was modified")
	}
}

func TestSessionSendOwnedPacketsStopsBeforeMalformedPacket(t *testing.T) {
	valid := testIPv6PacketProtocol(253, []byte("valid"))
	validBuffer := make([]byte, MinimumOwnedPacketHeadroom+len(valid))
	copy(validBuffer[MinimumOwnedPacketHeadroom:], valid)
	malformedBuffer := make([]byte, MinimumOwnedPacketHeadroom+1)
	malformedBuffer[MinimumOwnedPacketHeadroom] = 0x45
	var released atomic.Int32
	stream := &ownedFakeStream{fakeStream: newFakeStream()}
	stream.send = func(_ context.Context, datagrams []http3.OwnedDatagram) (int, error) {
		if len(datagrams) != 1 {
			t.Fatalf("valid prefix length = %d, want 1", len(datagrams))
		}
		datagrams[0].Release()
		return 1, nil
	}
	s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.start()
	t.Cleanup(func() { _ = s.Close() })

	accepted, err := s.SendOwnedPackets(context.Background(), []OwnedPacket{
		{Buffer: validBuffer, Offset: MinimumOwnedPacketHeadroom, Length: len(valid), Release: func() { released.Add(1) }},
		{Buffer: malformedBuffer, Offset: MinimumOwnedPacketHeadroom, Length: 1},
	})
	if accepted != 1 || !errors.Is(err, ErrPacketValidation) || !errors.Is(err, connectip.ErrMalformed) {
		t.Fatalf("SendOwnedPackets = (%d, %v), want valid prefix then malformed", accepted, err)
	}
	if released.Load() != 1 {
		t.Fatalf("valid prefix releases = %d, want 1", released.Load())
	}
}

func TestSessionSendOwnedPacketsRequiresCompleteFramingHeadroom(t *testing.T) {
	packet := testIPv4PacketProtocol(connectip.IPProtocolICMP, []byte("icmp"))
	buffer := make([]byte, MinimumOwnedPacketHeadroom+len(packet))
	copy(buffer[MinimumOwnedPacketHeadroom:], packet)
	stream := &ownedFakeStream{fakeStream: newFakeStream()}
	stream.send = func(context.Context, []http3.OwnedDatagram) (int, error) {
		t.Fatal("insufficient-headroom packet reached HTTP/3")
		return 0, nil
	}
	s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.start()
	t.Cleanup(func() { _ = s.Close() })

	accepted, err := s.SendOwnedPackets(context.Background(), []OwnedPacket{{
		Buffer: buffer,
		Offset: MinimumOwnedPacketHeadroom - 1,
		Length: len(packet),
	}})
	if accepted != 0 || !errors.Is(err, ErrPacketValidation) || !errors.Is(err, connectip.ErrMalformed) {
		t.Fatalf("SendOwnedPackets = (%d, %v), want insufficient-headroom validation error", accepted, err)
	}
}

func TestSessionDirectSinkPreservesCompleteL3Packets(t *testing.T) {
	packets := [][]byte{
		testIPv4PacketProtocol(connectip.IPProtocolICMP, []byte("icmp")),
		testIPv6PacketProtocol(connectip.IPProtocolICMPv6, []byte("icmp6")),
		testIPv4PacketProtocol(253, []byte("experimental4")),
		testIPv6PacketProtocol(253, []byte("experimental6")),
	}
	var registered http3.DatagramBatchSink
	stream := &directFakeStream{fakeStream: newFakeStream()}
	stream.register = func(maxBatch int, sink http3.DatagramBatchSink) (io.Closer, error) {
		if maxBatch != len(packets)+1 {
			t.Fatalf("max batch = %d, want %d", maxBatch, len(packets)+1)
		}
		registered = sink
		return &closeFunc{}, nil
	}
	s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.start()
	var received [][]byte
	registration, err := s.RegisterPacketBatchSink(len(packets)+1, func(batch [][]byte) {
		for _, packet := range batch {
			received = append(received, append([]byte(nil), packet...))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = registration.Close()
		_ = s.Close()
	})

	datagrams := make([][]byte, 0, len(packets)+1)
	unknown, err := connectip.AppendDatagram(nil, 7, []byte("ignored"), 32)
	if err != nil {
		t.Fatal(err)
	}
	datagrams = append(datagrams, unknown)
	for _, packet := range packets {
		datagram, err := connectip.AppendIPDatagram(nil, packet, DefaultMaxPacketBytes)
		if err != nil {
			t.Fatal(err)
		}
		datagrams = append(datagrams, datagram)
	}
	registered(datagrams)
	if !reflect.DeepEqual(received, packets) {
		t.Fatalf("direct packets = %x, want %x", received, packets)
	}
}

func TestSessionDirectSinkDeliversValidPrefixBeforeMalformed(t *testing.T) {
	valid := testIPv4PacketProtocol(253, []byte("valid"))
	validDatagram, err := connectip.AppendIPDatagram(nil, valid, DefaultMaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	malformed, err := connectip.AppendIPDatagram(nil, []byte{0x45}, DefaultMaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	var registered http3.DatagramBatchSink
	stream := &directFakeStream{fakeStream: newFakeStream()}
	stream.register = func(_ int, sink http3.DatagramBatchSink) (io.Closer, error) {
		registered = sink
		return &closeFunc{}, nil
	}
	s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.start()
	var received [][]byte
	registration, err := s.RegisterPacketBatchSink(2, func(batch [][]byte) {
		for _, packet := range batch {
			received = append(received, append([]byte(nil), packet...))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = registration.Close() })

	registered([][]byte{validDatagram, malformed})
	if !reflect.DeepEqual(received, [][]byte{valid}) {
		t.Fatalf("valid prefix = %x, want %x", received, valid)
	}
	if !errors.Is(s.Err(), connectip.ErrMalformed) {
		t.Fatalf("session error = %v, want malformed packet", s.Err())
	}
}

func TestSessionDirectSinkRejectsMalformedRegistrationBacklog(t *testing.T) {
	malformed, err := connectip.AppendIPDatagram(nil, []byte{0x45}, DefaultMaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	var registrationCloses atomic.Int32
	stream := &directFakeStream{fakeStream: newFakeStream()}
	stream.register = func(_ int, sink http3.DatagramBatchSink) (io.Closer, error) {
		sink([][]byte{malformed})
		return &closeFunc{fn: func() { registrationCloses.Add(1) }}, nil
	}
	s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.start()
	t.Cleanup(func() { _ = s.Close() })

	registration, err := s.RegisterPacketBatchSink(1, func([][]byte) {})
	if registration != nil || !errors.Is(err, ErrClosed) || !errors.Is(err, connectip.ErrMalformed) {
		t.Fatalf("RegisterPacketBatchSink = (%v, %v), want closed malformed backlog", registration, err)
	}
	if registrationCloses.Load() != 1 {
		t.Fatalf("underlying registration closes = %d, want 1", registrationCloses.Load())
	}
}
