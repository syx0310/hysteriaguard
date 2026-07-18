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

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"golang.zx2c4.com/wireguard/transport"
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
	register      func(int, http3.DatagramBatchSink) (io.Closer, error)
	registerOwned func(int, http3.OwnedDatagramBatchSink) (io.Closer, error)
}

func (s *directFakeStream) RegisterDatagramBatchSink(maxBatch int, sink http3.DatagramBatchSink) (io.Closer, error) {
	return s.register(maxBatch, sink)
}

func (s *directFakeStream) RegisterOwnedDatagramBatchSink(maxBatch int, sink http3.OwnedDatagramBatchSink) (io.Closer, error) {
	return s.registerOwned(maxBatch, sink)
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

func TestSessionOwnedDirectSinkRebasesCompleteL3PacketsAndReleasesDrops(t *testing.T) {
	valid := testIPv6PacketProtocol(253, []byte("owned"))
	validWire, err := connectip.AppendIPDatagram(nil, valid, DefaultMaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	unknownWire, err := connectip.AppendDatagram(nil, 7, []byte("ignored"), DefaultMaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	malformedWire, err := connectip.AppendIPDatagram(nil, []byte{0x45}, DefaultMaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}

	const quarterStreamPrefix = 2
	attachment := &struct{ name string }{"lease"}
	makeOwned := func(wire []byte, releases *atomic.Int32) quic.OwnedReceivedDatagram {
		buffer := make([]byte, transport.PacketHeadroom+quarterStreamPrefix+len(wire))
		offset := transport.PacketHeadroom + quarterStreamPrefix
		copy(buffer[offset:], wire)
		return quic.OwnedReceivedDatagram{
			Buffer: buffer, Offset: offset, Length: len(wire), Release: func() { releases.Add(1) }, Attachment: attachment,
		}
	}
	var validReleases, unknownReleases, malformedReleases atomic.Int32
	var registered http3.OwnedDatagramBatchSink
	stream := &directFakeStream{fakeStream: newFakeStream()}
	stream.registerOwned = func(maxBatch int, sink http3.OwnedDatagramBatchSink) (io.Closer, error) {
		if maxBatch != 4 {
			t.Fatalf("owned max batch = %d, want 4", maxBatch)
		}
		registered = sink
		return &closeFunc{}, nil
	}
	s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.start()
	var got []byte
	registration, err := s.RegisterOwnedPacketBatchSink(4, func(batch []OwnedReceivedPacket) {
		if len(batch) != 1 {
			t.Fatalf("owned packet batch = %d, want 1", len(batch))
		}
		if batch[0].Offset != transport.PacketHeadroom || batch[0].Release == nil || batch[0].Attachment != attachment {
			t.Fatalf("owned packet descriptor = %+v", batch[0])
		}
		if len(batch[0].Buffer) != batch[0].Offset+batch[0].Length || cap(batch[0].Buffer) != len(batch[0].Buffer) {
			t.Fatalf("owned packet buffer bounds = len %d cap %d offset %d length %d", len(batch[0].Buffer), cap(batch[0].Buffer), batch[0].Offset, batch[0].Length)
		}
		got = append([]byte(nil), batch[0].Bytes()...)
		batch[0].Bytes()[0] ^= 0x0f
		batch[0].Release()
		batch[0] = OwnedReceivedPacket{}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = registration.Close()
		_ = s.Close()
	})

	registered([]quic.OwnedReceivedDatagram{
		makeOwned(unknownWire, &unknownReleases),
		makeOwned(validWire, &validReleases),
		makeOwned(malformedWire, &malformedReleases),
	})
	if !reflect.DeepEqual(got, valid) {
		t.Fatalf("owned complete L3 packet = %x, want %x", got, valid)
	}
	if validReleases.Load() != 1 || unknownReleases.Load() != 1 || malformedReleases.Load() != 1 {
		t.Fatalf("owned releases valid=%d unknown=%d malformed=%d, want 1 each", validReleases.Load(), unknownReleases.Load(), malformedReleases.Load())
	}
	if s.Err() != nil {
		t.Fatalf("packet-local owned drops closed Session: %v", s.Err())
	}
}

func TestSessionOwnedDirectSinkPreservesGCCompatibilityDescriptor(t *testing.T) {
	want := testIPv4PacketProtocol(connectip.IPProtocolICMP, []byte("compat"))
	wire, err := connectip.AppendIPDatagram(nil, want, DefaultMaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	var registered http3.OwnedDatagramBatchSink
	stream := &directFakeStream{fakeStream: newFakeStream()}
	stream.registerOwned = func(_ int, sink http3.OwnedDatagramBatchSink) (io.Closer, error) {
		registered = sink
		return &closeFunc{}, nil
	}
	s, err := newSession(nil, stream, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.start()
	registration, err := s.RegisterOwnedPacketBatchSink(1, func(batch []OwnedReceivedPacket) {
		if len(batch) != 1 {
			t.Fatalf("compatibility batch = %d, want 1", len(batch))
		}
		if batch[0].Release != nil || batch[0].Offset != 1 || !reflect.DeepEqual(batch[0].Bytes(), want) {
			t.Fatalf("compatibility descriptor = %+v bytes=%x", batch[0], batch[0].Bytes())
		}
		batch[0] = OwnedReceivedPacket{}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = registration.Close()
		_ = s.Close()
	})
	registered([]quic.OwnedReceivedDatagram{{Buffer: wire, Length: len(wire)}})
}

func TestSessionDirectSinkDropsMalformedAndKeepsValidOrder(t *testing.T) {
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
	registration, err := s.RegisterPacketBatchSink(3, func(batch [][]byte) {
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

	registered([][]byte{validDatagram, malformed, validDatagram})
	if !reflect.DeepEqual(received, [][]byte{valid, valid}) {
		t.Fatalf("valid packets = %x, want two copies of %x", received, valid)
	}
	if s.Err() != nil {
		t.Fatalf("packet-local malformed input closed Session: %v", s.Err())
	}
	stats := s.DatagramStats().CONNECTIP
	if stats.MalformedPacketDrops != 1 || stats.MalformedPacketDropBytes != 1 || stats.MalformedPacketAbuseCloses != 0 {
		t.Fatalf("CONNECT-IP malformed stats = %+v", stats)
	}
}

func TestSessionDirectSinkDropsMalformedRegistrationBacklog(t *testing.T) {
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
	if registration == nil || err != nil {
		t.Fatalf("RegisterPacketBatchSink = (%v, %v), want live registration", registration, err)
	}
	if registrationCloses.Load() != 0 || s.Err() != nil {
		t.Fatalf("malformed backlog closed registration=%d session=%v", registrationCloses.Load(), s.Err())
	}
	if err := registration.Close(); err != nil {
		t.Fatal(err)
	}
	if registrationCloses.Load() != 1 {
		t.Fatalf("explicit underlying registration closes = %d, want 1", registrationCloses.Load())
	}
}

func TestSessionDirectSinkTreatsContextEnvelopeAsFatal(t *testing.T) {
	var registrationCloses atomic.Int32
	stream := &directFakeStream{fakeStream: newFakeStream()}
	stream.register = func(_ int, sink http3.DatagramBatchSink) (io.Closer, error) {
		sink([][]byte{{0x40}})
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
		t.Fatalf("RegisterPacketBatchSink = (%v, %v), want fatal Context envelope", registration, err)
	}
	if registrationCloses.Load() != 1 {
		t.Fatalf("fatal envelope registration closes = %d, want 1", registrationCloses.Load())
	}
	stats := s.DatagramStats().CONNECTIP
	if stats.ProtocolViolationCloses != 1 || stats.MalformedPacketDrops != 0 {
		t.Fatalf("CONNECT-IP protocol violation stats = %+v", stats)
	}
}

func TestSessionDirectSinkBoundsConsecutiveMalformedPackets(t *testing.T) {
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
	registration, err := s.RegisterPacketBatchSink(maxConsecutiveMalformedIPPackets, func([][]byte) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = registration.Close()
		_ = s.Close()
	})

	datagrams := make([][]byte, maxConsecutiveMalformedIPPackets)
	for index := range datagrams {
		datagrams[index] = malformed
	}
	registered(datagrams)
	if !errors.Is(s.Err(), connectip.ErrMalformed) {
		t.Fatalf("abuse Session error = %v, want malformed threshold", s.Err())
	}
	stats := s.DatagramStats().CONNECTIP
	if stats.MalformedPacketDrops != maxConsecutiveMalformedIPPackets || stats.MalformedPacketDropBytes != maxConsecutiveMalformedIPPackets || stats.MalformedPacketAbuseCloses != 1 || stats.ProtocolViolationCloses != 0 {
		t.Fatalf("CONNECT-IP abuse stats = %+v", stats)
	}
}

func TestSessionDirectSinkValidPacketResetsMalformedAbuseStreak(t *testing.T) {
	validPacket := testIPv4PacketProtocol(253, []byte("valid"))
	valid, err := connectip.AppendIPDatagram(nil, validPacket, DefaultMaxPacketBytes)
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
	var received int
	registration, err := s.RegisterPacketBatchSink(maxConsecutiveMalformedIPPackets, func(batch [][]byte) {
		received += len(batch)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = registration.Close()
		_ = s.Close()
	})

	belowThreshold := make([][]byte, maxConsecutiveMalformedIPPackets-1)
	for index := range belowThreshold {
		belowThreshold[index] = malformed
	}
	registered(belowThreshold)
	registered([][]byte{valid})
	registered(belowThreshold)
	if s.Err() != nil || received != 1 {
		t.Fatalf("reset streak result = error %v received %d, want live Session and one packet", s.Err(), received)
	}
	stats := s.DatagramStats().CONNECTIP
	wantDrops := uint64(2 * (maxConsecutiveMalformedIPPackets - 1))
	if stats.MalformedPacketDrops != wantDrops || stats.MalformedPacketAbuseCloses != 0 {
		t.Fatalf("CONNECT-IP reset stats = %+v, want %d drops and no close", stats, wantDrops)
	}

	registered([][]byte{malformed})
	if !errors.Is(s.Err(), connectip.ErrMalformed) {
		t.Fatalf("post-reset abuse Session error = %v, want malformed threshold", s.Err())
	}
	stats = s.DatagramStats().CONNECTIP
	if stats.MalformedPacketDrops != wantDrops+1 || stats.MalformedPacketAbuseCloses != 1 {
		t.Fatalf("CONNECT-IP post-reset abuse stats = %+v", stats)
	}
}

func TestSessionDirectSinkDropsOversizeContextZeroPacket(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxPacketBytes = 20
	limits.MaxDatagramBytes = 64
	oversizePacket := testIPv4PacketProtocol(253, []byte{1})
	oversize, err := connectip.AppendIPDatagram(nil, oversizePacket, len(oversizePacket))
	if err != nil {
		t.Fatal(err)
	}
	validPacket := testIPv4PacketProtocol(253, nil)
	valid, err := connectip.AppendIPDatagram(nil, validPacket, len(validPacket))
	if err != nil {
		t.Fatal(err)
	}
	var registered http3.DatagramBatchSink
	stream := &directFakeStream{fakeStream: newFakeStream()}
	stream.register = func(_ int, sink http3.DatagramBatchSink) (io.Closer, error) {
		registered = sink
		return &closeFunc{}, nil
	}
	s, err := newSession(nil, stream, limits, connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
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
	t.Cleanup(func() {
		_ = registration.Close()
		_ = s.Close()
	})

	registered([][]byte{oversize, valid})
	if !reflect.DeepEqual(received, [][]byte{validPacket}) || s.Err() != nil {
		t.Fatalf("oversize-local result = packets %x error %v", received, s.Err())
	}
	stats := s.DatagramStats().CONNECTIP
	if stats.MalformedPacketDrops != 1 || stats.MalformedPacketDropBytes != uint64(len(oversizePacket)) {
		t.Fatalf("CONNECT-IP oversize stats = %+v", stats)
	}
}
