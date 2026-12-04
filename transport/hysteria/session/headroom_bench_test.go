// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"

	quic "github.com/apernet/quic-go"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/fec"
)

type headroomSinkStream struct {
	*fakeStream
	streamID quic.StreamID
	lastWire []byte
	calls    int
}

func (h *headroomSinkStream) StreamID() quic.StreamID { return h.streamID }

func (h *headroomSinkStream) SendDatagram(b []byte) error {
	if err := context.Cause(h.Context()); err != nil {
		return err
	}
	qsid := uint64(h.streamID / 4)
	vlen := quicVarintLen(qsid)
	out := make([]byte, vlen+len(b))
	putTestVarint(out[:vlen], qsid)
	copy(out[vlen:], b)
	h.lastWire = out
	h.calls++
	return nil
}

func (h *headroomSinkStream) SendDatagramWithHeadroom(buf []byte, payloadOffset int) error {
	if err := context.Cause(h.Context()); err != nil {
		return err
	}
	qsid := uint64(h.streamID / 4)
	vlen := quicVarintLen(qsid)
	if payloadOffset < vlen {
		out := make([]byte, vlen+len(buf)-payloadOffset)
		putTestVarint(out[:vlen], qsid)
		copy(out[vlen:], buf[payloadOffset:])
		h.lastWire = out
		h.calls++
		return nil
	}
	start := payloadOffset - vlen
	putTestVarint(buf[start:payloadOffset], qsid)
	h.lastWire = buf[start:]
	h.calls++
	return nil
}

func putTestVarint(dst []byte, v uint64) {
	switch len(dst) {
	case 1:
		dst[0] = byte(v)
	case 2:
		binary.BigEndian.PutUint16(dst, uint16(v)|0x4000)
	case 4:
		binary.BigEndian.PutUint32(dst, uint32(v)|0x80000000)
	case 8:
		binary.BigEndian.PutUint64(dst, v|0xc000000000000000)
	}
}

func buildValidIPv4ForBench(payloadLen int) []byte {
	total := 20 + payloadLen
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = 17
	pkt[12], pkt[13], pkt[14], pkt[15] = 10, 0, 0, 1
	pkt[16], pkt[17], pkt[18], pkt[19] = 10, 0, 0, 2
	return pkt
}

func TestSendPacketsWithHeadroomZeroAllocsAndStreamIDs(t *testing.T) {
	ip := buildValidIPv4ForBench(1200)
	const headroom = 16

	for _, streamID := range []quic.StreamID{0, 260, 131076} {
		sink := &headroomSinkStream{fakeStream: newFakeStream(), streamID: streamID}
		sess, err := newSession(nil, sink, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		backing := make([]byte, headroom+len(ip))
		copy(backing[headroom:], ip)
		batch := [1]HeadroomPacket{{Buf: backing, Offset: headroom, ValidatedIP: true}}

		// Use context.Background() (no Done channel) as activeSession's steady-state or verify zero slice allocs.
		allocs := testing.AllocsPerRun(200, func() {
			n, sendErr := sess.SendPacketsWithHeadroom(context.Background(), batch[:])
			if sendErr != nil || n != 1 {
				t.Fatalf("SendPacketsWithHeadroom(%d): n=%d err=%v", streamID, n, sendErr)
			}
		})
		if allocs != 0 {
			t.Fatalf("streamID=%d SendPacketsWithHeadroom allocs/op = %v, want 0", streamID, allocs)
		}
		qsid := uint64(streamID / 4)
		vlen := quicVarintLen(qsid)
		if len(sink.lastWire) != vlen+1+len(ip) || sink.lastWire[vlen] != 0 {
			t.Fatalf("streamID=%d wire len=%d ctxByte=%d", streamID, len(sink.lastWire), sink.lastWire[vlen])
		}

		// Verify FEC headroom zero-alloc send and stream close semantics.
		ctrl := fec.NewController(16)
		ctrl.ObserveTransport(100, 12)
		enc := fec.NewEncoder(16, ctrl)
		var frames [32]fec.HeadroomFrame
		for i := 0; i < 32; i++ {
			f, _, _, encErr := enc.AddWithHeadroom(frames[:0], backing, headroom)
			if encErr != nil {
				t.Fatal(encErr)
			}
			if _, sendErr := sess.SendExtensionHeadroom(context.Background(), f); sendErr != nil {
				t.Fatal(sendErr)
			}
		}
		fecAllocs := testing.AllocsPerRun(200, func() {
			f, _, _, encErr := enc.AddWithHeadroom(frames[:0], backing, headroom)
			if encErr != nil {
				t.Fatal(encErr)
			}
			if _, sendErr := sess.SendExtensionHeadroom(context.Background(), f); sendErr != nil {
				t.Fatal(sendErr)
			}
		})
		if fecAllocs != 0 {
			t.Fatalf("streamID=%d SendExtensionHeadroom allocs/op = %v, want 0", streamID, fecAllocs)
		}

		_ = sess.Close()
		if _, err := sess.SendPacketsWithHeadroom(context.Background(), batch[:]); !errors.Is(err, ErrClosed) {
			t.Fatalf("closed SendPacketsWithHeadroom err = %v, want ErrClosed", err)
		}
	}
}

func BenchmarkSessionSendLegacyVsHeadroom(b *testing.B) {
	ip := buildValidIPv4ForBench(1200)
	const headroom = 16
	backing := make([]byte, headroom+len(ip))
	copy(backing[headroom:], ip)

	b.Run("LegacySendPackets", func(b *testing.B) {
		sink := &headroomSinkStream{fakeStream: newFakeStream(), streamID: 4}
		sess, _ := newSession(nil, sink, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
		batch := [1][]byte{ip}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = sess.SendPackets(context.Background(), batch[:])
		}
	})

	b.Run("HeadroomSendPackets", func(b *testing.B) {
		sink := &headroomSinkStream{fakeStream: newFakeStream(), streamID: 4}
		sess, _ := newSession(nil, sink, DefaultLimits(), connectip.PeerID{}, connectip.AuthRequest{}, connectip.AuthResponse{}, nil)
		batch := [1]HeadroomPacket{{Buf: backing, Offset: headroom, ValidatedIP: true}}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = sess.SendPacketsWithHeadroom(context.Background(), batch[:])
		}
	})
}
