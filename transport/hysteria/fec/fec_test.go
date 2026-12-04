// SPDX-License-Identifier: MIT

package fec

import (
	"bytes"
	"math/rand"
	"testing"
	"time"
)

func TestCauchyRSReconstructArbitraryErasures(t *testing.T) {
	cases := []struct {
		k, r int
	}{
		{1, 1},
		{1, 2},
		{4, 2},
		{8, 4},
		{16, 3},
		{16, 8},
		{16, 12},
	}
	rng := rand.New(rand.NewSource(42))
	for _, tc := range cases {
		codec, err := NewCodec(tc.k, tc.r)
		if err != nil {
			t.Fatalf("NewCodec(%d,%d): %v", tc.k, tc.r, err)
		}
		const shardLen = 1282
		orig := make([][]byte, tc.k)
		for i := range orig {
			orig[i] = make([]byte, shardLen)
			for j := range orig[i] {
				orig[i][j] = byte(rng.Intn(256))
			}
		}
		parity := make([][]byte, tc.r)
		for i := range parity {
			parity[i] = make([]byte, shardLen)
		}
		if err := codec.Encode(orig, parity); err != nil {
			t.Fatalf("Encode(%d,%d): %v", tc.k, tc.r, err)
		}

		// Try 20 random erasure patterns dropping exactly r shards.
		for trial := 0; trial < 20; trial++ {
			shards := make([][]byte, tc.k+tc.r)
			for i := 0; i < tc.k; i++ {
				shards[i] = append([]byte(nil), orig[i]...)
			}
			for i := 0; i < tc.r; i++ {
				shards[tc.k+i] = append([]byte(nil), parity[i]...)
			}
			perm := rng.Perm(tc.k + tc.r)
			for i := 0; i < tc.r; i++ {
				shards[perm[i]] = nil
			}
			if err := codec.ReconstructData(shards, shardLen); err != nil {
				t.Fatalf("ReconstructData(%d,%d) trial %d: %v", tc.k, tc.r, trial, err)
			}
			for i := 0; i < tc.k; i++ {
				if !bytes.Equal(shards[i], orig[i]) {
					t.Fatalf("k=%d r=%d trial=%d shard %d mismatch", tc.k, tc.r, trial, i)
				}
			}
		}
	}
}

func TestEncoderDecoderVariableSizesAndDedup(t *testing.T) {
	ctrl := NewController(8)
	// Simulate 10% loss to turn on FEC.
	ctrl.ObserveTransport(0, 0)
	ctrl.ObserveTransport(100, 10)
	if ctrl.CurrentParity() < 4 {
		t.Fatalf("parity = %d, want >= 4 at 10%% loss", ctrl.CurrentParity())
	}

	enc := NewEncoder(8, ctrl)
	dec := NewDecoder()
	now := time.Unix(1000, 0)

	inputs := make([][]byte, 8)
	var wire [][]byte
	for i := range inputs {
		pkt := make([]byte, 40+i*150)
		pkt[0] = 0x45
		pkt[len(pkt)-1] = byte(i + 1)
		inputs[i] = pkt
		dgrams, _, err := enc.Add(pkt)
		if err != nil {
			t.Fatal(err)
		}
		wire = append(wire, dgrams...)
	}
	if len(wire) <= 8 {
		t.Fatalf("expected data + parity datagrams, got %d", len(wire))
	}

	// Drop data shards 1, 3, 6 and deliver the rest (including parity shards).
	dropped := map[int]bool{1: true, 3: true, 6: true}
	var delivered [][]byte
	recoveredTotal := 0
	for i, d := range wire {
		if i < 8 && dropped[i] {
			continue
		}
		var res DecodeResult
		var err error
		switch uint64(d[0]) {
		case ContextIDData:
			res, err = dec.HandleData(now, d[1:])
		case ContextIDParity:
			res, err = dec.HandleParity(now, d[1:])
		default:
			t.Fatalf("unexpected context %d", d[0])
		}
		if err != nil {
			t.Fatalf("decode %d: %v", i, err)
		}
		delivered = append(delivered, res.Packets...)
		recoveredTotal += res.Recovered
	}
	if recoveredTotal != 3 {
		t.Fatalf("recovered = %d, want 3", recoveredTotal)
	}
	if len(delivered) != 8 {
		t.Fatalf("delivered = %d, want 8", len(delivered))
	}
	// Late arrival of dropped data shard 1 must be deduplicated (not re-delivered).
	lateRes, err := dec.HandleData(now.Add(5*time.Millisecond), wire[1][1:])
	if err != nil {
		t.Fatal(err)
	}
	if len(lateRes.Packets) != 0 {
		t.Fatalf("late duplicate delivered %d packets, want 0", len(lateRes.Packets))
	}

	// Verify delivered packets are in strict original sequence order (0..7),
	// preventing spurious TCP 3-dupACK CWND reductions.
	for i, pkt := range delivered {
		if got := pkt[len(pkt)-1]; got != byte(i+1) {
			t.Fatalf("delivered[%d] marker = %d, want %d (strict in-order delivery)", i, got, i+1)
		}
	}
}

func TestControllerZeroLossBypassAndHighLossRamp(t *testing.T) {
	c := NewController(DefaultDataShards)
	if c.CurrentParity() != 0 {
		t.Fatalf("initial parity = %d, want 0 (zero-loss bypass)", c.CurrentParity())
	}
	// 0% loss keeps bypass active.
	c.ObserveTransport(0, 0)
	for i := uint64(1); i <= 10; i++ {
		c.ObserveTransport(i*150, 0)
	}
	if c.CurrentParity() != 0 {
		t.Fatalf("0%% loss parity = %d, want 0", c.CurrentParity())
	}
	// Sudden 15% loss ramps quickly.
	sent, lost := uint64(1500), uint64(0)
	for i := 0; i < 8; i++ {
		sent += 128
		lost += 19
		c.ObserveTransport(sent, lost)
	}
	highParity := c.CurrentParity()
	if highParity < 8 {
		t.Fatalf("15%% loss parity = %d, want >= 8", highParity)
	}
	// Dropping down to 2% loss must step parity down smoothly (no permanent ratchet).
	for i := 0; i < 40; i++ {
		sent += 128
		lost += 2
		c.ObserveTransport(sent, lost)
	}
	if got := c.CurrentParity(); got >= highParity || got > 5 {
		t.Fatalf("2%% loss parity after step-down = %d (was %d), want <= 5", got, highParity)
	}
	// Sustained 0% loss decays back to 0.
	for i := 0; i < 40; i++ {
		sent += 128
		c.ObserveTransport(sent, lost)
	}
	if c.CurrentParity() != 0 {
		t.Fatalf("post-recovery 0%% loss parity = %d, want 0", c.CurrentParity())
	}
}

func TestDecoderNextDeadlineAndFlushExpired(t *testing.T) {
	dec := NewDecoder()
	if _, ok := dec.NextDeadline(); ok {
		t.Fatal("empty decoder reported a deadline")
	}
	t0 := time.Unix(100, 0)

	// Group 10 receives shard 0 in-order (no held shards -> 1s TTL deadline).
	p10 := make([]byte, 40)
	p10[0] = 0x45
	p10[3] = 40
	res, err := dec.HandleData(t0, MarshalDataDatagram(nil, 10, 0, 0, p10)[1:])
	if err != nil || len(res.Packets) != 1 {
		t.Fatalf("group 10 shard 0 = (%d pkts, %v)", len(res.Packets), err)
	}

	// Group 11 misses shard 0 and receives shard 1 at t0+1ms (held -> 25ms deadline).
	p11 := make([]byte, 40)
	p11[0] = 0x45
	p11[3] = 40
	p11[39] = 0xAB
	res, err = dec.HandleData(t0.Add(time.Millisecond), MarshalDataDatagram(nil, 11, 0, 1, p11)[1:])
	if err != nil || len(res.Packets) != 0 {
		t.Fatalf("group 11 shard 1 should be held initially, got %d pkts, err=%v", len(res.Packets), err)
	}

	deadline, ok := dec.NextDeadline()
	wantDeadline := t0.Add(time.Millisecond + decoderHoldMaxWait)
	if !ok || !deadline.Equal(wantDeadline) {
		t.Fatalf("NextDeadline = (%v, %v), want (%v, true)", deadline, ok, wantDeadline)
	}

	// Just before deadline: nothing flushed.
	if early := dec.FlushExpired(wantDeadline.Add(-time.Millisecond)); len(early.Packets) != 0 {
		t.Fatalf("flushed %d packets before deadline", len(early.Packets))
	}

	// At exact deadline: Group 11 flushes even though older Group 10 sits ahead in the heap!
	flushed := dec.FlushExpired(wantDeadline)
	if len(flushed.Packets) != 1 || flushed.Packets[0][39] != 0xAB {
		t.Fatalf("flushed packets = %d, want held shard from group 11", len(flushed.Packets))
	}
	if len(flushed.Feedback) != 1 || flushed.Feedback[0].GroupID != 11 {
		t.Fatalf("flushed feedback = %+v, want group 11 feedback", flushed.Feedback)
	}

	// Next deadline now advances to Group 10's 1s TTL.
	nextDeadline, ok := dec.NextDeadline()
	if !ok || !nextDeadline.Equal(t0.Add(decoderGroupTTL)) {
		t.Fatalf("next deadline after group 11 flush = (%v, %v), want %v", nextDeadline, ok, t0.Add(decoderGroupTTL))
	}
	_ = dec.FlushExpired(nextDeadline)
	if _, ok := dec.NextDeadline(); ok {
		t.Fatal("decoder still has deadline after expiring all open groups")
	}
}

func TestPartialGroupStepDownToPassthroughEmitsClosingParityWithoutFalseLoss(t *testing.T) {
	ctrl := NewController(DefaultDataShards)
	ctrl.ObserveTransport(0, 0)
	ctrl.ObserveTransport(100, 5) // 5% loss activates FEC
	if ctrl.CurrentParity() == 0 {
		t.Fatal("expected FEC parity > 0 after 5% transport loss")
	}

	enc := NewEncoder(DefaultDataShards, ctrl)
	dec := NewDecoder()
	t0 := time.Unix(200, 0)

	// Send 3 data shards (< 16, partial open group).
	for i := 0; i < 3; i++ {
		pkt := make([]byte, 48)
		pkt[0] = 0x45
		pkt[3] = 48
		pkt[47] = byte(i + 1)
		frames, _, err := enc.Add(pkt)
		if err != nil {
			t.Fatalf("Add(%d) error = %v", i, err)
		}
		for _, frame := range frames {
			switch uint64(frame[0]) {
			case ContextIDData:
				res, err := dec.HandleData(t0, frame[1:])
				if err != nil || len(res.Packets) != 1 {
					t.Fatalf("HandleData(%d) = (%d, %v)", i, len(res.Packets), err)
				}
			case ContextIDParity:
				res, err := dec.HandleParity(t0, frame[1:])
				if err != nil {
					t.Fatalf("HandleParity(%d) error = %v", i, err)
				}
				for _, fb := range res.Feedback {
					ctrl.ObserveFeedback(fb)
				}
			}
		}
	}

	// Step controller all the way down to 0 parity (passthrough) while partial group is still open.
	var sent uint64 = 100
	for i := 0; i < 60; i++ {
		sent += 128
		ctrl.ObserveTransport(sent, 5)
	}
	if ctrl.CurrentParity() != 0 || enc.Active() {
		t.Fatalf("expected controller at parity=0 before Flush, got %d", ctrl.CurrentParity())
	}

	parities, _, err := enc.Flush()
	if err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if len(parities) != 1 {
		t.Fatalf("Flush() emitted %d closing parity shards, want 1", len(parities))
	}
	res, err := dec.HandleParity(t0.Add(2*time.Millisecond), parities[0][1:])
	if err != nil {
		t.Fatalf("HandleParity(closing) error = %v", err)
	}
	for _, fb := range res.Feedback {
		if fb.Missing != 0 {
			t.Fatalf("closing parity feedback reported Missing=%d (Total=%d), want 0", fb.Missing, fb.Total)
		}
		ctrl.ObserveFeedback(fb)
	}

	// Advance well past decoderGroupTTL: no expired Missing=1 feedback may bounce parity back above 0.
	expired := dec.FlushExpired(t0.Add(2 * decoderGroupTTL))
	for _, fb := range expired.Feedback {
		ctrl.ObserveFeedback(fb)
	}
	if got := ctrl.CurrentParity(); got != 0 {
		t.Fatalf("CurrentParity bounced back to %d after partial group close, want 0", got)
	}
}

func TestDecoderPrunesOutOfRangeShardsEvictsCleanlyAndCapsCodec(t *testing.T) {
	if _, err := NewCodec(65, 1); err == nil {
		t.Fatal("NewCodec(65, 1) succeeded; expected cap <= 64")
	}

	dec := NewDecoder()
	t0 := time.Unix(300, 0)
	mkPkt := func(marker byte) []byte {
		p := make([]byte, 40)
		p[0] = 0x45
		p[3] = 40
		p[39] = marker
		return p
	}

	// Inject out-of-range data shard idx=5 while group k is still unknown (0), then announce K=2 via parity.
	if _, err := dec.HandleData(t0, MarshalDataDatagram(nil, 1, 0, 5, mkPkt(0x55))[1:]); err != nil {
		t.Fatalf("HandleData(idx=5) error = %v", err)
	}
	if _, err := dec.HandleData(t0, MarshalDataDatagram(nil, 1, 0, 0, mkPkt(0x01))[1:]); err != nil {
		t.Fatalf("HandleData(idx=0) error = %v", err)
	}
	// Missing shard idx=1; parity announces K=2, R=1 (zero parity cannot reconstruct missing non-zero shard alone without valid parity).
	codec, err := NewCodec(2, 1)
	if err != nil {
		t.Fatal(err)
	}
	s0 := make([]byte, 2+40)
	s0[0], s0[1] = 0, 40
	copy(s0[2:], mkPkt(0x01))
	s1 := make([]byte, 2+40)
	s1[0], s1[1] = 0, 40
	copy(s1[2:], mkPkt(0x02))
	par := make([]byte, 2+40)
	if err := codec.Encode([][]byte{s0, s1}, [][]byte{par}); err != nil {
		t.Fatal(err)
	}
	pRes, err := dec.HandleParity(t0, MarshalParityDatagram(nil, 1, 0, 0, 2, 1, par)[1:])
	if err != nil {
		t.Fatalf("HandleParity(K=2) error = %v", err)
	}
	// Had idx=5 not been pruned from dataCount, dataCount would have equalled K=2 and skipped recovering s1!
	if pRes.Recovered != 1 || len(pRes.Packets) != 1 || pRes.Packets[0][39] != 0x02 {
		t.Fatalf("expected idx=1 recovery after pruning idx=5: recovered=%d pkts=%d", pRes.Recovered, len(pRes.Packets))
	}

	// Fill all 256 open group slots with held out-of-order shard idx=1, then open group 257 and verify eviction flushes the oldest held shard.
	dec2 := NewDecoder()
	for g := uint32(1); g <= decoderMaxOpenGroups; g++ {
		res, err := dec2.HandleData(t0, MarshalDataDatagram(nil, g, 0, 1, mkPkt(byte(g)))[1:])
		if err != nil || len(res.Packets) != 0 {
			t.Fatalf("group %d setup = (%d, %v), want held", g, len(res.Packets), err)
		}
	}
	evictRes, err := dec2.HandleData(t0, MarshalDataDatagram(nil, decoderMaxOpenGroups+1, 0, 1, mkPkt(0xFE))[1:])
	if err != nil {
		t.Fatalf("group 257 HandleData error = %v", err)
	}
	if len(evictRes.Packets) != 1 || evictRes.Packets[0][39] != 1 {
		t.Fatalf("evicting oldest open group delivered %d packets, want 1 held packet from group 1", len(evictRes.Packets))
	}
}

func BenchmarkRSEncode16x8(b *testing.B) {
	codec, err := NewCodec(16, 8)
	if err != nil {
		b.Fatal(err)
	}
	data := make([][]byte, 16)
	for i := range data {
		data[i] = make([]byte, 1282)
	}
	parity := make([][]byte, 8)
	for i := range parity {
		parity[i] = make([]byte, 1282)
	}
	b.SetBytes(16 * 1282)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = codec.Encode(data, parity)
	}
}
