// SPDX-License-Identifier: MIT

package fec

import (
	"bytes"
	"testing"
)

func TestAddWithHeadroomByteExactEquivalence(t *testing.T) {
	ctrlRef := NewController(8)
	ctrlHR := NewController(8)
	// Force parity=2, interleave=1 then switch to interleave=2 via loss observation.
	ctrlRef.ObserveTransport(100, 15)
	ctrlHR.ObserveTransport(100, 15)

	encRef := NewEncoder(8, ctrlRef)
	encHR := NewEncoder(8, ctrlHR)

	const headroom = 16
	for i := 0; i < 40; i++ {
		if i == 19 {
			// Trigger interleave / parity transition mid-stream.
			ctrlRef.ObserveTransport(300, 60)
			ctrlHR.ObserveTransport(300, 60)
		}
		payloadLen := 40 + (i*73)%1100
		ip := make([]byte, payloadLen)
		ip[0] = 0x45
		for j := 1; j < payloadLen; j++ {
			ip[j] = byte((i*31 + j*17) & 0xff)
		}

		refFrames, refParities, err := encRef.Add(ip)
		if err != nil {
			t.Fatalf("Add(%d): %v", i, err)
		}

		backing := make([]byte, headroom+payloadLen)
		copy(backing[headroom:], ip)
		var hrDst [32]HeadroomFrame
		hrFrames, dataPos, hrParities, err := encHR.AddWithHeadroom(hrDst[:0], backing, headroom)
		if err != nil {
			t.Fatalf("AddWithHeadroom(%d): %v", i, err)
		}
		if hrParities != refParities || len(hrFrames) != len(refFrames) || dataPos < 0 {
			t.Fatalf("iter %d: parities=%d/%d len=%d/%d dataPos=%d", i, hrParities, refParities, len(hrFrames), len(refFrames), dataPos)
		}
		for k := range refFrames {
			got := hrFrames[k].Buf[hrFrames[k].Offset:]
			if !bytes.Equal(got, refFrames[k]) {
				t.Fatalf("iter %d frame %d wire mismatch:\ngot  %x\nwant %x", i, k, got[:min(16, len(got))], refFrames[k][:min(16, len(refFrames[k]))])
			}
			if hrFrames[k].Offset < 7 {
				t.Fatalf("iter %d frame %d left insufficient QSID headroom: offset=%d", i, k, hrFrames[k].Offset)
			}
		}
		// Verify original IP payload slice inside backing was not mutated.
		if !bytes.Equal(backing[headroom:], ip) {
			t.Fatalf("iter %d mutated IP payload bytes", i)
		}
	}

	refTail, refTailP, err := encRef.Flush()
	if err != nil {
		t.Fatal(err)
	}
	var hrTailBuf [32]HeadroomFrame
	hrTail, hrTailP, err := encHR.FlushHeadroom(hrTailBuf[:0])
	if err != nil {
		t.Fatal(err)
	}
	if hrTailP != refTailP || len(hrTail) != len(refTail) {
		t.Fatalf("tail flush mismatch: %d/%d", len(hrTail), len(refTail))
	}
	for k := range refTail {
		got := hrTail[k].Buf[hrTail[k].Offset:]
		if !bytes.Equal(got, refTail[k]) {
			t.Fatalf("tail frame %d mismatch", k)
		}
	}
}

func TestAddWithHeadroomZeroAllocsAfterWarmup(t *testing.T) {
	ctrl := NewController(16)
	ctrl.ObserveTransport(100, 12)
	enc := NewEncoder(16, ctrl)

	const headroom = 16
	backing := make([]byte, headroom+1200)
	backing[headroom] = 0x45
	var frames [32]HeadroomFrame

	// Warm up internal reusable shard and parity buffers for 2 groups.
	for i := 0; i < 32; i++ {
		_, _, _, err := enc.AddWithHeadroom(frames[:0], backing, headroom)
		if err != nil {
			t.Fatal(err)
		}
	}

	allocs := testing.AllocsPerRun(200, func() {
		out, _, _, err := enc.AddWithHeadroom(frames[:0], backing, headroom)
		if err != nil || len(out) == 0 {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("AddWithHeadroom allocs/op = %v, want 0", allocs)
	}
}

func BenchmarkEncoderAddLegacyVsHeadroom(b *testing.B) {
	const headroom = 16
	backing := make([]byte, headroom+1200)
	backing[headroom] = 0x45

	b.Run("LegacyAdd", func(b *testing.B) {
		ctrl := NewController(16)
		ctrl.ObserveTransport(100, 12)
		enc := NewEncoder(16, ctrl)
		ip := backing[headroom:]
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _, _ = enc.Add(ip)
		}
	})

	b.Run("HeadroomAdd", func(b *testing.B) {
		ctrl := NewController(16)
		ctrl.ObserveTransport(100, 12)
		enc := NewEncoder(16, ctrl)
		var frames [32]HeadroomFrame
		for i := 0; i < 32; i++ {
			_, _, _, _ = enc.AddWithHeadroom(frames[:0], backing, headroom)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _, _, _ = enc.AddWithHeadroom(frames[:0], backing, headroom)
		}
	})
}

func TestStartupWarmupWiresEncoderActiveAndPreservesFastLossWindow(t *testing.T) {
	ctrl := NewController(16)
	enc := NewEncoder(16, ctrl)
	if enc.Active() {
		t.Fatal("default encoder must start inactive (zero overhead on lossless links)")
	}

	ctrl.EnableStartupWarmup()
	if !enc.Active() || ctrl.CurrentParity() != 0 {
		t.Fatalf("after EnableStartupWarmup: Active=%v CurrentParity=%d, want true/0", enc.Active(), ctrl.CurrentParity())
	}

	// Emit one group of 16 shards -> must produce 1 closing warmup parity shard!
	ip := make([]byte, 200)
	ip[0] = 0x45
	var parityEmitted int
	for i := 0; i < 16; i++ {
		_, nP, err := enc.Add(ip)
		if err != nil {
			t.Fatal(err)
		}
		parityEmitted += nP
	}
	if parityEmitted != 1 {
		t.Fatalf("warmup group parityEmitted = %d, want 1", parityEmitted)
	}

	// Verify 8-packet fast loss escalation window STILL triggers while warmup is active (c.parity == 0)!
	ctrl.ObserveTransport(0, 0)
	if changed := ctrl.ObserveTransport(8, 2); !changed || ctrl.CurrentParity() == 0 {
		t.Fatalf("fast 8-packet loss window did not escalate: changed=%v parity=%d", changed, ctrl.CurrentParity())
	}

	// Also verify clean 16-packet window exits warmup cleanly to Context 0!
	ctrlClean := NewController(16)
	ctrlClean.EnableStartupWarmup()
	ctrlClean.ObserveTransport(0, 0)
	ctrlClean.ObserveTransport(32, 0)
	if ctrlClean.Active() {
		t.Fatal("warmup should exit after >=16 clean observed packets")
	}
}
