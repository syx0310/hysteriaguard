// SPDX-License-Identifier: MIT

package ipv4frag

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func buildTestIPv4(id uint16, flagsAndOffset uint16, options []byte, payload []byte) []byte {
	paddedOptLen := (len(options) + 3) &^ 3
	ihl := 20 + paddedOptLen
	pkt := make([]byte, ihl+len(payload))
	pkt[0] = 0x40 | byte(ihl/4)
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], flagsAndOffset)
	pkt[8] = 64
	pkt[9] = 17 // UDP
	copy(pkt[12:16], []byte{10, 70, 0, 2})
	copy(pkt[16:20], []byte{10, 70, 0, 1})
	copy(pkt[20:20+len(options)], options)
	binary.BigEndian.PutUint16(pkt[10:12], headerChecksum(pkt[:ihl]))
	copy(pkt[ihl:], payload)
	return pkt
}

func reassembleFragments(t *testing.T, frags [][]byte, maxMTU int) ([]byte, uint16) {
	t.Helper()
	if len(frags) == 0 {
		t.Fatal("empty fragment slice")
	}
	var total int
	seenEnd := false
	id := binary.BigEndian.Uint16(frags[0][4:6])
	type span struct {
		start int
		end   int
		data  []byte
	}
	spans := make([]span, 0, len(frags))
	for idx, f := range frags {
		if len(f) > maxMTU {
			t.Fatalf("fragment %d len %d exceeds maxMTU %d", idx, len(f), maxMTU)
		}
		ihl := int(f[0]&0x0f) * 4
		if gotSum := headerChecksum(f[:ihl]); gotSum != 0 {
			t.Fatalf("fragment %d invalid header checksum: residual 0x%04x", idx, gotSum)
		}
		if gotID := binary.BigEndian.Uint16(f[4:6]); gotID != id {
			t.Fatalf("fragment %d id = 0x%04x, want 0x%04x", idx, gotID, id)
		}
		ff := binary.BigEndian.Uint16(f[6:8])
		off := int(ff&ipv4OffsetMask) * 8
		mf := ff&ipv4FlagMF != 0
		body := f[ihl:]
		if mf && len(body)%8 != 0 {
			t.Fatalf("fragment %d has MF=1 with non-8B body len %d", idx, len(body))
		}
		if !mf {
			seenEnd = true
			total = off + len(body)
		}
		spans = append(spans, span{start: off, end: off + len(body), data: body})
	}
	if !seenEnd {
		for _, s := range spans {
			if s.end > total {
				total = s.end
			}
		}
	}
	out := make([]byte, total)
	covered := make([]bool, total)
	for idx, s := range spans {
		for pos := s.start; pos < s.end; pos++ {
			if covered[pos] {
				t.Fatalf("fragment %d overlaps byte offset %d", idx, pos)
			}
			covered[pos] = true
		}
		copy(out[s.start:s.end], s.data)
	}
	return out, binary.BigEndian.Uint16(frags[len(frags)-1][6:8])
}

func TestFragment32KBAndMax65535B(t *testing.T) {
	for _, payloadSize := range []int{32768, 65535 - 20} {
		payload := make([]byte, payloadSize)
		for i := range payload {
			payload[i] = byte((i*31 + 7) & 0xff)
		}
		pkt := buildTestIPv4(0x4242, 0, nil, payload)
		if !CanFragment(pkt, 1280) {
			t.Fatalf("CanFragment false for %d-byte DF=0 packet", len(pkt))
		}
		frags, err := Fragment(pkt, 1280)
		if err != nil {
			t.Fatalf("Fragment(%d) error = %v", len(pkt), err)
		}
		if payloadSize == 32768 && len(frags) <= 16 {
			t.Fatalf("expected >16 fragments for 32KB payload, got %d", len(frags))
		}
		if len(frags) > MaxFragments {
			t.Fatalf("fragment count %d > MaxFragments %d", len(frags), MaxFragments)
		}
		reassembled, lastFlags := reassembleFragments(t, frags, 1280)
		if lastFlags&ipv4FlagMF != 0 {
			t.Fatalf("terminal fragment still has MF=1: 0x%04x", lastFlags)
		}
		if !bytes.Equal(reassembled, payload) {
			t.Fatalf("reassembled %d-byte payload mismatch", payloadSize)
		}
	}
}

func TestRefragmentAlreadyFragmentedPacketsAndOptions(t *testing.T) {
	fullPayload := make([]byte, 4000)
	for i := range fullPayload {
		fullPayload[i] = byte(i ^ 0x5a)
	}
	// Option 1: Copied=1 (0x80 | 25 = 0x99), len=4; Option 2: Copied=0 (7 = Record Route), len=4.
	options := []byte{0x99, 4, 0xaa, 0xbb, 7, 4, 0xcc, 0xdd}
	orig := buildTestIPv4(0x9abc, 0, options, fullPayload)

	// Stage 1 fragmentation at MTU 1500.
	firstPass, err := Fragment(orig, 1500)
	if err != nil {
		t.Fatalf("first pass Fragment(1500) = %v", err)
	}
	if len(firstPass) < 3 {
		t.Fatalf("expected >=3 fragments at 1500, got %d", len(firstPass))
	}
	// First fragment keeps full 28B header; subsequent fragments keep only Copied=1 option -> 24B header.
	if ihl0 := int(firstPass[0][0]&0x0f) * 4; ihl0 != 28 {
		t.Fatalf("first fragment IHL = %d, want 28", ihl0)
	}
	if ihl1 := int(firstPass[1][0]&0x0f) * 4; ihl1 != 24 {
		t.Fatalf("second fragment IHL = %d, want 24 (Copied=1 option only)", ihl1)
	}

	// Stage 2 re-fragmentation of EVERY already-fragmented piece down to MTU 1280!
	var secondPass [][]byte
	for idx, f := range firstPass {
		sub, err := Fragment(f, 1280)
		if err != nil {
			t.Fatalf("re-fragment piece %d error = %v", idx, err)
		}
		// Non-terminal original fragments must keep MF=1 on ALL their sub-fragments!
		if idx < len(firstPass)-1 {
			for subIdx, sf := range sub {
				if binary.BigEndian.Uint16(sf[6:8])&ipv4FlagMF == 0 {
					t.Fatalf("piece %d sub %d lost MF=1!", idx, subIdx)
				}
			}
		}
		secondPass = append(secondPass, sub...)
	}

	reassembled, lastFlags := reassembleFragments(t, secondPass, 1280)
	if lastFlags&ipv4FlagMF != 0 {
		t.Fatalf("final re-fragmented tail still has MF=1: 0x%04x", lastFlags)
	}
	if !bytes.Equal(reassembled, fullPayload) {
		t.Fatal("re-fragmented payload failed end-to-end reassembly")
	}
}

func TestFragmentRejectsDFAndExcessFragments(t *testing.T) {
	dfPkt := buildTestIPv4(1, ipv4FlagDF, nil, make([]byte, 1400))
	if CanFragment(dfPkt, 1280) {
		t.Fatal("CanFragment accepted DF=1 packet")
	}
	if _, err := Fragment(dfPkt, 1280); !errors.Is(err, ErrDontFragmentSet) {
		t.Fatalf("Fragment(DF=1) error = %v, want ErrDontFragmentSet", err)
	}

	huge := buildTestIPv4(2, 0, nil, make([]byte, 4000))
	if _, err := Fragment(huge, 28); !errors.Is(err, ErrTooManyFragments) {
		t.Fatalf("Fragment(64+ pieces) error = %v, want ErrTooManyFragments", err)
	}

	// Exact 64-fragment boundary with unaligned tail (63 * 1000 + 1001 = 64001 at MTU 1023) must succeed.
	exact64 := buildTestIPv4(3, 0, nil, make([]byte, 64001))
	frags64, err := Fragment(exact64, 1023)
	if err != nil || len(frags64) != 64 {
		t.Fatalf("Fragment(64001, 1023) = (%d, %v), want 64 fragments", len(frags64), err)
	}

	// Reassembly length including 20-byte IPv4 header > 65535 must be rejected.
	overReassembly := buildTestIPv4(4, 8180, nil, make([]byte, 100)) // 20 + 8180*8 + 100 = 65560 > 65535
	if CanFragment(overReassembly, 60) {
		t.Fatal("CanFragment accepted packet exceeding 65535-byte reassembly bound")
	}
	if _, err := Fragment(overReassembly, 60); !errors.Is(err, ErrMalformedIPv4) {
		t.Fatalf("Fragment(overReassembly) = %v, want ErrMalformedIPv4", err)
	}

	// Non-initial fragment carrying a non-copied option must strip it even on child 0.
	nonInitOpts := []byte{0x99, 4, 0x11, 0x22, 7, 4, 0x33, 0x44}
	nonInit := buildTestIPv4(5, 10, nonInitOpts, make([]byte, 2000))
	subFrags, err := Fragment(nonInit, 1280)
	if err != nil {
		t.Fatalf("Fragment(nonInit) = %v", err)
	}
	if ihl := int(subFrags[0][0]&0x0f) * 4; ihl != 24 {
		t.Fatalf("non-initial child 0 IHL = %d, want 24 (non-copied option stripped)", ihl)
	}
}
