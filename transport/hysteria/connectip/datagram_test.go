package connectip

import (
	"bytes"
	"errors"
	"testing"
)

func TestDatagramRoundTripAndUnknownContext(t *testing.T) {
	payload := []byte{0x45, 0, 0, 20}
	data, err := AppendIPDatagram(nil, payload, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	got, known, err := ParseIPDatagram(data, len(payload))
	if err != nil || !known || !bytes.Equal(got, payload) {
		t.Fatalf("got %x, known=%t, err=%v", got, known, err)
	}
	unknown, err := AppendDatagram(nil, 4, payload, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	if got, known, err := ParseIPDatagram(unknown, len(payload)); err != nil || known || got != nil {
		t.Fatalf("unknown context got %x, known=%t, err=%v", got, known, err)
	}
}

func TestDatagramMalformedAndLimited(t *testing.T) {
	if _, err := ParseDatagram([]byte{0x40}, 100); !errors.Is(err, ErrMalformed) {
		t.Fatalf("truncated varint got %v", err)
	}
	if _, err := ParseDatagram([]byte{0, 1, 2, 3}, 2); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("payload limit got %v", err)
	}
	if _, err := AppendDatagram(nil, maxVarint+1, nil, 0); !errors.Is(err, ErrMalformed) {
		t.Fatalf("context limit got %v", err)
	}
}

func TestParseIPDatagramLimitsUnknownContextIndependently(t *testing.T) {
	payload := bytes.Repeat([]byte{0xaa}, 128)
	unknown, err := AppendDatagram(nil, 7, payload, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	limits := IPDatagramLimits{MaxDatagramBytes: len(unknown), MaxPacketBytes: 16}
	if packet, known, err := ParseIPDatagramWithLimits(unknown, limits); err != nil || known || packet != nil {
		t.Fatalf("large unknown context got %x, known=%t, err=%v", packet, known, err)
	}

	known, err := AppendIPDatagram(nil, payload, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParseIPDatagramWithLimits(known, limits); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("large IP packet got %v, want ErrLimitExceeded", err)
	}

	limits.MaxDatagramBytes = len(unknown) - 1
	if _, _, err := ParseIPDatagramWithLimits(unknown, limits); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("outer datagram limit got %v, want ErrLimitExceeded", err)
	}
}

func TestVarintBoundaries(t *testing.T) {
	for _, value := range []uint64{0, 63, 64, 16383, 16384, 1073741823, 1073741824, maxVarint} {
		encoded, err := appendVarint(nil, value)
		if err != nil {
			t.Fatal(err)
		}
		got, consumed, err := parseVarint(encoded)
		if err != nil || got != value || consumed != len(encoded) {
			t.Fatalf("value %d: got %d, consumed %d, err %v", value, got, consumed, err)
		}
	}
	// QUIC permits values to use a longer-than-minimal encoding.
	if got, consumed, err := parseVarint([]byte{0x40, 0x01}); err != nil || got != 1 || consumed != 2 {
		t.Fatalf("non-minimal varint got %d, %d, %v", got, consumed, err)
	}
}

func FuzzParseDatagram(f *testing.F) {
	f.Add([]byte{0, 0x45, 0, 0, 20})
	f.Add([]byte{0x40})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := ParseDatagram(data, 65575)
		if err != nil {
			return
		}
		encoded, err := AppendDatagram(nil, d.ContextID, d.Payload, 65575)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip, err := ParseDatagram(encoded, 65575)
		if err != nil || roundTrip.ContextID != d.ContextID || !bytes.Equal(roundTrip.Payload, d.Payload) {
			t.Fatalf("round trip failed: %#v, %v", roundTrip, err)
		}
	})
}
