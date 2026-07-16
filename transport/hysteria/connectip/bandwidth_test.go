package connectip

import (
	"errors"
	"math"
	"testing"
)

func TestBandwidthHeaderStrictParsing(t *testing.T) {
	validRequests := map[string]uint64{
		"0":                    0,
		"1":                    1,
		"18446744073709551615": math.MaxUint64,
	}
	for text, want := range validRequests {
		got, err := ParseRequestBandwidth(text)
		if err != nil || got != want {
			t.Fatalf("ParseRequestBandwidth(%q) = %d, %v; want %d", text, got, err, want)
		}
	}
	for _, text := range []string{"", "00", "01", "+1", "-1", " 1", "1 ", "1.0", "18446744073709551616", "auto"} {
		if _, err := ParseRequestBandwidth(text); !errors.Is(err, ErrMalformed) {
			t.Fatalf("ParseRequestBandwidth(%q) got %v", text, err)
		}
	}
	if got, err := ParseResponseBandwidth("auto"); err != nil || !got.Auto {
		t.Fatalf("auto response = %#v, %v", got, err)
	}
	if got, err := ParseResponseBandwidth("0"); err != nil || got.Auto || got.BytesPerSecond != 0 {
		t.Fatalf("zero response = %#v, %v", got, err)
	}
	for _, text := range []string{"AUTO", "Auto", "01"} {
		if _, err := ParseResponseBandwidth(text); !errors.Is(err, ErrMalformed) {
			t.Fatalf("ParseResponseBandwidth(%q) got %v", text, err)
		}
	}
}

func TestServerBandwidthTruthTable(t *testing.T) {
	values := []uint64{0, 100, 200}
	for _, clientRx := range values {
		for _, serverTx := range values {
			for _, serverRx := range values {
				for _, ignore := range []bool{false, true} {
					got := NegotiateServerBandwidth(clientRx, ServerBandwidthConfig{
						MaxTx: serverTx, MaxRx: serverRx, IgnoreClientBandwidth: ignore,
					})
					if ignore {
						if got.Tx.Mode != CongestionAutomatic || got.Tx.BytesPerSecond != 0 || !got.Response.Auto || got.Response.BytesPerSecond != 0 {
							t.Fatalf("ignore table mismatch: %#v", got)
						}
						continue
					}
					wantTx := clientRx
					if serverTx > 0 && wantTx > serverTx {
						wantTx = serverTx
					}
					if got.Tx != makeTxDecision(wantTx) || got.Response != (BandwidthResponse{BytesPerSecond: serverRx}) {
						t.Fatalf("clientRx=%d serverTx=%d serverRx=%d: got %#v", clientRx, serverTx, serverRx, got)
					}
				}
			}
		}
	}
}

func TestClientBandwidthTruthTable(t *testing.T) {
	responses := []BandwidthResponse{
		{Auto: true},
		{BytesPerSecond: 0},
		{BytesPerSecond: 100},
		{BytesPerSecond: 200},
	}
	for _, localTx := range []uint64{0, 100, 200} {
		for _, response := range responses {
			got, err := NegotiateClientBandwidth(localTx, response)
			if err != nil {
				t.Fatal(err)
			}
			want := TxDecision{Mode: CongestionAutomatic}
			if !response.Auto && localTx > 0 {
				rate := localTx
				if response.BytesPerSecond > 0 && response.BytesPerSecond < rate {
					rate = response.BytesPerSecond
				}
				want = TxDecision{Mode: CongestionBrutal, BytesPerSecond: rate}
			}
			if got != want {
				t.Fatalf("localTx=%d response=%#v: got %#v, want %#v", localTx, response, got, want)
			}
		}
	}
	if _, err := NegotiateClientBandwidth(100, BandwidthResponse{Auto: true, BytesPerSecond: 1}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("invalid auto got %v", err)
	}
}
