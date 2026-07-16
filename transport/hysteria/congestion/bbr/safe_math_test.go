package bbr

import (
	"math"
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
)

func TestHighBandwidthRTTConversions(t *testing.T) {
	tests := []struct {
		name      string
		bandwidth Bandwidth
		rtt       time.Duration
		bytes     congestion.ByteCount
	}{
		{name: "100 Gbps at 100 ms", bandwidth: 100_000_000_000, rtt: 100 * time.Millisecond, bytes: 1_250_000_000},
		{name: "40 Gbps at 300 ms", bandwidth: 40_000_000_000, rtt: 300 * time.Millisecond, bytes: 1_500_000_000},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := BandwidthFromDelta(test.bytes, test.rtt); got != test.bandwidth {
				t.Fatalf("BandwidthFromDelta = %d, want %d", got, test.bandwidth)
			}
			if got := bytesFromBandwidthAndTimeDelta(test.bandwidth, test.rtt); got != test.bytes {
				t.Fatalf("bytesFromBandwidthAndTimeDelta = %d, want %d", got, test.bytes)
			}
			if got := bdpFromRttAndBandwidth(test.rtt, test.bandwidth); got != test.bytes {
				t.Fatalf("bdpFromRttAndBandwidth = %d, want %d", got, test.bytes)
			}
			if got := timeDeltaFromBytesAndBandwidth(test.bytes, test.bandwidth); got != test.rtt {
				t.Fatalf("timeDeltaFromBytesAndBandwidth = %v, want %v", got, test.rtt)
			}
		})
	}
}

func TestCongestionMathSaturatesAtRepresentableBounds(t *testing.T) {
	if got := BandwidthFromDelta(congestion.ByteCount(math.MaxInt64), time.Nanosecond); got != Bandwidth(math.MaxUint64) {
		t.Fatalf("bandwidth saturation = %d", got)
	}
	if got := bytesFromBandwidthAndTimeDelta(Bandwidth(math.MaxUint64), time.Duration(math.MaxInt64)); got != congestion.ByteCount(math.MaxInt64) {
		t.Fatalf("byte saturation = %d", got)
	}
	if got := bdpFromRttAndBandwidth(time.Duration(math.MaxInt64), Bandwidth(math.MaxUint64)); got != congestion.ByteCount(math.MaxInt64) {
		t.Fatalf("BDP saturation = %d", got)
	}
	if got := timeDeltaFromBytesAndBandwidth(congestion.ByteCount(math.MaxInt64), 1); got != time.Duration(math.MaxInt64) {
		t.Fatalf("duration saturation = %v", got)
	}
	if got := scaleByteWindowForDatagramSize(congestion.ByteCount(math.MaxInt64), 1200, 1452); got != congestion.ByteCount(math.MaxInt64) {
		t.Fatalf("window saturation = %d", got)
	}
	if got := saturatingMulDiv(math.MaxUint64, math.MaxUint64, 1, math.MaxUint64); got != math.MaxUint64 {
		t.Fatalf("128-bit saturation = %d", got)
	}
	if got := saturatingScale(math.MaxUint64, 2.885, math.MaxUint64); got != math.MaxUint64 {
		t.Fatalf("floating-point gain saturation = %d", got)
	}
}

func TestCongestionMathRejectsNonPositiveInputs(t *testing.T) {
	if BandwidthFromDelta(-1, time.Second) != 0 || BandwidthFromDelta(1, 0) != 0 {
		t.Fatal("invalid bandwidth inputs produced a rate")
	}
	if bytesFromBandwidthAndTimeDelta(1, -1) != 0 || bdpFromRttAndBandwidth(-1, 1) != 0 {
		t.Fatal("invalid BDP inputs produced bytes")
	}
	if timeDeltaFromBytesAndBandwidth(0, 1) != 0 {
		t.Fatal("zero bytes produced a duration")
	}
}
