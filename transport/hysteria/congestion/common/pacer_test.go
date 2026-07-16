package common

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

func TestPacerBurstAndDeadline(t *testing.T) {
	const bandwidth = congestion.ByteCount(1_000_000)
	const packetSize = congestion.ByteCount(1280)
	pacer := NewPacer(func() congestion.ByteCount { return bandwidth })
	now := monotime.Time(time.Second)
	for range 10 {
		pacer.SentPacket(now, packetSize)
	}
	if got := pacer.Budget(now); got != 0 {
		t.Fatalf("budget = %d, want 0", got)
	}
	deadline := pacer.TimeUntilSend()
	if want := now.Add(1280 * time.Microsecond); deadline != want {
		t.Fatalf("deadline = %v, want %v", deadline, want)
	}
	if got := pacer.Budget(deadline); got < packetSize {
		t.Fatalf("budget at deadline = %d, want at least %d", got, packetSize)
	}
}

func TestPacerMinimumDelayAndDatagramResize(t *testing.T) {
	const bandwidth = congestion.ByteCount(2_000_000)
	pacer := NewPacer(func() congestion.ByteCount { return bandwidth })
	pacer.SetMaxDatagramSize(1400)
	now := monotime.Time(time.Second)
	for range 10 {
		pacer.SentPacket(now, 1400)
	}
	if want := now.Add(congestion.MinPacingDelay); pacer.TimeUntilSend() != want {
		t.Fatalf("deadline = %v, want minimum delay %v", pacer.TimeUntilSend(), want)
	}
}

func TestPacerClockRegressionAndSaturatingArithmetic(t *testing.T) {
	pacer := NewPacer(func() congestion.ByteCount { return congestion.ByteCount(1<<63 - 1) })
	now := monotime.Time(2 * time.Second)
	pacer.SentPacket(now, congestion.InitialPacketSize)
	before := pacer.Budget(now)
	if got := pacer.Budget(now.Add(-time.Second)); got != before {
		t.Fatalf("clock regression changed budget from %d to %d", before, got)
	}
	if got, maxBurst := pacer.Budget(now.Add(time.Second)), pacer.maxBurstSize(); got != maxBurst {
		t.Fatalf("saturating refill = %d, want cap %d", got, maxBurst)
	}
}

func BenchmarkPacer(b *testing.B) {
	pacer := NewPacer(func() congestion.ByteCount { return 100_000_000 })
	now := monotime.Time(time.Second)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		pacer.SentPacket(now+monotime.Time(i), 1280)
		_ = pacer.Budget(now + monotime.Time(i+1))
	}
}
