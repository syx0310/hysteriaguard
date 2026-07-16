package brutal

import (
	"math"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

type fixedRTTStats struct {
	rtt time.Duration
}

func (s *fixedRTTStats) MinRTT() time.Duration                  { return s.rtt }
func (s *fixedRTTStats) LatestRTT() time.Duration               { return s.rtt }
func (s *fixedRTTStats) SmoothedRTT() time.Duration             { return s.rtt }
func (s *fixedRTTStats) MeanDeviation() time.Duration           { return 0 }
func (s *fixedRTTStats) MaxAckDelay() time.Duration             { return 0 }
func (s *fixedRTTStats) PTO(bool) time.Duration                 { return s.rtt }
func (s *fixedRTTStats) UpdateRTT(time.Duration, time.Duration) {}
func (s *fixedRTTStats) SetMaxAckDelay(time.Duration)           {}
func (s *fixedRTTStats) SetInitialRTT(rtt time.Duration)        { s.rtt = rtt }

func newTestSender(t testing.TB, bps uint64, disableLossCompensation bool) *BrutalSender {
	t.Helper()
	sender, err := NewBrutalSender(bps, disableLossCompensation)
	if err != nil {
		t.Fatal(err)
	}
	sender.SetRTTStatsProvider(&fixedRTTStats{rtt: 100 * time.Millisecond})
	return sender
}

func feedEvent(sender *BrutalSender, second int64, ackCount, lossCount int, ackedBytes, lostBytes congestion.ByteCount) {
	acked := make([]congestion.AckedPacketInfo, ackCount)
	for i := range acked {
		acked[i] = congestion.AckedPacketInfo{PacketNumber: congestion.PacketNumber(i + 1), BytesAcked: ackedBytes}
	}
	lost := make([]congestion.LostPacketInfo, lossCount)
	for i := range lost {
		lost[i] = congestion.LostPacketInfo{PacketNumber: congestion.PacketNumber(ackCount + i + 1), BytesLost: lostBytes}
	}
	sender.OnCongestionEventEx(0, monotime.Time(time.Duration(second)*time.Second), acked, lost)
}

func TestBrutalFiveSecondSamplingAndMinimum(t *testing.T) {
	sender := newTestSender(t, 1_000_000, false)
	feedEvent(sender, 1, 39, 10, 1280, 1280)
	if got := sender.Snapshot().AckRate; got != 1 {
		t.Fatalf("49 samples changed ack rate to %v", got)
	}
	feedEvent(sender, 2, 6, 5, 1280, 1280)
	stats := sender.Snapshot()
	if diff := math.Abs(stats.AckRate - 0.8); diff > 1e-12 {
		t.Fatalf("ack rate = %v, want 0.8", stats.AckRate)
	}
	if stats.AckedPackets != 45 || stats.LostPackets != 15 {
		t.Fatalf("sample counts = %d/%d, want 45/15", stats.AckedPackets, stats.LostPackets)
	}

	feedEvent(sender, 7, 50, 0, 1280, 1280)
	stats = sender.Snapshot()
	if stats.AckRate != 1 || stats.AckedPackets != 50 || stats.LostPackets != 0 {
		t.Fatalf("expired window = %+v, want only the second 7 sample", stats)
	}
}

func TestBrutalLossFloorAndDisableCompensation(t *testing.T) {
	enabled := newTestSender(t, 1_000_000, false)
	feedEvent(enabled, 10, 20, 80, 1280, 1280)
	if got := enabled.Snapshot().AckRate; got != 0.8 {
		t.Fatalf("ack rate floor = %v, want 0.8", got)
	}
	if got := enabled.Snapshot().PacingBytesPerSecond; got != 1_250_000 {
		t.Fatalf("pacing rate = %d, want 1250000", got)
	}

	disabled := newTestSender(t, 1_000_000, true)
	feedEvent(disabled, 10, 20, 80, 1280, 1280)
	stats := disabled.Snapshot()
	if stats.AckRate != 1 || stats.PacingBytesPerSecond != 1_000_000 {
		t.Fatalf("disabled compensation stats = %+v", stats)
	}
}

func TestBrutalCongestionWindowUsesRTTAndAckRate(t *testing.T) {
	sender := newTestSender(t, 1_000_000, false)
	feedEvent(sender, 1, 80, 20, 1280, 1280)
	if got := sender.GetCongestionWindow(); got != 250_000 {
		t.Fatalf("congestion window = %d, want 250000", got)
	}
	if sender.CanSend(250_001) {
		t.Fatal("CanSend accepted bytes beyond the congestion window")
	}

	withoutRTT, err := NewBrutalSender(1_000_000, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := withoutRTT.GetCongestionWindow(); got != 10240 {
		t.Fatalf("initial congestion window = %d, want 10240", got)
	}
	withoutRTT.SetMaxDatagramSize(12_000)
	withoutRTT.SetRTTStatsProvider(&fixedRTTStats{rtt: time.Microsecond})
	if got := withoutRTT.GetCongestionWindow(); got != 12_000 {
		t.Fatalf("small BDP window = %d, want one max datagram", got)
	}
}

func TestBrutalCountsPacketsNotBytes(t *testing.T) {
	sender := newTestSender(t, 1_000_000, false)
	feedEvent(sender, 3, 50, 10, 64, 1400)
	stats := sender.Snapshot()
	wantPacketRate := float64(50) / 60
	byteRate := float64(50*64) / float64(50*64+10*1400)
	if math.Abs(stats.AckRate-wantPacketRate) > 1e-12 {
		t.Fatalf("ack rate = %v, want packet rate %v", stats.AckRate, wantPacketRate)
	}
	if math.Abs(stats.AckRate-byteRate) < 0.5 {
		t.Fatalf("test did not expose packet-size bias: packet=%v byte=%v", stats.AckRate, byteRate)
	}
}

func TestBrutalPacer(t *testing.T) {
	sender := newTestSender(t, 1_000_000, true)
	const packetSize = congestion.ByteCount(1280)
	now := monotime.Time(time.Second)
	for i := range 10 {
		sender.OnPacketSent(now, congestion.ByteCount(i)*packetSize, congestion.PacketNumber(i+1), packetSize, true)
	}
	if sender.HasPacingBudget(now) {
		t.Fatal("pacer retained a full packet after its initial burst")
	}
	deadline := sender.TimeUntilSend(10 * packetSize)
	want := now.Add(1280 * time.Microsecond)
	if deadline != want {
		t.Fatalf("pacing deadline = %v, want %v", deadline, want)
	}
	if !sender.HasPacingBudget(deadline) {
		t.Fatal("pacer lacked budget at its own deadline")
	}
}

func TestBrutalConcurrentEventsAndMetrics(t *testing.T) {
	sender := newTestSender(t, 1_000_000, false)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				feedEvent(sender, 4, 10, 2, 1280, 1280)
				_ = sender.Snapshot()
				_ = sender.GetCongestionWindow()
			}
		}()
	}
	wg.Wait()
	stats := sender.Snapshot()
	if stats.AckedPackets != 8000 || stats.LostPackets != 1600 {
		t.Fatalf("concurrent counts = %d/%d, want 8000/1600", stats.AckedPackets, stats.LostPackets)
	}
	if math.Abs(stats.AckRate-float64(5)/6) > 1e-12 {
		t.Fatalf("concurrent ack rate = %v, want %v", stats.AckRate, float64(5)/6)
	}
}

func TestNewBrutalSenderRejectsInvalidRate(t *testing.T) {
	for _, rate := range []uint64{0, MaxTargetBytesPerSecond + 1, 1 << 63, ^uint64(0)} {
		if _, err := NewBrutalSender(rate, false); err == nil {
			t.Errorf("accepted invalid rate %d", rate)
		}
	}
	sender, err := NewBrutalSender(MaxTargetBytesPerSecond, false)
	if err != nil {
		t.Fatalf("rejected maximum safe rate: %v", err)
	}
	sender.SetRTTStatsProvider(&fixedRTTStats{rtt: time.Second})
	feedEvent(sender, 1, 20, 80, 1280, 1280)
	stats := sender.Snapshot()
	if stats.PacingBytesPerSecond > uint64(1<<63-1) || stats.CongestionWindow != congestion.ByteCount(1<<63-1) {
		t.Fatalf("extreme rate wasn't saturated safely: %+v", stats)
	}
}

func BenchmarkBrutalPacketSizeBias(b *testing.B) {
	for _, size := range []congestion.ByteCount{64, 1280, 1400} {
		b.Run(fmtByteCount(size), func(b *testing.B) {
			sender := newTestSender(b, 100_000_000, false)
			acked := make([]congestion.AckedPacketInfo, 80)
			for i := range acked {
				acked[i] = congestion.AckedPacketInfo{BytesAcked: size}
			}
			lost := make([]congestion.LostPacketInfo, 20)
			for i := range lost {
				lost[i] = congestion.LostPacketInfo{BytesLost: size}
			}
			b.ReportMetric(float64(size), "bytes/packet")
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				sender.OnCongestionEventEx(0, monotime.Time(4*time.Second), acked, lost)
			}
		})
	}
}

func fmtByteCount(size congestion.ByteCount) string {
	switch size {
	case 64:
		return "64B"
	case 1280:
		return "1280B"
	default:
		return "1400B"
	}
}
