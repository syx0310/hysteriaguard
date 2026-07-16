package bbr

import (
	"math"
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

type testClock struct {
	now monotime.Time
}

func (c *testClock) Now() monotime.Time { return c.now }

type testRTTStats struct {
	min      time.Duration
	latest   time.Duration
	smoothed time.Duration
}

func (s *testRTTStats) MinRTT() time.Duration        { return s.min }
func (s *testRTTStats) LatestRTT() time.Duration     { return s.latest }
func (s *testRTTStats) SmoothedRTT() time.Duration   { return s.smoothed }
func (s *testRTTStats) MeanDeviation() time.Duration { return 0 }
func (s *testRTTStats) MaxAckDelay() time.Duration   { return 0 }
func (s *testRTTStats) PTO(bool) time.Duration       { return s.smoothed }
func (s *testRTTStats) UpdateRTT(sendDelta, _ time.Duration) {
	s.latest = sendDelta
	if s.min == 0 || sendDelta < s.min {
		s.min = sendDelta
	}
	s.smoothed = sendDelta
}
func (s *testRTTStats) SetMaxAckDelay(time.Duration)    {}
func (s *testRTTStats) SetInitialRTT(rtt time.Duration) { s.min, s.latest, s.smoothed = rtt, rtt, rtt }

func TestSetMaxDatagramSizeRescalesPacketWindows(t *testing.T) {
	const oldSize = congestion.ByteCount(1200)
	const newSize = congestion.ByteCount(1400)
	const initialPackets = congestion.ByteCount(20)
	const maxPackets = congestion.ByteCount(80)

	sender := newBbrSender(
		&testClock{now: monotime.Time(time.Second)},
		oldSize,
		initialPackets*oldSize,
		maxPackets*oldSize,
		ProfileStandard,
	)
	sender.congestionWindow = sender.initialCongestionWindow
	sender.SetMaxDatagramSize(newSize)

	if sender.initialCongestionWindow != initialPackets*newSize {
		t.Fatalf("initial window = %d", sender.initialCongestionWindow)
	}
	if sender.maxCongestionWindow != maxPackets*newSize {
		t.Fatalf("max window = %d", sender.maxCongestionWindow)
	}
	if sender.minCongestionWindow != minCongestionWindowPackets*newSize {
		t.Fatalf("min window = %d", sender.minCongestionWindow)
	}
	if sender.congestionWindow != initialPackets*newSize {
		t.Fatalf("current window = %d", sender.congestionWindow)
	}
}

func TestNewBbrSenderProfiles(t *testing.T) {
	tests := []struct {
		profile    Profile
		highGain   float64
		cwndGain   float64
		startupRTT int64
	}{
		{ProfileStandard, defaultHighGain, derivedHighCWNDGain, 3},
		{ProfileConservative, 2.25, 1.75, 2},
		{ProfileAggressive, 3.0, 2.25, 4},
	}
	for _, test := range tests {
		t.Run(string(test.profile), func(t *testing.T) {
			sender := NewBbrSender(&testClock{now: monotime.Time(time.Second)}, congestion.InitialPacketSize, test.profile)
			if sender.profile != test.profile || sender.highGain != test.highGain || sender.highCwndGain != test.cwndGain || sender.numStartupRtts != test.startupRTT {
				t.Fatalf("profile %q was not fully applied: %+v", test.profile, sender)
			}
		})
	}
}

func TestParseProfile(t *testing.T) {
	for input, want := range map[string]Profile{
		"":             ProfileStandard,
		"STANDARD":     ProfileStandard,
		"conservative": ProfileConservative,
		"Aggressive":   ProfileAggressive,
	} {
		got, err := ParseProfile(input)
		if err != nil || got != want {
			t.Fatalf("ParseProfile(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	if _, err := ParseProfile("turbo"); err == nil {
		t.Fatal("accepted invalid BBR profile")
	}
}

func TestBBRProcessesBandwidthRTTAndLoss(t *testing.T) {
	clock := &testClock{now: monotime.Time(time.Second)}
	sender := NewBbrSender(clock, congestion.InitialPacketSize, ProfileStandard)
	sender.SetRTTStatsProvider(&testRTTStats{min: 50 * time.Millisecond, latest: 50 * time.Millisecond, smoothed: 50 * time.Millisecond})

	base := clock.now
	var packetNumber congestion.PacketNumber = 1
	for round := range 5 {
		loss := round == 4
		if loss {
			// Recovery is intentionally disabled during STARTUP.
			sender.isAtFullBandwidth = true
		}
		base = driveRound(sender, base, &packetNumber, loss)
		clock.now = base
	}

	if sender.sampler.TotalBytesAcked() == 0 {
		t.Fatal("BBR did not account acknowledged bytes")
	}
	if sender.sampler.TotalBytesLost() != congestion.InitialPacketSize {
		t.Fatalf("lost bytes = %d, want %d", sender.sampler.TotalBytesLost(), congestion.InitialPacketSize)
	}
	if sender.bandwidthEstimate() == 0 {
		t.Fatal("BBR did not produce a bandwidth estimate")
	}
	if sender.PacingRate() == 0 || sender.GetCongestionWindow() < sender.minCongestionWindow {
		t.Fatalf("invalid model: pacing=%d cwnd=%d min=%d", sender.PacingRate(), sender.GetCongestionWindow(), sender.minCongestionWindow)
	}
	if !sender.InRecovery() {
		t.Fatal("loss did not enter BBR recovery")
	}
	if sender.CanSend(sender.GetCongestionWindow()) {
		t.Fatal("BBR allowed sending at a full congestion window")
	}

	// The extended hook can defensively ignore an empty event.
	sender.OnCongestionEventEx(0, base, nil, nil)
}

func driveRound(sender *bbrSender, base monotime.Time, packetNumber *congestion.PacketNumber, loseLast bool) monotime.Time {
	const packetCount = 16
	const spacing = 100 * time.Microsecond
	size := congestion.ByteCount(congestion.InitialPacketSize)
	acked := make([]congestion.AckedPacketInfo, 0, packetCount)
	lost := make([]congestion.LostPacketInfo, 0, 1)
	var inFlight congestion.ByteCount
	for i := range packetCount {
		sentAt := base.Add(time.Duration(i) * spacing)
		pn := *packetNumber
		(*packetNumber)++
		sender.OnPacketSent(sentAt, inFlight, pn, size, true)
		inFlight += size
		if loseLast && i == packetCount-1 {
			lost = append(lost, congestion.LostPacketInfo{PacketNumber: pn, BytesLost: size})
		} else {
			acked = append(acked, congestion.AckedPacketInfo{PacketNumber: pn, BytesAcked: size})
		}
	}
	eventTime := base.Add(50 * time.Millisecond)
	sender.OnCongestionEventEx(inFlight, eventTime, acked, lost)
	return eventTime.Add(50 * time.Millisecond)
}

func TestBandwidthConversions(t *testing.T) {
	bandwidth := BandwidthFromDelta(125_000, time.Second)
	if bandwidth != 1_000_000 {
		t.Fatalf("bandwidth = %d bits/s", bandwidth)
	}
	if got := bdpFromRttAndBandwidth(100*time.Millisecond, 10_000_000); got != 125_000 {
		t.Fatalf("BDP = %d bytes", got)
	}
	if got := timeDeltaFromBytesAndBandwidth(125_000, bandwidth); math.Abs(float64(got-time.Second)) > 0 {
		t.Fatalf("duration = %v", got)
	}
}

func BenchmarkBBRCongestionEvent(b *testing.B) {
	clock := &testClock{now: monotime.Time(time.Second)}
	sender := NewBbrSender(clock, congestion.InitialPacketSize, ProfileStandard)
	sender.SetRTTStatsProvider(&testRTTStats{min: 50 * time.Millisecond, latest: 50 * time.Millisecond, smoothed: 50 * time.Millisecond})
	base := clock.now
	var packetNumber congestion.PacketNumber = 1
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		base = driveRound(sender, base, &packetNumber, i%20 == 0)
	}
}
