// Portions adapted from Hysteria v2.10.0.
// Copyright 2023 Toby
// SPDX-License-Identifier: MIT

package brutal

import (
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/syx0310/hysteriaguard/transport/hysteria/congestion/common"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

const (
	pktInfoSlotCount           = 5 // slot index is based on seconds, so this is basically how many seconds we sample
	minSampleCount             = 50
	minAckRate                 = 0.8
	congestionWindowMultiplier = 2
	// MaxTargetBytesPerSecond keeps loss-compensated pacing within quic-go's
	// signed ByteCount range at Brutal's minimum ACK rate.
	MaxTargetBytesPerSecond = uint64(1<<63-1) / 5 * 4

	debugEnv           = "HYSTERIA_BRUTAL_DEBUG"
	debugPrintInterval = 2
)

var _ congestion.CongestionControl = &BrutalSender{}

type BrutalSender struct {
	mu sync.Mutex

	rttStats        congestion.RTTStatsProvider
	bps             congestion.ByteCount
	maxDatagramSize congestion.ByteCount
	pacer           *common.Pacer

	pktInfoSlots [pktInfoSlotCount]pktInfo
	ackRate      float64

	disableLossCompensation bool

	debug                 bool
	lastAckPrintTimestamp int64
	lastSampleTimestamp   int64
}

type pktInfo struct {
	Timestamp int64
	AckCount  uint64
	LossCount uint64
}

// Stats is a point-in-time view of the active five-second sample window.
type Stats struct {
	TargetBytesPerSecond uint64
	PacingBytesPerSecond uint64
	AckRate              float64
	AckedPackets         uint64
	LostPackets          uint64
	CongestionWindow     congestion.ByteCount
	MaxDatagramSize      congestion.ByteCount
}

// NewBrutalSender creates a Hysteria v2.10 Brutal sender. The target is in
// bytes per second and must fit quic-go's signed ByteCount.
func NewBrutalSender(bps uint64, disableLossCompensation bool) (*BrutalSender, error) {
	if bps == 0 || bps > MaxTargetBytesPerSecond {
		return nil, fmt.Errorf("Brutal bandwidth must be between 1 and %d bytes/s", MaxTargetBytesPerSecond)
	}
	debug, _ := strconv.ParseBool(os.Getenv(debugEnv))
	bs := &BrutalSender{
		bps:                     congestion.ByteCount(bps),
		maxDatagramSize:         congestion.InitialPacketSize,
		ackRate:                 1,
		disableLossCompensation: disableLossCompensation,
		debug:                   debug,
	}
	bs.pacer = common.NewPacer(func() congestion.ByteCount {
		return bs.pacingBytesPerSecondLocked()
	})
	return bs, nil
}

func (b *BrutalSender) SetRTTStatsProvider(rttStats congestion.RTTStatsProvider) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rttStats = rttStats
}

func (b *BrutalSender) TimeUntilSend(bytesInFlight congestion.ByteCount) monotime.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pacer.TimeUntilSend()
}

func (b *BrutalSender) HasPacingBudget(now monotime.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pacer.Budget(now) >= b.maxDatagramSize
}

func (b *BrutalSender) CanSend(bytesInFlight congestion.ByteCount) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytesInFlight <= b.getCongestionWindowLocked()
}

func (b *BrutalSender) GetCongestionWindow() congestion.ByteCount {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.getCongestionWindowLocked()
}

func (b *BrutalSender) getCongestionWindowLocked() congestion.ByteCount {
	rtt := b.smoothedRTTLocked()
	if rtt <= 0 {
		return 10240
	}
	cwndValue := float64(b.bps) * rtt.Seconds() * congestionWindowMultiplier / b.ackRate
	var cwnd congestion.ByteCount
	if cwndValue >= float64(1<<63-1) {
		cwnd = congestion.ByteCount(1<<63 - 1)
	} else {
		cwnd = congestion.ByteCount(cwndValue)
	}
	if cwnd < b.maxDatagramSize {
		cwnd = b.maxDatagramSize
	}
	return cwnd
}

func (b *BrutalSender) OnPacketSent(sentTime monotime.Time, bytesInFlight congestion.ByteCount,
	packetNumber congestion.PacketNumber, bytes congestion.ByteCount, isRetransmittable bool,
) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pacer.SentPacket(sentTime, bytes)
}

func (b *BrutalSender) OnPacketAcked(number congestion.PacketNumber, ackedBytes congestion.ByteCount,
	priorInFlight congestion.ByteCount, eventTime monotime.Time,
) {
	// ACK and loss samples are updated together by OnCongestionEventEx.
}

func (b *BrutalSender) OnCongestionEvent(number congestion.PacketNumber, lostBytes congestion.ByteCount,
	priorInFlight congestion.ByteCount,
) {
	// Brutal keeps a fixed target rate; ECN doesn't reduce it independently.
}

func (b *BrutalSender) OnCongestionEventEx(priorInFlight congestion.ByteCount, eventTime monotime.Time, ackedPackets []congestion.AckedPacketInfo, lostPackets []congestion.LostPacketInfo) {
	b.mu.Lock()
	defer b.mu.Unlock()

	currentTimestamp := int64(time.Duration(eventTime) / time.Second)
	slot := currentTimestamp % pktInfoSlotCount
	if b.pktInfoSlots[slot].Timestamp == currentTimestamp {
		b.pktInfoSlots[slot].LossCount += uint64(len(lostPackets))
		b.pktInfoSlots[slot].AckCount += uint64(len(ackedPackets))
	} else {
		// uninitialized slot or too old, reset
		b.pktInfoSlots[slot].Timestamp = currentTimestamp
		b.pktInfoSlots[slot].AckCount = uint64(len(ackedPackets))
		b.pktInfoSlots[slot].LossCount = uint64(len(lostPackets))
	}
	b.lastSampleTimestamp = currentTimestamp
	b.updateAckRate(currentTimestamp)
}

func (b *BrutalSender) SetMaxDatagramSize(size congestion.ByteCount) {
	if size <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.maxDatagramSize = size
	b.pacer.SetMaxDatagramSize(size)
	if b.debug {
		b.debugPrint("SetMaxDatagramSize: %d", size)
	}
}

func (b *BrutalSender) updateAckRate(currentTimestamp int64) {
	if b.disableLossCompensation {
		b.ackRate = 1
		return
	}
	minTimestamp := currentTimestamp - pktInfoSlotCount
	var ackCount, lossCount uint64
	for _, info := range b.pktInfoSlots {
		if info.Timestamp < minTimestamp {
			continue
		}
		ackCount += info.AckCount
		lossCount += info.LossCount
	}
	if ackCount+lossCount < minSampleCount {
		b.ackRate = 1
		if b.canPrintAckRate(currentTimestamp) {
			b.lastAckPrintTimestamp = currentTimestamp
			b.debugPrint("Not enough samples (total=%d, ack=%d, loss=%d, rtt=%d)",
				ackCount+lossCount, ackCount, lossCount, b.smoothedRTTLocked().Milliseconds())
		}
		return
	}
	rate := float64(ackCount) / float64(ackCount+lossCount)
	if rate < minAckRate {
		b.ackRate = minAckRate
		if b.canPrintAckRate(currentTimestamp) {
			b.lastAckPrintTimestamp = currentTimestamp
			b.debugPrint("ACK rate too low: %.2f, clamped to %.2f (total=%d, ack=%d, loss=%d, rtt=%d)",
				rate, minAckRate, ackCount+lossCount, ackCount, lossCount, b.smoothedRTTLocked().Milliseconds())
		}
		return
	}
	b.ackRate = rate
	if b.canPrintAckRate(currentTimestamp) {
		b.lastAckPrintTimestamp = currentTimestamp
		b.debugPrint("ACK rate: %.2f (total=%d, ack=%d, loss=%d, rtt=%d)",
			rate, ackCount+lossCount, ackCount, lossCount, b.smoothedRTTLocked().Milliseconds())
	}
}

// Snapshot returns controller metrics without exposing mutable state.
func (b *BrutalSender) Snapshot() Stats {
	b.mu.Lock()
	defer b.mu.Unlock()

	ackCount, lossCount := b.sampleCountsLocked(b.lastSampleTimestamp)
	return Stats{
		TargetBytesPerSecond: uint64(b.bps),
		PacingBytesPerSecond: uint64(b.pacingBytesPerSecondLocked()),
		AckRate:              b.ackRate,
		AckedPackets:         ackCount,
		LostPackets:          lossCount,
		CongestionWindow:     b.getCongestionWindowLocked(),
		MaxDatagramSize:      b.maxDatagramSize,
	}
}

func (b *BrutalSender) pacingBytesPerSecondLocked() congestion.ByteCount {
	rate := float64(b.bps) / b.ackRate
	if rate >= float64(1<<63-1) {
		return congestion.ByteCount(1<<63 - 1)
	}
	return congestion.ByteCount(rate)
}

func (b *BrutalSender) sampleCountsLocked(currentTimestamp int64) (uint64, uint64) {
	minTimestamp := currentTimestamp - pktInfoSlotCount
	var ackCount, lossCount uint64
	for _, info := range b.pktInfoSlots {
		if info.Timestamp < minTimestamp {
			continue
		}
		ackCount += info.AckCount
		lossCount += info.LossCount
	}
	return ackCount, lossCount
}

func (b *BrutalSender) smoothedRTTLocked() time.Duration {
	if b.rttStats == nil {
		return 0
	}
	return b.rttStats.SmoothedRTT()
}

func (b *BrutalSender) InSlowStart() bool {
	return false
}

func (b *BrutalSender) InRecovery() bool {
	return false
}

func (b *BrutalSender) MaybeExitSlowStart() {}

func (b *BrutalSender) OnRetransmissionTimeout(packetsRetransmitted bool) {}

func (b *BrutalSender) canPrintAckRate(currentTimestamp int64) bool {
	return b.debug && currentTimestamp-b.lastAckPrintTimestamp >= debugPrintInterval
}

func (b *BrutalSender) debugPrint(format string, a ...any) {
	fmt.Printf("[BrutalSender] [%s] %s\n",
		time.Now().Format("15:04:05"),
		fmt.Sprintf(format, a...))
}
