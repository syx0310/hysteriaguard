// Portions adapted from Hysteria v2.10.0.
// Copyright 2023 Toby
// SPDX-License-Identifier: MIT

package common

import (
	"math"
	"math/bits"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

const (
	maxBurstPackets               = 10
	maxBurstPacingDelayMultiplier = 4
)

// Pacer implements a token bucket pacing algorithm.
type Pacer struct {
	budgetAtLastSent congestion.ByteCount
	maxDatagramSize  congestion.ByteCount
	lastSentTime     monotime.Time
	getBandwidth     func() congestion.ByteCount // in bytes/s
}

func NewPacer(getBandwidth func() congestion.ByteCount) *Pacer {
	p := &Pacer{
		budgetAtLastSent: maxBurstPackets * congestion.InitialPacketSize,
		maxDatagramSize:  congestion.InitialPacketSize,
		getBandwidth:     getBandwidth,
	}
	return p
}

func (p *Pacer) SentPacket(sendTime monotime.Time, size congestion.ByteCount) {
	budget := p.Budget(sendTime)
	if size > budget {
		p.budgetAtLastSent = 0
	} else {
		p.budgetAtLastSent = budget - size
	}
	p.lastSentTime = sendTime
}

func (p *Pacer) Budget(now monotime.Time) congestion.ByteCount {
	if p.lastSentTime.IsZero() {
		return p.maxBurstSize()
	}
	maxBurst := p.maxBurstSize()
	if now <= p.lastSentTime || p.budgetAtLastSent >= maxBurst {
		return min(p.budgetAtLastSent, maxBurst)
	}
	refill := bytesForDuration(p.getBandwidth(), now.Sub(p.lastSentTime), maxBurst-p.budgetAtLastSent)
	return p.budgetAtLastSent + refill
}

func (p *Pacer) maxBurstSize() congestion.ByteCount {
	return max(
		bytesForDuration(p.getBandwidth(), maxBurstPacingDelayMultiplier*congestion.MinPacingDelay, math.MaxInt64),
		maxBurstPackets*p.maxDatagramSize,
	)
}

// TimeUntilSend returns when the next packet should be sent.
// It returns the zero value if a packet can be sent immediately.
func (p *Pacer) TimeUntilSend() monotime.Time {
	if p.budgetAtLastSent >= p.maxDatagramSize {
		return 0
	}
	bw := uint64(p.getBandwidth())
	if bw == 0 {
		return monotime.Time(math.MaxInt64)
	}
	missing := uint64(p.maxDatagramSize - p.budgetAtLastSent)
	seconds, remainder := missing/bw, missing%bw
	if seconds > uint64(math.MaxInt64/int64(time.Second)) {
		return monotime.Time(math.MaxInt64)
	}
	delay := time.Duration(seconds) * time.Second
	if remainder > 0 {
		hi, lo := bits.Mul64(remainder, uint64(time.Second))
		nanoseconds, rem := bits.Div64(hi, lo, bw)
		if rem > 0 {
			nanoseconds++
		}
		if nanoseconds > uint64(math.MaxInt64-int64(delay)) {
			return monotime.Time(math.MaxInt64)
		}
		delay += time.Duration(nanoseconds)
	}
	return p.lastSentTime.Add(max(congestion.MinPacingDelay, delay))
}

func (p *Pacer) SetMaxDatagramSize(s congestion.ByteCount) {
	p.maxDatagramSize = s
}

// bytesForDuration calculates bandwidth*duration without overflowing. The
// result saturates at limit, which is exactly what a capped token bucket needs.
func bytesForDuration(bandwidth congestion.ByteCount, duration time.Duration, limit congestion.ByteCount) congestion.ByteCount {
	if bandwidth <= 0 || duration <= 0 || limit <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(bandwidth), uint64(duration))
	if hi >= uint64(time.Second) {
		return limit
	}
	bytes, _ := bits.Div64(hi, lo, uint64(time.Second))
	if bytes >= uint64(limit) {
		return limit
	}
	return congestion.ByteCount(bytes)
}
