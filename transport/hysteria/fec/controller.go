// SPDX-License-Identifier: MIT

package fec

import (
	"math"
	"sync"
	"sync/atomic"
)

const (
	// Target unrecovered group probability <= 0.1% (~0.02% residual inner loss)
	// so inner TCP CUBIC stays at full pipe utilization even at 10-15%+ link loss.
	targetGroupFailureProb = 0.001
	bypassLossThreshold    = 0.002 // <0.2% loss bypasses FEC with Context ID 0
	bypassCleanWindows     = 16    // sustained zero-loss windows before returning to bypass
	decreaseLossWindows    = 4     // consecutive windows with desired < parity before stepping down
	decreaseCleanGroups    = 24
	interleaveBurstTrigger = 3
	interleaveCleanGroups  = 48
)

// Controller adapts RS parity and interleaving to real-time outer QUIC loss
// counters and receiver FEC feedback.
type Controller struct {
	mu sync.Mutex

	dataShards     int
	parity         int
	burstBoost     int
	interleave     int
	lossEWMA       float64
	lossInit       bool
	cleanWindows   int
	belowWindows   int
	cleanGroups    int
	burstClean     int
	unrecoveredRun int

	transportInit       bool
	lastSent            uint64
	lastLost            uint64
	warmupActive        bool
	warmupDataProtected int
	warmupParityEmitted int

	parityAtomic     atomic.Int32
	interleaveAtomic atomic.Int32
	lossPPMAtomic    atomic.Uint64
	warmupAtomic     atomic.Bool
}

func NewController(dataShards int) *Controller {
	if dataShards <= 0 || dataShards > MaxDataShards {
		dataShards = DefaultDataShards
	}
	c := &Controller{
		dataShards: dataShards,
		parity:     0, // start in zero-overhead raw Context ID 0 fast path
		interleave: 1,
	}
	c.interleaveAtomic.Store(1)
	return c
}

func (c *Controller) DataShards() int {
	return c.dataShards
}

func (c *Controller) CurrentParity() int {
	return int(c.parityAtomic.Load())
}

func (c *Controller) WarmupActive() bool {
	return c.warmupAtomic.Load()
}

// Active reports whether outbound packets should traverse the FEC encoder
// (either because adaptive parity > 0 or bounded startup warmup is active).
func (c *Controller) Active() bool {
	return c.parityAtomic.Load() > 0 || c.warmupAtomic.Load()
}

// EnableStartupWarmup activates bounded initial parity=1 protection (at most
// 48 data shards and <= 12 parity shards) until the first transport feedback
// window resolves, while preserving the c.parity == 0 fast loss-escalation window.
func (c *Controller) EnableStartupWarmup() {
	c.mu.Lock()
	c.warmupActive = true
	c.warmupDataProtected = 0
	c.warmupParityEmitted = 0
	c.storeSnapshotsLocked()
	c.mu.Unlock()
}

func (c *Controller) CurrentInterleave() int {
	return int(c.interleaveAtomic.Load())
}

func (c *Controller) LossEstimatePPM() uint64 {
	return c.lossPPMAtomic.Load()
}

// LossRate returns the current smoothed link loss rate in [0, 1].
func (c *Controller) LossRate() float64 {
	return float64(c.lossPPMAtomic.Load()) / 1_000_000.0
}

// ParityForGroup computes the parity count for a group of kActual data shards.
// Partial timer-flushed groups scale parity dynamically so single pings, TCP
// slow-start bursts, and reverse ACKs remain strongly protected without wasting
// excessive parity shards.
func (c *Controller) ParityForGroup(kActual int) int {
	if kActual <= 0 {
		return 0
	}
	c.mu.Lock()
	parity := c.parity
	loss := c.lossEWMA
	boost := c.burstBoost
	warmup := false
	if parity <= 0 && c.warmupActive {
		c.warmupDataProtected += kActual
		c.warmupParityEmitted++
		warmup = true
		if c.warmupDataProtected >= 48 || c.warmupParityEmitted >= 12 {
			c.warmupActive = false
			c.storeSnapshotsLocked()
		}
	}
	c.mu.Unlock()

	if parity <= 0 {
		if warmup {
			return 1
		}
		return 0
	}
	if kActual >= c.dataShards {
		return min(MaxParityShards, parity+boost)
	}
	// Compute binomial parity directly for the smaller block size kActual.
	effLoss := max(loss, 0.01)
	p := parityForLoss(kActual, effLoss) + boost
	if p < 1 {
		p = 1
	}
	// Allow up to 2 repair shards for tiny groups (1-2 packets) under high loss
	// (>= 8%) so interactive packets / pings / slow-start packets survive.
	capR := max(2, kActual)
	if capR > MaxParityShards {
		capR = MaxParityShards
	}
	if p > capR {
		p = capR
	}
	return p
}

// ObserveTransport updates the controller using QUIC's continuous outer packet
// sent/lost counters. Fast asymmetric EWMA reacts within ~1 RTT when loss begins.
func (c *Controller) ObserveTransport(packetsSent, packetsLost uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.storeSnapshotsLocked()

	if !c.transportInit || packetsSent < c.lastSent || packetsLost < c.lastLost {
		c.transportInit = true
		c.lastSent = packetsSent
		c.lastLost = packetsLost
		return false
	}
	sent := packetsSent - c.lastSent
	lost := packetsLost - c.lastLost
	if lost > sent {
		lost = sent
	}
	// Fast-start from bypass on small windows when loss begins, then use wider
	// unbiased windows (>= 128 packets) in steady state to avoid binomial noise
	// ratcheting parity above the true link loss rate.
	minWindow := uint64(128)
	if c.parity == 0 {
		if lost >= 2 && sent >= 8 {
			minWindow = 8
		} else if lost >= 1 && sent >= 12 {
			minWindow = 12
		} else {
			minWindow = 32
		}
	} else if sent >= 48 && float64(lost)/float64(sent) > c.lossEWMA*2.0+0.03 {
		// Sudden severe loss spike: react within 48 packets instead of waiting for 128.
		minWindow = 48
	}
	if sent < minWindow {
		return false
	}
	c.lastSent = packetsSent
	c.lastLost = packetsLost
	if c.warmupActive && (lost > 0 || sent >= 16) {
		c.warmupActive = false
	}

	sample := float64(lost) / float64(sent)
	if c.parity == 0 && sent < 32 {
		// Laplace-damped initial estimate on tiny startup windows (e.g. 1/12 -> 3.6%).
		sample = float64(lost) / float64(sent+16)
	}
	prev := c.parity

	if lost == 0 {
		c.updateLossLocked(0, 0.20)
		c.cleanWindows++
		c.belowWindows++
		if c.burstBoost > 0 && c.cleanWindows >= 4 {
			c.burstBoost--
		}
		if c.parity > 0 {
			desired := parityForLoss(c.dataShards, c.lossEWMA)
			if desired == 0 {
				if c.cleanWindows >= bypassCleanWindows {
					c.parity = 0
					c.burstBoost = 0
					c.interleave = 1
					c.cleanWindows = 0
					c.belowWindows = 0
				} else if c.parity > 1 && c.belowWindows >= decreaseLossWindows {
					c.parity--
					c.belowWindows = 0
				}
			} else if desired < c.parity && c.belowWindows >= decreaseLossWindows {
				c.parity--
				c.belowWindows = 0
			}
		}
		return c.parity != prev
	}

	c.cleanWindows = 0
	// Nearly symmetric EWMA prevents sampling-noise ratcheting.
	alpha := 0.22
	if !c.lossInit {
		alpha = 1.0
	} else if sample > c.lossEWMA {
		alpha = 0.28
	}
	c.updateLossLocked(sample, alpha)
	desired := parityForLoss(c.dataShards, c.lossEWMA)
	if desired == 0 && lost >= 2 && sample >= bypassLossThreshold {
		desired = 1
	}
	if desired > c.parity {
		c.parity = desired
		c.belowWindows = 0
	} else if desired < c.parity {
		c.belowWindows++
		if c.belowWindows >= decreaseLossWindows {
			c.parity--
			c.belowWindows = 0
		}
	} else {
		c.belowWindows = 0
	}
	return c.parity != prev
}

// ObserveFeedback updates burst headroom and interleaving from receiver-side
// group recovery telemetry.
func (c *Controller) ObserveFeedback(fb Feedback) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.storeSnapshotsLocked()

	prev := c.parity
	if fb.Total == 0 {
		if fb.Missing > 0 {
			c.unrecoveredRun++
			if c.parity == 0 {
				c.parity = 2
			} else if c.burstBoost < 2 {
				c.burstBoost++
			}
		}
		return c.parity != prev
	}

	sample := float64(fb.Missing) / float64(fb.Total)
	unrecovered := int(fb.Missing) - int(fb.Recovered)
	if unrecovered > 0 {
		c.cleanGroups = 0
		c.burstClean = 0
		c.unrecoveredRun++
		if sample > c.lossEWMA {
			c.updateLossLocked(sample, 0.30)
		}
		desired := parityForLoss(c.dataShards, c.lossEWMA)
		if desired > c.parity {
			c.parity = desired
		}
		if c.parity == 0 {
			c.parity = 1
		}
		if unrecovered >= 2 || c.unrecoveredRun >= 2 {
			if c.parity+c.burstBoost < MaxParityShards && c.burstBoost < 3 {
				c.burstBoost++
			}
			c.unrecoveredRun = 0
		}
		if unrecovered >= interleaveBurstTrigger && c.parity >= 4 && c.interleave < MaxInterleave {
			c.interleave = MaxInterleave
		}
		return c.parity != prev
	}

	c.unrecoveredRun = 0
	if fb.Missing == 0 {
		c.cleanGroups++
		c.burstClean++
		if c.interleave > 1 && c.burstClean >= interleaveCleanGroups {
			c.interleave = 1
			c.burstClean = 0
		}
		if c.burstBoost > 0 && c.cleanGroups >= decreaseCleanGroups/2 {
			c.burstBoost--
			c.cleanGroups = 0
		}
	} else {
		// Loss occurred and was fully recovered by FEC; keep burst headroom steady
		// and let unbiased ObserveTransport govern base parity.
		c.cleanGroups = 0
		c.burstClean++
	}
	return c.parity != prev
}

func (c *Controller) updateLossLocked(sample, alpha float64) {
	if !c.lossInit {
		c.lossEWMA = sample
		c.lossInit = true
		return
	}
	c.lossEWMA = (1-alpha)*c.lossEWMA + alpha*sample
}

func (c *Controller) storeSnapshotsLocked() {
	effective := 0
	if c.parity > 0 {
		effective = min(MaxParityShards, c.parity+c.burstBoost)
	}
	c.parityAtomic.Store(int32(effective))
	c.interleaveAtomic.Store(int32(c.interleave))
	c.warmupAtomic.Store(c.warmupActive)
	loss := min(1.0, max(0.0, c.lossEWMA))
	c.lossPPMAtomic.Store(uint64(loss*1_000_000 + 0.5))
}

// parityForLoss finds the smallest r in [1..MaxParityShards] such that
// P(Binomial(k+r, loss) > r) <= targetGroupFailureProb.
func parityForLoss(k int, loss float64) int {
	if k <= 0 || loss < bypassLossThreshold {
		return 0
	}
	// Cap r at MaxParityShards (up to 16 parity for k=16 covers >25% loss).
	maxR := MaxParityShards
	if loss >= 0.45 {
		return maxR
	}
	for r := 1; r <= maxR; r++ {
		if binomialTail(k+r, loss, r) <= targetGroupFailureProb {
			return r
		}
	}
	return maxR
}

// binomialTail returns P(X > successes) for X ~ Binomial(trials, p).
func binomialTail(trials int, p float64, successes int) float64 {
	if p <= 0 {
		return 0
	}
	if p >= 1 {
		return 1
	}
	term := math.Pow(1-p, float64(trials))
	cumulative := term
	ratio := p / (1 - p)
	for x := 1; x <= successes; x++ {
		term *= float64(trials-x+1) / float64(x) * ratio
		cumulative += term
	}
	rem := 1 - cumulative
	if rem < 0 {
		return 0
	}
	if rem > 1 {
		return 1
	}
	return rem
}
