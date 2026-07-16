package congestion

import (
	"errors"
	"math/bits"
	"sync"
	"time"
)

// Policer is a concurrency-safe receive-side token bucket measured in bytes.
// A zero rate disables policing. It protects application queues; it does not
// replace QUIC congestion control.
type Policer struct {
	mu sync.Mutex

	rate   uint64
	burst  uint64
	tokens uint64
	// refillRemainder stores the fractional-byte numerator modulo one second.
	refillRemainder uint64
	last            time.Time
}

// NewPolicer constructs a full token bucket. burst must be non-zero when rate
// is non-zero, and should be at least one inner packet.
func NewPolicer(rate, burst uint64, now time.Time) (*Policer, error) {
	if rate > 0 && burst == 0 {
		return nil, errors.New("policer burst must be non-zero when rate is enabled")
	}
	return &Policer{
		rate:   rate,
		burst:  burst,
		tokens: burst,
		last:   now,
	}, nil
}

// Allow consumes size bytes when sufficient tokens are available. Calls with
// non-positive sizes are rejected. A clock regression never creates tokens.
func (p *Policer) Allow(now time.Time, size int) bool {
	if p == nil || size <= 0 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.rate == 0 {
		return true
	}
	if now.After(p.last) {
		p.refill(now.Sub(p.last))
		p.last = now
	}
	if uint64(size) > p.tokens {
		return false
	}
	p.tokens -= uint64(size)
	return true
}

func (p *Policer) refill(elapsed time.Duration) {
	missing := p.burst - p.tokens
	if elapsed <= 0 || missing == 0 {
		return
	}
	hi, lo := bits.Mul64(p.rate, uint64(elapsed))
	var carry uint64
	lo, carry = bits.Add64(lo, p.refillRemainder, 0)
	hi += carry
	if hi >= uint64(time.Second) {
		p.tokens = p.burst
		p.refillRemainder = 0
		return
	}
	refill, remainder := bits.Div64(hi, lo, uint64(time.Second))
	if refill >= missing {
		p.tokens = p.burst
		p.refillRemainder = 0
		return
	}
	p.tokens += refill
	p.refillRemainder = remainder
}

// Reconfigure updates a peer's receive limit without replacing the bucket.
// Tokens are clamped to the new burst. A zero rate disables policing.
func (p *Policer) Reconfigure(rate, burst uint64, now time.Time) error {
	if p == nil {
		return errors.New("nil policer")
	}
	if rate > 0 && burst == 0 {
		return errors.New("policer burst must be non-zero when rate is enabled")
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	wasDisabled := p.rate == 0
	p.rate = rate
	p.burst = burst
	if p.tokens > burst {
		p.tokens = burst
	}
	if wasDisabled && rate > 0 {
		p.tokens = burst
	}
	p.refillRemainder = 0
	p.last = now
	return nil
}
