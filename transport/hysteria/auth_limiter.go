// SPDX-License-Identifier: MIT

package hysteria

import (
	"container/list"
	"fmt"
	"math"
	"net/netip"
	"sync"
	"time"
)

const (
	maximumAuthRate    = 100_000
	maximumAuthBurst   = 100_000
	maximumAuthSources = 65_536
)

type authLimiterConfig struct {
	globalRatePerSecond float64
	globalBurst         int
	sourceRatePerSecond float64
	sourceBurst         int
	maxSources          int
	clock               func() time.Time
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

type sourceBucket struct {
	address netip.Addr
	bucket  tokenBucket
}

// authLimiter applies both a process-wide and a per-source budget. Source
// state has a hard LRU bound so spoofed addresses cannot grow memory without
// limit before QUIC Retry or application authentication rejects them.
type authLimiter struct {
	mu          sync.Mutex
	globalRate  float64
	globalBurst float64
	sourceRate  float64
	sourceBurst float64
	maxSources  int
	clock       func() time.Time
	global      tokenBucket
	sources     map[netip.Addr]*list.Element
	lru         list.List
}

func newAuthLimiter(config authLimiterConfig) (*authLimiter, error) {
	if !validAuthBudget(config.globalRatePerSecond, config.globalBurst) ||
		!validAuthBudget(config.sourceRatePerSecond, config.sourceBurst) ||
		config.maxSources <= 0 || config.maxSources > maximumAuthSources {
		return nil, fmt.Errorf("invalid authentication limiter configuration")
	}
	if config.clock == nil {
		config.clock = time.Now
	}
	now := config.clock()
	return &authLimiter{
		globalRate:  config.globalRatePerSecond,
		globalBurst: float64(config.globalBurst),
		sourceRate:  config.sourceRatePerSecond,
		sourceBurst: float64(config.sourceBurst),
		maxSources:  config.maxSources,
		clock:       config.clock,
		global:      tokenBucket{tokens: float64(config.globalBurst), last: now},
		sources:     make(map[netip.Addr]*list.Element, config.maxSources),
	}, nil
}

func validAuthBudget(rate float64, burst int) bool {
	return rate > 0 && rate <= maximumAuthRate && !math.IsNaN(rate) && !math.IsInf(rate, 0) &&
		burst > 0 && burst <= maximumAuthBurst
}

func (l *authLimiter) allow(address netip.Addr) bool {
	if l == nil || !address.IsValid() || address.Zone() != "" || address.IsUnspecified() || address.IsMulticast() {
		return false
	}
	address = address.Unmap()

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	l.refill(&l.global, now, l.globalRate, l.globalBurst)
	// A process-wide denial must not let spoofed source addresses churn the LRU.
	if l.global.tokens < 1 {
		return false
	}
	element := l.sources[address]
	if element == nil {
		if len(l.sources) == l.maxSources {
			oldest := l.lru.Back()
			delete(l.sources, oldest.Value.(*sourceBucket).address)
			l.lru.Remove(oldest)
		}
		element = l.lru.PushFront(&sourceBucket{
			address: address,
			bucket:  tokenBucket{tokens: l.sourceBurst, last: now},
		})
		l.sources[address] = element
	} else {
		l.lru.MoveToFront(element)
	}
	source := &element.Value.(*sourceBucket).bucket
	l.refill(source, now, l.sourceRate, l.sourceBurst)
	if source.tokens < 1 {
		return false
	}
	l.global.tokens--
	source.tokens--
	return true
}

func (l *authLimiter) refill(bucket *tokenBucket, now time.Time, rate, burst float64) {
	if now.Before(bucket.last) {
		return
	}
	if elapsed := now.Sub(bucket.last).Seconds(); elapsed > 0 {
		bucket.tokens += elapsed * rate
		if bucket.tokens > burst {
			bucket.tokens = burst
		}
		bucket.last = now
	}
}

func (l *authLimiter) sourceCount() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.sources)
}
