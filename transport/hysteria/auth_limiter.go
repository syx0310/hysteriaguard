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
	ratePerSecond float64
	burst         int
	maxSources    int
	clock         func() time.Time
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
	mu            sync.Mutex
	ratePerSecond float64
	burst         float64
	maxSources    int
	clock         func() time.Time
	global        tokenBucket
	sources       map[netip.Addr]*list.Element
	lru           list.List
}

func newAuthLimiter(config authLimiterConfig) (*authLimiter, error) {
	if config.ratePerSecond <= 0 || config.ratePerSecond > maximumAuthRate || math.IsNaN(config.ratePerSecond) || math.IsInf(config.ratePerSecond, 0) ||
		config.burst <= 0 || config.burst > maximumAuthBurst || config.maxSources <= 0 || config.maxSources > maximumAuthSources {
		return nil, fmt.Errorf("invalid authentication limiter configuration")
	}
	if config.clock == nil {
		config.clock = time.Now
	}
	now := config.clock()
	return &authLimiter{
		ratePerSecond: config.ratePerSecond,
		burst:         float64(config.burst),
		maxSources:    config.maxSources,
		clock:         config.clock,
		global:        tokenBucket{tokens: float64(config.burst), last: now},
		sources:       make(map[netip.Addr]*list.Element, config.maxSources),
	}, nil
}

func (l *authLimiter) allow(address netip.Addr) bool {
	if l == nil || !address.IsValid() || address.Zone() != "" || address.IsUnspecified() || address.IsMulticast() {
		return false
	}
	address = address.Unmap()

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	l.refill(&l.global, now)
	element := l.sources[address]
	if element == nil {
		if len(l.sources) == l.maxSources {
			oldest := l.lru.Back()
			delete(l.sources, oldest.Value.(*sourceBucket).address)
			l.lru.Remove(oldest)
		}
		element = l.lru.PushFront(&sourceBucket{
			address: address,
			bucket:  tokenBucket{tokens: l.burst, last: now},
		})
		l.sources[address] = element
	} else {
		l.lru.MoveToFront(element)
	}
	source := &element.Value.(*sourceBucket).bucket
	l.refill(source, now)
	if l.global.tokens < 1 || source.tokens < 1 {
		return false
	}
	l.global.tokens--
	source.tokens--
	return true
}

func (l *authLimiter) refill(bucket *tokenBucket, now time.Time) {
	if now.Before(bucket.last) {
		return
	}
	if elapsed := now.Sub(bucket.last).Seconds(); elapsed > 0 {
		bucket.tokens += elapsed * l.ratePerSecond
		if bucket.tokens > l.burst {
			bucket.tokens = l.burst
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
