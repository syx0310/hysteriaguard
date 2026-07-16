// SPDX-License-Identifier: MIT

package icmp

import (
	"container/list"
	"errors"
	"math"
	"net/netip"
	"sync"
	"time"
)

var ErrInvalidLimiterConfig = errors.New("invalid ICMP limiter configuration")

// LimiterConfig bounds ICMP control traffic independently for every
// peer/source pair. MaxEntries is a hard memory bound; least-recently-used
// entries are evicted when it is reached.
type LimiterConfig struct {
	RatePerSecond float64
	Burst         int
	MaxEntries    int
	Clock         func() time.Time
}

type limiterKey struct {
	peer   [32]byte
	source netip.Addr
}

type limiterEntry struct {
	key    limiterKey
	tokens float64
	last   time.Time
}

// Limiter is a concurrency-safe, bounded token bucket collection.
type Limiter struct {
	mu            sync.Mutex
	ratePerSecond float64
	burst         float64
	maxEntries    int
	clock         func() time.Time
	entries       map[limiterKey]*list.Element
	leastRecently list.List
}

func NewLimiter(config LimiterConfig) (*Limiter, error) {
	if config.RatePerSecond <= 0 || math.IsNaN(config.RatePerSecond) || math.IsInf(config.RatePerSecond, 0) || config.Burst <= 0 || config.MaxEntries <= 0 {
		return nil, ErrInvalidLimiterConfig
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	return &Limiter{
		ratePerSecond: config.RatePerSecond,
		burst:         float64(config.Burst),
		maxEntries:    config.MaxEntries,
		clock:         config.Clock,
		entries:       make(map[limiterKey]*list.Element, config.MaxEntries),
	}, nil
}

// Allow consumes one token for peer and source. Invalid or zoned source
// addresses are rejected without allocating limiter state.
func (l *Limiter) Allow(peer [32]byte, source netip.Addr) bool {
	if l == nil || !source.IsValid() || source.Zone() != "" {
		return false
	}
	now := l.clock()
	key := limiterKey{peer: peer, source: source.Unmap()}

	l.mu.Lock()
	defer l.mu.Unlock()
	element := l.entries[key]
	if element == nil {
		if len(l.entries) == l.maxEntries {
			oldest := l.leastRecently.Back()
			delete(l.entries, oldest.Value.(*limiterEntry).key)
			l.leastRecently.Remove(oldest)
		}
		entry := &limiterEntry{key: key, tokens: l.burst, last: now}
		element = l.leastRecently.PushFront(entry)
		l.entries[key] = element
	} else {
		l.leastRecently.MoveToFront(element)
	}

	entry := element.Value.(*limiterEntry)
	if now.Before(entry.last) {
		entry.last = now
	} else if elapsed := now.Sub(entry.last).Seconds(); elapsed > 0 {
		entry.tokens += elapsed * l.ratePerSecond
		if entry.tokens > l.burst {
			entry.tokens = l.burst
		}
		entry.last = now
	}
	if entry.tokens < 1 {
		return false
	}
	entry.tokens--
	return true
}

func (l *Limiter) Entries() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

func (l *Limiter) ResetPeer(peer [32]byte) {
	if l == nil {
		return
	}
	l.mu.Lock()
	for key, element := range l.entries {
		if key.peer == peer {
			delete(l.entries, key)
			l.leastRecently.Remove(element)
		}
	}
	l.mu.Unlock()
}

func (l *Limiter) Reset() {
	if l == nil {
		return
	}
	l.mu.Lock()
	clear(l.entries)
	l.leastRecently.Init()
	l.mu.Unlock()
}
