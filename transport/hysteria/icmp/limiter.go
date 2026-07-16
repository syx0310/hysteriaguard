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
	MaxPeers      int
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

type limiterBucket struct {
	tokens float64
	last   time.Time
}

type peerLimiterEntry struct {
	peer   [32]byte
	bucket limiterBucket
}

// Limiter is a concurrency-safe, bounded token bucket collection.
type Limiter struct {
	mu            sync.Mutex
	ratePerSecond float64
	burst         float64
	maxEntries    int
	maxPeers      int
	clock         func() time.Time
	global        limiterBucket
	peers         map[[32]byte]*list.Element
	peerLRU       list.List
	entries       map[limiterKey]*list.Element
	leastRecently list.List
}

func NewLimiter(config LimiterConfig) (*Limiter, error) {
	if config.RatePerSecond <= 0 || config.RatePerSecond > 1_000_000 || math.IsNaN(config.RatePerSecond) || math.IsInf(config.RatePerSecond, 0) ||
		config.Burst <= 0 || config.Burst > 1_000_000 || config.MaxPeers <= 0 || config.MaxPeers > 65_536 ||
		config.MaxEntries <= 0 || config.MaxEntries > 1_048_576 || config.MaxEntries < config.MaxPeers {
		return nil, ErrInvalidLimiterConfig
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	now := config.Clock()
	return &Limiter{
		ratePerSecond: config.RatePerSecond,
		burst:         float64(config.Burst),
		maxPeers:      config.MaxPeers,
		maxEntries:    config.MaxEntries,
		clock:         config.Clock,
		global:        limiterBucket{tokens: float64(config.Burst), last: now},
		peers:         make(map[[32]byte]*list.Element, config.MaxPeers),
		entries:       make(map[limiterKey]*list.Element, config.MaxEntries),
	}, nil
}

// Allow consumes one token for peer and source. Invalid or zoned source
// addresses are rejected without allocating limiter state.
func (l *Limiter) Allow(peer [32]byte, source netip.Addr) bool {
	if l == nil || !source.IsValid() || source.Zone() != "" {
		return false
	}
	key := limiterKey{peer: peer, source: source.Unmap()}

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	l.refill(&l.global, now)
	// Failed requests must not allocate lasting identity state. In particular,
	// a depleted global bucket must not let spoofed peer IDs fill MaxPeers.
	if l.global.tokens < 1 {
		return false
	}
	peerElement := l.peers[peer]
	if peerElement == nil {
		if len(l.peers) == l.maxPeers {
			oldest := l.peerLRU.Back()
			delete(l.peers, oldest.Value.(*peerLimiterEntry).peer)
			l.peerLRU.Remove(oldest)
		}
		peerElement = l.peerLRU.PushFront(&peerLimiterEntry{
			peer:   peer,
			bucket: limiterBucket{tokens: l.burst, last: now},
		})
		l.peers[peer] = peerElement
	} else {
		l.peerLRU.MoveToFront(peerElement)
	}
	peerBucket := &peerElement.Value.(*peerLimiterEntry).bucket
	l.refill(peerBucket, now)
	if peerBucket.tokens < 1 {
		return false
	}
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
	pairBucket := limiterBucket{tokens: entry.tokens, last: entry.last}
	l.refill(&pairBucket, now)
	entry.tokens, entry.last = pairBucket.tokens, pairBucket.last
	if entry.tokens < 1 {
		return false
	}
	l.global.tokens--
	peerBucket.tokens--
	entry.tokens--
	return true
}

func (l *Limiter) refill(bucket *limiterBucket, now time.Time) {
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
	if element := l.peers[peer]; element != nil {
		delete(l.peers, peer)
		l.peerLRU.Remove(element)
	}
	l.mu.Unlock()
}

func (l *Limiter) Reset() {
	if l == nil {
		return
	}
	l.mu.Lock()
	clear(l.entries)
	clear(l.peers)
	l.peerLRU.Init()
	l.leastRecently.Init()
	now := l.clock()
	l.global = limiterBucket{tokens: l.burst, last: now}
	l.mu.Unlock()
}
