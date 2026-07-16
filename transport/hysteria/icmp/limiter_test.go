// SPDX-License-Identifier: MIT

package icmp

import (
	"math"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestLimiterBurstRefillAndIsolation(t *testing.T) {
	now := time.Unix(100, 0)
	limiter, err := NewLimiter(LimiterConfig{
		RatePerSecond: 2,
		Burst:         2,
		MaxEntries:    4,
		Clock:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	peer := [32]byte{1}
	source := netip.MustParseAddr("192.0.2.1")
	if !limiter.Allow(peer, source) || !limiter.Allow(peer, source) || limiter.Allow(peer, source) {
		t.Fatal("burst was not enforced")
	}
	if !limiter.Allow([32]byte{2}, source) || !limiter.Allow(peer, netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("peer/source buckets were not isolated")
	}
	now = now.Add(500 * time.Millisecond)
	if !limiter.Allow(peer, source) || limiter.Allow(peer, source) {
		t.Fatal("fractional-time refill was not enforced")
	}
}

func TestLimiterHasHardLRUBound(t *testing.T) {
	now := time.Unix(100, 0)
	limiter, err := NewLimiter(LimiterConfig{
		RatePerSecond: 1,
		Burst:         1,
		MaxEntries:    2,
		Clock:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	peer := [32]byte{1}
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.2")
	c := netip.MustParseAddr("192.0.2.3")
	if !limiter.Allow(peer, a) || !limiter.Allow(peer, b) {
		t.Fatal("initial buckets were denied")
	}
	if limiter.Allow(peer, a) {
		t.Fatal("exhausted bucket was allowed")
	}
	if !limiter.Allow(peer, c) || limiter.Entries() != 2 {
		t.Fatalf("entry bound not enforced: %d", limiter.Entries())
	}
	if limiter.Allow(peer, a) {
		t.Fatal("most-recent exhausted bucket was unexpectedly refilled")
	}
	if !limiter.Allow(peer, b) {
		t.Fatal("least-recently-used bucket was not evicted")
	}
}

func TestLimiterResetAndClockRollback(t *testing.T) {
	now := time.Unix(100, 0)
	limiter, err := NewLimiter(LimiterConfig{RatePerSecond: 1, Burst: 1, MaxEntries: 4, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	peer := [32]byte{1}
	other := [32]byte{2}
	source := netip.MustParseAddr("2001:db8::1")
	limiter.Allow(peer, source)
	limiter.Allow(other, source)
	now = now.Add(-time.Hour)
	if limiter.Allow(peer, source) {
		t.Fatal("clock rollback refilled a bucket")
	}
	limiter.ResetPeer(peer)
	if !limiter.Allow(peer, source) || limiter.Entries() != 2 {
		t.Fatal("ResetPeer did not replace only the selected peer bucket")
	}
	limiter.Reset()
	if limiter.Entries() != 0 {
		t.Fatal("Reset did not clear limiter state")
	}
}

func TestLimiterRejectsInvalidConfigurationAndAddress(t *testing.T) {
	for _, config := range []LimiterConfig{
		{},
		{RatePerSecond: math.NaN(), Burst: 1, MaxEntries: 1},
		{RatePerSecond: math.Inf(1), Burst: 1, MaxEntries: 1},
		{RatePerSecond: 1, Burst: 0, MaxEntries: 1},
		{RatePerSecond: 1, Burst: 1, MaxEntries: 0},
	} {
		if _, err := NewLimiter(config); err == nil {
			t.Fatalf("accepted invalid configuration: %+v", config)
		}
	}
	limiter, err := NewLimiter(LimiterConfig{RatePerSecond: 1, Burst: 1, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	if limiter.Allow([32]byte{}, netip.Addr{}) || limiter.Entries() != 0 {
		t.Fatal("invalid source allocated limiter state")
	}
}

func TestLimiterConcurrentBound(t *testing.T) {
	limiter, err := NewLimiter(LimiterConfig{
		RatePerSecond: 1000,
		Burst:         8,
		MaxEntries:    16,
		Clock:         func() time.Time { return time.Unix(100, 0) },
	})
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	for index := 0; index < 64; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			peer := [32]byte{byte(index)}
			source := netip.AddrFrom4([4]byte{192, 0, 2, byte(index + 1)})
			for range 100 {
				limiter.Allow(peer, source)
			}
		}(index)
	}
	wait.Wait()
	if entries := limiter.Entries(); entries > 16 {
		t.Fatalf("entry bound exceeded: %d", entries)
	}
}
