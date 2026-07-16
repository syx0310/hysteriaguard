// SPDX-License-Identifier: MIT

package hysteria

import (
	"math"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestAuthLimiterAppliesGlobalAndSourceBudgets(t *testing.T) {
	now := time.Unix(100, 0)
	limiter, err := newAuthLimiter(authLimiterConfig{
		ratePerSecond: 2,
		burst:         2,
		maxSources:    4,
		clock:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	first := netip.MustParseAddr("192.0.2.1")
	second := netip.MustParseAddr("192.0.2.2")
	if !limiter.allow(first) || !limiter.allow(first) || limiter.allow(first) {
		t.Fatal("per-source burst was not enforced")
	}
	if limiter.allow(second) {
		t.Fatal("global burst was not enforced")
	}
	now = now.Add(500 * time.Millisecond)
	if !limiter.allow(second) || limiter.allow(second) {
		t.Fatal("global fractional refill was not enforced")
	}
}

func TestAuthLimiterSourceStateIsBoundedAndUnmapsAddresses(t *testing.T) {
	now := time.Unix(100, 0)
	limiter, err := newAuthLimiter(authLimiterConfig{
		ratePerSecond: 100,
		burst:         100,
		maxSources:    2,
		clock:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		if !limiter.allow(netip.MustParseAddr(address)) {
			t.Fatalf("address %s denied", address)
		}
	}
	if count := limiter.sourceCount(); count != 2 {
		t.Fatalf("source count = %d", count)
	}
	if !limiter.allow(netip.MustParseAddr("::ffff:192.0.2.3")) || limiter.sourceCount() != 2 {
		t.Fatal("mapped address did not share the native source bucket")
	}
}

func TestAuthLimiterRejectsUnsafeAddressesAndConfiguration(t *testing.T) {
	for _, config := range []authLimiterConfig{
		{},
		{ratePerSecond: math.NaN(), burst: 1, maxSources: 1},
		{ratePerSecond: math.Inf(1), burst: 1, maxSources: 1},
		{ratePerSecond: maximumAuthRate + 1, burst: 1, maxSources: 1},
		{ratePerSecond: 1, burst: 0, maxSources: 1},
		{ratePerSecond: 1, burst: maximumAuthBurst + 1, maxSources: 1},
		{ratePerSecond: 1, burst: 1, maxSources: 0},
		{ratePerSecond: 1, burst: 1, maxSources: maximumAuthSources + 1},
	} {
		if _, err := newAuthLimiter(config); err == nil {
			t.Fatalf("accepted invalid config: %+v", config)
		}
	}
	limiter, err := newAuthLimiter(authLimiterConfig{ratePerSecond: 1, burst: 1, maxSources: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []netip.Addr{
		{},
		netip.IPv4Unspecified(),
		netip.IPv6Unspecified(),
		netip.MustParseAddr("224.0.0.1"),
		netip.MustParseAddr("ff02::1"),
	} {
		if limiter.allow(address) {
			t.Fatalf("unsafe address %s was allowed", address)
		}
	}
}

func TestAuthLimiterClockRollbackDoesNotDoubleRefill(t *testing.T) {
	now := time.Unix(100, 0)
	limiter, err := newAuthLimiter(authLimiterConfig{
		ratePerSecond: 1,
		burst:         1,
		maxSources:    1,
		clock:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddr("192.0.2.1")
	if !limiter.allow(address) {
		t.Fatal("initial token was unavailable")
	}
	now = now.Add(-time.Second)
	if limiter.allow(address) {
		t.Fatal("clock rollback created a token")
	}
	now = time.Unix(100, 0).Add(500 * time.Millisecond)
	if limiter.allow(address) {
		t.Fatal("rollback moved the refill epoch and created a token early")
	}
	now = time.Unix(101, 0)
	if !limiter.allow(address) {
		t.Fatal("token did not refill from the original epoch")
	}
}

func TestAuthLimiterConcurrentSourceBound(t *testing.T) {
	limiter, err := newAuthLimiter(authLimiterConfig{
		ratePerSecond: maximumAuthRate,
		burst:         maximumAuthBurst,
		maxSources:    16,
		clock:         func() time.Time { return time.Unix(100, 0) },
	})
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	for index := 0; index < 64; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			address := netip.AddrFrom4([4]byte{192, 0, 2, byte(index + 1)})
			for range 100 {
				limiter.allow(address)
			}
		}(index)
	}
	wait.Wait()
	if count := limiter.sourceCount(); count > 16 {
		t.Fatalf("source count exceeded bound: %d", count)
	}
}
