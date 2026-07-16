package congestion

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPolicerRefillAndCap(t *testing.T) {
	now := time.Unix(100, 0)
	p, err := NewPolicer(1000, 1000, now)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Allow(now, 600) {
		t.Fatal("initial burst was not available")
	}
	if p.Allow(now, 500) {
		t.Fatal("packet exceeded remaining tokens")
	}
	if !p.Allow(now.Add(100*time.Millisecond), 500) {
		t.Fatal("100 bytes were not refilled")
	}
	if p.Allow(now.Add(-time.Second), 1) {
		t.Fatal("clock regression created tokens")
	}
	if !p.Allow(now.Add(10*time.Second), 1000) {
		t.Fatal("bucket did not refill to its burst cap")
	}
	if p.Allow(now.Add(10*time.Second), 1) {
		t.Fatal("bucket exceeded its burst cap")
	}
}

func TestPolicerDisabledAndReconfigure(t *testing.T) {
	now := time.Unix(200, 0)
	p, err := NewPolicer(0, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Allow(now, 1<<20) {
		t.Fatal("disabled policer rejected traffic")
	}
	if err := p.Reconfigure(1000, 500, now); err != nil {
		t.Fatal(err)
	}
	if !p.Allow(now, 500) || p.Allow(now, 1) {
		t.Fatal("enabled bucket didn't start with exactly one burst")
	}
	if err := p.Reconfigure(1, 0, now); err == nil {
		t.Fatal("accepted zero burst with enabled rate")
	}
	if p.Allow(now, 0) || p.Allow(now, -1) {
		t.Fatal("accepted non-positive packet size")
	}
}

func TestPolicerCarriesFractionalRefill(t *testing.T) {
	now := time.Unix(250, 0)
	p, err := NewPolicer(1, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Allow(now, 1) {
		t.Fatal("initial token unavailable")
	}
	if p.Allow(now.Add(500*time.Millisecond), 1) {
		t.Fatal("half a byte was rounded up")
	}
	if !p.Allow(now.Add(time.Second), 1) {
		t.Fatal("fractional refill was not carried across calls")
	}
}

func TestPolicerConcurrentAndPeerLocal(t *testing.T) {
	now := time.Unix(300, 0)
	first, err := NewPolicer(1000, 1000, now)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewPolicer(1000, 1000, now)
	if err != nil {
		t.Fatal(err)
	}

	var accepted atomic.Int64
	var wg sync.WaitGroup
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if first.Allow(now, 10) {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := accepted.Load(); got != 100 {
		t.Fatalf("accepted %d packets, want 100", got)
	}
	if !second.Allow(now, 1000) {
		t.Fatal("one peer's token consumption affected another peer")
	}
}

func TestNewPolicerRejectsInvalidBurst(t *testing.T) {
	if _, err := NewPolicer(1, 0, time.Time{}); err == nil {
		t.Fatal("accepted zero burst with non-zero rate")
	}
	var nilPolicer *Policer
	if nilPolicer.Allow(time.Now(), 1) {
		t.Fatal("nil policer allowed traffic")
	}
	if err := nilPolicer.Reconfigure(1, 1, time.Now()); err == nil {
		t.Fatal("nil policer was reconfigured")
	}
}
