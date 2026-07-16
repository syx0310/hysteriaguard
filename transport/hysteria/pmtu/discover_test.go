// SPDX-License-Identifier: MIT

package pmtu

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"
)

type fakeProber struct {
	mu           sync.Mutex
	ceiling      int
	minimumFails int
	terminal     error
	calls        []int
}

func (p *fakeProber) ProbeDatagram(_ context.Context, size int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, size)
	innerSize := size - contextIDBytes
	if p.terminal != nil {
		return p.terminal
	}
	if innerSize == MinimumIPv6InnerMTU && p.minimumFails > 0 {
		p.minimumFails--
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(p.ceiling)}
	}
	if innerSize > p.ceiling {
		return fmt.Errorf("wrapped: %w", &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(p.ceiling)})
	}
	return nil
}

func TestDiscoverMinimumAndCeiling(t *testing.T) {
	prober := &fakeProber{ceiling: 1413, minimumFails: 2}
	result, err := Discover(context.Background(), prober, Config{
		MinimumInnerMTU: 1280,
		MaximumInnerMTU: 2000,
		RetryInterval:   time.Millisecond,
		ProbeTimeout:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.InnerMTU != 1413 {
		t.Fatalf("inner MTU = %d, want 1413", result.InnerMTU)
	}
	if result.Probes > 3+10 {
		t.Fatalf("used too many probes: %d", result.Probes)
	}
	prober.mu.Lock()
	defer prober.mu.Unlock()
	if len(prober.calls) < 3 || prober.calls[0] != 1281 || prober.calls[1] != 1281 || prober.calls[2] != 1281 {
		t.Fatalf("minimum was not established first: %v", prober.calls)
	}
}

func TestDiscoverExactMinimum(t *testing.T) {
	prober := &fakeProber{ceiling: 1280}
	result, err := Discover(context.Background(), prober, Config{
		MinimumInnerMTU: 1280,
		MaximumInnerMTU: 1280,
		RetryInterval:   time.Millisecond,
		ProbeTimeout:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.InnerMTU != 1280 || result.Probes != 1 {
		t.Fatalf("result = %+v", result)
	}
}

func TestDiscoverRejectsUnavailableMinimum(t *testing.T) {
	prober := &fakeProber{ceiling: 1200}
	_, err := Discover(context.Background(), prober, Config{
		MinimumInnerMTU: 1280,
		MaximumInnerMTU: 1280,
		RetryInterval:   time.Millisecond,
		ProbeTimeout:    5 * time.Millisecond,
	})
	if !errors.Is(err, ErrMinimumMTUUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v", err)
	}
}

func TestDiscoverPropagatesTerminalError(t *testing.T) {
	closed := errors.New("session closed")
	_, err := Discover(context.Background(), &fakeProber{ceiling: 1500, terminal: closed}, DefaultConfig())
	if !errors.Is(err, closed) {
		t.Fatalf("error = %v", err)
	}
}

func TestDiscoverCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Discover(ctx, &fakeProber{ceiling: 1200}, DefaultConfig())
	if errors.Is(err, ErrMinimumMTUUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v", err)
	}
}

func TestConfigValidation(t *testing.T) {
	for _, config := range []Config{
		{},
		{MinimumInnerMTU: 1279, MaximumInnerMTU: 1280, RetryInterval: time.Second, ProbeTimeout: time.Second},
		{MinimumInnerMTU: 1280, MaximumInnerMTU: 1279, RetryInterval: time.Second, ProbeTimeout: time.Second},
		{MinimumInnerMTU: 1280, MaximumInnerMTU: 1280, RetryInterval: 0, ProbeTimeout: time.Second},
		{MinimumInnerMTU: 1280, MaximumInnerMTU: 1280, RetryInterval: time.Second, ProbeTimeout: 0},
	} {
		if err := config.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("config %+v error = %v", config, err)
		}
	}
}
