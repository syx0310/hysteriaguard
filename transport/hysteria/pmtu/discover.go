// SPDX-License-Identifier: MIT

package pmtu

import (
	"context"
	"errors"
	"fmt"
	"time"

	quic "github.com/apernet/quic-go"
)

const (
	MinimumIPv6InnerMTU = 1280
	MaximumInnerMTU     = 65534
	contextIDBytes      = 1

	defaultRetryInterval = 50 * time.Millisecond
	defaultProbeTimeout  = 10 * time.Second
)

var (
	ErrInvalidConfig         = errors.New("invalid path MTU discovery configuration")
	ErrMinimumMTUUnavailable = errors.New("path cannot carry the IPv6 minimum inner MTU")
)

// Prober sends one HTTP Datagram with an unregistered non-zero Context ID.
// totalPayloadBytes includes that Context ID and excludes the HTTP/3 Quarter
// Stream ID. A successful return only means the datagram entered QUIC's
// bounded send queue; it is never interpreted as application-level delivery
// confirmation.
type Prober interface {
	ProbeDatagram(context.Context, int) error
}

type Config struct {
	MinimumInnerMTU int
	MaximumInnerMTU int
	RetryInterval   time.Duration
	ProbeTimeout    time.Duration
}

func DefaultConfig() Config {
	return Config{
		MinimumInnerMTU: MinimumIPv6InnerMTU,
		MaximumInnerMTU: MinimumIPv6InnerMTU,
		RetryInterval:   defaultRetryInterval,
		ProbeTimeout:    defaultProbeTimeout,
	}
}

func (c Config) Validate() error {
	if c.MinimumInnerMTU < MinimumIPv6InnerMTU || c.MinimumInnerMTU > MaximumInnerMTU {
		return fmt.Errorf("%w: minimum inner MTU %d is outside [%d, %d]", ErrInvalidConfig, c.MinimumInnerMTU, MinimumIPv6InnerMTU, MaximumInnerMTU)
	}
	if c.MaximumInnerMTU < c.MinimumInnerMTU || c.MaximumInnerMTU > MaximumInnerMTU {
		return fmt.Errorf("%w: maximum inner MTU %d is outside [%d, %d]", ErrInvalidConfig, c.MaximumInnerMTU, c.MinimumInnerMTU, MaximumInnerMTU)
	}
	if c.RetryInterval <= 0 || c.ProbeTimeout <= 0 {
		return fmt.Errorf("%w: retry interval and probe timeout must be positive", ErrInvalidConfig)
	}
	return nil
}

type Result struct {
	InnerMTU int
	Probes   int
}

// Discover waits until the mandatory minimum fits, then performs a bounded
// binary search for the largest currently accepted inner packet. An error
// other than quic.DatagramTooLargeError is terminal. The caller should close
// the CONNECT-IP request stream when ErrMinimumMTUUnavailable is returned.
func Discover(ctx context.Context, prober Prober, config Config) (Result, error) {
	if ctx == nil {
		return Result{}, fmt.Errorf("discover path MTU: nil context")
	}
	if prober == nil {
		return Result{}, fmt.Errorf("discover path MTU: nil prober")
	}
	if err := config.Validate(); err != nil {
		return Result{}, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, config.ProbeTimeout)
	defer cancel()

	result := Result{}
	for {
		if err := probeCtx.Err(); err != nil {
			return Result{}, minimumProbeContextError(config.MinimumInnerMTU, err)
		}
		result.Probes++
		err := prober.ProbeDatagram(probeCtx, config.MinimumInnerMTU+contextIDBytes)
		if err == nil {
			result.InnerMTU = config.MinimumInnerMTU
			break
		}
		if contextErr := probeCtx.Err(); contextErr != nil {
			return Result{}, minimumProbeContextError(config.MinimumInnerMTU, contextErr)
		}
		if !isTooLarge(err) {
			return Result{}, fmt.Errorf("probe minimum inner MTU: %w", err)
		}
		timer := time.NewTimer(config.RetryInterval)
		select {
		case <-timer.C:
		case <-probeCtx.Done():
			timer.Stop()
			return Result{}, minimumProbeContextError(config.MinimumInnerMTU, probeCtx.Err())
		}
	}

	low, high := config.MinimumInnerMTU, config.MaximumInnerMTU
	for low < high {
		if err := probeCtx.Err(); err != nil {
			return Result{}, err
		}
		middle := low + (high-low+1)/2
		result.Probes++
		err := prober.ProbeDatagram(probeCtx, middle+contextIDBytes)
		switch {
		case err == nil:
			low = middle
		case isTooLarge(err):
			high = middle - 1
		default:
			return Result{}, fmt.Errorf("probe inner MTU %d: %w", middle, err)
		}
	}
	result.InnerMTU = low
	return result, nil
}

func minimumProbeContextError(minimum int, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %d bytes: %w", ErrMinimumMTUUnavailable, minimum, err)
	}
	return err
}

func isTooLarge(err error) bool {
	var tooLarge *quic.DatagramTooLargeError
	return errors.As(err, &tooLarge)
}
