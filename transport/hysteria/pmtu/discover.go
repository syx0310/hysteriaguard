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

	defaultRetryInterval = 50 * time.Millisecond
	defaultProbeTimeout  = 10 * time.Second
	defaultMaxAttempts   = 256
	minimumRetryInterval = time.Millisecond
	maximumRetryInterval = time.Minute
	minimumProbeTimeout  = 10 * time.Millisecond
	maximumProbeTimeout  = 5 * time.Minute
	maximumProbeAttempts = 4096
)

var (
	ErrInvalidConfig         = errors.New("invalid path MTU discovery configuration")
	ErrMinimumMTUUnavailable = errors.New("path cannot carry the IPv6 minimum inner MTU")
	ErrProbeBudgetExhausted  = errors.New("path MTU discovery probe budget exhausted")
)

// Prober sends an unregistered-context HTTP Datagram whose wire size is
// equivalent to carrying innerPacketBytes on Context ID 0. The implementation
// owns Context ID and Quarter Stream ID accounting, so Discover never guesses
// a varint width. A successful return only means the datagram entered QUIC's
// bounded send queue; it is not application-level delivery confirmation.
type Prober interface {
	ProbeInnerPacketSize(context.Context, int) error
}

type Config struct {
	MinimumInnerMTU int
	MaximumInnerMTU int
	RetryInterval   time.Duration
	ProbeTimeout    time.Duration
	MaxAttempts     int
}

func DefaultConfig() Config {
	return Config{
		MinimumInnerMTU: MinimumIPv6InnerMTU,
		MaximumInnerMTU: MinimumIPv6InnerMTU,
		RetryInterval:   defaultRetryInterval,
		ProbeTimeout:    defaultProbeTimeout,
		MaxAttempts:     defaultMaxAttempts,
	}
}

func (c Config) Validate() error {
	if c.MinimumInnerMTU < MinimumIPv6InnerMTU || c.MinimumInnerMTU > MaximumInnerMTU {
		return fmt.Errorf("%w: minimum inner MTU %d is outside [%d, %d]", ErrInvalidConfig, c.MinimumInnerMTU, MinimumIPv6InnerMTU, MaximumInnerMTU)
	}
	if c.MaximumInnerMTU < c.MinimumInnerMTU || c.MaximumInnerMTU > MaximumInnerMTU {
		return fmt.Errorf("%w: maximum inner MTU %d is outside [%d, %d]", ErrInvalidConfig, c.MaximumInnerMTU, c.MinimumInnerMTU, MaximumInnerMTU)
	}
	if c.RetryInterval < minimumRetryInterval || c.RetryInterval > maximumRetryInterval ||
		c.ProbeTimeout < minimumProbeTimeout || c.ProbeTimeout > maximumProbeTimeout ||
		c.MaxAttempts <= 0 || c.MaxAttempts > maximumProbeAttempts {
		return fmt.Errorf("%w: retry interval, timeout, or attempt bound is outside its safe range", ErrInvalidConfig)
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
// When ErrProbeBudgetExhausted is returned, Result.InnerMTU is the largest
// lower bound already verified by a successful probe and is safe to retain.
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
			return Result{}, minimumProbeContextError(ctx, config.MinimumInnerMTU, err)
		}
		if result.Probes >= config.MaxAttempts {
			return Result{}, fmt.Errorf("%w: %d bytes after %d attempts", ErrMinimumMTUUnavailable, config.MinimumInnerMTU, result.Probes)
		}
		result.Probes++
		err := prober.ProbeInnerPacketSize(probeCtx, config.MinimumInnerMTU)
		if err == nil {
			result.InnerMTU = config.MinimumInnerMTU
			break
		}
		if contextErr := probeCtx.Err(); contextErr != nil {
			return Result{}, minimumProbeContextError(ctx, config.MinimumInnerMTU, contextErr)
		}
		if !isTooLarge(err) {
			return Result{}, fmt.Errorf("probe minimum inner MTU: %w", err)
		}
		timer := time.NewTimer(config.RetryInterval)
		select {
		case <-timer.C:
		case <-probeCtx.Done():
			timer.Stop()
			return Result{}, minimumProbeContextError(ctx, config.MinimumInnerMTU, probeCtx.Err())
		}
	}

	low, high := config.MinimumInnerMTU, config.MaximumInnerMTU
	for low < high {
		if err := probeCtx.Err(); err != nil {
			return Result{}, err
		}
		if result.Probes >= config.MaxAttempts {
			result.InnerMTU = low
			return result, fmt.Errorf("%w: lower bound %d bytes after %d attempts", ErrProbeBudgetExhausted, low, result.Probes)
		}
		middle := low + (high-low+1)/2
		result.Probes++
		err := prober.ProbeInnerPacketSize(probeCtx, middle)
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

func minimumProbeContextError(parent context.Context, minimum int, err error) error {
	if parentErr := parent.Err(); parentErr != nil {
		return parentErr
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %d bytes: %w", ErrMinimumMTUUnavailable, minimum, err)
	}
	return err
}

func isTooLarge(err error) bool {
	var tooLarge *quic.DatagramTooLargeError
	return errors.As(err, &tooLarge)
}
