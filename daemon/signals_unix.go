//go:build !windows

// SPDX-License-Identifier: MIT

package daemon

import (
	"os"
	"os/signal"
	"syscall"
)

func subscribeSignals() (<-chan os.Signal, func()) {
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	return signals, func() { signal.Stop(signals) }
}

func isReloadSignal(value os.Signal) bool { return value == syscall.SIGHUP }
