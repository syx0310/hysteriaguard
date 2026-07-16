//go:build windows

// SPDX-License-Identifier: MIT

package daemon

import (
	"os"
	"os/signal"

	"golang.org/x/sys/windows"
)

func subscribeSignals() (<-chan os.Signal, func()) {
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, os.Interrupt, windows.SIGTERM)
	return signals, func() { signal.Stop(signals) }
}

func isReloadSignal(os.Signal) bool { return false }
