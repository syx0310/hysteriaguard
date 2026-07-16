//go:build !windows

// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestSignalBrokerTerminalIsNotStarvedByReload(t *testing.T) {
	source := make(chan os.Signal, 32)
	broker, err := newSignalBroker(context.Background(), func() (<-chan os.Signal, func()) {
		return source, func() {}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	for range cap(source) - 1 {
		source <- syscall.SIGHUP
	}
	source <- syscall.SIGTERM
	select {
	case <-broker.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("reload storm starved terminal cancellation")
	}
	select {
	case signal := <-broker.Terminal():
		if signal != syscall.SIGTERM {
			t.Fatalf("terminal signal = %v", signal)
		}
	case <-time.After(time.Second):
		t.Fatal("terminal signal was not forwarded")
	}
	if len(broker.Reloads()) > 1 {
		t.Fatalf("reload backlog = %d", len(broker.Reloads()))
	}
}
