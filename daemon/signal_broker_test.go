// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestSignalBrokerCancelsForTerminalAndJoins(t *testing.T) {
	source := make(chan os.Signal, 1)
	var stopped atomic.Bool
	broker, err := newSignalBroker(context.Background(), func() (<-chan os.Signal, func()) {
		return source, func() { stopped.Store(true) }
	})
	if err != nil {
		t.Fatal(err)
	}
	source <- os.Interrupt
	select {
	case <-broker.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("terminal signal did not cancel process context")
	}
	select {
	case signal := <-broker.Terminal():
		if signal != os.Interrupt {
			t.Fatalf("terminal signal = %v", signal)
		}
	case <-time.After(time.Second):
		t.Fatal("terminal signal was not forwarded")
	}
	broker.Close()
	broker.Close()
	if !stopped.Load() {
		t.Fatal("signal source was not stopped")
	}
	select {
	case <-broker.done:
	default:
		t.Fatal("signal broker goroutine was not joined")
	}
}

func TestSignalBrokerRejectsNilSource(t *testing.T) {
	var stopped atomic.Bool
	broker, err := newSignalBroker(context.Background(), func() (<-chan os.Signal, func()) {
		return nil, func() { stopped.Store(true) }
	})
	if broker != nil || !errors.Is(err, ErrNilSignalSource) || !stopped.Load() {
		t.Fatalf("broker=%v error=%v stopped=%v", broker, err, stopped.Load())
	}
}

func TestSignalBrokerCloseWithoutSignalJoins(t *testing.T) {
	source := make(chan os.Signal)
	broker, err := newSignalBroker(context.Background(), func() (<-chan os.Signal, func()) {
		return source, func() {}
	})
	if err != nil {
		t.Fatal(err)
	}
	broker.Close()
	select {
	case <-broker.done:
	default:
		t.Fatal("Close returned before broker goroutine exited")
	}
}
