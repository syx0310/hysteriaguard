// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"errors"
	"os"
	"sync"
)

var ErrNilSignalSource = errors.New("signal subscription returned a nil source")

// signalBroker keeps reload storms bounded while reserving independent space
// for a terminal signal. Terminal delivery cancels processCtx before any
// synchronous startup or reload operation gets its next scheduling turn.
type signalBroker struct {
	processCtx context.Context
	cancel     context.CancelFunc
	reloads    chan os.Signal
	terminal   chan os.Signal
	stop       chan struct{}
	done       chan struct{}
	stopSource func()
	closeOnce  sync.Once
}

func newSignalBroker(parent context.Context, subscribe func() (<-chan os.Signal, func())) (*signalBroker, error) {
	if parent == nil {
		parent = context.Background()
	}
	if subscribe == nil {
		subscribe = subscribeSignals
	}
	source, stopSource := subscribe()
	if stopSource == nil {
		stopSource = func() {}
	}
	if source == nil {
		stopSource()
		return nil, ErrNilSignalSource
	}
	processCtx, cancel := context.WithCancel(parent)
	broker := &signalBroker{
		processCtx: processCtx,
		cancel:     cancel,
		reloads:    make(chan os.Signal, 1),
		terminal:   make(chan os.Signal, 1),
		stop:       make(chan struct{}),
		done:       make(chan struct{}),
		stopSource: stopSource,
	}
	go broker.run(source)
	return broker, nil
}

func (b *signalBroker) run(source <-chan os.Signal) {
	defer close(b.done)
	for {
		select {
		case <-b.stop:
			return
		case <-b.processCtx.Done():
			return
		case signal, ok := <-source:
			if !ok {
				b.cancel()
				return
			}
			if signal == nil {
				continue
			}
			if isReloadSignal(signal) {
				select {
				case b.reloads <- signal:
				default:
				}
				continue
			}
			b.cancel()
			select {
			case b.terminal <- signal:
			default:
			}
			return
		}
	}
}

func (b *signalBroker) Context() context.Context   { return b.processCtx }
func (b *signalBroker) Reloads() <-chan os.Signal  { return b.reloads }
func (b *signalBroker) Terminal() <-chan os.Signal { return b.terminal }

func (b *signalBroker) Close() {
	if b == nil {
		return
	}
	b.closeOnce.Do(func() {
		close(b.stop)
		b.stopSource()
		b.cancel()
		<-b.done
	})
}
