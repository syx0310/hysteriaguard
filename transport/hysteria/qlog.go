// SPDX-License-Identifier: MIT

package hysteria

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	quic "github.com/apernet/quic-go"
	h3qlog "github.com/apernet/quic-go/http3/qlog"
	"github.com/apernet/quic-go/qlog"
	"github.com/apernet/quic-go/qlogwriter"
)

const (
	controlStreamInitialWindow     = 256 << 10
	controlStreamMaximumWindow     = 1 << 20
	controlConnectionInitialWindow = 512 << 10
	controlConnectionMaximumWindow = 2 << 20
)

var qlogSequence atomic.Uint64

type connectionObservationKey struct{}

type connectionObservation struct {
	cwndBytes atomic.Int64
}

func withConnectionObservation(ctx context.Context) context.Context {
	if connectionObservationFromContext(ctx) != nil {
		return ctx
	}
	return context.WithValue(ctx, connectionObservationKey{}, new(connectionObservation))
}

func connectionObservationFromContext(ctx context.Context) *connectionObservation {
	if ctx == nil {
		return nil
	}
	observer, _ := ctx.Value(connectionObservationKey{}).(*connectionObservation)
	return observer
}

func (o *connectionObservation) congestionWindow() (int64, bool) {
	if o == nil {
		return 0, false
	}
	window := o.cwndBytes.Load()
	return window, window > 0
}

type observationTrace struct {
	observer *connectionObservation
}

func (t *observationTrace) AddProducer() qlogwriter.Recorder {
	return &observationRecorder{observer: t.observer}
}

func (*observationTrace) SupportsSchemas(schema string) bool {
	return schema == qlog.EventSchema
}

type observationRecorder struct {
	observer *connectionObservation
}

func (*observationRecorder) Close() error { return nil }

func (r *observationRecorder) RecordEvent(event qlogwriter.Event) {
	if r == nil || r.observer == nil {
		return
	}
	var window int
	switch event := event.(type) {
	case qlog.MetricsUpdated:
		window = event.CongestionWindow
	case *qlog.MetricsUpdated:
		if event != nil {
			window = event.CongestionWindow
		}
	}
	// MetricsUpdated is sparse. Zero means this event didn't update CWND.
	if window > 0 {
		r.observer.cwndBytes.Store(int64(window))
	}
}

type multiplexedTrace struct {
	traces []qlogwriter.Trace
}

func (t *multiplexedTrace) AddProducer() qlogwriter.Recorder {
	recorders := make([]qlogwriter.Recorder, 0, len(t.traces))
	for _, trace := range t.traces {
		if recorder := trace.AddProducer(); recorder != nil {
			recorders = append(recorders, recorder)
		}
	}
	if len(recorders) == 0 {
		return nil
	}
	if len(recorders) == 1 {
		return recorders[0]
	}
	return &multiplexedRecorder{recorders: recorders}
}

func (t *multiplexedTrace) SupportsSchemas(schema string) bool {
	for _, trace := range t.traces {
		if trace.SupportsSchemas(schema) {
			return true
		}
	}
	return false
}

type multiplexedRecorder struct {
	recorders []qlogwriter.Recorder
}

func (r *multiplexedRecorder) Close() error {
	errs := make([]error, 0, len(r.recorders))
	for _, recorder := range r.recorders {
		if err := recorder.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (r *multiplexedRecorder) RecordEvent(event qlogwriter.Event) {
	for _, recorder := range r.recorders {
		recorder.RecordEvent(event)
	}
}

func multiplexTraces(traces ...qlogwriter.Trace) qlogwriter.Trace {
	compact := traces[:0]
	for _, trace := range traces {
		if trace != nil {
			compact = append(compact, trace)
		}
	}
	if len(compact) == 0 {
		return nil
	}
	if len(compact) == 1 {
		return compact[0]
	}
	return &multiplexedTrace{traces: compact}
}

func observingQUICTracer(tracers ...func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace) func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
	return func(ctx context.Context, client bool, connectionID quic.ConnectionID) qlogwriter.Trace {
		observer := connectionObservationFromContext(ctx)
		if observer == nil {
			observer = new(connectionObservation)
		}
		traces := make([]qlogwriter.Trace, 1, len(tracers)+1)
		traces[0] = &observationTrace{observer: observer}
		for _, tracer := range tracers {
			if tracer != nil {
				trace := tracer(ctx, client, connectionID)
				if trace != nil && trace.SupportsSchemas(qlog.EventSchema) {
					traces = append(traces, trace)
				}
			}
		}
		return multiplexTraces(traces...)
	}
}

type bufferedWriteCloser struct {
	writer *bufio.Writer
	closer io.Closer
}

func (w *bufferedWriteCloser) Write(data []byte) (int, error) { return w.writer.Write(data) }

func (w *bufferedWriteCloser) Close() error {
	flushErr := w.writer.Flush()
	closeErr := w.closer.Close()
	if flushErr != nil {
		return flushErr
	}
	return closeErr
}

func (m *Manager) prepareRunObservability(run *managerRun) error {
	directory := run.spec.transport.QLogDirectory()
	if directory == "" || m.options.QUICTracer != nil {
		return nil
	}
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return fmt.Errorf("prepare qlog directory: %w", err)
	}
	if err := os.MkdirAll(absolute, 0o700); err != nil {
		return fmt.Errorf("prepare qlog directory: %w", err)
	}
	info, err := os.Stat(absolute)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("prepare qlog directory: path is not a directory")
	}
	run.qlogDirectory = absolute
	return nil
}

func (m *Manager) quicConfig(run *managerRun, observeDefaultReno bool) *quic.Config {
	keepAlive := run.spec.transport.KeepAlive()
	if run.spec.transport.DisableKeepAlive() {
		keepAlive = 0
	}
	quicConfig := (QUICConfig{
		HandshakeIdleTimeout: run.spec.transport.HandshakeTimeout(),
		MaxIdleTimeout:       run.spec.transport.IdleTimeout(),
		KeepAlivePeriod:      keepAlive,
		DisablePMTUD:         run.spec.transport.DisablePMTUD(),
	}).Build()
	quicConfig.InitialStreamReceiveWindow = controlStreamInitialWindow
	quicConfig.MaxStreamReceiveWindow = controlStreamMaximumWindow
	quicConfig.InitialConnectionReceiveWindow = controlConnectionInitialWindow
	quicConfig.MaxConnectionReceiveWindow = controlConnectionMaximumWindow
	quicConfig.MaxIncomingStreams = 8
	quicConfig.MaxIncomingUniStreams = 16
	if run.pool != nil {
		pool := run.pool
		quicConfig.DatagramReceiveBufferAllocator = func(length int) quic.DatagramReceiveBuffer {
			lease, err := pool.AcquireReceiveBuffer(length)
			if err != nil {
				return quic.DatagramReceiveBuffer{Discard: true}
			}
			buffer, offset, ok := lease.Buffer()
			if !ok {
				lease.Release()
				return quic.DatagramReceiveBuffer{Discard: true}
			}
			return quic.DatagramReceiveBuffer{
				Buffer: buffer, Offset: offset, Release: lease.Release, Attachment: lease,
			}
		}
	}
	var tracer func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace
	if m.options.QUICTracer != nil {
		tracer = m.options.QUICTracer
	} else if run.qlogDirectory != "" {
		tracer = m.qlogTracer(run.qlogDirectory)
	}
	if observeDefaultReno {
		quicConfig.Tracer = observingQUICTracer(tracer)
	} else {
		quicConfig.Tracer = tracer
	}
	return quicConfig
}

func (m *Manager) qlogTracer(directory string) func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
	return func(_ context.Context, client bool, connectionID quic.ConnectionID) qlogwriter.Trace {
		role := "server"
		if client {
			role = "client"
		}
		identifier := sanitizeQLogIdentifier(connectionID.String())
		sequence := qlogSequence.Add(1)
		filename := fmt.Sprintf("%s-%s-%d.sqlog", role, identifier, sequence)
		path := filepath.Join(directory, filename)
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			m.logger.Error("create QUIC qlog", "role", role, "error", err)
			return nil
		}
		trace := qlogwriter.NewConnectionFileSeq(
			&bufferedWriteCloser{writer: bufio.NewWriterSize(file, 64<<10), closer: file},
			client,
			connectionID,
			[]string{qlog.EventSchema, h3qlog.EventSchema},
		)
		go trace.Run()
		return trace
	}
}

func sanitizeQLogIdentifier(value string) string {
	value = strings.Map(func(character rune) rune {
		switch {
		case character >= '0' && character <= '9':
			return character
		case character >= 'a' && character <= 'f':
			return character
		case character >= 'A' && character <= 'F':
			return character
		default:
			return -1
		}
	}, value)
	if value == "" {
		return "unknown"
	}
	return value
}
