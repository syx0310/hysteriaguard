// SPDX-License-Identifier: MIT

package hysteria

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/qlog"
	"github.com/apernet/quic-go/qlogwriter"

	"golang.zx2c4.com/wireguard/config"
	"golang.zx2c4.com/wireguard/transport"
)

type recordingQLogTrace struct {
	mu        sync.Mutex
	schemas   map[string]bool
	events    []qlogwriter.Event
	producers int
	closed    int
}

func newRecordingQLogTrace(schemas ...string) *recordingQLogTrace {
	trace := &recordingQLogTrace{schemas: make(map[string]bool, len(schemas))}
	for _, schema := range schemas {
		trace.schemas[schema] = true
	}
	return trace
}

func (t *recordingQLogTrace) AddProducer() qlogwriter.Recorder {
	t.mu.Lock()
	t.producers++
	t.mu.Unlock()
	return &recordingQLogRecorder{trace: t}
}

func (t *recordingQLogTrace) SupportsSchemas(schema string) bool {
	return t.schemas[schema]
}

type recordingQLogRecorder struct {
	trace *recordingQLogTrace
}

func (r *recordingQLogRecorder) Close() error {
	r.trace.mu.Lock()
	r.trace.closed++
	r.trace.mu.Unlock()
	return nil
}

func (r *recordingQLogRecorder) RecordEvent(event qlogwriter.Event) {
	r.trace.mu.Lock()
	r.trace.events = append(r.trace.events, event)
	r.trace.mu.Unlock()
}

func TestObservingQUICTracerTracksSparseCWNDAndMultiplexes(t *testing.T) {
	ctx := withConnectionObservation(context.Background())
	observer := connectionObservationFromContext(ctx)
	if observer == nil {
		t.Fatal("connection context omitted its observer")
	}
	external := newRecordingQLogTrace(qlog.EventSchema, "test:external")
	var connectionID quic.ConnectionID
	tracerCalls := 0
	tracer := observingQUICTracer(func(gotContext context.Context, client bool, gotID quic.ConnectionID) qlogwriter.Trace {
		tracerCalls++
		if connectionObservationFromContext(gotContext) != observer {
			t.Error("external tracer received a different connection context")
		}
		if !client || gotID != connectionID {
			t.Errorf("external tracer arguments = client %v ID %v", client, gotID)
		}
		return external
	})
	trace := tracer(ctx, true, connectionID)
	if trace == nil || !trace.SupportsSchemas(qlog.EventSchema) || !trace.SupportsSchemas("test:external") {
		t.Fatalf("multiplexed trace schemas are incomplete: %T", trace)
	}
	recorder := trace.AddProducer()
	if recorder == nil {
		t.Fatal("multiplexed trace returned a nil recorder")
	}
	recorder.RecordEvent(qlog.MetricsUpdated{CongestionWindow: 48_000})
	recorder.RecordEvent(&qlog.MetricsUpdated{SmoothedRTT: 10 * time.Millisecond})
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}

	window, observed := observer.congestionWindow()
	if !observed || window != 48_000 {
		t.Fatalf("observed CWND = %d, observed=%v", window, observed)
	}
	external.mu.Lock()
	defer external.mu.Unlock()
	if tracerCalls != 1 || external.producers != 1 || external.closed != 1 || len(external.events) != 2 {
		t.Fatalf("external trace calls=%d producers=%d closed=%d events=%d", tracerCalls, external.producers, external.closed, len(external.events))
	}
}

func TestObservingQUICTracerSkipsIncompatibleSchema(t *testing.T) {
	ctx := withConnectionObservation(context.Background())
	observer := connectionObservationFromContext(ctx)
	external := newRecordingQLogTrace("test:external")
	tracerCalls := 0
	tracer := observingQUICTracer(func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
		tracerCalls++
		return external
	})
	var connectionID quic.ConnectionID
	trace := tracer(ctx, true, connectionID)
	if trace == nil || !trace.SupportsSchemas(qlog.EventSchema) || trace.SupportsSchemas("test:external") {
		t.Fatalf("filtered trace exposed incompatible schema: %T", trace)
	}
	recorder := trace.AddProducer()
	recorder.RecordEvent(qlog.MetricsUpdated{CongestionWindow: 24_000})
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	window, observed := observer.congestionWindow()
	if !observed || window != 24_000 {
		t.Fatalf("internal observation CWND = %d, observed=%v", window, observed)
	}
	external.mu.Lock()
	defer external.mu.Unlock()
	if tracerCalls != 1 || external.producers != 0 || external.closed != 0 || len(external.events) != 0 {
		t.Fatalf("incompatible trace calls=%d producers=%d closed=%d events=%d", tracerCalls, external.producers, external.closed, len(external.events))
	}
}

func TestCustomQUICTracerPreservesQLogDirectoryOverride(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	resolved, _ := managerTestConfig(t, func(raw *config.Config) {
		raw.Transport.QLogDirectory = "qlog"
		raw.Peers[0].FallbackCongestion = "reno"
	})
	external := newRecordingQLogTrace(qlog.EventSchema)
	tracerCalls := 0
	manager, err := NewManager(resolved, Options{QUICTracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
		tracerCalls++
		return external
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	run := &managerRun{spec: manager.spec}
	if err := manager.prepareRunObservability(run); err != nil {
		t.Fatal(err)
	}
	if run.qlogDirectory != "" {
		t.Fatalf("custom tracer retained qlog directory %q", run.qlogDirectory)
	}
	if _, err := os.Stat("qlog"); !os.IsNotExist(err) {
		t.Fatalf("custom tracer created overridden qlog directory: %v", err)
	}

	ctx := withConnectionObservation(context.Background())
	var connectionID quic.ConnectionID
	trace := manager.quicConfig(run, peerMayUseDefaultReno(resolved.Peers()[0])).Tracer(ctx, true, connectionID)
	recorder := trace.AddProducer()
	recorder.RecordEvent(qlog.MetricsUpdated{CongestionWindow: 32_000})
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	window, observed := connectionObservationFromContext(ctx).congestionWindow()
	if !observed || window != 32_000 {
		t.Fatalf("internal observation CWND = %d, observed=%v", window, observed)
	}
	external.mu.Lock()
	defer external.mu.Unlock()
	if tracerCalls != 1 || external.producers != 1 || external.closed != 1 || len(external.events) != 1 {
		t.Fatalf("custom trace calls=%d producers=%d closed=%d events=%d", tracerCalls, external.producers, external.closed, len(external.events))
	}
	if _, err := os.Stat("qlog"); !os.IsNotExist(err) {
		t.Fatalf("custom tracer wrote overridden qlog output: %v", err)
	}
}

func TestQUICConfigOnlyEnablesInternalTraceForPossibleReno(t *testing.T) {
	bbrResolved, _ := managerTestConfig(t, nil)
	bbrManager, err := NewManager(bbrResolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bbrManager.Close() })
	bbrPeer := bbrResolved.Peers()[0]
	if peerMayUseDefaultReno(bbrPeer) {
		t.Fatal("default BBR peer was classified as possible Reno")
	}
	if tracer := bbrManager.quicConfig(&managerRun{spec: bbrManager.spec}, peerMayUseDefaultReno(bbrPeer)).Tracer; tracer != nil {
		t.Fatal("pure default BBR configuration enabled qlog tracing")
	}

	renoResolved, _ := managerTestConfig(t, func(raw *config.Config) {
		raw.Peers[0].FallbackCongestion = "reno"
	})
	renoManager, err := NewManager(renoResolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = renoManager.Close() })
	renoPeer := renoResolved.Peers()[0]
	if !peerMayUseDefaultReno(renoPeer) {
		t.Fatal("Reno fallback peer was not classified for observation")
	}
	if tracer := renoManager.quicConfig(&managerRun{spec: renoManager.spec}, peerMayUseDefaultReno(renoPeer)).Tracer; tracer == nil {
		t.Fatal("possible Reno configuration omitted internal qlog tracing")
	}
}

func TestQUICConfigUsesRunPacketPoolForDatagramReceive(t *testing.T) {
	resolved, _ := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	pool, err := transport.NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	quicConfig := manager.quicConfig(&managerRun{spec: manager.spec, pool: pool}, false)
	if quicConfig.DatagramReceiveBufferAllocator == nil {
		t.Fatal("QUIC receive allocator is nil")
	}
	allocated := quicConfig.DatagramReceiveBufferAllocator(1200)
	lease, ok := allocated.Attachment.(*transport.ReceiveBufferLease)
	if !ok || allocated.Discard || allocated.Offset != transport.PacketHeadroom || len(allocated.Buffer) != lease.AccountedSize() || allocated.Release == nil {
		t.Fatalf("QUIC receive allocation = offset %d len %d release nil %t attachment %T discard %t", allocated.Offset, len(allocated.Buffer), allocated.Release == nil, allocated.Attachment, allocated.Discard)
	}
	allocated.Release()
	allocated.Release()
	oversized := quicConfig.DatagramReceiveBufferAllocator(pool.MaxReceivePayloadSize() + 1)
	if oversized.Buffer != nil || oversized.Release != nil || !oversized.Discard {
		t.Fatalf("oversized QUIC allocation = %+v, want discard descriptor", oversized)
	}
}

func TestQUICReceiveAllocatorDiscardsBeforeQueueWhenRunBudgetIsFull(t *testing.T) {
	resolved, _ := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	pool, err := transport.NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.SetReceiveBufferBudget(pool.MaxReceiveAccountedSize()); err != nil {
		t.Fatal(err)
	}
	lease, err := pool.AcquireReceiveBuffer(pool.MaxReceivePayloadSize())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	allocator := manager.quicConfig(&managerRun{spec: manager.spec, pool: pool}, false).DatagramReceiveBufferAllocator
	discarded := allocator(1)
	if !discarded.Discard || discarded.Buffer != nil || discarded.Release != nil || discarded.Attachment != nil {
		t.Fatalf("budget-full allocator result = %+v, want discard-only", discarded)
	}
	stats := pool.ReceiveBufferStats()
	if stats.BudgetRejects != 1 || stats.LiveBytes != pool.MaxReceiveAccountedSize() || stats.RetainedBytes > stats.BudgetBytes {
		t.Fatalf("budget-full receive pool stats = %+v", stats)
	}
}
