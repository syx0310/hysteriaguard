// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	quic "github.com/apernet/quic-go"
	h3qlog "github.com/apernet/quic-go/http3/qlog"
	"github.com/apernet/quic-go/qlog"
	"github.com/apernet/quic-go/qlogwriter"

	"github.com/syx0310/hysteriaguard/config"
)

func TestCustomQUICTracerPreservesQLogDirectoryOverride(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	resolved, _ := managerTestConfig(t, func(raw *config.Config) {
		raw.Transport.QLogDirectory = "qlog"
		raw.Peers[0].FallbackCongestion = "reno"
	})
	external := new(qlogwriter.FileSeq)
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

	trace := manager.quicConfig(run).Tracer(context.Background(), true, quic.ConnectionID{})
	if trace != external || tracerCalls != 1 {
		t.Fatalf("got trace %T from %d calls", trace, tracerCalls)
	}
}

func TestQLogFileRecordsQUICAndHTTP3Events(t *testing.T) {
	directory := t.TempDir()
	manager := new(Manager)
	trace := manager.qlogTracer(directory)(context.Background(), true, quic.ConnectionIDFromBytes([]byte{1, 2, 3}))
	recorder := trace.AddProducer()
	recorder.RecordEvent(qlog.MetricsUpdated{CongestionWindow: 32_000})
	recorder.RecordEvent(h3qlog.DatagramCreated{QuarterStreamID: 1})
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	paths, err := filepath.Glob(filepath.Join(directory, "client-010203-*.sqlog"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("trace files %v, error %v", paths, err)
	}
	data, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{qlog.EventSchema, h3qlog.EventSchema, "recovery:metrics_updated", "http3:datagram_created"} {
		if !bytes.Contains(data, []byte(want)) {
			t.Errorf("qlog file missing %q", want)
		}
	}
}
