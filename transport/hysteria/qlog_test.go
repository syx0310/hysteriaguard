// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	quic "github.com/apernet/quic-go"
	h3qlog "github.com/apernet/quic-go/http3/qlog"
	"github.com/apernet/quic-go/qlog"
	"github.com/apernet/quic-go/qlogwriter"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
)

func TestCustomQUICTracerPreservesQLogDirectoryOverride(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	resolved, _ := managerTestConfig(t, func(raw *config.Config) {
		raw.Interface.QLogDirectory = "qlog"
	})
	external := new(captureQLog)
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

	trace := manager.quicConfig(run, 0).Tracer(context.Background(), true, quic.ConnectionID{})
	recorder := trace.AddProducer()
	recorder.RecordEvent(h3qlog.FrameCreated{Frame: testAuthFrame(connectip.HeaderAuth)})
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	frame, ok := external.event.(h3qlog.FrameCreated)
	if tracerCalls != 1 || !ok || frame.Frame.Frame.(h3qlog.HeadersFrame).HeaderFields[0].Value != "<redacted>" {
		t.Fatal("custom trace did not receive the redacted HTTP/3 event")
	}
}

type captureQLog struct{ event qlogwriter.Event }

func (c *captureQLog) AddProducer() qlogwriter.Recorder   { return c }
func (c *captureQLog) RecordEvent(event qlogwriter.Event) { c.event = event }
func (c *captureQLog) Close() error                       { return nil }
func testAuthFrame(name string) h3qlog.Frame {
	return h3qlog.Frame{Frame: h3qlog.HeadersFrame{HeaderFields: []h3qlog.HeaderField{{Name: name, Value: "secret-not-for-qlog"}}}}
}

func TestQLogFileRecordsQUICAndHTTP3Events(t *testing.T) {
	directory := t.TempDir()
	manager := new(Manager)
	run := &managerRun{spec: new(runtimeConfig), qlogDirectory: directory}
	trace := manager.quicConfig(run, 0).Tracer(context.Background(), true, quic.ConnectionIDFromBytes([]byte{1, 2, 3}))
	recorder := trace.AddProducer()
	recorder.RecordEvent(qlog.MetricsUpdated{CongestionWindow: 32_000})
	recorder.RecordEvent(h3qlog.DatagramCreated{QuarterStreamID: 1})
	recorder.RecordEvent(h3qlog.FrameCreated{Frame: testAuthFrame(connectip.HeaderAuth)})
	recorder.RecordEvent(h3qlog.FrameParsed{Frame: testAuthFrame(strings.ToLower(connectip.HeaderAuth))})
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
	if bytes.Contains(data, []byte("secret-not-for-qlog")) {
		t.Fatal("file trace contains an authentication credential")
	}
	var redacted int
	for _, record := range bytes.Split(data, []byte{qlogwriter.RecordSeparator}) {
		if len(bytes.TrimSpace(record)) == 0 {
			continue
		}
		var event struct {
			Data struct {
				Frame struct {
					Headers []struct{ Name, Value string }
				}
			}
		}
		if err := json.Unmarshal(record, &event); err != nil {
			t.Fatal(err)
		}
		for _, header := range event.Data.Frame.Headers {
			if strings.EqualFold(header.Name, connectip.HeaderAuth) && header.Value == "<redacted>" {
				redacted++
			}
		}
	}
	if redacted != 2 {
		t.Fatalf("redacted send/receive headers = %d, want 2", redacted)
	}
}
