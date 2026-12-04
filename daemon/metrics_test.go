// SPDX-License-Identifier: MIT

package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/device"
	"github.com/syx0310/hysteriaguard/transport/hysteria"
)

type testRawMetricsSource struct {
	snapshot device.RawDeviceMetricsSnapshot
	calls    atomic.Int64
}

func (s *testRawMetricsSource) MetricsSnapshot() device.RawDeviceMetricsSnapshot {
	s.calls.Add(1)
	return s.snapshot
}

type failAfterMetricWriter struct {
	failAt int
	calls  int
	err    error
}

func (w *failAfterMetricWriter) Write(data []byte) (int, error) {
	w.calls++
	if w.calls >= w.failAt {
		return 0, w.err
	}
	return len(data), nil
}

type shortMetricWriter struct{}

func (shortMetricWriter) Write(data []byte) (int, error) {
	return max(len(data)-1, 0), nil
}

type atomicRawMetricsSource struct {
	value    *atomic.Uint64
	captured chan struct{}
	calls    atomic.Int64
}

func (s *atomicRawMetricsSource) MetricsSnapshot() device.RawDeviceMetricsSnapshot {
	s.calls.Add(1)
	snapshot := device.RawDeviceMetricsSnapshot{TUNConsumedPackets: s.value.Load()}
	close(s.captured)
	return snapshot
}

type blockingFirstMetricWriter struct {
	bytes.Buffer
	started chan struct{}
	release <-chan struct{}
	once    sync.Once
}

func (w *blockingFirstMetricWriter) Write(data []byte) (int, error) {
	w.once.Do(func() {
		close(w.started)
		<-w.release
	})
	return w.Buffer.Write(data)
}

func TestMetricsServerOnlyExposesBoundedMetricsEndpoint(t *testing.T) {
	server, err := PrepareMetricsServer("127.0.0.1:0", hysteria.NewMetrics(), nil)
	if err != nil {
		t.Fatal(err)
	}
	server.Start()
	baseURL := "http://" + server.Addr().String()
	client := &http.Client{Timeout: 2 * time.Second}
	response, err := client.Get(baseURL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), "hysteriaguard_auth_failures_total") {
		t.Fatalf("metrics response status=%d body=%q", response.StatusCode, body)
	}
	request, _ := http.NewRequest(http.MethodPost, baseURL+"/metrics", nil)
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d", response.StatusCode)
	}
	response, err = client.Get(baseURL + "/debug")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown endpoint status = %d", response.StatusCode)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := server.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := server.Close(ctx); err != nil {
		t.Fatalf("second close = %v", err)
	}
}

func TestRawDevicePrometheusIsCompleteAndDeterministic(t *testing.T) {
	snapshot := device.RawDeviceMetricsSnapshot{
		InboundQueueAcceptedPackets:    1,
		InboundQueueAcceptedBytes:      2,
		InboundQueueDroppedPackets:     3,
		InboundQueueDroppedBytes:       4,
		InboundQueueTailDroppedPackets: 5,
		InboundQueueTailDroppedBytes:   6,
		InboundQueueEvictedPackets:     99,
		InboundQueueEvictedBytes:       100,
		InboundQueueOversizePackets:    7,
		InboundQueueOversizeBytes:      8,
		InboundQueueClosedPackets:      9,
		InboundQueueClosedBytes:        10,
		InboundQueueNotRunningPackets:  11,
		InboundQueueNotRunningBytes:    12,
		InboundQueueLifecyclePackets:   13,
		InboundQueueLifecycleBytes:     14,
		InboundQueueRejectedPackets:    15,
		InboundQueueRejectedBytes:      16,
		InboundQueuePackets:            17,
		InboundQueueBytes:              18,
		InboundQueueHighWaterPackets:   19,
		InboundQueueHighWaterBytes:     20,
		TUNRejectedPackets:             21,
		TUNRejectedBytes:               22,
		TUNStalePackets:                23,
		TUNStaleBytes:                  24,
		TUNNotRunningPackets:           25,
		TUNNotRunningBytes:             26,
		TUNWriteDroppedPackets:         27,
		TUNWriteDroppedBytes:           28,
		TUNWriteAmbiguousPackets:       29,
		TUNWriteAmbiguousBytes:         30,
		TUNConsumedPackets:             31,
		TUNConsumedBytes:               32,
	}
	var first, second bytes.Buffer
	if err := writeRawDevicePrometheus(&first, snapshot); err != nil {
		t.Fatal(err)
	}
	if err := writeRawDevicePrometheus(&second, snapshot); err != nil {
		t.Fatal(err)
	}
	if first.String() != second.String() {
		t.Fatalf("raw metrics output changed between snapshots:\nfirst:\n%s\nsecond:\n%s", first.String(), second.String())
	}
	expected := []string{
		"hysteriaguard_raw_inbound_queue_accepted_packets_total 1",
		"hysteriaguard_raw_inbound_queue_accepted_bytes_total 2",
		"hysteriaguard_raw_inbound_queue_dropped_packets_total 3",
		"hysteriaguard_raw_inbound_queue_dropped_bytes_total 4",
		"hysteriaguard_raw_inbound_queue_evicted_packets_total 0",
		"hysteriaguard_raw_inbound_queue_evicted_bytes_total 0",
		"hysteriaguard_raw_inbound_queue_tail_dropped_packets_total 5",
		"hysteriaguard_raw_inbound_queue_tail_dropped_bytes_total 6",
		"hysteriaguard_raw_inbound_queue_oversize_packets_total 7",
		"hysteriaguard_raw_inbound_queue_oversize_bytes_total 8",
		"hysteriaguard_raw_inbound_queue_closed_packets_total 9",
		"hysteriaguard_raw_inbound_queue_closed_bytes_total 10",
		"hysteriaguard_raw_inbound_queue_not_running_packets_total 11",
		"hysteriaguard_raw_inbound_queue_not_running_bytes_total 12",
		"hysteriaguard_raw_inbound_queue_lifecycle_packets_total 13",
		"hysteriaguard_raw_inbound_queue_lifecycle_bytes_total 14",
		"hysteriaguard_raw_inbound_queue_rejected_packets_total 15",
		"hysteriaguard_raw_inbound_queue_rejected_bytes_total 16",
		"hysteriaguard_raw_inbound_queue_packets 17",
		"hysteriaguard_raw_inbound_queue_bytes 18",
		"hysteriaguard_raw_inbound_queue_high_water_packets 19",
		"hysteriaguard_raw_inbound_queue_high_water_bytes 20",
		"hysteriaguard_raw_tun_rejected_packets_total 21",
		"hysteriaguard_raw_tun_rejected_bytes_total 22",
		"hysteriaguard_raw_tun_stale_packets_total 23",
		"hysteriaguard_raw_tun_stale_bytes_total 24",
		"hysteriaguard_raw_tun_not_running_packets_total 25",
		"hysteriaguard_raw_tun_not_running_bytes_total 26",
		"hysteriaguard_raw_tun_write_dropped_packets_total 27",
		"hysteriaguard_raw_tun_write_dropped_bytes_total 28",
		"hysteriaguard_raw_tun_write_ambiguous_packets_total 29",
		"hysteriaguard_raw_tun_write_ambiguous_bytes_total 30",
		"hysteriaguard_raw_tun_consumed_packets_total 31",
		"hysteriaguard_raw_tun_consumed_bytes_total 32",
	}
	lines := strings.Split(strings.TrimSpace(first.String()), "\n")
	if len(lines) != len(expected) {
		t.Fatalf("raw metric line count = %d, want %d:\n%s", len(lines), len(expected), first.String())
	}
	for index := range expected {
		if lines[index] != expected[index] {
			t.Fatalf("raw metric line %d = %q, want %q", index, lines[index], expected[index])
		}
	}
	if strings.Contains(strings.ToLower(first.String()), "deliver") {
		t.Fatalf("raw metrics claim delivery:\n%s", first.String())
	}
}

func TestRawMetricsWriterFailuresPropagate(t *testing.T) {
	if err := writeRawDevicePrometheus(nil, device.RawDeviceMetricsSnapshot{}); err == nil {
		t.Fatal("nil raw metrics writer accepted")
	}
	if err := writeRawDevicePrometheus(shortMetricWriter{}, device.RawDeviceMetricsSnapshot{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short raw metrics write error = %v, want %v", err, io.ErrShortWrite)
	}
	shortSource := &testRawMetricsSource{}
	shortErr := (metricsExporter{transport: hysteria.NewMetrics(), raw: shortSource}).WritePrometheus(shortMetricWriter{})
	if !errors.Is(shortErr, io.ErrShortWrite) || shortSource.calls.Load() != 1 {
		t.Fatalf("combined short write error=%v raw snapshots=%d", shortErr, shortSource.calls.Load())
	}
	if err := (metricsExporter{transport: hysteria.NewMetrics()}).WritePrometheus(shortMetricWriter{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("transport-only short write error = %v, want %v", err, io.ErrShortWrite)
	}
	if err := (metricsExporter{transport: hysteria.NewMetrics()}).WritePrometheus(nil); err == nil {
		t.Fatal("combined nil writer accepted")
	}
	injected := errors.New("injected raw metrics write failure")
	source := &testRawMetricsSource{}
	writer := &failAfterMetricWriter{failAt: 2, err: injected}
	err := (metricsExporter{transport: hysteria.NewMetrics(), raw: source}).WritePrometheus(writer)
	if !errors.Is(err, injected) || source.calls.Load() != 1 {
		t.Fatalf("combined metrics error=%v raw snapshots=%d", err, source.calls.Load())
	}
}

func TestMetricsExporterCapturesRawBeforeTransportWrite(t *testing.T) {
	var value atomic.Uint64
	value.Store(1)
	source := &atomicRawMetricsSource{
		value:    &value,
		captured: make(chan struct{}),
	}
	release := make(chan struct{})
	writer := &blockingFirstMetricWriter{
		started: make(chan struct{}),
		release: release,
	}
	done := make(chan error, 1)
	go func() {
		done <- (metricsExporter{transport: hysteria.NewMetrics(), raw: source}).WritePrometheus(writer)
	}()

	<-writer.started
	select {
	case <-source.captured:
	default:
		close(release)
		t.Fatal("transport write started before raw metrics were captured")
	}
	value.Store(2)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if source.calls.Load() != 1 {
		t.Fatalf("raw snapshot calls = %d, want 1", source.calls.Load())
	}
	if !strings.Contains(writer.String(), "hysteriaguard_raw_tun_consumed_packets_total 1\n") {
		t.Fatalf("raw output did not use the snapshot captured before transport write:\n%s", writer.String())
	}
	if strings.Contains(writer.String(), "hysteriaguard_raw_tun_consumed_packets_total 2\n") {
		t.Fatalf("raw output used an update made during transport write:\n%s", writer.String())
	}
}

func TestMetricsServerHEADSkipsRawSnapshotAndConcurrentGETs(t *testing.T) {
	source := &testRawMetricsSource{snapshot: device.RawDeviceMetricsSnapshot{TUNConsumedPackets: 7}}
	server, err := prepareMetricsServer("127.0.0.1:0", metricsExporter{transport: hysteria.NewMetrics(), raw: source}, nil)
	if err != nil {
		t.Fatal(err)
	}
	server.Start()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Close(ctx)
	})
	baseURL := "http://" + server.Addr().String() + "/metrics"
	client := &http.Client{Timeout: 2 * time.Second}
	response, err := client.Head(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK || source.calls.Load() != 0 {
		t.Fatalf("HEAD status=%d raw snapshots=%d", response.StatusCode, source.calls.Load())
	}

	const scrapes = 8
	start := make(chan struct{})
	var wait sync.WaitGroup
	errorsSeen := make(chan error, scrapes)
	for range scrapes {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			response, requestErr := client.Get(baseURL)
			if requestErr != nil {
				errorsSeen <- requestErr
				return
			}
			body, readErr := io.ReadAll(response.Body)
			response.Body.Close()
			if readErr != nil {
				errorsSeen <- readErr
				return
			}
			if response.StatusCode != http.StatusOK || !strings.Contains(string(body), "hysteriaguard_raw_tun_consumed_packets_total 7\n") {
				errorsSeen <- fmt.Errorf("status=%d body=%q", response.StatusCode, body)
			}
		}()
	}
	close(start)
	wait.Wait()
	close(errorsSeen)
	for scrapeErr := range errorsSeen {
		t.Error(scrapeErr)
	}
	if got := source.calls.Load(); got != scrapes {
		t.Fatalf("raw snapshot calls = %d, want %d", got, scrapes)
	}
}

func TestPrepareRuntimeMetricsServerTreatsRawSourceAsOptional(t *testing.T) {
	raw := newFakeRuntimeDevice(PeerCatalog{})
	if _, exists := any(raw).(RawDeviceMetricsSource); exists {
		t.Fatal("base fake unexpectedly implements raw metrics")
	}
	server, err := prepareRuntimeMetricsServer("127.0.0.1:0", hysteria.NewMetrics(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	server.Start()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	defer server.Close(ctx)
	response, err := (&http.Client{Timeout: time.Second}).Get("http://" + server.Addr().String() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "hysteriaguard_raw_") {
		t.Fatalf("optional raw metrics appeared for unsupported device:\n%s", body)
	}
}

func TestLimitedListenerCloseUnblocksFullPermitAcquire(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := newLimitedListener(base, 2)
	var clients, servers []net.Conn
	for range 2 {
		client, err := net.Dial("tcp", base.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		server, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, client)
		servers = append(servers, server)
	}
	acceptResult := make(chan error, 1)
	go func() {
		_, err := listener.Accept()
		acceptResult <- err
	}()
	select {
	case err := <-acceptResult:
		t.Fatalf("full listener Accept returned early: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-acceptResult:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("blocked Accept error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock full permit acquisition")
	}
	for _, connection := range servers {
		connection.Close()
	}
	for _, connection := range clients {
		connection.Close()
	}
}

func TestPrepareMetricsServerReturnsListenerCleanupFailure(t *testing.T) {
	listenFailure := errors.New("injected listen failure")
	cleanupFailure := errors.New("injected listener cleanup failure")
	server, err := PrepareMetricsServer("127.0.0.1:9090", hysteria.NewMetrics(), func(string, string) (net.Listener, error) {
		return errorListener{err: cleanupFailure}, listenFailure
	})
	if server != nil || !errors.Is(err, listenFailure) || !errors.Is(err, cleanupFailure) || !errors.Is(err, ErrResourceCleanupFailed) {
		t.Fatalf("server=%v error=%v", server, err)
	}
}

func TestMetricsServerCloseForcesShutdownOnSlowClientWithoutError(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	writer := &blockingFirstMetricWriter{
		started: started,
		release: release,
	}
	server, err := prepareMetricsServer("127.0.0.1:0", metricsExporter{
		transport: hysteria.NewMetrics(),
		raw: &atomicRawMetricsSource{
			value:    new(atomic.Uint64),
			captured: make(chan struct{}),
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Replace handler with a stalled response after headers so Shutdown hits deadline.
	blockReq := make(chan struct{})
	unblockReq := make(chan struct{})
	server.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		close(blockReq)
		<-unblockReq
	})
	_ = writer
	server.Start()

	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		resp, reqErr := (&http.Client{Timeout: 2 * time.Second}).Get("http://" + server.Addr().String() + "/metrics")
		if reqErr == nil {
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
	}()

	<-blockReq
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	closeErr := server.Close(ctx)
	close(unblockReq)
	<-clientDone
	if closeErr != nil {
		t.Fatalf("MetricsServer.Close returned error after successful forced close: %v", closeErr)
	}
}
