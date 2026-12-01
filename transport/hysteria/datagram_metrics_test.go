// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria/session"
)

func testDatagramStats(scale uint64) session.CONNECTIPDatagramStats {
	return session.CONNECTIPDatagramStats{
		MalformedPacketDrops:       31 * scale,
		MalformedPacketDropBytes:   32 * scale,
		UnknownContextDrops:        33 * scale,
		UnknownContextDropBytes:    34 * scale,
		MalformedPacketAbuseCloses: 35 * scale,
		ProtocolViolationCloses:    36 * scale,
	}
}

func assertDatagramSnapshot(t *testing.T, got PeerMetricsSnapshot, scale uint64) {
	t.Helper()
	want := CONNECTIPDatagramMetricsSnapshot(testDatagramStats(scale))
	if got.CONNECTIPDatagram != want {
		t.Fatalf("CONNECT-IP counters = %+v, want %+v", got.CONNECTIPDatagram, want)
	}
}

func TestDatagramMetricTrackerDeltasAndSessionReplacement(t *testing.T) {
	metrics := NewMetrics()
	id := transport.PeerID{1}
	peer := metrics.peer(id)
	var first quicSessionMetricTracker
	first.observeDatagrams(testDatagramStats(1), peer)
	assertDatagramSnapshot(t, peer.snapshot(id), 1)

	// A torn or out-of-order cumulative snapshot must not subtract counters.
	first.observeDatagrams(testDatagramStats(0), peer)
	assertDatagramSnapshot(t, peer.snapshot(id), 1)
	first.observeDatagrams(testDatagramStats(2), peer)
	assertDatagramSnapshot(t, peer.snapshot(id), 2)

	var second quicSessionMetricTracker
	second.observeDatagrams(testDatagramStats(1), peer)
	assertDatagramSnapshot(t, peer.snapshot(id), 3)

	// The old session can publish a final counter delta after replacement.
	first.observeDatagrams(testDatagramStats(3), peer)
	assertDatagramSnapshot(t, peer.snapshot(id), 4)
}

func TestQUICMetricSamplerSamplesStartTicksAndEnd(t *testing.T) {
	done := make(chan struct{})
	ticks := make(chan time.Time, 1)
	ticks <- time.Now()
	var samples atomic.Uint64
	runQUICMetricSampler(done, ticks, nil, func() {
		if samples.Add(1) == 2 {
			close(done)
		}
	}, func() {})
	if got := samples.Load(); got != 3 {
		t.Fatalf("samples = %d, want start + tick + final = 3", got)
	}
}

func TestDatagramMetricsOverflowHasCountersWithoutGauges(t *testing.T) {
	metrics, err := NewMetricsWithLimit(1)
	if err != nil {
		t.Fatal(err)
	}
	metrics.peer(transport.PeerID{1})
	overflow := metrics.peer(transport.PeerID{2})
	for value := byte(2); value < 64; value++ {
		if got := metrics.peer(transport.PeerID{value}); got != overflow {
			t.Fatal("overflow identities did not share the bounded aggregate")
		}
	}
	var tracker quicSessionMetricTracker
	tracker.observeDatagrams(testDatagramStats(1), overflow)
	snapshot := metrics.Snapshot()
	if len(snapshot.Peers) != 1 || snapshot.Overflow == nil {
		t.Fatalf("bounded snapshot = %+v", snapshot)
	}
	assertDatagramSnapshot(t, *snapshot.Overflow, 1)

	var output bytes.Buffer
	if err := metrics.WritePrometheus(&output); err != nil {
		t.Fatal(err)
	}
	labels := make(map[string]struct{})
	for _, line := range strings.Split(strings.TrimSpace(output.String()), "\n") {
		start := strings.Index(line, "{peer_id=\"")
		if start < 0 {
			continue
		}
		label := line[start+10:]
		label = label[:strings.IndexByte(label, '"')]
		labels[label] = struct{}{}
		if label == "overflow" {
			name := line[:start]
			if !strings.HasSuffix(name, "_total") {
				t.Fatalf("overflow exposed gauge %q", line)
			}
		}
	}
	if len(labels) != 2 {
		t.Fatalf("metric label cardinality = %d, labels = %v", len(labels), labels)
	}
}

func TestDatagramPrometheusMetricInventoryAndMapping(t *testing.T) {
	metrics := NewMetrics()
	id := transport.PeerID{1}
	peer := metrics.peer(id)
	var tracker quicSessionMetricTracker
	tracker.observeDatagrams(testDatagramStats(1), peer)

	var first, second bytes.Buffer
	if err := metrics.WritePrometheus(&first); err != nil {
		t.Fatal(err)
	}
	if err := metrics.WritePrometheus(&second); err != nil {
		t.Fatal(err)
	}
	if first.String() != second.String() {
		t.Fatal("unchanged snapshots produced nondeterministic Prometheus output")
	}

	for _, expected := range []string{
		"hysteriaguard_peer_connect_ip_malformed_packet_drops_total{peer_id=\"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 31\n",
		"hysteriaguard_peer_connect_ip_malformed_packet_drop_bytes_total{peer_id=\"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 32\n",
		"hysteriaguard_peer_connect_ip_unknown_context_drops_total{peer_id=\"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 33\n",
		"hysteriaguard_peer_connect_ip_unknown_context_drop_bytes_total{peer_id=\"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 34\n",
		"hysteriaguard_peer_connect_ip_malformed_packet_abuse_closes_total{peer_id=\"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 35\n",
		"hysteriaguard_peer_connect_ip_protocol_violation_closes_total{peer_id=\"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 36\n",
	} {
		if !strings.Contains(first.String(), expected) {
			t.Fatalf("CONNECT-IP metrics output missing %q:\n%s", expected, first.String())
		}
	}
}

var datagramMetricsBenchmarkSnapshot MetricsSnapshot

func BenchmarkDatagramMetricTrackerObserve(b *testing.B) {
	metrics := new(PeerMetrics)
	var tracker quicSessionMetricTracker
	b.ReportAllocs()
	b.ResetTimer()
	for index := 1; index <= b.N; index++ {
		tracker.observeDatagrams(testDatagramStats(uint64(index)), metrics)
	}
}

func BenchmarkDatagramMetricsSnapshot(b *testing.B) {
	metrics := NewMetrics()
	id := transport.PeerID{1}
	peer := metrics.peer(id)
	var tracker quicSessionMetricTracker
	tracker.observeDatagrams(testDatagramStats(1), peer)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		datagramMetricsBenchmarkSnapshot = metrics.Snapshot()
	}
}
