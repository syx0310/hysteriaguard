// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"golang.zx2c4.com/wireguard/transport"
	"golang.zx2c4.com/wireguard/transport/hysteria/session"
)

func testDatagramStats(scale uint64) session.DatagramStats {
	return session.DatagramStats{
		CONNECTIP: session.CONNECTIPDatagramStats{
			MalformedPacketDrops:       31 * scale,
			MalformedPacketDropBytes:   32 * scale,
			UnknownContextDrops:        33 * scale,
			UnknownContextDropBytes:    34 * scale,
			MalformedPacketAbuseCloses: 35 * scale,
			ProtocolViolationCloses:    36 * scale,
		},
		QUIC: quic.DatagramStats{
			SendSubmitted:                 1 * scale,
			SendQueueFullWaitEvents:       2 * scale,
			PacketsWithDatagrams:          19 * scale,
			DatagramFramesPacked:          20 * scale,
			SendCopiedBytes:               21 * scale,
			SendCopyAllocations:           22 * scale,
			OwnedSubmitted:                23 * scale,
			OwnedSerializationReleases:    24 * scale,
			OwnedAbandonmentReleases:      25 * scale,
			ReceiveAccepted:               3 * scale,
			ReceiveQueueOverflowDrops:     4 * scale,
			ReceiveQueueOverflowDropBytes: 5 * scale,
			ReceiveQueueClosedDrops:       6 * scale,
			ReceiveQueueClosedDropBytes:   7 * scale,
			PackerFitDrops:                8 * scale,
			PackerFitDropBytes:            9 * scale,
			PackerPeekLimitDrops:          10 * scale,
			PackerPeekLimitDropBytes:      11 * scale,
			SendQueueCloseAbandoned:       12 * scale,
			SendQueueCloseAbandonedBytes:  13 * scale,
			SendQueueCurrent:              101 * scale,
			SendQueueCurrentBytes:         102 * scale,
			SendQueueHighWater:            103 * scale,
			SendQueueHighWaterBytes:       104 * scale,
			SendQueueOldestAge:            time.Duration(105*scale) * time.Nanosecond,
			ReceiveQueueCurrent:           106 * scale,
			ReceiveQueueCurrentBytes:      107 * scale,
			ReceiveQueueHighWater:         108 * scale,
			ReceiveQueueHighWaterBytes:    109 * scale,
			ReceiveQueueOldestAge:         time.Duration(110*scale) * time.Nanosecond,
		},
		HTTP3: http3.DatagramStats{
			ReceiveAccepted:               14 * scale,
			ReceiveQueueOverflowDrops:     15 * scale,
			ReceiveQueueOverflowDropBytes: 16 * scale,
			ReceiveQueueClosedDrops:       17 * scale,
			ReceiveQueueClosedDropBytes:   18 * scale,
			ReceiveDirectActive:           scale != 0,
			ReceiveDirectBatches:          26 * scale,
			ReceiveDirectDatagrams:        27 * scale,
			ReceiveDirectBytes:            28 * scale,
			ReceiveDirectClosedDrops:      29 * scale,
			ReceiveDirectClosedDropBytes:  30 * scale,
			ReceiveQueueCurrent:           111 * scale,
			ReceiveQueueCurrentBytes:      112 * scale,
			ReceiveQueueHighWater:         113 * scale,
			ReceiveQueueHighWaterBytes:    114 * scale,
			ReceiveQueueOldestAge:         time.Duration(115*scale) * time.Nanosecond,
		},
	}
}

func expectedQUICDatagramCounters(stats session.DatagramStats) QUICDatagramMetricsSnapshot {
	return QUICDatagramMetricsSnapshot{
		SendSubmitted:                 stats.QUIC.SendSubmitted,
		SendQueueFullWaitEvents:       stats.QUIC.SendQueueFullWaitEvents,
		PacketsWithDatagrams:          stats.QUIC.PacketsWithDatagrams,
		DatagramFramesPacked:          stats.QUIC.DatagramFramesPacked,
		SendCopiedBytes:               stats.QUIC.SendCopiedBytes,
		SendCopyAllocations:           stats.QUIC.SendCopyAllocations,
		OwnedSubmitted:                stats.QUIC.OwnedSubmitted,
		OwnedSerializationReleases:    stats.QUIC.OwnedSerializationReleases,
		OwnedAbandonmentReleases:      stats.QUIC.OwnedAbandonmentReleases,
		ReceiveAccepted:               stats.QUIC.ReceiveAccepted,
		ReceiveQueueOverflowDrops:     stats.QUIC.ReceiveQueueOverflowDrops,
		ReceiveQueueOverflowDropBytes: stats.QUIC.ReceiveQueueOverflowDropBytes,
		ReceiveQueueClosedDrops:       stats.QUIC.ReceiveQueueClosedDrops,
		ReceiveQueueClosedDropBytes:   stats.QUIC.ReceiveQueueClosedDropBytes,
		PackerFitDrops:                stats.QUIC.PackerFitDrops,
		PackerFitDropBytes:            stats.QUIC.PackerFitDropBytes,
		PackerPeekLimitDrops:          stats.QUIC.PackerPeekLimitDrops,
		PackerPeekLimitDropBytes:      stats.QUIC.PackerPeekLimitDropBytes,
		SendQueueCloseAbandoned:       stats.QUIC.SendQueueCloseAbandoned,
		SendQueueCloseAbandonedBytes:  stats.QUIC.SendQueueCloseAbandonedBytes,
	}
}

func expectedHTTP3DatagramCounters(stats session.DatagramStats) HTTP3DatagramMetricsSnapshot {
	return HTTP3DatagramMetricsSnapshot{
		ReceiveAccepted:               stats.HTTP3.ReceiveAccepted,
		ReceiveQueueOverflowDrops:     stats.HTTP3.ReceiveQueueOverflowDrops,
		ReceiveQueueOverflowDropBytes: stats.HTTP3.ReceiveQueueOverflowDropBytes,
		ReceiveQueueClosedDrops:       stats.HTTP3.ReceiveQueueClosedDrops,
		ReceiveQueueClosedDropBytes:   stats.HTTP3.ReceiveQueueClosedDropBytes,
		ReceiveDirectBatches:          stats.HTTP3.ReceiveDirectBatches,
		ReceiveDirectDatagrams:        stats.HTTP3.ReceiveDirectDatagrams,
		ReceiveDirectBytes:            stats.HTTP3.ReceiveDirectBytes,
		ReceiveDirectClosedDrops:      stats.HTTP3.ReceiveDirectClosedDrops,
		ReceiveDirectClosedDropBytes:  stats.HTTP3.ReceiveDirectClosedDropBytes,
	}
}

func expectedCONNECTIPDatagramCounters(stats session.DatagramStats) CONNECTIPDatagramMetricsSnapshot {
	return CONNECTIPDatagramMetricsSnapshot{
		MalformedPacketDrops:       stats.CONNECTIP.MalformedPacketDrops,
		MalformedPacketDropBytes:   stats.CONNECTIP.MalformedPacketDropBytes,
		UnknownContextDrops:        stats.CONNECTIP.UnknownContextDrops,
		UnknownContextDropBytes:    stats.CONNECTIP.UnknownContextDropBytes,
		MalformedPacketAbuseCloses: stats.CONNECTIP.MalformedPacketAbuseCloses,
		ProtocolViolationCloses:    stats.CONNECTIP.ProtocolViolationCloses,
	}
}

func expectedDatagramGauges(stats session.DatagramStats) (DatagramQueueMetricsSnapshot, DatagramQueueMetricsSnapshot, DatagramQueueMetricsSnapshot) {
	return DatagramQueueMetricsSnapshot{
			Packets:              stats.QUIC.SendQueueCurrent,
			Bytes:                stats.QUIC.SendQueueCurrentBytes,
			HighWaterPackets:     stats.QUIC.SendQueueHighWater,
			HighWaterBytes:       stats.QUIC.SendQueueHighWaterBytes,
			OldestAgeNanoseconds: uint64(stats.QUIC.SendQueueOldestAge.Nanoseconds()),
		}, DatagramQueueMetricsSnapshot{
			Packets:              stats.QUIC.ReceiveQueueCurrent,
			Bytes:                stats.QUIC.ReceiveQueueCurrentBytes,
			HighWaterPackets:     stats.QUIC.ReceiveQueueHighWater,
			HighWaterBytes:       stats.QUIC.ReceiveQueueHighWaterBytes,
			OldestAgeNanoseconds: uint64(stats.QUIC.ReceiveQueueOldestAge.Nanoseconds()),
		}, DatagramQueueMetricsSnapshot{
			Packets:              stats.HTTP3.ReceiveQueueCurrent,
			Bytes:                stats.HTTP3.ReceiveQueueCurrentBytes,
			HighWaterPackets:     stats.HTTP3.ReceiveQueueHighWater,
			HighWaterBytes:       stats.HTTP3.ReceiveQueueHighWaterBytes,
			OldestAgeNanoseconds: uint64(stats.HTTP3.ReceiveQueueOldestAge.Nanoseconds()),
		}
}

func assertDatagramSnapshot(t *testing.T, got PeerMetricsSnapshot, counterScale, gaugeScale uint64) {
	t.Helper()
	wantCounters := testDatagramStats(counterScale)
	wantQUIC := expectedQUICDatagramCounters(wantCounters)
	wantHTTP3 := expectedHTTP3DatagramCounters(wantCounters)
	wantCONNECTIP := expectedCONNECTIPDatagramCounters(wantCounters)
	wantGauges := testDatagramStats(gaugeScale)
	wantQUIC.SendQueue, wantQUIC.ReceiveQueue, wantHTTP3.ReceiveQueue = expectedDatagramGauges(wantGauges)
	wantHTTP3.ReceiveDirectActive = wantGauges.HTTP3.ReceiveDirectActive
	if got.QUICDatagram != wantQUIC || got.HTTP3Datagram != wantHTTP3 || got.CONNECTIPDatagram != wantCONNECTIP {
		t.Fatalf("datagram snapshot = QUIC %+v HTTP/3 %+v CONNECT-IP %+v, want QUIC %+v HTTP/3 %+v CONNECT-IP %+v", got.QUICDatagram, got.HTTP3Datagram, got.CONNECTIPDatagram, wantQUIC, wantHTTP3, wantCONNECTIP)
	}
}

func TestDatagramMetricTrackerDeltasAndSessionReplacement(t *testing.T) {
	metrics := NewMetrics()
	id := transport.PeerID{1}
	peer := metrics.peer(id)
	firstBinding := metrics.bindPeerDatagramGauges(id, peer)
	if firstBinding == nil {
		t.Fatal("first session did not bind gauges")
	}
	var first quicSessionMetricTracker
	first.observeTransport(quic.ConnectionStats{GSOEnabled: true}, peer, firstBinding)
	first.observeDatagrams(testDatagramStats(1), peer, firstBinding)
	assertDatagramSnapshot(t, peer.snapshot(id), 1, 1)
	if snapshot := peer.snapshot(id); !snapshot.GSOEnabled {
		t.Fatal("DATAGRAM publication cleared the transport gauge")
	}

	// A torn or out-of-order cumulative snapshot must not subtract counters.
	first.observeDatagrams(testDatagramStats(0), peer, firstBinding)
	assertDatagramSnapshot(t, peer.snapshot(id), 1, 0)
	first.observeDatagrams(testDatagramStats(2), peer, firstBinding)
	assertDatagramSnapshot(t, peer.snapshot(id), 2, 2)

	secondBinding := metrics.bindPeerDatagramGauges(id, peer)
	var second quicSessionMetricTracker
	second.observeTransport(quic.ConnectionStats{GSOEnabled: true}, peer, secondBinding)
	second.observeDatagrams(testDatagramStats(1), peer, secondBinding)
	assertDatagramSnapshot(t, peer.snapshot(id), 3, 1)

	// A final old-session sample still contributes its counter delta but can't
	// publish or clear gauges owned by the replacement session.
	oldFinal := testDatagramStats(3)
	oldFinal.HTTP3.ReceiveDirectActive = false
	first.observeTransport(quic.ConnectionStats{}, peer, firstBinding)
	first.observeDatagrams(oldFinal, peer, firstBinding)
	peer.datagramGauges.clear(firstBinding)
	assertDatagramSnapshot(t, peer.snapshot(id), 4, 1)
	if snapshot := peer.snapshot(id); !snapshot.GSOEnabled {
		t.Fatal("old session replaced the current GSO gauge")
	}
	peer.datagramGauges.clear(secondBinding)
	assertDatagramSnapshot(t, peer.snapshot(id), 4, 0)
	if snapshot := peer.snapshot(id); snapshot.GSOEnabled {
		t.Fatal("retired session left the GSO gauge active")
	}
}

func TestQUICMetricSamplerSamplesStartTicksAndEnd(t *testing.T) {
	done := make(chan struct{})
	ticks := make(chan time.Time, 1)
	ticks <- time.Now()
	var samples atomic.Uint64
	runQUICMetricSampler(done, ticks, func() {
		if samples.Add(1) == 2 {
			close(done)
		}
	})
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
	if binding := metrics.bindPeerDatagramGauges(transport.PeerID{2}, overflow); binding != nil {
		t.Fatal("overflow session retained a gauge binding")
	}
	for value := byte(2); value < 64; value++ {
		if got := metrics.peer(transport.PeerID{value}); got != overflow {
			t.Fatal("overflow identities did not share the bounded aggregate")
		}
	}
	var tracker quicSessionMetricTracker
	tracker.observeTransport(quic.ConnectionStats{
		GSOEnabled: true, UDPSendCalls: 31, UDPGSOSends: 32, UDPGSOSegments: 33,
	}, overflow, nil)
	tracker.observeDatagrams(testDatagramStats(1), overflow, nil)
	snapshot := metrics.Snapshot()
	if len(snapshot.Peers) != 1 || snapshot.Overflow == nil {
		t.Fatalf("bounded snapshot = %+v", snapshot)
	}
	assertDatagramSnapshot(t, *snapshot.Overflow, 1, 0)
	if snapshot.Overflow.GSOEnabled || snapshot.Overflow.UDPSendCalls != 31 ||
		snapshot.Overflow.UDPGSOSends != 32 || snapshot.Overflow.UDPGSOSegments != 33 {
		t.Fatalf("overflow transport metrics = %+v", snapshot.Overflow)
	}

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
	binding := metrics.bindPeerDatagramGauges(id, peer)
	var tracker quicSessionMetricTracker
	tracker.observeDatagrams(testDatagramStats(1), peer, binding)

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

	wantNames := []string{
		"hysteriaguard_peer_quic_datagram_send_submitted_total",
		"hysteriaguard_peer_quic_datagram_send_queue_full_wait_events_total",
		"hysteriaguard_peer_quic_datagram_packets_with_datagrams_total",
		"hysteriaguard_peer_quic_datagram_frames_packed_total",
		"hysteriaguard_peer_quic_datagram_send_copied_bytes_total",
		"hysteriaguard_peer_quic_datagram_send_copy_allocations_total",
		"hysteriaguard_peer_quic_datagram_owned_submitted_total",
		"hysteriaguard_peer_quic_datagram_owned_serialization_releases_total",
		"hysteriaguard_peer_quic_datagram_owned_abandonment_releases_total",
		"hysteriaguard_peer_quic_datagram_receive_accepted_total",
		"hysteriaguard_peer_quic_datagram_receive_queue_overflow_drops_total",
		"hysteriaguard_peer_quic_datagram_receive_queue_overflow_drop_bytes_total",
		"hysteriaguard_peer_quic_datagram_receive_queue_closed_drops_total",
		"hysteriaguard_peer_quic_datagram_receive_queue_closed_drop_bytes_total",
		"hysteriaguard_peer_quic_datagram_packer_fit_drops_total",
		"hysteriaguard_peer_quic_datagram_packer_fit_drop_bytes_total",
		"hysteriaguard_peer_quic_datagram_packer_peek_limit_drops_total",
		"hysteriaguard_peer_quic_datagram_packer_peek_limit_drop_bytes_total",
		"hysteriaguard_peer_quic_datagram_send_queue_close_abandoned_total",
		"hysteriaguard_peer_quic_datagram_send_queue_close_abandoned_bytes_total",
		"hysteriaguard_peer_http3_datagram_receive_accepted_total",
		"hysteriaguard_peer_http3_datagram_receive_queue_overflow_drops_total",
		"hysteriaguard_peer_http3_datagram_receive_queue_overflow_drop_bytes_total",
		"hysteriaguard_peer_http3_datagram_receive_queue_closed_drops_total",
		"hysteriaguard_peer_http3_datagram_receive_queue_closed_drop_bytes_total",
		"hysteriaguard_peer_http3_datagram_receive_direct_batches_total",
		"hysteriaguard_peer_http3_datagram_receive_direct_datagrams_total",
		"hysteriaguard_peer_http3_datagram_receive_direct_bytes_total",
		"hysteriaguard_peer_http3_datagram_receive_direct_closed_drops_total",
		"hysteriaguard_peer_http3_datagram_receive_direct_closed_drop_bytes_total",
		"hysteriaguard_peer_quic_datagram_send_queue_packets",
		"hysteriaguard_peer_quic_datagram_send_queue_bytes",
		"hysteriaguard_peer_quic_datagram_send_queue_high_water_packets",
		"hysteriaguard_peer_quic_datagram_send_queue_high_water_bytes",
		"hysteriaguard_peer_quic_datagram_send_queue_oldest_age_nanoseconds",
		"hysteriaguard_peer_quic_datagram_receive_queue_packets",
		"hysteriaguard_peer_quic_datagram_receive_queue_bytes",
		"hysteriaguard_peer_quic_datagram_receive_queue_high_water_packets",
		"hysteriaguard_peer_quic_datagram_receive_queue_high_water_bytes",
		"hysteriaguard_peer_quic_datagram_receive_queue_oldest_age_nanoseconds",
		"hysteriaguard_peer_http3_datagram_receive_queue_packets",
		"hysteriaguard_peer_http3_datagram_receive_queue_bytes",
		"hysteriaguard_peer_http3_datagram_receive_queue_high_water_packets",
		"hysteriaguard_peer_http3_datagram_receive_queue_high_water_bytes",
		"hysteriaguard_peer_http3_datagram_receive_queue_oldest_age_nanoseconds",
		"hysteriaguard_peer_http3_datagram_receive_direct_active",
	}
	wantValues := []uint64{
		1, 2, 19, 20, 21, 22, 23, 24, 25,
		3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13,
		14, 15, 16, 17, 18, 26, 27, 28, 29, 30,
		101, 102, 103, 104, 105,
		106, 107, 108, 109, 110,
		111, 112, 113, 114, 115, 1,
	}
	var gotNames []string
	var gotValues []uint64
	for _, line := range strings.Split(strings.TrimSpace(first.String()), "\n") {
		if !strings.Contains(line, "_datagram_") {
			continue
		}
		fields := strings.Fields(line)
		name := fields[0][:strings.IndexByte(fields[0], '{')]
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			t.Fatalf("parse %q: %v", line, err)
		}
		gotNames = append(gotNames, name)
		gotValues = append(gotValues, value)
	}
	if strings.Join(gotNames, "\n") != strings.Join(wantNames, "\n") {
		t.Fatalf("DATAGRAM metric inventory =\n%s\nwant\n%s", strings.Join(gotNames, "\n"), strings.Join(wantNames, "\n"))
	}
	for index := range wantValues {
		if gotValues[index] != wantValues[index] {
			t.Fatalf("metric %s = %d, want %d", gotNames[index], gotValues[index], wantValues[index])
		}
		counter := index < 30
		if strings.HasSuffix(gotNames[index], "_total") != counter {
			t.Fatalf("metric kind suffix mismatch: %s", gotNames[index])
		}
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
	binding := metrics.datagramGauges.bind()
	var tracker quicSessionMetricTracker
	b.ReportAllocs()
	b.ResetTimer()
	for index := 1; index <= b.N; index++ {
		tracker.observeDatagrams(testDatagramStats(uint64(index)), metrics, binding)
	}
}

func BenchmarkDatagramMetricsSnapshot(b *testing.B) {
	metrics := NewMetrics()
	id := transport.PeerID{1}
	peer := metrics.peer(id)
	binding := metrics.bindPeerDatagramGauges(id, peer)
	var tracker quicSessionMetricTracker
	tracker.observeDatagrams(testDatagramStats(1), peer, binding)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		datagramMetricsBenchmarkSnapshot = metrics.Snapshot()
	}
}
