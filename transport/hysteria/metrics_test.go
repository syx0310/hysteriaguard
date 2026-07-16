// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"

	"golang.zx2c4.com/wireguard/transport"
)

func TestMetricsSnapshotAndPrometheus(t *testing.T) {
	metrics := NewMetrics()
	firstID := transport.PeerID{2}
	secondID := transport.PeerID{1}
	first := metrics.peer(firstID)
	first.txPackets.Add(3)
	first.txBytes.Add(300)
	first.outerTXPackets.Add(4)
	first.outerTXBytes.Add(400)
	first.outerRXPackets.Add(5)
	first.outerRXBytes.Add(500)
	first.txQueuePackets.Store(6)
	first.txQueueBytes.Store(600)
	first.rxQueuePackets.Store(7)
	first.rxQueueBytes.Store(700)
	first.innerMTU.Store(1280)
	first.cwndBytes.Store(42_000)
	first.active.Store(true)
	metrics.peer(secondID).sessionFailures.Add(2)
	metrics.authFailures.Add(4)
	metrics.authLimited.Add(5)

	snapshot := metrics.Snapshot()
	if snapshot.AuthFailures != 4 || snapshot.AuthLimited != 5 || len(snapshot.Peers) != 2 {
		t.Fatalf("snapshot = %+v", snapshot)
	}
	if snapshot.Peers[0].PeerID != secondID || snapshot.Peers[1].PeerID != firstID {
		t.Fatalf("peer snapshots are not sorted: %+v", snapshot.Peers)
	}
	if snapshot.Peers[1].TxPackets != 3 || snapshot.Peers[1].TxBytes != 300 ||
		snapshot.Peers[1].OuterTXPackets != 4 || snapshot.Peers[1].OuterTXBytes != 400 ||
		snapshot.Peers[1].OuterRXPackets != 5 || snapshot.Peers[1].OuterRXBytes != 500 ||
		snapshot.Peers[1].TxQueuePackets != 6 || snapshot.Peers[1].TxQueueBytes != 600 ||
		snapshot.Peers[1].RxQueuePackets != 7 || snapshot.Peers[1].RxQueueBytes != 700 ||
		snapshot.Peers[1].CWNDBytes != 42_000 || snapshot.Peers[1].InnerMTU != 1280 || !snapshot.Peers[1].Active {
		t.Fatalf("first peer snapshot = %+v", snapshot.Peers[1])
	}

	var output bytes.Buffer
	if err := metrics.WritePrometheus(&output); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	for _, expected := range []string{
		"hysteriaguard_auth_failures_total 4\n",
		"hysteriaguard_auth_limited_total 5\n",
		"hysteriaguard_peer_tx_packets_total{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 3\n",
		"hysteriaguard_peer_outer_tx_bytes_total{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 400\n",
		"hysteriaguard_peer_outer_rx_packets_total{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 5\n",
		"hysteriaguard_peer_tx_queue_packets{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 6\n",
		"hysteriaguard_peer_rx_queue_packets{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 7\n",
		"hysteriaguard_peer_cwnd_bytes{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 42000\n",
		"hysteriaguard_peer_inner_mtu_bytes{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 1280\n",
		"hysteriaguard_peer_session_active{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 1\n",
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("metrics output missing %q:\n%s", expected, text)
		}
	}
	if err := metrics.WritePrometheus(nil); err == nil {
		t.Fatal("nil writer accepted")
	}
}

func TestMetricsConcurrentUpdatesRemainBoundedToPeers(t *testing.T) {
	metrics := NewMetrics()
	var wait sync.WaitGroup
	for index := 0; index < 64; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			peer := metrics.peer(transport.PeerID{byte(index % 4)})
			for range 1000 {
				peer.txPackets.Add(1)
			}
		}(index)
	}
	wait.Wait()
	snapshot := metrics.Snapshot()
	if len(snapshot.Peers) != 4 {
		t.Fatalf("peer metric cardinality = %d", len(snapshot.Peers))
	}
	var packets uint64
	for _, peer := range snapshot.Peers {
		packets += peer.TxPackets
	}
	if packets != 64_000 {
		t.Fatalf("packet total = %d", packets)
	}
}

func TestMetricsHardBoundAndRetirement(t *testing.T) {
	metrics, err := NewMetricsWithLimit(2)
	if err != nil {
		t.Fatal(err)
	}
	first := transport.PeerID{1}
	second := transport.PeerID{2}
	third := transport.PeerID{3}
	firstMetrics := metrics.peer(first)
	firstMetrics.txPackets.Add(1)
	firstMetrics.outerTXBytes.Add(10)
	firstMetrics.outerRXPackets.Add(11)
	firstMetrics.txQueuePackets.Store(1)
	firstMetrics.txQueueBytes.Store(100)
	firstMetrics.rxQueuePackets.Store(2)
	firstMetrics.rxQueueBytes.Store(200)
	firstMetrics.cwndBytes.Store(300)
	firstMetrics.innerMTU.Store(1280)
	firstMetrics.active.Store(true)
	metrics.peer(second).txPackets.Add(2)
	overflow := metrics.peer(third)
	overflow.txPackets.Add(4)
	overflow.txQueueBytes.Store(200)
	if snapshot := metrics.Snapshot(); len(snapshot.Peers) != 2 || snapshot.Overflow == nil || snapshot.Overflow.TxPackets != 4 {
		t.Fatalf("bounded snapshot did not expose overflow: %+v", snapshot)
	}
	metrics.RetirePeer(first)
	if metrics.peer(third) != overflow {
		t.Fatal("overflow assignment changed after retiring a dedicated peer")
	}
	metrics.peer(third).txPackets.Add(8)
	if metrics.peer(first) != firstMetrics {
		t.Fatal("dedicated metric assignment changed after retirement")
	}
	metrics.peer(first).txPackets.Add(8)
	snapshot := metrics.Snapshot()
	if len(snapshot.Peers) != 2 || snapshot.Peers[0].PeerID != first || snapshot.Peers[0].TxPackets != 9 {
		t.Fatalf("retired peer counters were not monotonic: %+v", snapshot.Peers)
	}
	if snapshot.Peers[0].OuterTXBytes != 10 || snapshot.Peers[0].OuterRXPackets != 11 {
		t.Fatalf("retired peer counters decreased: %+v", snapshot.Peers[0])
	}
	if snapshot.Peers[0].TxQueuePackets != 0 || snapshot.Peers[0].TxQueueBytes != 0 ||
		snapshot.Peers[0].RxQueuePackets != 0 || snapshot.Peers[0].RxQueueBytes != 0 ||
		snapshot.Peers[0].CWNDBytes != 0 || snapshot.Peers[0].InnerMTU != 0 || snapshot.Peers[0].Active {
		t.Fatalf("retired peer gauges remained live: %+v", snapshot.Peers[0])
	}
	if snapshot.Overflow == nil || snapshot.Overflow.TxPackets != 12 || snapshot.Overflow.TxQueueBytes != 0 {
		t.Fatalf("overflow aggregate = %+v", snapshot.Overflow)
	}
	var output bytes.Buffer
	if err := metrics.WritePrometheus(&output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "hysteriaguard_peer_tx_packets_total{peer_id=\"overflow\"} 12\n") {
		t.Fatalf("Prometheus output omitted overflow aggregate:\n%s", output.String())
	}
	if _, err := NewMetricsWithLimit(0); !errors.Is(err, ErrInvalidMetricsLimit) {
		t.Fatalf("zero limit error = %v", err)
	}
	if _, err := NewMetricsWithLimit(maximumMetricPeers + 1); !errors.Is(err, ErrInvalidMetricsLimit) {
		t.Fatalf("oversize limit error = %v", err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestMetricsPropagatesWriterFailure(t *testing.T) {
	if err := NewMetrics().WritePrometheus(failingWriter{}); err == nil {
		t.Fatal("writer failure ignored")
	}
}
