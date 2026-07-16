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
	first.innerMTU.Store(1280)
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
	if snapshot.Peers[1].TxPackets != 3 || snapshot.Peers[1].TxBytes != 300 || snapshot.Peers[1].InnerMTU != 1280 || !snapshot.Peers[1].Active {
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
	metrics.peer(first).txPackets.Add(1)
	metrics.peer(second).txPackets.Add(2)
	metrics.peer(third).txPackets.Add(4)
	if snapshot := metrics.Snapshot(); len(snapshot.Peers) != 2 {
		t.Fatalf("peer metric cardinality = %d", len(snapshot.Peers))
	}
	metrics.RetirePeer(first)
	metrics.peer(third).txPackets.Add(8)
	snapshot := metrics.Snapshot()
	if len(snapshot.Peers) != 2 || snapshot.Peers[1].PeerID != third || snapshot.Peers[1].TxPackets != 8 {
		t.Fatalf("retired metric slot was not reused safely: %+v", snapshot.Peers)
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
