// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"

	quic "github.com/apernet/quic-go"

	"golang.zx2c4.com/wireguard/transport"
)

func newMetricQueue(t *testing.T, packets, packetBytes int) *transport.PacketQueue {
	t.Helper()
	queue, err := transport.NewPacketQueue(max(packets*packetBytes, 1))
	if err != nil {
		t.Fatal(err)
	}
	for range packets {
		if result := queue.Enqueue(transport.NewPacketCopy(make([]byte, packetBytes))); !result.Accepted {
			t.Fatalf("enqueue metric packet = %+v", result)
		}
	}
	t.Cleanup(func() { queue.Close() })
	return queue
}

func bindMetricQueue(t *testing.T, gauge *packetQueueGauge, packets, packetBytes int) *transport.PacketQueue {
	t.Helper()
	queue := newMetricQueue(t, packets, packetBytes)
	gauge.bind(queue)
	return queue
}

func TestMetricsSnapshotAndPrometheus(t *testing.T) {
	metrics := NewMetrics()
	pool, err := transport.NewPacketPool(1280)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.SetReceiveBufferBudget(4 * pool.MaxReceiveAccountedSize()); err != nil {
		t.Fatal(err)
	}
	metrics.bindReceivePool(pool)
	lease, err := pool.AcquireReceiveBuffer(1200)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	firstID := transport.PeerID{2}
	secondID := transport.PeerID{1}
	first := metrics.peer(firstID)
	first.txPackets.Add(3)
	first.txBytes.Add(300)
	first.outerTXPackets.Add(4)
	first.outerTXBytes.Add(400)
	first.outerRXPackets.Add(5)
	first.outerRXBytes.Add(500)
	first.udpSendCalls.Add(8)
	first.udpGSOSends.Add(9)
	first.udpGSOSegments.Add(10)
	first.udpGSOPayloadBytes.Add(11)
	first.udpGSOSegmentSizeBytes.Add(12)
	first.receiveOwnedAdoptions.Add(13)
	first.receiveOwnedRejects.Add(14)
	first.receiveFallbackCopies.Add(15)
	first.receiveFallbackCopyBytes.Add(16)
	first.datagramGauges.bind().publishTransport(quic.ConnectionStats{GSOEnabled: true})
	bindMetricQueue(t, &first.txQueue, 6, 100)
	bindMetricQueue(t, &first.rxQueue, 7, 100)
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
	if snapshot.ReceiveBufferPool.Acquired != 1 || snapshot.ReceiveBufferPool.LiveBytes != lease.AccountedSize() ||
		snapshot.ReceiveBufferPool.RetainedBytes > snapshot.ReceiveBufferPool.BudgetBytes {
		t.Fatalf("receive buffer pool snapshot = %+v", snapshot.ReceiveBufferPool)
	}
	if snapshot.Peers[0].PeerID != secondID || snapshot.Peers[1].PeerID != firstID {
		t.Fatalf("peer snapshots are not sorted: %+v", snapshot.Peers)
	}
	if snapshot.Peers[1].TxPackets != 3 || snapshot.Peers[1].TxBytes != 300 ||
		snapshot.Peers[1].OuterTXPackets != 4 || snapshot.Peers[1].OuterTXBytes != 400 ||
		snapshot.Peers[1].OuterRXPackets != 5 || snapshot.Peers[1].OuterRXBytes != 500 ||
		snapshot.Peers[1].TxQueuePackets != 6 || snapshot.Peers[1].TxQueueBytes != 600 ||
		snapshot.Peers[1].RxQueuePackets != 7 || snapshot.Peers[1].RxQueueBytes != 700 ||
		snapshot.Peers[1].CWNDBytes != 42_000 || snapshot.Peers[1].InnerMTU != 1280 || !snapshot.Peers[1].Active ||
		!snapshot.Peers[1].GSOEnabled || snapshot.Peers[1].UDPSendCalls != 8 ||
		snapshot.Peers[1].UDPGSOSends != 9 || snapshot.Peers[1].UDPGSOSegments != 10 ||
		snapshot.Peers[1].UDPGSOPayloadBytes != 11 || snapshot.Peers[1].UDPGSOSegmentSizeBytes != 12 ||
		snapshot.Peers[1].ReceiveOwnedAdoptions != 13 || snapshot.Peers[1].ReceiveOwnedRejects != 14 ||
		snapshot.Peers[1].ReceiveFallbackCopies != 15 || snapshot.Peers[1].ReceiveFallbackCopyBytes != 16 {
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
		"hysteriaguard_receive_buffer_acquired_total 1\n",
		"hysteriaguard_receive_buffer_live_bytes 1296\n",
		"hysteriaguard_peer_tx_packets_total{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 3\n",
		"hysteriaguard_peer_outer_tx_bytes_total{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 400\n",
		"hysteriaguard_peer_outer_rx_packets_total{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 5\n",
		"hysteriaguard_peer_udp_send_calls_total{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 8\n",
		"hysteriaguard_peer_udp_gso_sends_total{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 9\n",
		"hysteriaguard_peer_udp_gso_segments_total{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 10\n",
		"hysteriaguard_peer_udp_gso_payload_bytes_total{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 11\n",
		"hysteriaguard_peer_udp_gso_segment_size_bytes_total{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 12\n",
		"hysteriaguard_peer_receive_owned_adoptions_total{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 13\n",
		"hysteriaguard_peer_receive_owned_rejects_total{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 14\n",
		"hysteriaguard_peer_receive_fallback_copies_total{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 15\n",
		"hysteriaguard_peer_receive_fallback_copy_bytes_total{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 16\n",
		"hysteriaguard_peer_tx_queue_packets{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 6\n",
		"hysteriaguard_peer_rx_queue_packets{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 7\n",
		"hysteriaguard_peer_cwnd_bytes{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 42000\n",
		"hysteriaguard_peer_inner_mtu_bytes{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 1280\n",
		"hysteriaguard_peer_quic_gso_enabled{peer_id=\"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"} 1\n",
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
	bindMetricQueue(t, &firstMetrics.txQueue, 1, 100)
	bindMetricQueue(t, &firstMetrics.rxQueue, 2, 100)
	firstMetrics.cwndBytes.Store(300)
	firstMetrics.innerMTU.Store(1280)
	firstMetrics.active.Store(true)
	firstMetrics.datagramGauges.bind().publishTransport(quic.ConnectionStats{GSOEnabled: true})
	metrics.peer(second).txPackets.Add(2)
	overflow := metrics.peer(third)
	overflow.txPackets.Add(4)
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
		snapshot.Peers[0].CWNDBytes != 0 || snapshot.Peers[0].InnerMTU != 0 || snapshot.Peers[0].Active || snapshot.Peers[0].GSOEnabled {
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

func TestMetricsQueueGaugeBindingsExcludeOverflow(t *testing.T) {
	metrics, err := NewMetricsWithLimit(1)
	if err != nil {
		t.Fatal(err)
	}
	dedicatedID := transport.PeerID{1}
	overflowID := transport.PeerID{2}
	dedicated := metrics.peer(dedicatedID)
	overflow := metrics.peer(overflowID)
	dedicatedTX := newMetricQueue(t, 1, 10)
	dedicatedRX := newMetricQueue(t, 2, 10)
	overflowTX := newMetricQueue(t, 3, 10)
	overflowRX := newMetricQueue(t, 4, 10)

	if binding := metrics.bindPeerTXQueue(dedicatedID, dedicated, dedicatedTX); binding == nil || dedicated.txQueue.current.Load() != binding {
		t.Fatal("dedicated TX queue gauge was not bound")
	}
	if binding := metrics.bindPeerRXQueue(dedicatedID, dedicated, dedicatedRX); binding == nil || dedicated.rxQueue.current.Load() != binding {
		t.Fatal("dedicated RX queue gauge was not bound")
	}
	if binding := metrics.bindPeerTXQueue(overflowID, overflow, overflowTX); binding != nil || overflow.txQueue.current.Load() != nil {
		t.Fatal("overflow TX queue gauge retained a binding")
	}
	if binding := metrics.bindPeerRXQueue(overflowID, overflow, overflowRX); binding != nil || overflow.rxQueue.current.Load() != nil {
		t.Fatal("overflow RX queue gauge retained a binding")
	}

	snapshot := metrics.Snapshot()
	if len(snapshot.Peers) != 1 || snapshot.Peers[0].TxQueuePackets != 1 || snapshot.Peers[0].TxQueueBytes != 10 ||
		snapshot.Peers[0].RxQueuePackets != 2 || snapshot.Peers[0].RxQueueBytes != 20 {
		t.Fatalf("dedicated queue gauges = %+v", snapshot.Peers)
	}
	if snapshot.Overflow == nil || snapshot.Overflow.TxQueuePackets != 0 || snapshot.Overflow.TxQueueBytes != 0 ||
		snapshot.Overflow.RxQueuePackets != 0 || snapshot.Overflow.RxQueueBytes != 0 {
		t.Fatalf("overflow queue gauges = %+v", snapshot.Overflow)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestMetricsPropagatesWriterFailure(t *testing.T) {
	if err := NewMetrics().WritePrometheus(failingWriter{}); err == nil {
		t.Fatal("writer failure ignored")
	}
}

func TestPacketQueueGaugeSnapshotRemainsBoundedDuringReplacement(t *testing.T) {
	first := bindMetricQueue(t, new(packetQueueGauge), 1, 1)
	second := bindMetricQueue(t, new(packetQueueGauge), 2, 2)
	firstBinding := &packetQueueGaugeBinding{queue: first}
	secondBinding := &packetQueueGaugeBinding{queue: second}
	var gauge packetQueueGauge
	gauge.current.Store(firstBinding)
	stop := make(chan struct{})
	var wait sync.WaitGroup
	wait.Add(1)
	go func() {
		defer wait.Done()
		for {
			select {
			case <-stop:
				return
			default:
				gauge.current.Store(firstBinding)
				gauge.current.Store(secondBinding)
			}
		}
	}()
	for range 100_000 {
		packets, bytes := gauge.snapshot()
		if !((packets == 0 && bytes == 0) || (packets == 1 && bytes == 1) || (packets == 2 && bytes == 4)) {
			close(stop)
			wait.Wait()
			t.Fatalf("cross-generation gauge = (%d,%d)", packets, bytes)
		}
	}
	close(stop)
	wait.Wait()
	gauge.current.Store(secondBinding)
	if packets, bytes := gauge.snapshot(); packets != 2 || bytes != 4 {
		t.Fatalf("settled replacement gauge = (%d,%d)", packets, bytes)
	}
}

// BenchmarkPacketQueueGaugeRead measures scrape-side occupancy reads only.
// Queue mutation publication has different work and is covered by the
// transport PacketQueue mutation benchmarks.
func BenchmarkPacketQueueGaugeRead(b *testing.B) {
	queue, err := transport.NewPacketQueue(1)
	if err != nil {
		b.Fatal(err)
	}
	if result := queue.Enqueue(transport.NewPacketCopy([]byte{1})); !result.Accepted {
		b.Fatalf("enqueue = %+v", result)
	}
	var gauge packetQueueGauge
	gauge.bind(queue)
	b.ReportAllocs()
	for b.Loop() {
		packets, bytes := gauge.snapshot()
		if packets != 1 || bytes != 1 {
			b.Fatalf("gauge = (%d,%d)", packets, bytes)
		}
	}
	queue.Close()
}
