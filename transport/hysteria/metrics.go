// SPDX-License-Identifier: MIT

package hysteria

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/transport"
)

const (
	defaultMaxMetricPeers  = 4096
	maximumMetricPeers     = 65_536
	queueGaugeReadAttempts = 4
)

var ErrInvalidMetricsLimit = errors.New("invalid peer metrics limit")

// Metrics owns process-lifetime counters and a hard-bounded set of per-peer
// identities. Assigned identities are never recycled, keeping counter series
// monotonic when a peer is removed and later added again.
type Metrics struct {
	authFailures atomic.Uint64
	authLimited  atomic.Uint64

	mu           sync.RWMutex
	maxPeers     int
	peers        map[transport.PeerID]*PeerMetrics
	overflow     PeerMetrics
	overflowUsed bool
}

type packetQueueGaugeBinding struct {
	queue *transport.PacketQueue
}

// packetQueueGauge binds metrics to one queue generation. Sampling validates
// the binding after reading the queue so a retired or replaced generation
// cannot publish a late snapshot. clear uses the binding identity for the same
// reason when sessions overlap during teardown.
type packetQueueGauge struct {
	current atomic.Pointer[packetQueueGaugeBinding]
}

func (g *packetQueueGauge) bind(queue *transport.PacketQueue) *packetQueueGaugeBinding {
	if g == nil || queue == nil {
		return nil
	}
	binding := &packetQueueGaugeBinding{queue: queue}
	g.current.Store(binding)
	return binding
}

func (g *packetQueueGauge) clear(binding *packetQueueGaugeBinding) {
	if g == nil || binding == nil {
		return
	}
	g.current.CompareAndSwap(binding, nil)
}

func (g *packetQueueGauge) reset() {
	if g != nil {
		g.current.Store(nil)
	}
}

func (g *packetQueueGauge) snapshot() (packets, bytes int64) {
	if g == nil {
		return 0, 0
	}
	for range queueGaugeReadAttempts {
		binding := g.current.Load()
		if binding == nil {
			return 0, 0
		}
		snapshot := binding.queue.Snapshot()
		if g.current.Load() == binding {
			return int64(snapshot.Packets), int64(snapshot.Bytes)
		}
	}
	// Continuous generation replacement is a lifecycle boundary. Prefer a
	// bounded zero sample over either spinning or returning a known-stale queue.
	return 0, 0
}

type PeerMetrics struct {
	txPackets        atomic.Uint64
	txBytes          atomic.Uint64
	rxPackets        atomic.Uint64
	rxBytes          atomic.Uint64
	outerTXPackets   atomic.Uint64
	outerTXBytes     atomic.Uint64
	outerRXPackets   atomic.Uint64
	outerRXBytes     atomic.Uint64
	txQueueDrops     atomic.Uint64
	txQueueDropBytes atomic.Uint64 // Visible inner payload, not storage charge.
	rxQueueDrops     atomic.Uint64
	rxQueueDropBytes atomic.Uint64 // Visible inner payload, not storage charge.
	quicDrops        atomic.Uint64
	icmpPacketTooBig atomic.Uint64
	reconnects       atomic.Uint64
	sessionStarts    atomic.Uint64
	sessionFailures  atomic.Uint64
	txQueue          packetQueueGauge // Immutable Packet.AccountedSize charge.
	rxQueue          packetQueueGauge // Immutable Packet.AccountedSize charge.
	innerMTU         atomic.Int64
	rttNanos         atomic.Int64
	cwndBytes        atomic.Int64
	packetsLost      atomic.Uint64
	bytesLost        atomic.Uint64
	active           atomic.Bool
}

type MetricsSnapshot struct {
	AuthFailures uint64
	AuthLimited  uint64
	Peers        []PeerMetricsSnapshot
	// Overflow aggregates counters for peer identities beyond the configured
	// cardinality limit. Gauges are intentionally omitted from this aggregate.
	Overflow *PeerMetricsSnapshot
}

type PeerMetricsSnapshot struct {
	PeerID           transport.PeerID
	TxPackets        uint64
	TxBytes          uint64
	RxPackets        uint64
	RxBytes          uint64
	OuterTXPackets   uint64
	OuterTXBytes     uint64
	OuterRXPackets   uint64
	OuterRXBytes     uint64
	TxQueueDrops     uint64
	TxQueueDropBytes uint64 // Visible dropped inner payload bytes.
	RxQueueDrops     uint64
	RxQueueDropBytes uint64 // Visible dropped inner payload bytes.
	QUICDrops        uint64
	ICMPPacketTooBig uint64
	Reconnects       uint64
	SessionStarts    uint64
	SessionFailures  uint64
	TxQueuePackets   int64
	TxQueueBytes     int64 // Queued payload-storage charge.
	RxQueuePackets   int64
	RxQueueBytes     int64 // Queued payload-storage charge.
	InnerMTU         int64
	RTTNanos         int64
	CWNDBytes        int64
	PacketsLost      uint64
	BytesLost        uint64
	Active           bool
}

func NewMetrics() *Metrics {
	metrics, err := NewMetricsWithLimit(defaultMaxMetricPeers)
	if err != nil {
		panic(err)
	}
	return metrics

}

func NewMetricsWithLimit(maxPeers int) (*Metrics, error) {
	if maxPeers <= 0 || maxPeers > maximumMetricPeers {
		return nil, ErrInvalidMetricsLimit
	}
	return &Metrics{
		maxPeers: maxPeers,
		peers:    make(map[transport.PeerID]*PeerMetrics, maxPeers),
	}, nil
}

func (m *Metrics) peer(id transport.PeerID) *PeerMetrics {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	peer := m.peers[id]
	m.mu.RUnlock()
	if peer != nil {
		return peer
	}
	m.mu.Lock()
	peer = m.peers[id]
	if peer == nil {
		if len(m.peers) == m.maxPeers {
			m.overflowUsed = true
			peer = &m.overflow
		} else {
			peer = new(PeerMetrics)
			m.peers[id] = peer
		}
	}
	m.mu.Unlock()
	return peer
}

// bindDedicatedQueueGauge keeps the process-lifetime overflow bucket from
// retaining any one peer's queue when overflow gauges aren't exported.
func (m *Metrics) bindDedicatedQueueGauge(id transport.PeerID, peer *PeerMetrics, queue *transport.PacketQueue, gauge *packetQueueGauge) *packetQueueGaugeBinding {
	if m == nil || peer == nil || queue == nil || gauge == nil {
		return nil
	}
	m.mu.RLock()
	dedicated := m.peers[id] == peer
	m.mu.RUnlock()
	if !dedicated {
		return nil
	}
	return gauge.bind(queue)
}

func (m *Metrics) bindPeerTXQueue(id transport.PeerID, peer *PeerMetrics, queue *transport.PacketQueue) *packetQueueGaugeBinding {
	if peer == nil {
		return nil
	}
	return m.bindDedicatedQueueGauge(id, peer, queue, &peer.txQueue)
}

func (m *Metrics) bindPeerRXQueue(id transport.PeerID, peer *PeerMetrics, queue *transport.PacketQueue) *packetQueueGaugeBinding {
	if peer == nil {
		return nil
	}
	return m.bindDedicatedQueueGauge(id, peer, queue, &peer.rxQueue)
}

// RetirePeer clears gauges after no worker can retain or update the returned
// PeerMetrics pointer. The identity and its cumulative counters remain for the
// process lifetime, so re-adding the same peer cannot make counters decrease.
func (m *Metrics) RetirePeer(id transport.PeerID) {
	if m == nil {
		return
	}
	m.mu.RLock()
	peer := m.peers[id]
	m.mu.RUnlock()
	if peer != nil {
		peer.retireGauges()
	}
}

func (m *Metrics) snapshot() MetricsSnapshot {
	if m == nil {
		return MetricsSnapshot{}
	}
	snapshot := MetricsSnapshot{
		AuthFailures: m.authFailures.Load(),
		AuthLimited:  m.authLimited.Load(),
	}
	m.mu.RLock()
	snapshot.Peers = make([]PeerMetricsSnapshot, 0, len(m.peers))
	for id, peer := range m.peers {
		snapshot.Peers = append(snapshot.Peers, peer.snapshot(id))
	}
	if m.overflowUsed {
		overflow := m.overflow.counterSnapshot()
		snapshot.Overflow = &overflow
	}
	m.mu.RUnlock()
	sort.Slice(snapshot.Peers, func(first, second int) bool {
		return string(snapshot.Peers[first].PeerID[:]) < string(snapshot.Peers[second].PeerID[:])
	})
	return snapshot
}

func (m *Metrics) Snapshot() MetricsSnapshot { return m.snapshot() }

func (p *PeerMetrics) snapshot(id transport.PeerID) PeerMetricsSnapshot {
	txQueuePackets, txQueueBytes := p.txQueue.snapshot()
	rxQueuePackets, rxQueueBytes := p.rxQueue.snapshot()
	return PeerMetricsSnapshot{
		PeerID:           id,
		TxPackets:        p.txPackets.Load(),
		TxBytes:          p.txBytes.Load(),
		RxPackets:        p.rxPackets.Load(),
		RxBytes:          p.rxBytes.Load(),
		OuterTXPackets:   p.outerTXPackets.Load(),
		OuterTXBytes:     p.outerTXBytes.Load(),
		OuterRXPackets:   p.outerRXPackets.Load(),
		OuterRXBytes:     p.outerRXBytes.Load(),
		TxQueueDrops:     p.txQueueDrops.Load(),
		TxQueueDropBytes: p.txQueueDropBytes.Load(),
		RxQueueDrops:     p.rxQueueDrops.Load(),
		RxQueueDropBytes: p.rxQueueDropBytes.Load(),
		QUICDrops:        p.quicDrops.Load(),
		ICMPPacketTooBig: p.icmpPacketTooBig.Load(),
		Reconnects:       p.reconnects.Load(),
		SessionStarts:    p.sessionStarts.Load(),
		SessionFailures:  p.sessionFailures.Load(),
		TxQueuePackets:   txQueuePackets,
		TxQueueBytes:     txQueueBytes,
		RxQueuePackets:   rxQueuePackets,
		RxQueueBytes:     rxQueueBytes,
		InnerMTU:         p.innerMTU.Load(),
		RTTNanos:         p.rttNanos.Load(),
		CWNDBytes:        p.cwndBytes.Load(),
		PacketsLost:      p.packetsLost.Load(),
		BytesLost:        p.bytesLost.Load(),
		Active:           p.active.Load(),
	}
}

func (p *PeerMetrics) counterSnapshot() PeerMetricsSnapshot {
	if p == nil {
		return PeerMetricsSnapshot{}
	}
	return PeerMetricsSnapshot{
		TxPackets:        p.txPackets.Load(),
		TxBytes:          p.txBytes.Load(),
		RxPackets:        p.rxPackets.Load(),
		RxBytes:          p.rxBytes.Load(),
		OuterTXPackets:   p.outerTXPackets.Load(),
		OuterTXBytes:     p.outerTXBytes.Load(),
		OuterRXPackets:   p.outerRXPackets.Load(),
		OuterRXBytes:     p.outerRXBytes.Load(),
		TxQueueDrops:     p.txQueueDrops.Load(),
		TxQueueDropBytes: p.txQueueDropBytes.Load(),
		RxQueueDrops:     p.rxQueueDrops.Load(),
		RxQueueDropBytes: p.rxQueueDropBytes.Load(),
		QUICDrops:        p.quicDrops.Load(),
		ICMPPacketTooBig: p.icmpPacketTooBig.Load(),
		Reconnects:       p.reconnects.Load(),
		SessionStarts:    p.sessionStarts.Load(),
		SessionFailures:  p.sessionFailures.Load(),
		PacketsLost:      p.packetsLost.Load(),
		BytesLost:        p.bytesLost.Load(),
	}
}

func (p *PeerMetrics) retireGauges() {
	if p == nil {
		return
	}
	p.txQueue.reset()
	p.rxQueue.reset()
	p.innerMTU.Store(0)
	p.rttNanos.Store(0)
	p.cwndBytes.Store(0)
	p.active.Store(false)
}

// WritePrometheus writes a deterministic text exposition snapshot. Dedicated
// peer IDs are canonical base64url values; excess peers use the fixed
// "overflow" label.
func (m *Metrics) WritePrometheus(writer io.Writer) error {
	if writer == nil {
		return fmt.Errorf("write metrics: nil writer")
	}
	snapshot := m.snapshot()
	if _, err := fmt.Fprintf(writer, "hysteriaguard_auth_failures_total %d\nhysteriaguard_auth_limited_total %d\n", snapshot.AuthFailures, snapshot.AuthLimited); err != nil {
		return err
	}
	for _, peer := range snapshot.Peers {
		label := base64.RawURLEncoding.EncodeToString(peer.PeerID[:])
		if err := writePeerPrometheus(writer, peer, label); err != nil {
			return err
		}
	}
	if snapshot.Overflow != nil {
		if err := writePeerPrometheus(writer, *snapshot.Overflow, "overflow"); err != nil {
			return err
		}
	}
	return nil
}

func writePeerPrometheus(writer io.Writer, peer PeerMetricsSnapshot, label string) error {
	values := []struct {
		name  string
		value uint64
	}{
		{"tx_packets_total", peer.TxPackets},
		{"tx_bytes_total", peer.TxBytes},
		{"rx_packets_total", peer.RxPackets},
		{"rx_bytes_total", peer.RxBytes},
		{"outer_tx_packets_total", peer.OuterTXPackets},
		{"outer_tx_bytes_total", peer.OuterTXBytes},
		{"outer_rx_packets_total", peer.OuterRXPackets},
		{"outer_rx_bytes_total", peer.OuterRXBytes},
		{"tx_queue_drops_total", peer.TxQueueDrops},
		{"tx_queue_drop_bytes_total", peer.TxQueueDropBytes},
		{"rx_queue_drops_total", peer.RxQueueDrops},
		{"rx_queue_drop_bytes_total", peer.RxQueueDropBytes},
		{"quic_drops_total", peer.QUICDrops},
		{"icmp_packet_too_big_total", peer.ICMPPacketTooBig},
		{"reconnects_total", peer.Reconnects},
		{"session_starts_total", peer.SessionStarts},
		{"session_failures_total", peer.SessionFailures},
		{"packets_lost_total", peer.PacketsLost},
		{"bytes_lost_total", peer.BytesLost},
	}
	for _, value := range values {
		if _, err := fmt.Fprintf(writer, "hysteriaguard_peer_%s{peer_id=%q} %d\n", value.name, label, value.value); err != nil {
			return err
		}
	}
	gauges := []struct {
		name  string
		value int64
	}{
		{"tx_queue_bytes", peer.TxQueueBytes},
		{"tx_queue_packets", peer.TxQueuePackets},
		{"rx_queue_bytes", peer.RxQueueBytes},
		{"rx_queue_packets", peer.RxQueuePackets},
		{"inner_mtu_bytes", peer.InnerMTU},
		{"rtt_nanoseconds", peer.RTTNanos},
		{"cwnd_bytes", peer.CWNDBytes},
	}
	for _, gauge := range gauges {
		if _, err := fmt.Fprintf(writer, "hysteriaguard_peer_%s{peer_id=%q} %d\n", gauge.name, label, gauge.value); err != nil {
			return err
		}
	}
	active := 0
	if peer.Active {
		active = 1
	}
	_, err := fmt.Fprintf(writer, "hysteriaguard_peer_session_active{peer_id=%q} %d\n", label, active)
	return err
}
