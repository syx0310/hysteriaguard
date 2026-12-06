// SPDX-License-Identifier: MIT

package hysteria

import (
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/syx0310/hysteriaguard/transport"
	"io"
	"sort"
	"sync"
	"sync/atomic"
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
	queue     *transport.PacketQueue
	secondary *transport.PacketQueue
}

// packetQueueGauge binds metrics to one queue generation. Sampling validates
// the binding after reading the queue so a retired or replaced generation
// cannot publish a late snapshot. clear uses the binding identity for the same
// reason when sessions overlap during teardown.
type packetQueueGauge struct {
	current atomic.Pointer[packetQueueGaugeBinding]
}

func (g *packetQueueGauge) bindWithSecondary(queue, secondary *transport.PacketQueue) *packetQueueGaugeBinding {
	if g == nil || queue == nil {
		return nil
	}
	binding := &packetQueueGaugeBinding{queue: queue, secondary: secondary}
	g.current.Store(binding)
	return binding
}

func (g *packetQueueGauge) bind(queue *transport.PacketQueue) *packetQueueGaugeBinding {
	return g.bindWithSecondary(queue, nil)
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
		packets := int64(snapshot.Packets)
		bytes := int64(snapshot.Bytes)
		if binding.secondary != nil {
			sec := binding.secondary.Snapshot()
			packets += int64(sec.Packets)
			bytes += int64(sec.Bytes)
		}
		if g.current.Load() == binding {
			return packets, bytes
		}
	}
	// Continuous generation replacement is a lifecycle boundary. Prefer a
	// bounded zero sample over either spinning or returning a known-stale queue.
	return 0, 0
}

type PeerMetrics struct {
	txPackets              atomic.Uint64
	txBytes                atomic.Uint64
	rxPackets              atomic.Uint64
	rxBytes                atomic.Uint64
	outerTXPackets         atomic.Uint64
	outerTXBytes           atomic.Uint64
	outerRXPackets         atomic.Uint64
	outerRXBytes           atomic.Uint64
	txQueueDrops           atomic.Uint64
	txQueueDropBytes       atomic.Uint64 // Visible inner payload, not storage charge.
	rxQueueDrops           atomic.Uint64
	rxQueueDropBytes       atomic.Uint64 // Visible inner payload, not storage charge.
	quicDrops              atomic.Uint64
	icmpPacketTooBig       atomic.Uint64
	reconnects             atomic.Uint64
	sessionStarts          atomic.Uint64
	sessionFailures        atomic.Uint64
	txQueue                packetQueueGauge // Immutable Packet.AccountedSize charge.
	rxQueue                packetQueueGauge // Immutable Packet.AccountedSize charge.
	innerMTU               atomic.Int64
	rttNanos               atomic.Int64
	cwndBytes              atomic.Int64
	packetsLost            atomic.Uint64
	bytesLost              atomic.Uint64
	fecShardsSent          atomic.Uint64
	fecPacketsRecovered    atomic.Uint64
	priorityPacketsSent    atomic.Uint64
	priorityDuplicatesSent atomic.Uint64
	staleDrops             atomic.Uint64
	ecnMarked              atomic.Uint64
	txEnqueueOverflowDrops atomic.Uint64
	txCoDelMaxAgeDrops     atomic.Uint64
	txCoDelTargetDrops     atomic.Uint64
	txWarmupHolds          atomic.Uint64
	txWarmupOverflowDrops  atomic.Uint64
	quicRcvOverflowDrops   atomic.Uint64
	h3StreamOverflowDrops  atomic.Uint64
	quicSndFullWaits       atomic.Uint64
	quicPackerFitDrops     atomic.Uint64
	quicPackerPeekDrops    atomic.Uint64
	quicMTUTooLargeDrops   atomic.Uint64
	rxPolicerDrops         atomic.Uint64
	ipv4TxFragments        atomic.Uint64
	rxOversizedPTB         atomic.Uint64
	ddnsResolutions        atomic.Uint64
	ddnsFailures           atomic.Uint64
	ddnsSwitches           atomic.Uint64
	connectIPDatagram      connectIPDatagramCounters
	gsoEnabled             atomic.Bool
	active                 atomic.Bool
}

type connectIPDatagramCounters struct {
	malformedPacketDrops       atomic.Uint64
	malformedPacketDropBytes   atomic.Uint64
	unknownContextDrops        atomic.Uint64
	unknownContextDropBytes    atomic.Uint64
	malformedPacketAbuseCloses atomic.Uint64
	protocolViolationCloses    atomic.Uint64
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
	PeerID                 transport.PeerID
	TxPackets              uint64
	TxBytes                uint64
	RxPackets              uint64
	RxBytes                uint64
	OuterTXPackets         uint64
	OuterTXBytes           uint64
	OuterRXPackets         uint64
	OuterRXBytes           uint64
	TxQueueDrops           uint64
	TxQueueDropBytes       uint64 // Visible dropped inner payload bytes.
	RxQueueDrops           uint64
	RxQueueDropBytes       uint64 // Visible dropped inner payload bytes.
	QUICDrops              uint64
	ICMPPacketTooBig       uint64
	Reconnects             uint64
	SessionStarts          uint64
	SessionFailures        uint64
	TxQueuePackets         int64
	TxQueueBytes           int64 // Queued payload-storage charge.
	RxQueuePackets         int64
	RxQueueBytes           int64 // Queued payload-storage charge.
	InnerMTU               int64
	RTTNanos               int64
	CWNDBytes              int64
	PacketsLost            uint64
	BytesLost              uint64
	GSOEnabled             bool
	FECShardsSent          uint64
	FECPacketsRecovered    uint64
	PriorityPacketsSent    uint64
	PriorityDuplicatesSent uint64
	StaleDrops             uint64
	ECNMarked              uint64
	TxEnqueueOverflowDrops uint64
	TxCoDelMaxAgeDrops     uint64
	TxCoDelTargetDrops     uint64
	TxWarmupHolds          uint64
	TxWarmupOverflowDrops  uint64
	QUICRcvOverflowDrops   uint64
	H3StreamOverflowDrops  uint64
	QUICSndFullWaits       uint64
	QUICPackerFitDrops     uint64
	QUICPackerPeekDrops    uint64
	QUICMTUTooLargeDrops   uint64
	RxPolicerDrops         uint64
	IPv4TxFragments        uint64
	RxOversizedPTB         uint64
	DDNSResolutions        uint64
	DDNSFailures           uint64
	DDNSSwitches           uint64
	CONNECTIPDatagram      CONNECTIPDatagramMetricsSnapshot
	Active                 bool
}

// CONNECTIPDatagramMetricsSnapshot reports packet-local validation drops and
// the bounded conditions that terminate an authenticated CONNECT-IP session.
type CONNECTIPDatagramMetricsSnapshot struct {
	MalformedPacketDrops       uint64
	MalformedPacketDropBytes   uint64
	UnknownContextDrops        uint64
	UnknownContextDropBytes    uint64
	MalformedPacketAbuseCloses uint64
	ProtocolViolationCloses    uint64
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
func (m *Metrics) bindDedicatedQueueGauge(id transport.PeerID, peer *PeerMetrics, queue, secondary *transport.PacketQueue, gauge *packetQueueGauge) *packetQueueGaugeBinding {
	if m == nil || peer == nil || queue == nil || gauge == nil {
		return nil
	}
	m.mu.RLock()
	dedicated := m.peers[id] == peer
	m.mu.RUnlock()
	if !dedicated {
		return nil
	}
	return gauge.bindWithSecondary(queue, secondary)
}

func (m *Metrics) bindPeerTXQueue(id transport.PeerID, peer *PeerMetrics, queue *transport.PacketQueue) *packetQueueGaugeBinding {
	if peer == nil {
		return nil
	}
	return m.bindDedicatedQueueGauge(id, peer, queue, nil, &peer.txQueue)
}

func (m *Metrics) bindPeerTXQueueWithPriority(id transport.PeerID, peer *PeerMetrics, queue, priority *transport.PacketQueue) *packetQueueGaugeBinding {
	if peer == nil {
		return nil
	}
	return m.bindDedicatedQueueGauge(id, peer, queue, priority, &peer.txQueue)
}

func (m *Metrics) bindPeerRXQueue(id transport.PeerID, peer *PeerMetrics, queue *transport.PacketQueue) *packetQueueGaugeBinding {
	if peer == nil {
		return nil
	}
	return m.bindDedicatedQueueGauge(id, peer, queue, nil, &peer.rxQueue)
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
	snapshot := p.counterSnapshot()
	snapshot.PeerID = id
	snapshot.TxQueuePackets, snapshot.TxQueueBytes = p.txQueue.snapshot()
	snapshot.RxQueuePackets, snapshot.RxQueueBytes = p.rxQueue.snapshot()
	snapshot.InnerMTU = p.innerMTU.Load()
	snapshot.RTTNanos = p.rttNanos.Load()
	snapshot.CWNDBytes = p.cwndBytes.Load()
	snapshot.GSOEnabled = p.gsoEnabled.Load()
	snapshot.Active = p.active.Load()
	return snapshot
}

func (p *PeerMetrics) counterSnapshot() PeerMetricsSnapshot {
	if p == nil {
		return PeerMetricsSnapshot{}
	}
	return PeerMetricsSnapshot{
		TxPackets:              p.txPackets.Load(),
		TxBytes:                p.txBytes.Load(),
		RxPackets:              p.rxPackets.Load(),
		RxBytes:                p.rxBytes.Load(),
		OuterTXPackets:         p.outerTXPackets.Load(),
		OuterTXBytes:           p.outerTXBytes.Load(),
		OuterRXPackets:         p.outerRXPackets.Load(),
		OuterRXBytes:           p.outerRXBytes.Load(),
		TxQueueDrops:           p.txQueueDrops.Load(),
		TxQueueDropBytes:       p.txQueueDropBytes.Load(),
		RxQueueDrops:           p.rxQueueDrops.Load(),
		RxQueueDropBytes:       p.rxQueueDropBytes.Load(),
		QUICDrops:              p.quicDrops.Load(),
		ICMPPacketTooBig:       p.icmpPacketTooBig.Load(),
		Reconnects:             p.reconnects.Load(),
		SessionStarts:          p.sessionStarts.Load(),
		SessionFailures:        p.sessionFailures.Load(),
		PacketsLost:            p.packetsLost.Load(),
		BytesLost:              p.bytesLost.Load(),
		FECShardsSent:          p.fecShardsSent.Load(),
		FECPacketsRecovered:    p.fecPacketsRecovered.Load(),
		PriorityPacketsSent:    p.priorityPacketsSent.Load(),
		PriorityDuplicatesSent: p.priorityDuplicatesSent.Load(),
		StaleDrops:             p.staleDrops.Load(),
		ECNMarked:              p.ecnMarked.Load(),
		TxEnqueueOverflowDrops: p.txEnqueueOverflowDrops.Load(),
		TxCoDelMaxAgeDrops:     p.txCoDelMaxAgeDrops.Load(),
		TxCoDelTargetDrops:     p.txCoDelTargetDrops.Load(),
		TxWarmupHolds:          p.txWarmupHolds.Load(),
		TxWarmupOverflowDrops:  p.txWarmupOverflowDrops.Load(),
		QUICRcvOverflowDrops:   p.quicRcvOverflowDrops.Load(),
		H3StreamOverflowDrops:  p.h3StreamOverflowDrops.Load(),
		QUICSndFullWaits:       p.quicSndFullWaits.Load(),
		QUICPackerFitDrops:     p.quicPackerFitDrops.Load(),
		QUICPackerPeekDrops:    p.quicPackerPeekDrops.Load(),
		QUICMTUTooLargeDrops:   p.quicMTUTooLargeDrops.Load(),
		RxPolicerDrops:         p.rxPolicerDrops.Load(),
		IPv4TxFragments:        p.ipv4TxFragments.Load(),
		RxOversizedPTB:         p.rxOversizedPTB.Load(),
		DDNSResolutions:        p.ddnsResolutions.Load(),
		DDNSFailures:           p.ddnsFailures.Load(),
		DDNSSwitches:           p.ddnsSwitches.Load(),
		CONNECTIPDatagram:      p.connectIPDatagramCounterSnapshot(),
	}
}

func (p *PeerMetrics) connectIPDatagramCounterSnapshot() CONNECTIPDatagramMetricsSnapshot {
	if p == nil {
		return CONNECTIPDatagramMetricsSnapshot{}
	}
	return CONNECTIPDatagramMetricsSnapshot{
		MalformedPacketDrops:       p.connectIPDatagram.malformedPacketDrops.Load(),
		MalformedPacketDropBytes:   p.connectIPDatagram.malformedPacketDropBytes.Load(),
		UnknownContextDrops:        p.connectIPDatagram.unknownContextDrops.Load(),
		UnknownContextDropBytes:    p.connectIPDatagram.unknownContextDropBytes.Load(),
		MalformedPacketAbuseCloses: p.connectIPDatagram.malformedPacketAbuseCloses.Load(),
		ProtocolViolationCloses:    p.connectIPDatagram.protocolViolationCloses.Load(),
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
	p.gsoEnabled.Store(false)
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
		if err := writePeerPrometheus(writer, peer, label, true); err != nil {
			return err
		}
	}
	if snapshot.Overflow != nil {
		if err := writePeerPrometheus(writer, *snapshot.Overflow, "overflow", false); err != nil {
			return err
		}
	}
	return nil
}

func writePeerPrometheus(writer io.Writer, peer PeerMetricsSnapshot, label string, includeGauges bool) error {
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
		{"fec_shards_sent_total", peer.FECShardsSent},
		{"fec_packets_recovered_total", peer.FECPacketsRecovered},
		{"priority_packets_sent_total", peer.PriorityPacketsSent},
		{"priority_duplicates_sent_total", peer.PriorityDuplicatesSent},
		{"stale_drops_total", peer.StaleDrops},
		{"ecn_marked_total", peer.ECNMarked},
		{"tx_enqueue_overflow_drops_total", peer.TxEnqueueOverflowDrops},
		{"tx_codel_max_age_drops_total", peer.TxCoDelMaxAgeDrops},
		{"tx_codel_target_drops_total", peer.TxCoDelTargetDrops},
		{"tx_warmup_holds_total", peer.TxWarmupHolds},
		{"tx_warmup_overflow_drops_total", peer.TxWarmupOverflowDrops},
		{"quic_rcv_overflow_drops_total", peer.QUICRcvOverflowDrops},
		{"h3_stream_overflow_drops_total", peer.H3StreamOverflowDrops},
		{"quic_snd_full_waits_total", peer.QUICSndFullWaits},
		{"quic_packer_fit_drops_total", peer.QUICPackerFitDrops},
		{"quic_packer_peek_drops_total", peer.QUICPackerPeekDrops},
		{"quic_mtu_too_large_drops_total", peer.QUICMTUTooLargeDrops},
		{"rx_policer_drops_total", peer.RxPolicerDrops},
		{"ipv4_tx_fragments_total", peer.IPv4TxFragments},
		{"rx_oversized_ptb_total", peer.RxOversizedPTB},
		{"ddns_resolutions_total", peer.DDNSResolutions},
		{"ddns_failures_total", peer.DDNSFailures},
		{"ddns_switches_total", peer.DDNSSwitches},
		{"connect_ip_malformed_packet_drops_total", peer.CONNECTIPDatagram.MalformedPacketDrops},
		{"connect_ip_malformed_packet_drop_bytes_total", peer.CONNECTIPDatagram.MalformedPacketDropBytes},
		{"connect_ip_unknown_context_drops_total", peer.CONNECTIPDatagram.UnknownContextDrops},
		{"connect_ip_unknown_context_drop_bytes_total", peer.CONNECTIPDatagram.UnknownContextDropBytes},
		{"connect_ip_malformed_packet_abuse_closes_total", peer.CONNECTIPDatagram.MalformedPacketAbuseCloses},
		{"connect_ip_protocol_violation_closes_total", peer.CONNECTIPDatagram.ProtocolViolationCloses},
	}
	for _, value := range values {
		if _, err := fmt.Fprintf(writer, "hysteriaguard_peer_%s{peer_id=%q} %d\n", value.name, label, value.value); err != nil {
			return err
		}
	}
	if !includeGauges {
		return nil
	}
	gsoEnabled := int64(0)
	if peer.GSOEnabled {
		gsoEnabled = 1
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
		{"quic_gso_enabled", gsoEnabled},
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
