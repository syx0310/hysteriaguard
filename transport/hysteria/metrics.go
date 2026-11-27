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
	"time"

	quic "github.com/apernet/quic-go"

	"golang.zx2c4.com/wireguard/transport"
	"golang.zx2c4.com/wireguard/transport/hysteria/session"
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
	receivePool  atomic.Pointer[transport.PacketPool]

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

type datagramQueueGaugeSnapshot struct {
	packets              uint64
	bytes                uint64
	highWaterPackets     uint64
	highWaterBytes       uint64
	oldestAgeNanoseconds uint64
}

type datagramSessionGaugeSnapshot struct {
	quicGSOEnabled                  bool
	quicSend                        datagramQueueGaugeSnapshot
	quicReceive                     datagramQueueGaugeSnapshot
	quicReceiveAllocatorOutstanding uint64
	quicReceiveAllocatorHighWater   uint64
	http3Receive                    datagramQueueGaugeSnapshot
	http3ReceiveDirectActive        bool
	http3ReceiveOwnedDirectActive   bool
}

type datagramSessionGaugeBinding struct {
	mu       sync.RWMutex
	snapshot datagramSessionGaugeSnapshot
}

// datagramSessionGauge isolates overlapping session generations. A final
// sample from an old session updates only its detached binding, and clearing
// that binding can't erase a replacement session's gauges.
type datagramSessionGauge struct {
	current atomic.Pointer[datagramSessionGaugeBinding]
}

func (g *datagramSessionGauge) bind() *datagramSessionGaugeBinding {
	if g == nil {
		return nil
	}
	binding := new(datagramSessionGaugeBinding)
	g.current.Store(binding)
	return binding
}

func (g *datagramSessionGauge) clear(binding *datagramSessionGaugeBinding) {
	if g != nil && binding != nil {
		g.current.CompareAndSwap(binding, nil)
	}
}

func (g *datagramSessionGauge) reset() {
	if g != nil {
		g.current.Store(nil)
	}
}

func (g *datagramSessionGauge) snapshot() datagramSessionGaugeSnapshot {
	if g == nil {
		return datagramSessionGaugeSnapshot{}
	}
	for range queueGaugeReadAttempts {
		binding := g.current.Load()
		if binding == nil {
			return datagramSessionGaugeSnapshot{}
		}
		binding.mu.RLock()
		snapshot := binding.snapshot
		binding.mu.RUnlock()
		if g.current.Load() == binding {
			return snapshot
		}
	}
	return datagramSessionGaugeSnapshot{}
}

func (b *datagramSessionGaugeBinding) publish(stats session.DatagramStats, boundOutstanding uint64) {
	if b == nil {
		return
	}
	snapshot := datagramSessionGaugeSnapshot{
		quicSend: newDatagramQueueGaugeSnapshot(
			stats.QUIC.SendQueueCurrent,
			stats.QUIC.SendQueueCurrentBytes,
			stats.QUIC.SendQueueHighWater,
			stats.QUIC.SendQueueHighWaterBytes,
			stats.QUIC.SendQueueOldestAge,
		),
		quicReceive: newDatagramQueueGaugeSnapshot(
			stats.QUIC.ReceiveQueueCurrent,
			stats.QUIC.ReceiveQueueCurrentBytes,
			stats.QUIC.ReceiveQueueHighWater,
			stats.QUIC.ReceiveQueueHighWaterBytes,
			stats.QUIC.ReceiveQueueOldestAge,
		),
		http3Receive: newDatagramQueueGaugeSnapshot(
			stats.HTTP3.ReceiveQueueCurrent,
			stats.HTTP3.ReceiveQueueCurrentBytes,
			stats.HTTP3.ReceiveQueueHighWater,
			stats.HTTP3.ReceiveQueueHighWaterBytes,
			stats.HTTP3.ReceiveQueueOldestAge,
		),
		quicReceiveAllocatorOutstanding: saturatingMetricSubtract(stats.QUIC.ReceiveAllocatorOutstanding, boundOutstanding),
		quicReceiveAllocatorHighWater:   stats.QUIC.ReceiveAllocatorHighWater,
		http3ReceiveDirectActive:        stats.HTTP3.ReceiveDirectActive || stats.HTTP3.ReceiveOwnedDirectActive,
		http3ReceiveOwnedDirectActive:   stats.HTTP3.ReceiveOwnedDirectActive,
	}
	b.mu.Lock()
	snapshot.quicGSOEnabled = b.snapshot.quicGSOEnabled
	b.snapshot = snapshot
	b.mu.Unlock()
}

func (b *datagramSessionGaugeBinding) publishTransport(stats quic.ConnectionStats) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.snapshot.quicGSOEnabled = stats.GSOEnabled
	b.mu.Unlock()
}

func newDatagramQueueGaugeSnapshot(packets, bytes, highWaterPackets, highWaterBytes uint64, oldestAge time.Duration) datagramQueueGaugeSnapshot {
	ageNanoseconds := uint64(0)
	if oldestAge > 0 {
		ageNanoseconds = uint64(oldestAge.Nanoseconds())
	}
	return datagramQueueGaugeSnapshot{
		packets:              packets,
		bytes:                bytes,
		highWaterPackets:     highWaterPackets,
		highWaterBytes:       highWaterBytes,
		oldestAgeNanoseconds: ageNanoseconds,
	}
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
	txPackets                atomic.Uint64
	txBytes                  atomic.Uint64
	rxPackets                atomic.Uint64
	rxBytes                  atomic.Uint64
	outerTXPackets           atomic.Uint64
	outerTXBytes             atomic.Uint64
	outerRXPackets           atomic.Uint64
	outerRXBytes             atomic.Uint64
	txQueueDrops             atomic.Uint64
	txQueueDropBytes         atomic.Uint64 // Visible inner payload, not storage charge.
	rxQueueDrops             atomic.Uint64
	rxQueueDropBytes         atomic.Uint64 // Visible inner payload, not storage charge.
	quicDrops                atomic.Uint64
	icmpPacketTooBig         atomic.Uint64
	reconnects               atomic.Uint64
	sessionStarts            atomic.Uint64
	sessionFailures          atomic.Uint64
	txQueue                  packetQueueGauge // Immutable Packet.AccountedSize charge.
	rxQueue                  packetQueueGauge // Immutable Packet.AccountedSize charge.
	innerMTU                 atomic.Int64
	rttNanos                 atomic.Int64
	cwndBytes                atomic.Int64
	packetsLost              atomic.Uint64
	bytesLost                atomic.Uint64
	udpSendCalls             atomic.Uint64
	udpGSOSends              atomic.Uint64
	udpGSOSegments           atomic.Uint64
	udpGSOPayloadBytes       atomic.Uint64
	udpGSOSegmentSizeBytes   atomic.Uint64
	receiveOwnedAdoptions    atomic.Uint64
	receiveOwnedRejects      atomic.Uint64
	receiveFallbackCopies    atomic.Uint64
	receiveFallbackCopyBytes atomic.Uint64
	receiveLeaseOutstanding  atomic.Uint64
	receiveLeaseHighWater    atomic.Uint64
	fecShardsSent            atomic.Uint64
	fecPacketsRecovered      atomic.Uint64
	priorityPacketsSent      atomic.Uint64
	priorityDuplicatesSent   atomic.Uint64
	staleDrops               atomic.Uint64
	ecnMarked                atomic.Uint64
	quicDatagram             quicDatagramCounters
	http3Datagram            http3DatagramCounters
	connectIPDatagram        connectIPDatagramCounters
	datagramGauges           datagramSessionGauge
	active                   atomic.Bool
}

type quicDatagramCounters struct {
	sendSubmitted                 atomic.Uint64
	sendQueueFullWaitEvents       atomic.Uint64
	packetsWithDatagrams          atomic.Uint64
	datagramFramesPacked          atomic.Uint64
	sendCopiedBytes               atomic.Uint64
	sendCopyAllocations           atomic.Uint64
	ownedSubmitted                atomic.Uint64
	ownedSerializationReleases    atomic.Uint64
	ownedAbandonmentReleases      atomic.Uint64
	receiveAccepted               atomic.Uint64
	receiveQueueOverflowDrops     atomic.Uint64
	receiveQueueOverflowDropBytes atomic.Uint64
	receiveQueueClosedDrops       atomic.Uint64
	receiveQueueClosedDropBytes   atomic.Uint64
	receiveQueueCloseCopies       atomic.Uint64
	receiveQueueCloseCopyBytes    atomic.Uint64
	receiveCopiedBytes            atomic.Uint64
	receiveCopyOperations         atomic.Uint64
	receiveAllocatorAcquired      atomic.Uint64
	receiveAllocatorReleased      atomic.Uint64
	receiveAllocatorFallbacks     atomic.Uint64
	receiveAllocatorDiscards      atomic.Uint64
	receiveAllocatorDiscardBytes  atomic.Uint64
	receiveOwnedDelivered         atomic.Uint64
	receiveLegacyCopiedBytes      atomic.Uint64
	receiveLegacyCopyAllocations  atomic.Uint64
	receiveQueueOwnedReleases     atomic.Uint64
	packerFitDrops                atomic.Uint64
	packerFitDropBytes            atomic.Uint64
	packerBatchLimitRetains       atomic.Uint64
	packerBatchLimitRetainBytes   atomic.Uint64
	packerPeekLimitDrops          atomic.Uint64
	packerPeekLimitDropBytes      atomic.Uint64
	sendQueueCloseAbandoned       atomic.Uint64
	sendQueueCloseAbandonedBytes  atomic.Uint64
}

type http3DatagramCounters struct {
	receiveAccepted               atomic.Uint64
	receiveQueueOverflowDrops     atomic.Uint64
	receiveQueueOverflowDropBytes atomic.Uint64
	receiveQueueClosedDrops       atomic.Uint64
	receiveQueueClosedDropBytes   atomic.Uint64
	receiveDirectBatches          atomic.Uint64
	receiveDirectDatagrams        atomic.Uint64
	receiveDirectBytes            atomic.Uint64
	receiveDirectClosedDrops      atomic.Uint64
	receiveDirectClosedDropBytes  atomic.Uint64
	receiveOwnedDirectBatches     atomic.Uint64
	receiveOwnedDirectDatagrams   atomic.Uint64
	receiveOwnedDirectBytes       atomic.Uint64
	receiveLegacyCopiedBytes      atomic.Uint64
	receiveLegacyCopyAllocations  atomic.Uint64
	receiveQueueCloseCopies       atomic.Uint64
	receiveQueueCloseCopyBytes    atomic.Uint64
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
	AuthFailures      uint64
	AuthLimited       uint64
	ReceiveBufferPool transport.ReceiveBufferPoolStats
	Peers             []PeerMetricsSnapshot
	// Overflow aggregates counters for peer identities beyond the configured
	// cardinality limit. Gauges are intentionally omitted from this aggregate.
	Overflow *PeerMetricsSnapshot
}

type PeerMetricsSnapshot struct {
	PeerID                   transport.PeerID
	TxPackets                uint64
	TxBytes                  uint64
	RxPackets                uint64
	RxBytes                  uint64
	OuterTXPackets           uint64
	OuterTXBytes             uint64
	OuterRXPackets           uint64
	OuterRXBytes             uint64
	TxQueueDrops             uint64
	TxQueueDropBytes         uint64 // Visible dropped inner payload bytes.
	RxQueueDrops             uint64
	RxQueueDropBytes         uint64 // Visible dropped inner payload bytes.
	QUICDrops                uint64
	ICMPPacketTooBig         uint64
	Reconnects               uint64
	SessionStarts            uint64
	SessionFailures          uint64
	TxQueuePackets           int64
	TxQueueBytes             int64 // Queued payload-storage charge.
	RxQueuePackets           int64
	RxQueueBytes             int64 // Queued payload-storage charge.
	InnerMTU                 int64
	RTTNanos                 int64
	CWNDBytes                int64
	PacketsLost              uint64
	BytesLost                uint64
	GSOEnabled               bool
	UDPSendCalls             uint64
	UDPGSOSends              uint64
	UDPGSOSegments           uint64
	UDPGSOPayloadBytes       uint64
	UDPGSOSegmentSizeBytes   uint64
	ReceiveOwnedAdoptions    uint64
	ReceiveOwnedRejects      uint64
	ReceiveFallbackCopies    uint64
	ReceiveFallbackCopyBytes uint64
	FECShardsSent            uint64
	FECPacketsRecovered      uint64
	PriorityPacketsSent      uint64
	PriorityDuplicatesSent   uint64
	StaleDrops               uint64
	ECNMarked                uint64
	QUICDatagram             QUICDatagramMetricsSnapshot
	HTTP3Datagram            HTTP3DatagramMetricsSnapshot
	CONNECTIPDatagram        CONNECTIPDatagramMetricsSnapshot
	Active                   bool
}

// DatagramQueueMetricsSnapshot is a current-session queue gauge snapshot.
// High-water values cover only the currently bound session and reset to zero
// when it ends.
type DatagramQueueMetricsSnapshot struct {
	Packets              uint64
	Bytes                uint64
	HighWaterPackets     uint64
	HighWaterBytes       uint64
	OldestAgeNanoseconds uint64
}

// QUICDatagramMetricsSnapshot combines process-lifetime counters with queue
// gauges for the currently active QUIC session.
type QUICDatagramMetricsSnapshot struct {
	SendSubmitted uint64
	// SendQueueFullWaitEvents is backpressure, not a packet drop counter.
	SendQueueFullWaitEvents       uint64
	PacketsWithDatagrams          uint64
	DatagramFramesPacked          uint64
	SendCopiedBytes               uint64
	SendCopyAllocations           uint64
	OwnedSubmitted                uint64
	OwnedSerializationReleases    uint64
	OwnedAbandonmentReleases      uint64
	ReceiveAccepted               uint64
	ReceiveQueueOverflowDrops     uint64
	ReceiveQueueOverflowDropBytes uint64
	ReceiveQueueClosedDrops       uint64
	ReceiveQueueClosedDropBytes   uint64
	ReceiveQueueCloseCopies       uint64
	ReceiveQueueCloseCopyBytes    uint64
	ReceiveCopiedBytes            uint64
	ReceiveCopyOperations         uint64
	ReceiveAllocatorAcquired      uint64
	ReceiveAllocatorReleased      uint64
	ReceiveAllocatorOutstanding   uint64
	ReceiveAllocatorHighWater     uint64
	ReceiveAllocatorFallbacks     uint64
	ReceiveAllocatorDiscards      uint64
	ReceiveAllocatorDiscardBytes  uint64
	ReceiveOwnedDelivered         uint64
	ReceiveLegacyCopiedBytes      uint64
	ReceiveLegacyCopyAllocations  uint64
	ReceiveQueueOwnedReleases     uint64
	PackerFitDrops                uint64
	PackerFitDropBytes            uint64
	PackerBatchLimitRetains       uint64
	PackerBatchLimitRetainBytes   uint64
	PackerPeekLimitDrops          uint64
	PackerPeekLimitDropBytes      uint64
	SendQueueCloseAbandoned       uint64
	SendQueueCloseAbandonedBytes  uint64
	SendQueue                     DatagramQueueMetricsSnapshot
	ReceiveQueue                  DatagramQueueMetricsSnapshot
}

// HTTP3DatagramMetricsSnapshot combines process-lifetime counters with the
// currently active request stream's HTTP Datagram receive queue gauges.
type HTTP3DatagramMetricsSnapshot struct {
	ReceiveAccepted               uint64
	ReceiveQueueOverflowDrops     uint64
	ReceiveQueueOverflowDropBytes uint64
	ReceiveQueueClosedDrops       uint64
	ReceiveQueueClosedDropBytes   uint64
	ReceiveDirectActive           bool
	ReceiveDirectBatches          uint64
	ReceiveDirectDatagrams        uint64
	ReceiveDirectBytes            uint64
	ReceiveDirectClosedDrops      uint64
	ReceiveDirectClosedDropBytes  uint64
	ReceiveOwnedDirectActive      bool
	ReceiveOwnedDirectBatches     uint64
	ReceiveOwnedDirectDatagrams   uint64
	ReceiveOwnedDirectBytes       uint64
	ReceiveLegacyCopiedBytes      uint64
	ReceiveLegacyCopyAllocations  uint64
	ReceiveQueueCloseCopies       uint64
	ReceiveQueueCloseCopyBytes    uint64
	ReceiveQueue                  DatagramQueueMetricsSnapshot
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

func (m *Metrics) bindReceivePool(pool *transport.PacketPool) {
	if m != nil && pool != nil {
		m.receivePool.Store(pool)
	}
}

func (m *Metrics) bindPeerRXQueue(id transport.PeerID, peer *PeerMetrics, queue *transport.PacketQueue) *packetQueueGaugeBinding {
	if peer == nil {
		return nil
	}
	return m.bindDedicatedQueueGauge(id, peer, queue, nil, &peer.rxQueue)
}

// bindPeerDatagramGauges excludes overflow peers so a process-lifetime
// aggregate never retains one arbitrary session as its current gauge source.
func (m *Metrics) bindPeerDatagramGauges(id transport.PeerID, peer *PeerMetrics) *datagramSessionGaugeBinding {
	if m == nil || peer == nil {
		return nil
	}
	m.mu.RLock()
	dedicated := m.peers[id] == peer
	m.mu.RUnlock()
	if !dedicated {
		return nil
	}
	return peer.datagramGauges.bind()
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
	if pool := m.receivePool.Load(); pool != nil {
		snapshot.ReceiveBufferPool = pool.ReceiveBufferStats()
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
	quicDatagram, http3Datagram := p.datagramCounterSnapshot()
	datagramGauges := p.datagramGauges.snapshot()
	quicDatagram.SendQueue = exportDatagramQueueGauge(datagramGauges.quicSend)
	quicDatagram.ReceiveQueue = exportDatagramQueueGauge(datagramGauges.quicReceive)
	http3Datagram.ReceiveQueue = exportDatagramQueueGauge(datagramGauges.http3Receive)
	http3Datagram.ReceiveDirectActive = datagramGauges.http3ReceiveDirectActive
	http3Datagram.ReceiveOwnedDirectActive = datagramGauges.http3ReceiveOwnedDirectActive
	boundOutstanding := p.receiveLeaseOutstanding.Load()
	quicDatagram.ReceiveAllocatorOutstanding = saturatingMetricAdd(datagramGauges.quicReceiveAllocatorOutstanding, boundOutstanding)
	quicDatagram.ReceiveAllocatorHighWater = max(
		datagramGauges.quicReceiveAllocatorHighWater,
		p.receiveLeaseHighWater.Load(),
		quicDatagram.ReceiveAllocatorOutstanding,
	)
	return PeerMetricsSnapshot{
		PeerID:                   id,
		TxPackets:                p.txPackets.Load(),
		TxBytes:                  p.txBytes.Load(),
		RxPackets:                p.rxPackets.Load(),
		RxBytes:                  p.rxBytes.Load(),
		OuterTXPackets:           p.outerTXPackets.Load(),
		OuterTXBytes:             p.outerTXBytes.Load(),
		OuterRXPackets:           p.outerRXPackets.Load(),
		OuterRXBytes:             p.outerRXBytes.Load(),
		TxQueueDrops:             p.txQueueDrops.Load(),
		TxQueueDropBytes:         p.txQueueDropBytes.Load(),
		RxQueueDrops:             p.rxQueueDrops.Load(),
		RxQueueDropBytes:         p.rxQueueDropBytes.Load(),
		QUICDrops:                p.quicDrops.Load(),
		ICMPPacketTooBig:         p.icmpPacketTooBig.Load(),
		Reconnects:               p.reconnects.Load(),
		SessionStarts:            p.sessionStarts.Load(),
		SessionFailures:          p.sessionFailures.Load(),
		TxQueuePackets:           txQueuePackets,
		TxQueueBytes:             txQueueBytes,
		RxQueuePackets:           rxQueuePackets,
		RxQueueBytes:             rxQueueBytes,
		InnerMTU:                 p.innerMTU.Load(),
		RTTNanos:                 p.rttNanos.Load(),
		CWNDBytes:                p.cwndBytes.Load(),
		PacketsLost:              p.packetsLost.Load(),
		BytesLost:                p.bytesLost.Load(),
		GSOEnabled:               datagramGauges.quicGSOEnabled,
		UDPSendCalls:             p.udpSendCalls.Load(),
		UDPGSOSends:              p.udpGSOSends.Load(),
		UDPGSOSegments:           p.udpGSOSegments.Load(),
		UDPGSOPayloadBytes:       p.udpGSOPayloadBytes.Load(),
		UDPGSOSegmentSizeBytes:   p.udpGSOSegmentSizeBytes.Load(),
		ReceiveOwnedAdoptions:    p.receiveOwnedAdoptions.Load(),
		ReceiveOwnedRejects:      p.receiveOwnedRejects.Load(),
		ReceiveFallbackCopies:    p.receiveFallbackCopies.Load(),
		ReceiveFallbackCopyBytes: p.receiveFallbackCopyBytes.Load(),
		FECShardsSent:            p.fecShardsSent.Load(),
		FECPacketsRecovered:      p.fecPacketsRecovered.Load(),
		PriorityPacketsSent:      p.priorityPacketsSent.Load(),
		PriorityDuplicatesSent:   p.priorityDuplicatesSent.Load(),
		StaleDrops:               p.staleDrops.Load(),
		ECNMarked:                p.ecnMarked.Load(),
		QUICDatagram:             quicDatagram,
		HTTP3Datagram:            http3Datagram,
		CONNECTIPDatagram:        p.connectIPDatagramCounterSnapshot(),
		Active:                   p.active.Load(),
	}
}

func (p *PeerMetrics) counterSnapshot() PeerMetricsSnapshot {
	if p == nil {
		return PeerMetricsSnapshot{}
	}
	quicDatagram, http3Datagram := p.datagramCounterSnapshot()
	return PeerMetricsSnapshot{
		TxPackets:                p.txPackets.Load(),
		TxBytes:                  p.txBytes.Load(),
		RxPackets:                p.rxPackets.Load(),
		RxBytes:                  p.rxBytes.Load(),
		OuterTXPackets:           p.outerTXPackets.Load(),
		OuterTXBytes:             p.outerTXBytes.Load(),
		OuterRXPackets:           p.outerRXPackets.Load(),
		OuterRXBytes:             p.outerRXBytes.Load(),
		TxQueueDrops:             p.txQueueDrops.Load(),
		TxQueueDropBytes:         p.txQueueDropBytes.Load(),
		RxQueueDrops:             p.rxQueueDrops.Load(),
		RxQueueDropBytes:         p.rxQueueDropBytes.Load(),
		QUICDrops:                p.quicDrops.Load(),
		ICMPPacketTooBig:         p.icmpPacketTooBig.Load(),
		Reconnects:               p.reconnects.Load(),
		SessionStarts:            p.sessionStarts.Load(),
		SessionFailures:          p.sessionFailures.Load(),
		PacketsLost:              p.packetsLost.Load(),
		BytesLost:                p.bytesLost.Load(),
		UDPSendCalls:             p.udpSendCalls.Load(),
		UDPGSOSends:              p.udpGSOSends.Load(),
		UDPGSOSegments:           p.udpGSOSegments.Load(),
		UDPGSOPayloadBytes:       p.udpGSOPayloadBytes.Load(),
		UDPGSOSegmentSizeBytes:   p.udpGSOSegmentSizeBytes.Load(),
		ReceiveOwnedAdoptions:    p.receiveOwnedAdoptions.Load(),
		ReceiveOwnedRejects:      p.receiveOwnedRejects.Load(),
		ReceiveFallbackCopies:    p.receiveFallbackCopies.Load(),
		ReceiveFallbackCopyBytes: p.receiveFallbackCopyBytes.Load(),
		FECShardsSent:            p.fecShardsSent.Load(),
		FECPacketsRecovered:      p.fecPacketsRecovered.Load(),
		PriorityPacketsSent:      p.priorityPacketsSent.Load(),
		PriorityDuplicatesSent:   p.priorityDuplicatesSent.Load(),
		StaleDrops:               p.staleDrops.Load(),
		ECNMarked:                p.ecnMarked.Load(),
		QUICDatagram:             quicDatagram,
		HTTP3Datagram:            http3Datagram,
		CONNECTIPDatagram:        p.connectIPDatagramCounterSnapshot(),
	}
}

func (p *PeerMetrics) datagramCounterSnapshot() (QUICDatagramMetricsSnapshot, HTTP3DatagramMetricsSnapshot) {
	if p == nil {
		return QUICDatagramMetricsSnapshot{}, HTTP3DatagramMetricsSnapshot{}
	}
	quicSnapshot := QUICDatagramMetricsSnapshot{
		SendSubmitted:                 p.quicDatagram.sendSubmitted.Load(),
		SendQueueFullWaitEvents:       p.quicDatagram.sendQueueFullWaitEvents.Load(),
		PacketsWithDatagrams:          p.quicDatagram.packetsWithDatagrams.Load(),
		DatagramFramesPacked:          p.quicDatagram.datagramFramesPacked.Load(),
		SendCopiedBytes:               p.quicDatagram.sendCopiedBytes.Load(),
		SendCopyAllocations:           p.quicDatagram.sendCopyAllocations.Load(),
		OwnedSubmitted:                p.quicDatagram.ownedSubmitted.Load(),
		OwnedSerializationReleases:    p.quicDatagram.ownedSerializationReleases.Load(),
		OwnedAbandonmentReleases:      p.quicDatagram.ownedAbandonmentReleases.Load(),
		ReceiveAccepted:               p.quicDatagram.receiveAccepted.Load(),
		ReceiveQueueOverflowDrops:     p.quicDatagram.receiveQueueOverflowDrops.Load(),
		ReceiveQueueOverflowDropBytes: p.quicDatagram.receiveQueueOverflowDropBytes.Load(),
		ReceiveQueueClosedDrops:       p.quicDatagram.receiveQueueClosedDrops.Load(),
		ReceiveQueueClosedDropBytes:   p.quicDatagram.receiveQueueClosedDropBytes.Load(),
		ReceiveQueueCloseCopies:       p.quicDatagram.receiveQueueCloseCopies.Load(),
		ReceiveQueueCloseCopyBytes:    p.quicDatagram.receiveQueueCloseCopyBytes.Load(),
		ReceiveCopiedBytes:            p.quicDatagram.receiveCopiedBytes.Load(),
		ReceiveCopyOperations:         p.quicDatagram.receiveCopyOperations.Load(),
		ReceiveAllocatorAcquired:      p.quicDatagram.receiveAllocatorAcquired.Load(),
		ReceiveAllocatorReleased:      p.quicDatagram.receiveAllocatorReleased.Load(),
		ReceiveAllocatorFallbacks:     p.quicDatagram.receiveAllocatorFallbacks.Load(),
		ReceiveAllocatorDiscards:      p.quicDatagram.receiveAllocatorDiscards.Load(),
		ReceiveAllocatorDiscardBytes:  p.quicDatagram.receiveAllocatorDiscardBytes.Load(),
		ReceiveOwnedDelivered:         p.quicDatagram.receiveOwnedDelivered.Load(),
		ReceiveLegacyCopiedBytes:      p.quicDatagram.receiveLegacyCopiedBytes.Load(),
		ReceiveLegacyCopyAllocations:  p.quicDatagram.receiveLegacyCopyAllocations.Load(),
		ReceiveQueueOwnedReleases:     p.quicDatagram.receiveQueueOwnedReleases.Load(),
		PackerFitDrops:                p.quicDatagram.packerFitDrops.Load(),
		PackerFitDropBytes:            p.quicDatagram.packerFitDropBytes.Load(),
		PackerBatchLimitRetains:       p.quicDatagram.packerBatchLimitRetains.Load(),
		PackerBatchLimitRetainBytes:   p.quicDatagram.packerBatchLimitRetainBytes.Load(),
		PackerPeekLimitDrops:          p.quicDatagram.packerPeekLimitDrops.Load(),
		PackerPeekLimitDropBytes:      p.quicDatagram.packerPeekLimitDropBytes.Load(),
		SendQueueCloseAbandoned:       p.quicDatagram.sendQueueCloseAbandoned.Load(),
		SendQueueCloseAbandonedBytes:  p.quicDatagram.sendQueueCloseAbandonedBytes.Load(),
	}
	http3Snapshot := HTTP3DatagramMetricsSnapshot{
		ReceiveAccepted:               p.http3Datagram.receiveAccepted.Load(),
		ReceiveQueueOverflowDrops:     p.http3Datagram.receiveQueueOverflowDrops.Load(),
		ReceiveQueueOverflowDropBytes: p.http3Datagram.receiveQueueOverflowDropBytes.Load(),
		ReceiveQueueClosedDrops:       p.http3Datagram.receiveQueueClosedDrops.Load(),
		ReceiveQueueClosedDropBytes:   p.http3Datagram.receiveQueueClosedDropBytes.Load(),
		ReceiveDirectBatches:          p.http3Datagram.receiveDirectBatches.Load(),
		ReceiveDirectDatagrams:        p.http3Datagram.receiveDirectDatagrams.Load(),
		ReceiveDirectBytes:            p.http3Datagram.receiveDirectBytes.Load(),
		ReceiveDirectClosedDrops:      p.http3Datagram.receiveDirectClosedDrops.Load(),
		ReceiveDirectClosedDropBytes:  p.http3Datagram.receiveDirectClosedDropBytes.Load(),
		ReceiveOwnedDirectBatches:     p.http3Datagram.receiveOwnedDirectBatches.Load(),
		ReceiveOwnedDirectDatagrams:   p.http3Datagram.receiveOwnedDirectDatagrams.Load(),
		ReceiveOwnedDirectBytes:       p.http3Datagram.receiveOwnedDirectBytes.Load(),
		ReceiveLegacyCopiedBytes:      p.http3Datagram.receiveLegacyCopiedBytes.Load(),
		ReceiveLegacyCopyAllocations:  p.http3Datagram.receiveLegacyCopyAllocations.Load(),
		ReceiveQueueCloseCopies:       p.http3Datagram.receiveQueueCloseCopies.Load(),
		ReceiveQueueCloseCopyBytes:    p.http3Datagram.receiveQueueCloseCopyBytes.Load(),
	}
	return quicSnapshot, http3Snapshot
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

func exportDatagramQueueGauge(gauge datagramQueueGaugeSnapshot) DatagramQueueMetricsSnapshot {
	return DatagramQueueMetricsSnapshot{
		Packets:              gauge.packets,
		Bytes:                gauge.bytes,
		HighWaterPackets:     gauge.highWaterPackets,
		HighWaterBytes:       gauge.highWaterBytes,
		OldestAgeNanoseconds: gauge.oldestAgeNanoseconds,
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
	p.datagramGauges.reset()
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
	pool := snapshot.ReceiveBufferPool
	if _, err := fmt.Fprintf(writer, "hysteriaguard_auth_failures_total %d\nhysteriaguard_auth_limited_total %d\n"+
		"hysteriaguard_receive_buffer_acquired_total %d\nhysteriaguard_receive_buffer_released_total %d\n"+
		"hysteriaguard_receive_buffer_budget_rejects_total %d\nhysteriaguard_receive_buffer_budget_bytes %d\n"+
		"hysteriaguard_receive_buffer_live_bytes %d\nhysteriaguard_receive_buffer_cached_bytes %d\n"+
		"hysteriaguard_receive_buffer_retained_bytes %d\nhysteriaguard_receive_buffer_live_high_water_bytes %d\n"+
		"hysteriaguard_receive_buffer_retained_high_water_bytes %d\n",
		snapshot.AuthFailures, snapshot.AuthLimited, pool.Acquired, pool.Released, pool.BudgetRejects,
		pool.BudgetBytes, pool.LiveBytes, pool.CachedBytes, pool.RetainedBytes,
		pool.LiveHighWaterBytes, pool.RetainedHighWaterBytes); err != nil {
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
		{"udp_send_calls_total", peer.UDPSendCalls},
		{"udp_gso_sends_total", peer.UDPGSOSends},
		{"udp_gso_segments_total", peer.UDPGSOSegments},
		{"udp_gso_payload_bytes_total", peer.UDPGSOPayloadBytes},
		{"udp_gso_segment_size_bytes_total", peer.UDPGSOSegmentSizeBytes},
		{"receive_owned_adoptions_total", peer.ReceiveOwnedAdoptions},
		{"receive_owned_rejects_total", peer.ReceiveOwnedRejects},
		{"receive_fallback_copies_total", peer.ReceiveFallbackCopies},
		{"receive_fallback_copy_bytes_total", peer.ReceiveFallbackCopyBytes},
		{"fec_shards_sent_total", peer.FECShardsSent},
		{"fec_packets_recovered_total", peer.FECPacketsRecovered},
		{"priority_packets_sent_total", peer.PriorityPacketsSent},
		{"priority_duplicates_sent_total", peer.PriorityDuplicatesSent},
		{"stale_drops_total", peer.StaleDrops},
		{"ecn_marked_total", peer.ECNMarked},
		// DATAGRAM counter inventory. Keep this list explicit so additions can't
		// accidentally acquire gauge naming or unbounded labels.
		{"quic_datagram_send_submitted_total", peer.QUICDatagram.SendSubmitted},
		{"quic_datagram_send_queue_full_wait_events_total", peer.QUICDatagram.SendQueueFullWaitEvents},
		{"quic_datagram_packets_with_datagrams_total", peer.QUICDatagram.PacketsWithDatagrams},
		{"quic_datagram_frames_packed_total", peer.QUICDatagram.DatagramFramesPacked},
		{"quic_datagram_send_copied_bytes_total", peer.QUICDatagram.SendCopiedBytes},
		{"quic_datagram_send_copy_allocations_total", peer.QUICDatagram.SendCopyAllocations},
		{"quic_datagram_owned_submitted_total", peer.QUICDatagram.OwnedSubmitted},
		{"quic_datagram_owned_serialization_releases_total", peer.QUICDatagram.OwnedSerializationReleases},
		{"quic_datagram_owned_abandonment_releases_total", peer.QUICDatagram.OwnedAbandonmentReleases},
		{"quic_datagram_receive_accepted_total", peer.QUICDatagram.ReceiveAccepted},
		{"quic_datagram_receive_queue_overflow_drops_total", peer.QUICDatagram.ReceiveQueueOverflowDrops},
		{"quic_datagram_receive_queue_overflow_drop_bytes_total", peer.QUICDatagram.ReceiveQueueOverflowDropBytes},
		{"quic_datagram_receive_queue_closed_drops_total", peer.QUICDatagram.ReceiveQueueClosedDrops},
		{"quic_datagram_receive_queue_closed_drop_bytes_total", peer.QUICDatagram.ReceiveQueueClosedDropBytes},
		{"quic_datagram_receive_queue_close_copies_total", peer.QUICDatagram.ReceiveQueueCloseCopies},
		{"quic_datagram_receive_queue_close_copy_bytes_total", peer.QUICDatagram.ReceiveQueueCloseCopyBytes},
		{"quic_datagram_receive_copied_bytes_total", peer.QUICDatagram.ReceiveCopiedBytes},
		{"quic_datagram_receive_copy_operations_total", peer.QUICDatagram.ReceiveCopyOperations},
		{"quic_datagram_receive_allocator_acquired_total", peer.QUICDatagram.ReceiveAllocatorAcquired},
		{"quic_datagram_receive_allocator_released_total", peer.QUICDatagram.ReceiveAllocatorReleased},
		{"quic_datagram_receive_allocator_fallbacks_total", peer.QUICDatagram.ReceiveAllocatorFallbacks},
		{"quic_datagram_receive_allocator_discards_total", peer.QUICDatagram.ReceiveAllocatorDiscards},
		{"quic_datagram_receive_allocator_discard_bytes_total", peer.QUICDatagram.ReceiveAllocatorDiscardBytes},
		{"quic_datagram_receive_owned_delivered_total", peer.QUICDatagram.ReceiveOwnedDelivered},
		{"quic_datagram_receive_legacy_copied_bytes_total", peer.QUICDatagram.ReceiveLegacyCopiedBytes},
		{"quic_datagram_receive_legacy_copy_allocations_total", peer.QUICDatagram.ReceiveLegacyCopyAllocations},
		{"quic_datagram_receive_queue_owned_releases_total", peer.QUICDatagram.ReceiveQueueOwnedReleases},
		{"quic_datagram_packer_fit_drops_total", peer.QUICDatagram.PackerFitDrops},
		{"quic_datagram_packer_fit_drop_bytes_total", peer.QUICDatagram.PackerFitDropBytes},
		{"quic_datagram_packer_batch_limit_retains_total", peer.QUICDatagram.PackerBatchLimitRetains},
		{"quic_datagram_packer_batch_limit_retain_bytes_total", peer.QUICDatagram.PackerBatchLimitRetainBytes},
		{"quic_datagram_packer_peek_limit_drops_total", peer.QUICDatagram.PackerPeekLimitDrops},
		{"quic_datagram_packer_peek_limit_drop_bytes_total", peer.QUICDatagram.PackerPeekLimitDropBytes},
		{"quic_datagram_send_queue_close_abandoned_total", peer.QUICDatagram.SendQueueCloseAbandoned},
		{"quic_datagram_send_queue_close_abandoned_bytes_total", peer.QUICDatagram.SendQueueCloseAbandonedBytes},
		{"http3_datagram_receive_accepted_total", peer.HTTP3Datagram.ReceiveAccepted},
		{"http3_datagram_receive_queue_overflow_drops_total", peer.HTTP3Datagram.ReceiveQueueOverflowDrops},
		{"http3_datagram_receive_queue_overflow_drop_bytes_total", peer.HTTP3Datagram.ReceiveQueueOverflowDropBytes},
		{"http3_datagram_receive_queue_closed_drops_total", peer.HTTP3Datagram.ReceiveQueueClosedDrops},
		{"http3_datagram_receive_queue_closed_drop_bytes_total", peer.HTTP3Datagram.ReceiveQueueClosedDropBytes},
		{"http3_datagram_receive_direct_batches_total", peer.HTTP3Datagram.ReceiveDirectBatches},
		{"http3_datagram_receive_direct_datagrams_total", peer.HTTP3Datagram.ReceiveDirectDatagrams},
		{"http3_datagram_receive_direct_bytes_total", peer.HTTP3Datagram.ReceiveDirectBytes},
		{"http3_datagram_receive_direct_closed_drops_total", peer.HTTP3Datagram.ReceiveDirectClosedDrops},
		{"http3_datagram_receive_direct_closed_drop_bytes_total", peer.HTTP3Datagram.ReceiveDirectClosedDropBytes},
		{"http3_datagram_receive_owned_direct_batches_total", peer.HTTP3Datagram.ReceiveOwnedDirectBatches},
		{"http3_datagram_receive_owned_direct_datagrams_total", peer.HTTP3Datagram.ReceiveOwnedDirectDatagrams},
		{"http3_datagram_receive_owned_direct_bytes_total", peer.HTTP3Datagram.ReceiveOwnedDirectBytes},
		{"http3_datagram_receive_legacy_copied_bytes_total", peer.HTTP3Datagram.ReceiveLegacyCopiedBytes},
		{"http3_datagram_receive_legacy_copy_allocations_total", peer.HTTP3Datagram.ReceiveLegacyCopyAllocations},
		{"http3_datagram_receive_queue_close_copies_total", peer.HTTP3Datagram.ReceiveQueueCloseCopies},
		{"http3_datagram_receive_queue_close_copy_bytes_total", peer.HTTP3Datagram.ReceiveQueueCloseCopyBytes},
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
	directActive := uint64(0)
	if peer.HTTP3Datagram.ReceiveDirectActive {
		directActive = 1
	}
	ownedDirectActive := uint64(0)
	if peer.HTTP3Datagram.ReceiveOwnedDirectActive {
		ownedDirectActive = 1
	}
	datagramGauges := []struct {
		name  string
		value uint64
	}{
		// DATAGRAM gauge inventory. High-water marks are scoped to the active
		// session and therefore intentionally don't use the _total suffix.
		{"quic_datagram_send_queue_packets", peer.QUICDatagram.SendQueue.Packets},
		{"quic_datagram_send_queue_bytes", peer.QUICDatagram.SendQueue.Bytes},
		{"quic_datagram_send_queue_high_water_packets", peer.QUICDatagram.SendQueue.HighWaterPackets},
		{"quic_datagram_send_queue_high_water_bytes", peer.QUICDatagram.SendQueue.HighWaterBytes},
		{"quic_datagram_send_queue_oldest_age_nanoseconds", peer.QUICDatagram.SendQueue.OldestAgeNanoseconds},
		{"quic_datagram_receive_queue_packets", peer.QUICDatagram.ReceiveQueue.Packets},
		{"quic_datagram_receive_queue_bytes", peer.QUICDatagram.ReceiveQueue.Bytes},
		{"quic_datagram_receive_queue_high_water_packets", peer.QUICDatagram.ReceiveQueue.HighWaterPackets},
		{"quic_datagram_receive_queue_high_water_bytes", peer.QUICDatagram.ReceiveQueue.HighWaterBytes},
		{"quic_datagram_receive_queue_oldest_age_nanoseconds", peer.QUICDatagram.ReceiveQueue.OldestAgeNanoseconds},
		{"quic_datagram_receive_allocator_outstanding", peer.QUICDatagram.ReceiveAllocatorOutstanding},
		{"quic_datagram_receive_allocator_high_water", peer.QUICDatagram.ReceiveAllocatorHighWater},
		{"http3_datagram_receive_queue_packets", peer.HTTP3Datagram.ReceiveQueue.Packets},
		{"http3_datagram_receive_queue_bytes", peer.HTTP3Datagram.ReceiveQueue.Bytes},
		{"http3_datagram_receive_queue_high_water_packets", peer.HTTP3Datagram.ReceiveQueue.HighWaterPackets},
		{"http3_datagram_receive_queue_high_water_bytes", peer.HTTP3Datagram.ReceiveQueue.HighWaterBytes},
		{"http3_datagram_receive_queue_oldest_age_nanoseconds", peer.HTTP3Datagram.ReceiveQueue.OldestAgeNanoseconds},
		{"http3_datagram_receive_direct_active", directActive},
		{"http3_datagram_receive_owned_direct_active", ownedDirectActive},
	}
	for _, gauge := range datagramGauges {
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
