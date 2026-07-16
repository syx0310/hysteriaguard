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
	defaultMaxMetricPeers = 4096
	maximumMetricPeers    = 65_536
)

var ErrInvalidMetricsLimit = errors.New("invalid peer metrics limit")

// Metrics owns process-lifetime counters and a hard-bounded set of per-peer
// gauges. Managers retire removed peers after their workers have quiesced.
type Metrics struct {
	authFailures atomic.Uint64
	authLimited  atomic.Uint64

	mu       sync.RWMutex
	maxPeers int
	peers    map[transport.PeerID]*PeerMetrics
	overflow PeerMetrics
}

type PeerMetrics struct {
	txPackets        atomic.Uint64
	txBytes          atomic.Uint64
	rxPackets        atomic.Uint64
	rxBytes          atomic.Uint64
	txQueueDrops     atomic.Uint64
	txQueueDropBytes atomic.Uint64
	rxQueueDrops     atomic.Uint64
	rxQueueDropBytes atomic.Uint64
	quicDrops        atomic.Uint64
	icmpPacketTooBig atomic.Uint64
	reconnects       atomic.Uint64
	sessionStarts    atomic.Uint64
	sessionFailures  atomic.Uint64
	txQueueBytes     atomic.Int64
	rxQueueBytes     atomic.Int64
	innerMTU         atomic.Int64
	rttNanos         atomic.Int64
	packetsLost      atomic.Uint64
	bytesLost        atomic.Uint64
	active           atomic.Bool
}

type MetricsSnapshot struct {
	AuthFailures uint64
	AuthLimited  uint64
	Peers        []PeerMetricsSnapshot
}

type PeerMetricsSnapshot struct {
	PeerID           transport.PeerID
	TxPackets        uint64
	TxBytes          uint64
	RxPackets        uint64
	RxBytes          uint64
	TxQueueDrops     uint64
	TxQueueDropBytes uint64
	RxQueueDrops     uint64
	RxQueueDropBytes uint64
	QUICDrops        uint64
	ICMPPacketTooBig uint64
	Reconnects       uint64
	SessionStarts    uint64
	SessionFailures  uint64
	TxQueueBytes     int64
	RxQueueBytes     int64
	InnerMTU         int64
	RTTNanos         int64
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
			peer = &m.overflow
		} else {
			peer = new(PeerMetrics)
			m.peers[id] = peer
		}
	}
	m.mu.Unlock()
	return peer
}

// RetirePeer removes label state after no worker can retain or update the
// returned PeerMetrics pointer. Global authentication counters are unaffected.
func (m *Metrics) RetirePeer(id transport.PeerID) {
	if m == nil {
		return
	}
	m.mu.Lock()
	delete(m.peers, id)
	m.mu.Unlock()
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
	m.mu.RUnlock()
	sort.Slice(snapshot.Peers, func(first, second int) bool {
		return string(snapshot.Peers[first].PeerID[:]) < string(snapshot.Peers[second].PeerID[:])
	})
	return snapshot
}

func (m *Metrics) Snapshot() MetricsSnapshot { return m.snapshot() }

func (p *PeerMetrics) snapshot(id transport.PeerID) PeerMetricsSnapshot {
	return PeerMetricsSnapshot{
		PeerID:           id,
		TxPackets:        p.txPackets.Load(),
		TxBytes:          p.txBytes.Load(),
		RxPackets:        p.rxPackets.Load(),
		RxBytes:          p.rxBytes.Load(),
		TxQueueDrops:     p.txQueueDrops.Load(),
		TxQueueDropBytes: p.txQueueDropBytes.Load(),
		RxQueueDrops:     p.rxQueueDrops.Load(),
		RxQueueDropBytes: p.rxQueueDropBytes.Load(),
		QUICDrops:        p.quicDrops.Load(),
		ICMPPacketTooBig: p.icmpPacketTooBig.Load(),
		Reconnects:       p.reconnects.Load(),
		SessionStarts:    p.sessionStarts.Load(),
		SessionFailures:  p.sessionFailures.Load(),
		TxQueueBytes:     p.txQueueBytes.Load(),
		RxQueueBytes:     p.rxQueueBytes.Load(),
		InnerMTU:         p.innerMTU.Load(),
		RTTNanos:         p.rttNanos.Load(),
		PacketsLost:      p.packetsLost.Load(),
		BytesLost:        p.bytesLost.Load(),
		Active:           p.active.Load(),
	}
}

// WritePrometheus writes a deterministic text exposition snapshot. Peer IDs
// are canonical base64url values and contain no user-controlled label syntax.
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
		values := []struct {
			name  string
			value uint64
		}{
			{"tx_packets_total", peer.TxPackets},
			{"tx_bytes_total", peer.TxBytes},
			{"rx_packets_total", peer.RxPackets},
			{"rx_bytes_total", peer.RxBytes},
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
			{"rx_queue_bytes", peer.RxQueueBytes},
			{"inner_mtu_bytes", peer.InnerMTU},
			{"rtt_nanoseconds", peer.RTTNanos},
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
		if _, err := fmt.Fprintf(writer, "hysteriaguard_peer_session_active{peer_id=%q} %d\n", label, active); err != nil {
			return err
		}
	}
	return nil
}
