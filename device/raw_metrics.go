/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 HysteriaGuard Authors. All Rights Reserved.
 */

package device

import "sync/atomic"

// RawDeviceMetricsSnapshot separates the final RawDevice inbound queue from
// transport receive queues. Byte counters report visible inner payload bytes;
// queue gauges report Packet storage charges used to enforce the byte bound.
// Rejected inputs had no transferable ownership and are excluded from Dropped.
// TailDropped inputs transferred ownership but were not admitted and therefore
// are excluded from Accepted.
// TUN counters account packets after final generation and device-state checks.
// Consumed means accepted by tun.Device, not necessarily delivered by the
// kernel; WriteDropped is only a known tail from a nil-error short write;
// Ambiguous retains whole batches whose error result cannot be split.
type RawDeviceMetricsSnapshot struct {
	InboundQueueAcceptedPackets    uint64
	InboundQueueAcceptedBytes      uint64
	InboundQueueDroppedPackets     uint64
	InboundQueueDroppedBytes       uint64
	InboundQueueTailDroppedPackets uint64
	InboundQueueTailDroppedBytes   uint64
	// Deprecated: the inbound queue preserves residents under pressure. This
	// compatibility field is always zero; use InboundQueueTailDroppedPackets.
	InboundQueueEvictedPackets uint64
	// Deprecated: the inbound queue preserves residents under pressure. This
	// compatibility field is always zero; use InboundQueueTailDroppedBytes.
	InboundQueueEvictedBytes      uint64
	InboundQueueOversizePackets   uint64
	InboundQueueOversizeBytes     uint64
	InboundQueueClosedPackets     uint64
	InboundQueueClosedBytes       uint64
	InboundQueueNotRunningPackets uint64
	InboundQueueNotRunningBytes   uint64
	InboundQueueLifecyclePackets  uint64
	InboundQueueLifecycleBytes    uint64
	InboundQueueRejectedPackets   uint64
	InboundQueueRejectedBytes     uint64
	InboundQueuePackets           uint64
	InboundQueueBytes             uint64
	InboundQueueHighWaterPackets  uint64
	InboundQueueHighWaterBytes    uint64
	TUNRejectedPackets            uint64
	TUNRejectedBytes              uint64
	TUNStalePackets               uint64
	TUNStaleBytes                 uint64
	TUNNotRunningPackets          uint64
	TUNNotRunningBytes            uint64
	TUNWriteDroppedPackets        uint64
	TUNWriteDroppedBytes          uint64
	TUNWriteAmbiguousPackets      uint64
	TUNWriteAmbiguousBytes        uint64
	TUNConsumedPackets            uint64
	TUNConsumedBytes              uint64
}

type rawDeviceMetrics struct {
	inboundQueueAcceptedPackets    atomic.Uint64
	inboundQueueAcceptedBytes      atomic.Uint64
	inboundQueueDroppedPackets     atomic.Uint64
	inboundQueueDroppedBytes       atomic.Uint64
	inboundQueueTailDroppedPackets atomic.Uint64
	inboundQueueTailDroppedBytes   atomic.Uint64
	inboundQueueOversizePackets    atomic.Uint64
	inboundQueueOversizeBytes      atomic.Uint64
	inboundQueueClosedPackets      atomic.Uint64
	inboundQueueClosedBytes        atomic.Uint64
	inboundQueueNotRunningPackets  atomic.Uint64
	inboundQueueNotRunningBytes    atomic.Uint64
	inboundQueueLifecyclePackets   atomic.Uint64
	inboundQueueLifecycleBytes     atomic.Uint64
	inboundQueueRejectedPackets    atomic.Uint64
	inboundQueueRejectedBytes      atomic.Uint64
	tunRejectedPackets             atomic.Uint64
	tunRejectedBytes               atomic.Uint64
	tunStalePackets                atomic.Uint64
	tunStaleBytes                  atomic.Uint64
	tunNotRunningPackets           atomic.Uint64
	tunNotRunningBytes             atomic.Uint64
	tunWriteDroppedPackets         atomic.Uint64
	tunWriteDroppedBytes           atomic.Uint64
	tunWriteAmbiguousPackets       atomic.Uint64
	tunWriteAmbiguousBytes         atomic.Uint64
	tunConsumedPackets             atomic.Uint64
	tunConsumedBytes               atomic.Uint64
}

func (m *rawDeviceMetrics) observeInboundQueue(mutation RawQueueMutation) {
	if m == nil {
		return
	}
	addRawQueueMetric(&m.inboundQueueAcceptedPackets, &m.inboundQueueAcceptedBytes, mutation.AcceptedPackets, mutation.AcceptedBytes)
	addRawQueueMetric(&m.inboundQueueDroppedPackets, &m.inboundQueueDroppedBytes, mutation.DroppedPackets, mutation.DroppedBytes)
	addRawQueueMetric(&m.inboundQueueTailDroppedPackets, &m.inboundQueueTailDroppedBytes, mutation.TailDropped.Packets, mutation.TailDropped.Bytes)
	addRawQueueMetric(&m.inboundQueueOversizePackets, &m.inboundQueueOversizeBytes, mutation.Oversize.Packets, mutation.Oversize.Bytes)
	addRawQueueMetric(&m.inboundQueueClosedPackets, &m.inboundQueueClosedBytes, mutation.Closed.Packets, mutation.Closed.Bytes)
	addRawQueueMetric(&m.inboundQueueNotRunningPackets, &m.inboundQueueNotRunningBytes, mutation.NotRunning.Packets, mutation.NotRunning.Bytes)
	addRawQueueMetric(&m.inboundQueueLifecyclePackets, &m.inboundQueueLifecycleBytes, mutation.Lifecycle.Packets, mutation.Lifecycle.Bytes)
	addRawQueueMetric(&m.inboundQueueRejectedPackets, &m.inboundQueueRejectedBytes, mutation.Rejected.Packets, mutation.Rejected.Bytes)
}

func (m *rawDeviceMetrics) observeTUNRejected(stalePackets, staleBytes, notRunningPackets, notRunningBytes int) {
	if m == nil {
		return
	}
	addRawQueueMetric(&m.tunRejectedPackets, &m.tunRejectedBytes, stalePackets+notRunningPackets, staleBytes+notRunningBytes)
	addRawQueueMetric(&m.tunStalePackets, &m.tunStaleBytes, stalePackets, staleBytes)
	addRawQueueMetric(&m.tunNotRunningPackets, &m.tunNotRunningBytes, notRunningPackets, notRunningBytes)
}

func (m *rawDeviceMetrics) observeTUNWrite(consumedPackets, consumedBytes, droppedPackets, droppedBytes, ambiguousPackets, ambiguousBytes int) {
	if m == nil {
		return
	}
	addRawQueueMetric(&m.tunConsumedPackets, &m.tunConsumedBytes, consumedPackets, consumedBytes)
	addRawQueueMetric(&m.tunWriteDroppedPackets, &m.tunWriteDroppedBytes, droppedPackets, droppedBytes)
	addRawQueueMetric(&m.tunWriteAmbiguousPackets, &m.tunWriteAmbiguousBytes, ambiguousPackets, ambiguousBytes)
}

func addRawQueueMetric(packetsMetric, bytesMetric *atomic.Uint64, packets, bytes int) {
	if packets == 0 {
		return
	}
	packetsMetric.Add(uint64(packets))
	bytesMetric.Add(uint64(bytes))
}

func (m *rawDeviceMetrics) snapshot(inbound *rawInboundQueue) RawDeviceMetricsSnapshot {
	if m == nil || inbound == nil {
		return RawDeviceMetricsSnapshot{}
	}
	packets, bytes, highWaterPackets, highWaterBytes := inbound.atomicStats()
	return RawDeviceMetricsSnapshot{
		InboundQueueAcceptedPackets:    m.inboundQueueAcceptedPackets.Load(),
		InboundQueueAcceptedBytes:      m.inboundQueueAcceptedBytes.Load(),
		InboundQueueDroppedPackets:     m.inboundQueueDroppedPackets.Load(),
		InboundQueueDroppedBytes:       m.inboundQueueDroppedBytes.Load(),
		InboundQueueTailDroppedPackets: m.inboundQueueTailDroppedPackets.Load(),
		InboundQueueTailDroppedBytes:   m.inboundQueueTailDroppedBytes.Load(),
		InboundQueueEvictedPackets:     0,
		InboundQueueEvictedBytes:       0,
		InboundQueueOversizePackets:    m.inboundQueueOversizePackets.Load(),
		InboundQueueOversizeBytes:      m.inboundQueueOversizeBytes.Load(),
		InboundQueueClosedPackets:      m.inboundQueueClosedPackets.Load(),
		InboundQueueClosedBytes:        m.inboundQueueClosedBytes.Load(),
		InboundQueueNotRunningPackets:  m.inboundQueueNotRunningPackets.Load(),
		InboundQueueNotRunningBytes:    m.inboundQueueNotRunningBytes.Load(),
		InboundQueueLifecyclePackets:   m.inboundQueueLifecyclePackets.Load(),
		InboundQueueLifecycleBytes:     m.inboundQueueLifecycleBytes.Load(),
		InboundQueueRejectedPackets:    m.inboundQueueRejectedPackets.Load(),
		InboundQueueRejectedBytes:      m.inboundQueueRejectedBytes.Load(),
		InboundQueuePackets:            packets,
		InboundQueueBytes:              bytes,
		InboundQueueHighWaterPackets:   highWaterPackets,
		InboundQueueHighWaterBytes:     highWaterBytes,
		TUNRejectedPackets:             m.tunRejectedPackets.Load(),
		TUNRejectedBytes:               m.tunRejectedBytes.Load(),
		TUNStalePackets:                m.tunStalePackets.Load(),
		TUNStaleBytes:                  m.tunStaleBytes.Load(),
		TUNNotRunningPackets:           m.tunNotRunningPackets.Load(),
		TUNNotRunningBytes:             m.tunNotRunningBytes.Load(),
		TUNWriteDroppedPackets:         m.tunWriteDroppedPackets.Load(),
		TUNWriteDroppedBytes:           m.tunWriteDroppedBytes.Load(),
		TUNWriteAmbiguousPackets:       m.tunWriteAmbiguousPackets.Load(),
		TUNWriteAmbiguousBytes:         m.tunWriteAmbiguousBytes.Load(),
		TUNConsumedPackets:             m.tunConsumedPackets.Load(),
		TUNConsumedBytes:               m.tunConsumedBytes.Load(),
	}
}
