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
type RawDeviceMetricsSnapshot struct {
	InboundQueueAcceptedPackets  uint64
	InboundQueueAcceptedBytes    uint64
	InboundQueueDroppedPackets   uint64
	InboundQueueDroppedBytes     uint64
	InboundQueueEvictedPackets   uint64
	InboundQueueEvictedBytes     uint64
	InboundQueueOversizePackets  uint64
	InboundQueueOversizeBytes    uint64
	InboundQueueClosedPackets    uint64
	InboundQueueClosedBytes      uint64
	InboundQueueRejectedPackets  uint64
	InboundQueueRejectedBytes    uint64
	InboundQueuePackets          uint64
	InboundQueueBytes            uint64
	InboundQueueHighWaterPackets uint64
	InboundQueueHighWaterBytes   uint64
}

type rawDeviceMetrics struct {
	inboundQueueAcceptedPackets atomic.Uint64
	inboundQueueAcceptedBytes   atomic.Uint64
	inboundQueueDroppedPackets  atomic.Uint64
	inboundQueueDroppedBytes    atomic.Uint64
	inboundQueueEvictedPackets  atomic.Uint64
	inboundQueueEvictedBytes    atomic.Uint64
	inboundQueueOversizePackets atomic.Uint64
	inboundQueueOversizeBytes   atomic.Uint64
	inboundQueueClosedPackets   atomic.Uint64
	inboundQueueClosedBytes     atomic.Uint64
	inboundQueueRejectedPackets atomic.Uint64
	inboundQueueRejectedBytes   atomic.Uint64
}

func (m *rawDeviceMetrics) observeInboundQueue(mutation RawQueueMutation) {
	if m == nil {
		return
	}
	addRawQueueMetric(&m.inboundQueueAcceptedPackets, &m.inboundQueueAcceptedBytes, mutation.AcceptedPackets, mutation.AcceptedBytes)
	addRawQueueMetric(&m.inboundQueueDroppedPackets, &m.inboundQueueDroppedBytes, mutation.DroppedPackets, mutation.DroppedBytes)
	addRawQueueMetric(&m.inboundQueueEvictedPackets, &m.inboundQueueEvictedBytes, mutation.Evicted.Packets, mutation.Evicted.Bytes)
	addRawQueueMetric(&m.inboundQueueOversizePackets, &m.inboundQueueOversizeBytes, mutation.Oversize.Packets, mutation.Oversize.Bytes)
	addRawQueueMetric(&m.inboundQueueClosedPackets, &m.inboundQueueClosedBytes, mutation.Closed.Packets, mutation.Closed.Bytes)
	addRawQueueMetric(&m.inboundQueueRejectedPackets, &m.inboundQueueRejectedBytes, mutation.Rejected.Packets, mutation.Rejected.Bytes)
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
		InboundQueueAcceptedPackets:  m.inboundQueueAcceptedPackets.Load(),
		InboundQueueAcceptedBytes:    m.inboundQueueAcceptedBytes.Load(),
		InboundQueueDroppedPackets:   m.inboundQueueDroppedPackets.Load(),
		InboundQueueDroppedBytes:     m.inboundQueueDroppedBytes.Load(),
		InboundQueueEvictedPackets:   m.inboundQueueEvictedPackets.Load(),
		InboundQueueEvictedBytes:     m.inboundQueueEvictedBytes.Load(),
		InboundQueueOversizePackets:  m.inboundQueueOversizePackets.Load(),
		InboundQueueOversizeBytes:    m.inboundQueueOversizeBytes.Load(),
		InboundQueueClosedPackets:    m.inboundQueueClosedPackets.Load(),
		InboundQueueClosedBytes:      m.inboundQueueClosedBytes.Load(),
		InboundQueueRejectedPackets:  m.inboundQueueRejectedPackets.Load(),
		InboundQueueRejectedBytes:    m.inboundQueueRejectedBytes.Load(),
		InboundQueuePackets:          packets,
		InboundQueueBytes:            bytes,
		InboundQueueHighWaterPackets: highWaterPackets,
		InboundQueueHighWaterBytes:   highWaterBytes,
	}
}
