/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 HysteriaGuard Authors. All Rights Reserved.
 */

// Package transport defines the peer-aware raw IP packet boundary used by the
// device. Implementations carry complete IP packets and must not add WireGuard
// wire messages around them.
package transport

import (
	"context"
	"errors"
)

const (
	// PacketHeadroom reserves memory before the inner IP packet. TUN metadata in
	// this region is never transmitted, but transports may overwrite its tail
	// with their own framing before serializing the packet.
	PacketHeadroom = 16
	// PacketReceiveFramingBytes covers an HTTP/3 Quarter Stream ID, CONNECT-IP
	// Context ID, and optional extension framing (such as RS FEC headers).
	// Receive pools retain this tail capacity so a maximum-MTU inner packet can
	// still be copied once at the QUIC parser and then rebased to PacketHeadroom
	// without a memmove.
	PacketReceiveFramingBytes = 20

	// MaxInnerPacketSize is the largest non-jumbogram IP packet accepted by the
	// transport boundary.
	MaxInnerPacketSize = 65535

	DefaultPeerQueueBytes = 4 << 20
	MaxTUNBatchSize       = 128

	// MaxQueuedPackets independently bounds per-packet headroom, Packet objects,
	// and queue nodes that are not represented by AccountedSize.
	MaxQueuedPackets = 4096
)

var (
	ErrClosed         = errors.New("transport is closed")
	ErrNotRunning     = errors.New("transport is not running")
	ErrPeerExists     = errors.New("transport peer already exists")
	ErrUnknownPeer    = errors.New("unknown transport peer")
	ErrNilPacket      = errors.New("nil transport packet")
	ErrPacketReleased = errors.New("transport packet was already released")
	ErrStaleIdentity  = errors.New("stale transport send identity")
)

// PeerID is a stable transport identity. Authentication implementations are
// responsible for deriving it from verified credentials.
type PeerID [32]byte

// DeviceConfig contains protocol-neutral limits supplied when a manager run
// starts. A Manager must copy the configuration before Start returns.
type DeviceConfig struct {
	MaxInnerPacketSize int
	TUNBatchSize       int
	// RunGeneration identifies one reusable Manager Start/Stop run. Every
	// event produced by that run must carry the same non-zero value.
	RunGeneration uint64
}

// PeerConfig contains limits common to all transport implementations.
type PeerConfig struct {
	// TxQueueBytes bounds Packet.AccountedSize storage owned by the peer queue.
	TxQueueBytes int
	// Incarnation is assigned by the Device for one AddPeer membership. A
	// Manager must copy it to every peer-scoped Event for that membership.
	Incarnation uint64
}

func (c PeerConfig) QueueBytes() int {
	if c.TxQueueBytes > 0 {
		return c.TxQueueBytes
	}
	return DefaultPeerQueueBytes
}

type SendStatus uint8

const (
	SendAccepted SendStatus = iota
	SendDroppedNotRunning
	SendDroppedUnknownPeer
	SendDroppedQueueFull
	SendDroppedClosed
	SendDroppedReleased
	SendDroppedStaleIdentity
)

// SendIdentity binds one outbound packet to the Manager run and peer
// membership observed by the Device during routing.
type SendIdentity struct {
	RunGeneration uint64
	Incarnation   uint64
}

// SendResult reports the synchronous queueing decision. Send always transfers
// ownership of a live packet to the Manager, regardless of this result. An
// already released packet has no ownership to transfer and is rejected. A
// Manager must atomically reject SendIdentity values that do not match its
// current run and peer membership.
type SendResult struct {
	Status         SendStatus
	DroppedPackets int
	DroppedBytes   int
	Err            error
}

func (r SendResult) Accepted() bool { return r.Status == SendAccepted }

// BatchSendResult aggregates one peer and SendIdentity batch. AcceptedPackets
// counts the input prefix retained by the queue; DroppedPackets reports rejected
// inputs and never includes older resident packets.
type BatchSendResult struct {
	Status          SendStatus
	AcceptedPackets int
	DroppedPackets  int
	DroppedBytes    int
	Err             error
}

func (r BatchSendResult) Accepted() bool { return r.AcceptedPackets != 0 }

// BatchSender is an optional Manager fast path. SendBatch always transfers
// ownership of every live packet, including rejected packets. Nil and already
// released entries contain no transferable ownership. The packets slice itself
// is borrowed only for the duration of the call.
type BatchSender interface {
	SendBatch(PeerID, SendIdentity, []*Packet) BatchSendResult
}

type EventType uint8

const (
	EventSessionUp EventType = iota + 1
	EventSessionDown
	EventPacket
	EventPathMTUChanged
	// EventOutboundPacketTooLarge returns ownership of an outbound packet that
	// raced a reduced session ceiling. The Device must generate any ICMP
	// feedback, then release Packet exactly once.
	EventOutboundPacketTooLarge
	// EventPacketBatch transfers an ordered batch of received packets that share
	// the Event peer and session identity.
	EventPacketBatch
)

// EventPacket and EventOutboundPacketTooLarge transfer ownership of Packet to
// the event consumer. EventPacketBatch transfers ownership of every live entry
// in Packets; its slice is stable and must not be modified by the producer after
// publication. A batch contains between one and MaxTUNBatchSize entries, and
// its non-nil Packet pointers must be distinct. Packet is nil for a batch, and
// Packets is nil for every non-batch event.
type Event struct {
	PeerID        PeerID
	RunGeneration uint64
	// Incarnation identifies one AddPeer membership. It prevents delayed events
	// from a removed membership from becoming valid after the same PeerID is
	// added again.
	Incarnation uint64
	// Generation is non-zero for peer-scoped events. Every SessionUp for the
	// same PeerID must strictly increase it for the lifetime of a Manager,
	// including across Start/Stop runs and RemovePeer/AddPeer cycles.
	Generation uint64
	Type       EventType
	Packet     *Packet
	Packets    []*Packet
	InnerMTU   int
	Err        error
}

// ReleaseDeferred releases all packet ownership carried by an event without
// running user callbacks. It is safe for cleanup code to call on any event,
// including malformed events that contain both Packet and Packets.
func (e Event) ReleaseDeferred() PacketReleaseCallbacks {
	var callbacks PacketReleaseCallbacks
	deferred, _ := e.Packet.ReleaseDeferred()
	callbacks.Append(deferred)
	for _, packet := range e.Packets {
		deferred, _ = packet.ReleaseDeferred()
		callbacks.Append(deferred)
	}
	return callbacks
}

// Release releases all packet ownership carried by an event.
func (e Event) Release() { e.ReleaseDeferred().Run() }

// Manager owns raw packet transport sessions. Start and Stop are reusable;
// Close is terminal and must close Events after all producers have exited.
// Lifecycle completion guarantees that Manager-owned packets report Released.
// A release callback may still be unwinding when a concurrent or reentrant
// lifecycle call returns; callbacks must therefore tolerate that overlap.
type Manager interface {
	Start(context.Context, DeviceConfig) error
	Stop() error
	// AddPeer and UpdatePeer are transactional: an error must leave the
	// Manager's peer configuration unchanged.
	AddPeer(PeerID, PeerConfig) error
	UpdatePeer(PeerID, PeerConfig) error
	RemovePeer(PeerID) error
	Send(PeerID, SendIdentity, *Packet) SendResult
	Events() <-chan Event
	SetMark(uint32) error
	Close() error
}
