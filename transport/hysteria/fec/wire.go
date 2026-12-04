// SPDX-License-Identifier: MIT

package fec

import (
	"encoding/binary"
	"errors"
)

// RFC 9484 CONNECT-IP extension Context IDs (all < 64 -> canonical 1-byte QUIC varints).
// Peers that do not negotiate HysteriaGuard-FEC silently discard non-zero Context IDs.
const (
	ContextIDData     uint64 = 2
	ContextIDParity   uint64 = 3
	ContextIDFeedback uint64 = 4

	// DataHeaderBytes is the payload header after ContextIDData:
	// groupID(4) + epoch(1) + shardIdx(1). The RS shard itself begins with origLen(2).
	DataHeaderBytes = 6
	// DataWireHeaderBytes is the complete 9-byte prefix before ipPacket in a
	// ContextIDData datagram: ContextIDData(1) + groupID(4) + epoch(1) + idx(1) + origLen(2).
	DataWireHeaderBytes = 1 + DataHeaderBytes + 2
	// ParityHeaderBytes is the payload header after ContextIDParity:
	// groupID(4) + epoch(1) + parityIdx(1) + k(1) + r(1).
	ParityHeaderBytes = 8
	// ParityWireHeaderBytes is the complete 9-byte prefix before parityShard in a
	// ContextIDParity datagram: ContextIDParity(1) + ParityHeaderBytes(8).
	ParityWireHeaderBytes = 1 + ParityHeaderBytes
	// FeedbackPayloadBytes is groupID(4) + epoch(1) + total(1) + missing(1) + recovered(1).
	FeedbackPayloadBytes = 8

	// MaxDatagramOverhead is the worst-case additional wire bytes above raw Context ID 0:
	// ParityHeaderBytes(8) + origLen(2) = 10 bytes (Context ID itself replaces Context 0's 1 byte).
	MaxDatagramOverhead = ParityHeaderBytes + 2

	DefaultDataShards = 16
	MaxDataShards     = 24
	MaxParityShards   = 16
	MaxInterleave     = 2
)

var (
	ErrMalformedFEC = errors.New("malformed FEC datagram")
)

type DataPacket struct {
	GroupID uint32
	Epoch   uint8
	Index   uint8
	// Shard is [origLen(2 BE) || ipPacket].
	Shard []byte
}

type ParityPacket struct {
	GroupID uint32
	Epoch   uint8
	Index   uint8
	K       uint8
	R       uint8
	Shard   []byte
}

type Feedback struct {
	GroupID   uint32
	Epoch     uint8
	Total     uint8
	Missing   uint8
	Recovered uint8
}

// IsFECContextID reports whether contextID belongs to the RS-v1 FEC extension.
func IsFECContextID(contextID uint64) bool {
	return contextID == ContextIDData || contextID == ContextIDParity || contextID == ContextIDFeedback
}

// WriteDataDatagramHeader writes the canonical 9-byte RS-v1 data datagram prefix
// [ContextIDData(1) || groupID(4 BE) || epoch(1) || idx(1) || origLen(2 BE)]
// into hdr[:DataWireHeaderBytes]. Both MarshalDataDatagram and headroom-based
// zero-allocation senders share this exact function so wire layout cannot drift.
func WriteDataDatagramHeader(hdr []byte, groupID uint32, epoch, idx uint8, ipLen int) {
	_ = hdr[DataWireHeaderBytes-1]
	hdr[0] = byte(ContextIDData)
	binary.BigEndian.PutUint32(hdr[1:5], groupID)
	hdr[5] = epoch
	hdr[6] = idx
	binary.BigEndian.PutUint16(hdr[7:9], uint16(ipLen))
}

// WriteParityDatagramHeader writes the canonical 9-byte RS-v1 parity datagram prefix
// [ContextIDParity(1) || groupID(4 BE) || epoch(1) || idx(1) || k(1) || r(1)]
// into hdr[:ParityWireHeaderBytes].
func WriteParityDatagramHeader(hdr []byte, groupID uint32, epoch, idx, k, r uint8) {
	_ = hdr[ParityWireHeaderBytes-1]
	hdr[0] = byte(ContextIDParity)
	binary.BigEndian.PutUint32(hdr[1:5], groupID)
	hdr[5] = epoch
	hdr[6] = idx
	hdr[7] = k
	hdr[8] = r
}

// MarshalDataDatagram appends [ContextIDData || header || origLen(2) || ipPacket] to dst.
func MarshalDataDatagram(dst []byte, groupID uint32, epoch, idx uint8, ipPacket []byte) []byte {
	need := DataWireHeaderBytes + len(ipPacket)
	if cap(dst) < need {
		dst = make([]byte, need)
	} else {
		dst = dst[:need]
	}
	WriteDataDatagramHeader(dst[:DataWireHeaderBytes], groupID, epoch, idx, len(ipPacket))
	copy(dst[DataWireHeaderBytes:], ipPacket)
	return dst
}

// MarshalParityDatagram appends [ContextIDParity || header || parityShard] to dst.
func MarshalParityDatagram(dst []byte, groupID uint32, epoch, idx, k, r uint8, parityShard []byte) []byte {
	need := ParityWireHeaderBytes + len(parityShard)
	if cap(dst) < need {
		dst = make([]byte, need)
	} else {
		dst = dst[:need]
	}
	WriteParityDatagramHeader(dst[:ParityWireHeaderBytes], groupID, epoch, idx, k, r)
	copy(dst[ParityWireHeaderBytes:], parityShard)
	return dst
}

// MarshalFeedbackDatagram encodes [ContextIDFeedback || feedback] into a new slice.
func MarshalFeedbackDatagram(fb Feedback) []byte {
	out := make([]byte, 1+FeedbackPayloadBytes)
	out[0] = byte(ContextIDFeedback)
	binary.BigEndian.PutUint32(out[1:5], fb.GroupID)
	out[5] = fb.Epoch
	out[6] = fb.Total
	out[7] = fb.Missing
	out[8] = fb.Recovered
	return out
}

// ParseDataPayload parses the payload following ContextIDData.
func ParseDataPayload(payload []byte) (DataPacket, error) {
	if len(payload) < DataHeaderBytes+3 {
		return DataPacket{}, ErrMalformedFEC
	}
	idx := payload[5]
	if int(idx) >= MaxDataShards {
		return DataPacket{}, ErrMalformedFEC
	}
	shard := payload[DataHeaderBytes:]
	origLen := int(binary.BigEndian.Uint16(shard[:2]))
	if origLen == 0 || origLen != len(shard)-2 {
		return DataPacket{}, ErrMalformedFEC
	}
	return DataPacket{
		GroupID: binary.BigEndian.Uint32(payload[0:4]),
		Epoch:   payload[4],
		Index:   idx,
		Shard:   shard,
	}, nil
}

// ParseParityPayload parses the payload following ContextIDParity.
func ParseParityPayload(payload []byte) (ParityPacket, error) {
	if len(payload) < ParityHeaderBytes+3 {
		return ParityPacket{}, ErrMalformedFEC
	}
	idx := payload[5]
	k := payload[6]
	r := payload[7]
	if k == 0 || int(k) > MaxDataShards || r == 0 || int(r) > MaxParityShards || idx >= r {
		return ParityPacket{}, ErrMalformedFEC
	}
	return ParityPacket{
		GroupID: binary.BigEndian.Uint32(payload[0:4]),
		Epoch:   payload[4],
		Index:   idx,
		K:       k,
		R:       r,
		Shard:   payload[ParityHeaderBytes:],
	}, nil
}

// ParseFeedbackPayload parses the payload following ContextIDFeedback.
func ParseFeedbackPayload(payload []byte) (Feedback, error) {
	if len(payload) != FeedbackPayloadBytes {
		return Feedback{}, ErrMalformedFEC
	}
	total := payload[5]
	missing := payload[6]
	recovered := payload[7]
	if total == 0 {
		if missing > 1 || recovered != 0 {
			return Feedback{}, ErrMalformedFEC
		}
	} else if int(total) > MaxDataShards || recovered > missing || missing > total {
		return Feedback{}, ErrMalformedFEC
	}
	return Feedback{
		GroupID:   binary.BigEndian.Uint32(payload[0:4]),
		Epoch:     payload[4],
		Total:     total,
		Missing:   missing,
		Recovered: recovered,
	}, nil
}

func decodeDataShard(shard []byte) ([]byte, error) {
	if len(shard) < 3 {
		return nil, ErrMalformedFEC
	}
	origLen := int(binary.BigEndian.Uint16(shard[:2]))
	if origLen == 0 || origLen > len(shard)-2 {
		return nil, ErrMalformedFEC
	}
	return shard[2 : 2+origLen], nil
}
