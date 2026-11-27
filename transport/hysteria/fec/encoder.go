// SPDX-License-Identifier: MIT

package fec

import (
	"encoding/binary"
)

type encoderLane struct {
	groupID uint32
	epoch   uint8
	data    [][]byte // each entry is [origLen(2 BE) || ipPacket], padded when flushed
	maxLen  int
}

// Encoder encodes outbound IP packets into systematic RS data and parity
// datagrams. It is single-goroutine (owned by activeSession's send worker).
type Encoder struct {
	controller  *Controller
	maxData     int
	interleave  int
	nextGroupID uint32
	epoch       uint8
	lanes       []encoderLane
	cursor      int

	codecs    map[codecKey]*Codec
	dataWork  [MaxDataShards][]byte
	parityBuf [MaxParityShards][]byte
	outBufs   [][]byte
}

func NewEncoder(maxData int, controller *Controller) *Encoder {
	if maxData <= 0 || maxData > MaxDataShards {
		maxData = DefaultDataShards
	}
	if controller == nil {
		controller = NewController(maxData)
	}
	e := &Encoder{
		controller:  controller,
		maxData:     maxData,
		interleave:  1,
		nextGroupID: 1,
		epoch:       1,
		lanes:       make([]encoderLane, 1),
		codecs:      make(map[codecKey]*Codec),
	}
	return e
}

func (e *Encoder) Controller() *Controller { return e.controller }

// Active reports whether FEC protection is currently enabled (parity > 0).
// When false, callers should use the zero-copy Context ID 0 fast path.
func (e *Encoder) Active() bool {
	return e.controller.CurrentParity() > 0
}

// Pending reports whether any encoding lane has un-flushed data shards awaiting
// either more data packets or a flush timeout.
func (e *Encoder) Pending() bool {
	for i := range e.lanes {
		if len(e.lanes[i].data) > 0 {
			return true
		}
	}
	return false
}

// Add encodes one complete IP packet, returning the immediate data shard
// datagram followed by any parity shard datagrams generated if the group
// completed (or if interleaving changed and flushed previous lanes).
// Returned byte slices are newly allocated or independent for the current batch
// and safe for SendExtensionDatagrams to consume before the next Add/Flush call.
func (e *Encoder) Add(ipPacket []byte) ([][]byte, int, error) {
	if len(ipPacket) == 0 {
		return nil, 0, nil
	}
	var out [][]byte
	paritySent := 0

	targetInterleave := e.controller.CurrentInterleave()
	if targetInterleave < 1 {
		targetInterleave = 1
	} else if targetInterleave > MaxInterleave {
		targetInterleave = MaxInterleave
	}
	if targetInterleave != e.interleave {
		flushed, nParity, err := e.Flush()
		if err != nil {
			return nil, 0, err
		}
		out = append(out, flushed...)
		paritySent += nParity
		e.interleave = targetInterleave
		e.lanes = make([]encoderLane, targetInterleave)
		e.cursor = 0
	}

	lane := &e.lanes[e.cursor]
	e.cursor = (e.cursor + 1) % len(e.lanes)

	if len(lane.data) == 0 {
		lane.groupID = e.nextGroupID
		e.nextGroupID++
		if e.nextGroupID == 0 {
			e.nextGroupID = 1
		}
		lane.epoch = e.epoch
		lane.maxLen = 0
	}

	idx := len(lane.data)
	shardLen := 2 + len(ipPacket)
	var shard []byte
	if idx < cap(lane.data) {
		lane.data = lane.data[:idx+1]
		shard = lane.data[idx]
	} else {
		lane.data = append(lane.data, nil)
	}
	if cap(shard) < shardLen {
		shard = make([]byte, shardLen)
	} else {
		shard = shard[:shardLen]
	}
	binary.BigEndian.PutUint16(shard[:2], uint16(len(ipPacket)))
	copy(shard[2:], ipPacket)
	lane.data[idx] = shard
	if shardLen > lane.maxLen {
		lane.maxLen = shardLen
	}

	dataWire := MarshalDataDatagram(nil, lane.groupID, lane.epoch, uint8(idx), ipPacket)
	out = append(out, dataWire)

	if len(lane.data) >= e.maxData {
		parities, err := e.flushLane(lane)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, parities...)
		paritySent += len(parities)
	}
	return out, paritySent, nil
}

// Flush emits parity shards for all non-empty lanes and resets them.
func (e *Encoder) Flush() ([][]byte, int, error) {
	var out [][]byte
	for i := range e.lanes {
		if len(e.lanes[i].data) == 0 {
			continue
		}
		parities, err := e.flushLane(&e.lanes[i])
		if err != nil {
			return nil, 0, err
		}
		out = append(out, parities...)
	}
	return out, len(out), nil
}

func (e *Encoder) flushLane(lane *encoderLane) ([][]byte, error) {
	k := len(lane.data)
	if k == 0 {
		return nil, nil
	}
	r := e.controller.ParityForGroup(k)
	if r <= 0 {
		lane.data = lane.data[:0]
		lane.maxLen = 0
		return nil, nil
	}
	if r > MaxParityShards {
		r = MaxParityShards
	}
	shardLen := lane.maxLen
	dataWork := e.dataWork[:k]
	for i := 0; i < k; i++ {
		s := lane.data[i]
		orig := len(s)
		if cap(s) < shardLen {
			padded := make([]byte, shardLen)
			copy(padded, s)
			s = padded
		} else {
			s = s[:shardLen]
			clear(s[orig:])
		}
		lane.data[i] = s
		dataWork[i] = s
	}

	var paritySlices [MaxParityShards][]byte
	for i := 0; i < r; i++ {
		if cap(e.parityBuf[i]) < shardLen {
			e.parityBuf[i] = make([]byte, shardLen)
		}
		paritySlices[i] = e.parityBuf[i][:shardLen]
	}

	codec, err := e.getCodec(k, r)
	if err != nil {
		return nil, err
	}
	if err := codec.Encode(dataWork, paritySlices[:r]); err != nil {
		return nil, err
	}

	out := make([][]byte, r)
	for i := 0; i < r; i++ {
		out[i] = MarshalParityDatagram(nil, lane.groupID, lane.epoch, uint8(i), uint8(k), uint8(r), paritySlices[i])
	}
	lane.data = lane.data[:0]
	lane.maxLen = 0
	return out, nil
}

func (e *Encoder) getCodec(k, r int) (*Codec, error) {
	key := codecKey{k: k, r: r}
	if c := e.codecs[key]; c != nil {
		return c, nil
	}
	c, err := NewCodec(k, r)
	if err != nil {
		return nil, err
	}
	e.codecs[key] = c
	return c, nil
}
