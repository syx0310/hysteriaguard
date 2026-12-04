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
	laneStorage [MaxInterleave]encoderLane
	cursor      int

	codecs    map[codecKey]*Codec
	dataWork  [MaxDataShards][]byte
	parityBuf [MaxParityShards][]byte
	parityOut [MaxInterleave][MaxParityShards][]byte
	outBufs   [][]byte
}

// ParityQSIDHeadroom reserves 8 bytes at the front of reusable parity wire buffers
// so http3.SendDatagramWithHeadroom can prepend any QuarterStreamID varint in-place.
const ParityQSIDHeadroom = 8

// HeadroomFrame references a wire datagram starting at Buf[Offset:], with
// Buf[:Offset] available as scratch headroom for HTTP/3 QuarterStreamID framing.
type HeadroomFrame struct {
	Buf    []byte
	Offset int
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
		codecs:      make(map[codecKey]*Codec),
	}
	e.lanes = e.laneStorage[:1]
	return e
}

func (e *Encoder) Controller() *Controller { return e.controller }

// Active reports whether FEC protection is currently enabled (parity > 0 or
// bounded startup warmup active). When false, callers use Context ID 0.
func (e *Encoder) Active() bool {
	return e.controller.Active()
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
		e.resetInterleaveLanes(targetInterleave)
	}

	laneIdx := e.cursor
	lane := &e.lanes[laneIdx]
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

func (e *Encoder) resetInterleaveLanes(targetInterleave int) {
	for i := range e.laneStorage {
		e.laneStorage[i].groupID = 0
		e.laneStorage[i].epoch = 0
		e.laneStorage[i].data = e.laneStorage[i].data[:0]
		e.laneStorage[i].maxLen = 0
	}
	e.interleave = targetInterleave
	e.lanes = e.laneStorage[:targetInterleave]
	e.cursor = 0
}

// AddWithHeadroom encodes the IP packet at pktBuf[pktOffset:] into the current
// FEC group while writing the 9-byte ContextIDData header directly into
// pktBuf[pktOffset-DataWireHeaderBytes : pktOffset] when pktOffset >= DataWireHeaderBytes.
// Appends emitted frames (any pre-flush parities, the data frame, and any
// group-completion parities) to dst and returns the updated slice plus parity count.
// Parity frames are valid until the next Add/AddWithHeadroom/Flush call.
func (e *Encoder) AddWithHeadroom(dst []HeadroomFrame, pktBuf []byte, pktOffset int) ([]HeadroomFrame, int, int, error) {
	ipPacket := pktBuf[pktOffset:]
	if len(ipPacket) == 0 {
		return dst, -1, 0, nil
	}
	paritySent := 0

	targetInterleave := e.controller.CurrentInterleave()
	if targetInterleave < 1 {
		targetInterleave = 1
	} else if targetInterleave > MaxInterleave {
		targetInterleave = MaxInterleave
	}
	if targetInterleave != e.interleave {
		var err error
		dst, paritySent, err = e.FlushHeadroom(dst)
		if err != nil {
			return dst, -1, 0, err
		}
		e.resetInterleaveLanes(targetInterleave)
	}

	laneIdx := e.cursor
	lane := &e.lanes[laneIdx]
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

	dataPos := len(dst)
	if pktOffset >= DataWireHeaderBytes {
		hdrStart := pktOffset - DataWireHeaderBytes
		WriteDataDatagramHeader(pktBuf[hdrStart:pktOffset], lane.groupID, lane.epoch, uint8(idx), len(ipPacket))
		dst = append(dst, HeadroomFrame{Buf: pktBuf, Offset: hdrStart})
	} else {
		wire := MarshalDataDatagram(nil, lane.groupID, lane.epoch, uint8(idx), ipPacket)
		dst = append(dst, HeadroomFrame{Buf: wire, Offset: 0})
	}

	if len(lane.data) >= e.maxData {
		nP, err := e.flushLaneHeadroom(&dst, laneIdx, lane)
		if err != nil {
			return dst, -1, 0, err
		}
		paritySent += nP
	}
	return dst, dataPos, paritySent, nil
}

// FlushHeadroom emits parity frames for all non-empty lanes using reusable
// headroom-prefixed buffers valid until the next encoder call.
func (e *Encoder) FlushHeadroom(dst []HeadroomFrame) ([]HeadroomFrame, int, error) {
	totalParity := 0
	for i := range e.lanes {
		if len(e.lanes[i].data) == 0 {
			continue
		}
		nP, err := e.flushLaneHeadroom(&dst, i, &e.lanes[i])
		if err != nil {
			return dst, totalParity, err
		}
		totalParity += nP
	}
	return dst, totalParity, nil
}

func (e *Encoder) flushLaneHeadroom(dst *[]HeadroomFrame, laneIdx int, lane *encoderLane) (int, error) {
	k := len(lane.data)
	if k == 0 {
		return 0, nil
	}
	r := e.controller.ParityForGroup(k)
	if r <= 0 {
		r = 1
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
	wireNeed := ParityQSIDHeadroom + ParityWireHeaderBytes + shardLen
	for i := 0; i < r; i++ {
		if cap(e.parityOut[laneIdx][i]) < wireNeed {
			e.parityOut[laneIdx][i] = make([]byte, wireNeed)
		}
		w := e.parityOut[laneIdx][i][:wireNeed]
		WriteParityDatagramHeader(w[ParityQSIDHeadroom:ParityQSIDHeadroom+ParityWireHeaderBytes], lane.groupID, lane.epoch, uint8(i), uint8(k), uint8(r))
		paritySlices[i] = w[ParityQSIDHeadroom+ParityWireHeaderBytes : wireNeed]
	}

	codec, err := e.getCodec(k, r)
	if err != nil {
		return 0, err
	}
	if err := codec.Encode(dataWork, paritySlices[:r]); err != nil {
		return 0, err
	}
	for i := 0; i < r; i++ {
		*dst = append(*dst, HeadroomFrame{
			Buf:    e.parityOut[laneIdx][i][:wireNeed],
			Offset: ParityQSIDHeadroom,
		})
	}
	lane.data = lane.data[:0]
	lane.maxLen = 0
	return r, nil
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
		// At least one ContextIDData shard for this open lane was already sent;
		// emit one closing parity shard carrying (k, r=1) so the receiver can
		// finalize the group cleanly instead of expiring with k=0 and reporting
		// a phantom Missing=1 loss.
		r = 1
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
