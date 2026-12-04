// SPDX-License-Identifier: MIT

package fec

import (
	"cmp"
	"container/heap"
	"slices"
	"time"
)

const (
	decoderGroupTTL       = 1 * time.Second
	decoderReorderingWait = 12 * time.Millisecond
	decoderHoldMaxWait    = 25 * time.Millisecond
	decoderMaxOpenGroups  = 256
	decoderMaxCompleted   = 1024
	feedbackStride        = 4 // send routine healthy feedback every 4 groups; unrecovered immediately
)

type DecodeResult struct {
	// Packets contains IP packets to deliver immediately (in-order data shards
	// or newly reconstructed data shards released in order).
	Packets   [][]byte
	Recovered int
	Feedback  []Feedback
}

type rxGroup struct {
	groupID     uint32
	epoch       uint8
	created     time.Time
	heapIdx     int
	k           int
	r           int
	maxShardLen int
	dataCount   int
	parityCount int
	nextDeliver int    // next in-order data shard index to release without reordering dupACKs
	delivered   uint32 // bit i set when data shard i was delivered
	rebuilt     uint32 // bit i set when data shard i was reconstructed from parity
	data        [MaxDataShards][]byte
	parity      [MaxParityShards][]byte
}

type doneGroup struct {
	groupID   uint32
	epoch     uint8
	finalized time.Time
	k         uint8
	delivered uint32
	rebuilt   uint32
	missing   uint8
	recovered uint8
}

type groupExpiryHeap []*rxGroup

func (h groupExpiryHeap) Len() int { return len(h) }
func (h groupExpiryHeap) Less(i, j int) bool {
	if h[i].created.Equal(h[j].created) {
		return h[i].groupID < h[j].groupID
	}
	return h[i].created.Before(h[j].created)
}
func (h groupExpiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIdx, h[j].heapIdx = i, j
}
func (h *groupExpiryHeap) Push(x any) {
	g := x.(*rxGroup)
	g.heapIdx = len(*h)
	*h = append(*h, g)
}
func (h *groupExpiryHeap) Pop() any {
	n := len(*h) - 1
	g := (*h)[n]
	(*h)[n] = nil
	*h = (*h)[:n]
	return g
}

// Decoder reconstructs lost IP packets from systematic RS data & parity shards.
// Incoming data shards are delivered immediately (zero added latency); missing
// shards are reconstructed the instant enough parity shards arrive.
type Decoder struct {
	groups       map[uint32]*rxGroup
	expiry       groupExpiryHeap
	completed    map[uint32]*doneGroup
	completedOrd []uint32
	codecs       map[codecKey]*Codec

	latestGroupID uint32
	hasLatest     bool
	healthyCount  uint64
	lastSweep     time.Time
}

func NewDecoder() *Decoder {
	return &Decoder{
		groups:    make(map[uint32]*rxGroup, 64),
		completed: make(map[uint32]*doneGroup, 128),
		codecs:    make(map[codecKey]*Codec),
	}
}

// HandleData processes a ContextIDData payload.
func (d *Decoder) HandleData(now time.Time, payload []byte) (DecodeResult, error) {
	pkt, err := ParseDataPayload(payload)
	if err != nil {
		return DecodeResult{}, err
	}
	var res DecodeResult
	d.advanceLatest(pkt.GroupID)
	d.maybeExpireExcept(now, pkt.GroupID, true, &res)

	if done := d.completed[pkt.GroupID]; done != nil {
		if done.epoch != pkt.Epoch {
			d.maybeExpire(now, &res)
			return res, nil
		}
		bit := uint32(1) << pkt.Index
		if done.rebuilt&bit != 0 {
			// Late reordered data shard already reconstructed from parity: ignore duplicate.
			if done.missing > 0 {
				done.missing--
			}
			if done.recovered > 0 {
				done.recovered--
			}
			done.rebuilt &^= bit
			d.maybeExpire(now, &res)
			return res, nil
		}
		if done.delivered&bit == 0 {
			ipPkt, err := decodeDataShard(pkt.Shard)
			if err != nil {
				return res, err
			}
			done.delivered |= bit
			if done.missing > 0 {
				done.missing--
			}
			res.Packets = append(res.Packets, append([]byte(nil), ipPkt...))
		}
		d.maybeExpire(now, &res)
		return res, nil
	}

	g := d.getOrCreateGroup(now, pkt.GroupID, pkt.Epoch, &res)
	if g.epoch != pkt.Epoch {
		d.maybeExpire(now, &res)
		return res, nil
	}
	idx := int(pkt.Index)
	if g.k > 0 && idx >= g.k {
		return res, ErrMalformedFEC
	}
	if g.data[idx] == nil {
		stored := make([]byte, len(pkt.Shard))
		copy(stored, pkt.Shard)
		g.data[idx] = stored
		g.dataCount++
		if len(stored) > g.maxShardLen {
			g.maxShardLen = len(stored)
		}
	}
	// Deliver any contiguous prefix starting at g.nextDeliver immediately (0ms
	// added latency when in-order). If a prior shard in this group is missing,
	// hold subsequent shards briefly until RS parity reconstructs the hole so
	// inner TCP does not emit spurious 3-dupACK fast-retransmit CWND cuts.
	d.deliverContiguous(g, &res)
	d.tryComplete(now, g, &res)
	d.maybeExpire(now, &res)
	return res, nil
}

// HandleParity processes a ContextIDParity payload.
func (d *Decoder) HandleParity(now time.Time, payload []byte) (DecodeResult, error) {
	pkt, err := ParseParityPayload(payload)
	if err != nil {
		return DecodeResult{}, err
	}
	var res DecodeResult
	d.advanceLatest(pkt.GroupID)
	d.maybeExpireExcept(now, pkt.GroupID, true, &res)

	if d.completed[pkt.GroupID] != nil {
		d.maybeExpire(now, &res)
		return res, nil
	}

	g := d.getOrCreateGroup(now, pkt.GroupID, pkt.Epoch, &res)
	if g.epoch != pkt.Epoch {
		d.maybeExpire(now, &res)
		return res, nil
	}
	k, r := int(pkt.K), int(pkt.R)
	if g.k != 0 && (g.k != k || g.r != r) {
		return res, ErrMalformedFEC
	}
	if g.k == 0 {
		g.k, g.r = k, r
		recomputeMax := false
		for i := k; i < MaxDataShards; i++ {
			if g.data[i] != nil {
				if len(g.data[i]) == g.maxShardLen {
					recomputeMax = true
				}
				g.data[i] = nil
				g.dataCount--
			}
		}
		if recomputeMax {
			g.maxShardLen = 0
			for i := 0; i < k; i++ {
				if len(g.data[i]) > g.maxShardLen {
					g.maxShardLen = len(g.data[i])
				}
			}
			for i := 0; i < r; i++ {
				if len(g.parity[i]) > g.maxShardLen {
					g.maxShardLen = len(g.parity[i])
				}
			}
		}
	}

	idx := int(pkt.Index)
	if g.parity[idx] == nil {
		stored := make([]byte, len(pkt.Shard))
		copy(stored, pkt.Shard)
		g.parity[idx] = stored
		g.parityCount++
		if len(stored) > g.maxShardLen {
			g.maxShardLen = len(stored)
		}
	}
	d.tryComplete(now, g, &res)
	d.maybeExpire(now, &res)
	return res, nil
}

func (d *Decoder) advanceLatest(groupID uint32) {
	if !d.hasLatest || int32(groupID-d.latestGroupID) > 0 {
		d.latestGroupID = groupID
		d.hasLatest = true
	}
}

func (d *Decoder) getOrCreateGroup(now time.Time, groupID uint32, epoch uint8, res *DecodeResult) *rxGroup {
	if g := d.groups[groupID]; g != nil {
		return g
	}
	if len(d.groups) >= decoderMaxOpenGroups && len(d.expiry) > 0 {
		oldest := d.expiry[0]
		if res != nil {
			d.flushAllUndelivered(oldest, res)
		}
		d.removeOpenGroup(oldest)
	}
	g := &rxGroup{
		groupID: groupID,
		epoch:   epoch,
		created: now,
	}
	d.groups[groupID] = g
	heap.Push(&d.expiry, g)
	return g
}

func (d *Decoder) deliverContiguous(g *rxGroup, res *DecodeResult) {
	limit := MaxDataShards
	if g.k > 0 && g.k < limit {
		limit = g.k
	}
	for g.nextDeliver < limit {
		i := g.nextDeliver
		if g.data[i] == nil {
			break
		}
		bit := uint32(1) << uint(i)
		if g.delivered&bit == 0 {
			if ipPkt, err := decodeDataShard(g.data[i]); err == nil {
				g.delivered |= bit
				res.Packets = append(res.Packets, ipPkt)
			}
		}
		g.nextDeliver++
	}
}

func (d *Decoder) flushAllUndelivered(g *rxGroup, res *DecodeResult) {
	limit := MaxDataShards
	if g.k > 0 && g.k < limit {
		limit = g.k
	}
	for i := g.nextDeliver; i < limit; i++ {
		if g.data[i] == nil {
			continue
		}
		bit := uint32(1) << uint(i)
		if g.delivered&bit == 0 {
			if ipPkt, err := decodeDataShard(g.data[i]); err == nil {
				g.delivered |= bit
				res.Packets = append(res.Packets, ipPkt)
			}
		}
	}
	g.nextDeliver = limit
}

func (d *Decoder) tryComplete(now time.Time, g *rxGroup, res *DecodeResult) {
	if g.k == 0 {
		return
	}
	// Fast path: all k data shards already received!
	if g.dataCount >= g.k {
		d.deliverContiguous(g, res)
		d.finishGroup(now, g, 0, 0, res)
		return
	}
	// Can we reconstruct?
	if g.dataCount+g.parityCount < g.k {
		return
	}
	shardLen := g.maxShardLen
	if shardLen < 3 {
		return
	}
	total := g.k + g.r
	var shards [MaxDataShards + MaxParityShards][]byte
	for i := 0; i < g.k; i++ {
		if s := g.data[i]; s != nil {
			shards[i] = padShard(s, shardLen)
		}
	}
	for i := 0; i < g.r; i++ {
		if s := g.parity[i]; s != nil {
			shards[g.k+i] = padShard(s, shardLen)
		}
	}
	codec, err := d.getCodec(g.k, g.r)
	if err != nil {
		return
	}
	if err := codec.ReconstructData(shards[:total], shardLen); err != nil {
		return
	}
	missing := g.k - g.dataCount
	recovered := 0
	for i := 0; i < g.k; i++ {
		if g.data[i] != nil {
			continue
		}
		if _, err := decodeDataShard(shards[i]); err != nil {
			continue
		}
		g.data[i] = shards[i]
		bit := uint32(1) << uint(i)
		g.rebuilt |= bit
		recovered++
	}
	// Release the entire group in strict original packet order.
	d.deliverContiguous(g, res)
	d.flushAllUndelivered(g, res)
	res.Recovered += recovered
	d.finishGroup(now, g, uint8(missing), uint8(recovered), res)
}

func (d *Decoder) finishGroup(now time.Time, g *rxGroup, missing, recovered uint8, res *DecodeResult) {
	d.removeOpenGroup(g)
	d.recordCompleted(&doneGroup{
		groupID:   g.groupID,
		epoch:     g.epoch,
		finalized: now,
		k:         uint8(g.k),
		delivered: g.delivered,
		rebuilt:   g.rebuilt,
		missing:   missing,
		recovered: recovered,
	})
	// Emit immediate feedback on any loss, or periodic feedback on healthy groups.
	if missing > 0 {
		res.Feedback = append(res.Feedback, Feedback{
			GroupID:   g.groupID,
			Epoch:     g.epoch,
			Total:     uint8(g.k),
			Missing:   missing,
			Recovered: recovered,
		})
		return
	}
	d.healthyCount++
	if d.healthyCount%feedbackStride == 0 {
		res.Feedback = append(res.Feedback, Feedback{
			GroupID:   g.groupID,
			Epoch:     g.epoch,
			Total:     uint8(g.k),
			Missing:   0,
			Recovered: 0,
		})
	}
}

func (d *Decoder) groupDeadline(g *rxGroup) time.Time {
	wait := decoderGroupTTL
	if int32(d.latestGroupID-g.groupID) >= 2 && decoderReorderingWait < wait {
		wait = decoderReorderingWait
	}
	if g.dataCount > g.nextDeliver && decoderHoldMaxWait < wait {
		wait = decoderHoldMaxWait
	}
	return g.created.Add(wait)
}

// NextDeadline reports the earliest time at which any open group will expire
// or release held shards even if no further datagrams arrive.
func (d *Decoder) NextDeadline() (time.Time, bool) {
	if len(d.expiry) == 0 {
		return time.Time{}, false
	}
	earliest := d.groupDeadline(d.expiry[0])
	for _, g := range d.expiry[1:] {
		if deadline := d.groupDeadline(g); deadline.Before(earliest) {
			earliest = deadline
		}
	}
	return earliest, true
}

// FlushExpired expires open groups whose hold, reordering, or TTL deadline has
// elapsed at now and returns their undelivered shards and loss feedback.
func (d *Decoder) FlushExpired(now time.Time) DecodeResult {
	var res DecodeResult
	d.maybeExpire(now, &res)
	return res
}

func (d *Decoder) expireGroup(now time.Time, g *rxGroup, res *DecodeResult) {
	d.flushAllUndelivered(g, res)
	var fb Feedback
	var missing uint8
	if g.k > 0 {
		missing = uint8(max(0, g.k-g.dataCount))
		fb = Feedback{
			GroupID:   g.groupID,
			Epoch:     g.epoch,
			Total:     uint8(g.k),
			Missing:   missing,
			Recovered: 0,
		}
	} else {
		missing = 1
		fb = Feedback{
			GroupID:   g.groupID,
			Epoch:     g.epoch,
			Total:     0,
			Missing:   1,
			Recovered: 0,
		}
	}
	res.Feedback = append(res.Feedback, fb)
	d.removeOpenGroup(g)
	d.recordCompleted(&doneGroup{
		groupID:   g.groupID,
		epoch:     g.epoch,
		finalized: now,
		k:         uint8(g.k),
		delivered: g.delivered,
		rebuilt:   g.rebuilt,
		missing:   missing,
		recovered: 0,
	})
}

func (d *Decoder) maybeExpire(now time.Time, res *DecodeResult) {
	d.maybeExpireExcept(now, 0, false, res)
}

func (d *Decoder) maybeExpireExcept(now time.Time, skipGroupID uint32, hasSkip bool, res *DecodeResult) {
	// Fast-expire open groups that have fallen behind latestGroupID AND waited
	// past the reordering window, or exceeded the bounded hold time. Always flush
	// any held shards in ascending order and record completed dedup state.
	// expiry is a min-heap ordered by created time and no wait window is shorter
	// than decoderReorderingWait, so skip scanning while the oldest group is young.
	if len(d.expiry) > 0 && now.Sub(d.expiry[0].created) >= decoderReorderingWait {
		var expired []*rxGroup
		for _, g := range d.expiry {
			if hasSkip && g.groupID == skipGroupID {
				continue
			}
			if !now.Before(d.groupDeadline(g)) {
				expired = append(expired, g)
			}
		}
		if len(expired) > 1 {
			slices.SortFunc(expired, func(a, b *rxGroup) int {
				if !a.created.Equal(b.created) {
					if a.created.Before(b.created) {
						return -1
					}
					return 1
				}
				return cmp.Compare(a.groupID, b.groupID)
			})
		}
		for _, g := range expired {
			d.expireGroup(now, g, res)
		}
	}
	// Periodically prune old completed deduplication records.
	if d.lastSweep.IsZero() || now.Sub(d.lastSweep) > 250*time.Millisecond {
		d.lastSweep = now
		for len(d.completedOrd) > 0 {
			id := d.completedOrd[0]
			done := d.completed[id]
			if done == nil || now.Sub(done.finalized) > decoderGroupTTL {
				delete(d.completed, id)
				d.completedOrd = d.completedOrd[1:]
				continue
			}
			break
		}
	}
}

func (d *Decoder) removeOpenGroup(g *rxGroup) {
	delete(d.groups, g.groupID)
	if g.heapIdx >= 0 && g.heapIdx < len(d.expiry) {
		heap.Remove(&d.expiry, g.heapIdx)
	}
}

func (d *Decoder) recordCompleted(done *doneGroup) {
	if len(d.completed) >= decoderMaxCompleted && len(d.completedOrd) > 0 {
		evict := d.completedOrd[0]
		d.completedOrd = d.completedOrd[1:]
		delete(d.completed, evict)
	}
	d.completed[done.groupID] = done
	d.completedOrd = append(d.completedOrd, done.groupID)
}

func (d *Decoder) getCodec(k, r int) (*Codec, error) {
	key := codecKey{k: k, r: r}
	if c := d.codecs[key]; c != nil {
		return c, nil
	}
	c, err := NewCodec(k, r)
	if err != nil {
		return nil, err
	}
	d.codecs[key] = c
	return c, nil
}

func padShard(src []byte, shardLen int) []byte {
	if len(src) == shardLen {
		return src
	}
	out := make([]byte, shardLen)
	copy(out, src)
	return out
}
