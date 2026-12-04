// SPDX-License-Identifier: MIT

package hysteria

import (
	"encoding/binary"
	"math"
	"time"
)

type l3PacketClass uint8

const (
	l3ClassBulk l3PacketClass = iota
	// l3ClassPriority bypasses bulk CoDel drops and drains ahead of bulk data
	// (pure TCP ACKs, ICMP/ICMPv6, small DNS/control UDP).
	l3ClassPriority
	// l3ClassControl receives priority lane scheduling AND loss-adaptive
	// redundant transmission (TCP SYN / SYN-ACK / FIN / RST).
	l3ClassControl
)

const (
	ipProtoICMP   = 1
	ipProtoTCP    = 6
	ipProtoUDP    = 17
	ipProtoICMPv6 = 58

	tcpFlagFIN = 0x01
	tcpFlagSYN = 0x02
	tcpFlagRST = 0x04
	tcpFlagACK = 0x10
)

// classifyL3Packet inspects IPv4/IPv6 headers in O(1) without mutating the
// packet or altering end-to-end L3/TCP semantics.
func classifyL3Packet(ip []byte) l3PacketClass {
	if len(ip) < 20 {
		return l3ClassBulk
	}
	switch ip[0] >> 4 {
	case 4:
		ihl := int(ip[0]&0x0f) * 4
		if ihl < 20 || ihl > len(ip) {
			return l3ClassBulk
		}
		totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
		if totalLen < ihl || totalLen > len(ip) {
			return l3ClassBulk
		}
		// All fragments (including MF=1 initial fragments) stay on the bulk lane
		// so Fragment 0 never overtakes trailing fragments of the same datagram.
		if binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 {
			return l3ClassBulk
		}
		return classifyL4(ip[9], ip[ihl:totalLen])
	case 6:
		if len(ip) < 40 {
			return l3ClassBulk
		}
		payloadLen := int(binary.BigEndian.Uint16(ip[4:6]))
		if 40+payloadLen > len(ip) {
			return l3ClassBulk
		}
		return classifyL4(ip[6], ip[40:40+payloadLen])
	default:
		return l3ClassBulk
	}
}

func classifyL4(proto byte, payload []byte) l3PacketClass {
	switch proto {
	case ipProtoICMP, ipProtoICMPv6:
		if len(payload) <= 128 {
			return l3ClassPriority
		}
		return l3ClassBulk
	case ipProtoTCP:
		if len(payload) < 20 {
			return l3ClassBulk
		}
		dataOffset := int(payload[12]>>4) * 4
		if dataOffset < 20 || dataOffset > len(payload) {
			return l3ClassBulk
		}
		flags := payload[13]
		// Zero-payload SYN / SYN-ACK handshake segments get priority scheduling
		// and FEC shard duplication; keep FIN and RST on the bulk lane so they
		// never overtake preceding in-flight data of the same TCP flow.
		if flags&tcpFlagSYN != 0 && flags&(tcpFlagFIN|tcpFlagRST) == 0 && len(payload) == dataOffset {
			return l3ClassControl
		}
		// Pure TCP ACKs (including SACKs with zero TCP payload) keep the reverse
		// ACK clock crisp without risking spurious fast-retransmit duplication.
		if flags&(tcpFlagFIN|tcpFlagRST) == 0 && flags&tcpFlagACK != 0 && len(payload) == dataOffset {
			return l3ClassPriority
		}
		return l3ClassBulk
	case ipProtoUDP:
		if len(payload) >= 8 && len(payload) <= 128 {
			srcPort := binary.BigEndian.Uint16(payload[0:2])
			dstPort := binary.BigEndian.Uint16(payload[2:4])
			if srcPort == 53 || dstPort == 53 || srcPort == 123 || dstPort == 123 {
				return l3ClassPriority
			}
		}
		return l3ClassBulk
	default:
		return l3ClassBulk
	}
}

// markECNCE marks IPv4/IPv6 ECN Congestion Experienced (0b11) in-place if and
// only if the packet carries ECT(0) (0b10) or ECT(1) (0b01) per RFC 3168.
func markECNCE(ip []byte) bool {
	if len(ip) < 20 {
		return false
	}
	switch ip[0] >> 4 {
	case 4:
		ecn := ip[1] & 0x03
		if ecn != 0x01 && ecn != 0x02 {
			return false
		}
		oldWord := binary.BigEndian.Uint16(ip[0:2])
		ip[1] |= 0x03
		newWord := binary.BigEndian.Uint16(ip[0:2])
		// RFC 1624 incremental IPv4 header checksum update.
		oldSum := uint32(^binary.BigEndian.Uint16(ip[10:12]))
		sum := oldSum + uint32(^oldWord&0xffff) + uint32(newWord)
		for sum>>16 != 0 {
			sum = (sum & 0xffff) + (sum >> 16)
		}
		binary.BigEndian.PutUint16(ip[10:12], ^uint16(sum))
		return true
	case 6:
		if len(ip) < 40 {
			return false
		}
		// IPv6 Traffic Class spans low 4 bits of ip[0] and high 4 bits of ip[1];
		// ECN bits are bits 4-5 of ip[1] (mask 0x30).
		ecn := (ip[1] >> 4) & 0x03
		if ecn != 0x01 && ecn != 0x02 {
			return false
		}
		ip[1] |= 0x30
		return true
	default:
		return false
	}
}

func hasECNCE(ip []byte) bool {
	if len(ip) < 20 {
		return false
	}
	switch ip[0] >> 4 {
	case 4:
		return ip[1]&0x03 == 0x03
	case 6:
		return len(ip) >= 40 && (ip[1]>>4)&0x03 == 0x03
	default:
		return false
	}
}

type codelAction uint8

const (
	codelPass codelAction = iota
	codelDropTarget
	codelDropMaxAge
	codelMarkedECN
)

// codelAQM implements RFC 8289 Controlled Delay AQM with dynamic RTT-aware
// sojourn target, RFC 3168 ECN CE marking, and hard stale-packet expiry.
// It is single-goroutine (owned by activeSession.sendPackets).
type codelAQM struct {
	dropping       bool
	firstAboveTime time.Time
	dropNext       time.Time
	count          uint32
	lastCount      uint32
}

func codelParams(rtt time.Duration) (target, interval, maxAge time.Duration) {
	if rtt <= 0 {
		return 20 * time.Millisecond, 80 * time.Millisecond, 200 * time.Millisecond
	}
	target = rtt / 2
	if target < 15*time.Millisecond {
		target = 15 * time.Millisecond
	} else if target > 30*time.Millisecond {
		target = 30 * time.Millisecond
	}
	interval = rtt
	if interval < 80*time.Millisecond {
		interval = 80 * time.Millisecond
	}
	maxAge = 3 * rtt
	if maxAge < 180*time.Millisecond {
		maxAge = 180 * time.Millisecond
	} else if maxAge > 500*time.Millisecond {
		maxAge = 500 * time.Millisecond
	}
	return target, interval, maxAge
}

func (c *codelAQM) decide(now, enqueuedAt time.Time, rtt time.Duration, payload []byte) codelAction {
	if enqueuedAt.IsZero() {
		return codelPass
	}
	sojourn := now.Sub(enqueuedAt)
	target, interval, maxAge := codelParams(rtt)
	if sojourn > maxAge {
		// Stale packet: drop unconditionally even if ECN-capable so expired
		// segments never waste outer wire bandwidth.
		if !c.dropping {
			c.dropping = true
			c.count = 1
			if c.firstAboveTime.IsZero() {
				c.firstAboveTime = now
			}
		} else {
			c.count++
		}
		c.lastCount = c.count
		c.dropNext = c.controlLaw(now, interval)
		return codelDropMaxAge
	}
	okToDrop := c.checkSojourn(now, sojourn, target, interval)
	if c.dropping {
		if !okToDrop {
			c.lastCount = c.count
			c.dropping = false
			return codelPass
		}
		if !now.Before(c.dropNext) {
			c.count++
			c.lastCount = c.count
			c.dropNext = c.controlLaw(c.dropNext, interval)
			if c.dropNext.Before(now) {
				c.dropNext = c.controlLaw(now, interval)
			}
			if markECNCE(payload) {
				return codelMarkedECN
			}
			if hasECNCE(payload) {
				return codelPass
			}
			return codelDropTarget
		}
		return codelPass
	}
	if okToDrop {
		c.dropping = true
		delta := uint32(1)
		if c.lastCount > 2 && now.Sub(c.dropNext) < 8*interval {
			delta = c.lastCount - 2
		}
		c.count = delta
		c.lastCount = c.count
		c.dropNext = c.controlLaw(now, interval)
		if markECNCE(payload) {
			return codelMarkedECN
		}
		if hasECNCE(payload) {
			return codelPass
		}
		return codelDropTarget
	}
	return codelPass
}

func (c *codelAQM) checkSojourn(now time.Time, sojourn, target, interval time.Duration) bool {
	if sojourn < target {
		c.firstAboveTime = time.Time{}
		return false
	}
	if c.firstAboveTime.IsZero() {
		c.firstAboveTime = now.Add(interval)
		return false
	}
	return !now.Before(c.firstAboveTime)
}

func (c *codelAQM) controlLaw(t time.Time, interval time.Duration) time.Time {
	cnt := c.count
	if cnt == 0 {
		cnt = 1
	}
	step := time.Duration(float64(interval) / math.Sqrt(float64(cnt)))
	if step < time.Millisecond {
		step = time.Millisecond
	}
	return t.Add(step)
}
