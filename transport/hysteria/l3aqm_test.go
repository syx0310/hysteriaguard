// SPDX-License-Identifier: MIT

package hysteria

import (
	"encoding/binary"
	"testing"
	"time"
)

func buildTestTCPv4(flags byte, payloadLen int, tos byte) []byte {
	totalLen := 40 + payloadLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	pkt[1] = tos
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = ipProtoTCP
	copy(pkt[12:16], []byte{10, 70, 0, 2})
	copy(pkt[16:20], []byte{10, 70, 0, 1})
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))
	pkt[32] = 0x50 // 20-byte TCP header
	pkt[33] = flags
	return pkt
}

func ipChecksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func TestClassifyL3Packet(t *testing.T) {
	if got := classifyL3Packet(buildTestTCPv4(tcpFlagSYN, 0, 0)); got != l3ClassControl {
		t.Fatalf("SYN class = %v, want control", got)
	}
	if got := classifyL3Packet(buildTestTCPv4(tcpFlagSYN|tcpFlagACK, 0, 0)); got != l3ClassControl {
		t.Fatalf("SYN-ACK class = %v, want control", got)
	}
	if got := classifyL3Packet(buildTestTCPv4(tcpFlagACK, 0, 0)); got != l3ClassPriority {
		t.Fatalf("pure ACK class = %v, want priority", got)
	}
	if got := classifyL3Packet(buildTestTCPv4(tcpFlagACK, 1200, 0)); got != l3ClassBulk {
		t.Fatalf("TCP data class = %v, want bulk", got)
	}
	icmp := make([]byte, 28)
	icmp[0] = 0x45
	binary.BigEndian.PutUint16(icmp[2:4], 28)
	icmp[9] = ipProtoICMP
	if got := classifyL3Packet(icmp); got != l3ClassPriority {
		t.Fatalf("ICMP class = %v, want priority", got)
	}
}

func TestMarkECNCEPreservesIPv4Checksum(t *testing.T) {
	ect := buildTestTCPv4(tcpFlagACK, 100, 0x02) // ECT(0)
	if !markECNCE(ect) {
		t.Fatal("ECT(0) packet was not marked CE")
	}
	if ect[1]&0x03 != 0x03 {
		t.Fatalf("ECN bits = %x, want 0x03", ect[1]&0x03)
	}
	if got := ipChecksum(ect[:20]); got != 0 {
		t.Fatalf("invalid IPv4 checksum after ECN mark: %x", got)
	}
	notECT := buildTestTCPv4(tcpFlagACK, 100, 0x00)
	if markECNCE(notECT) {
		t.Fatal("Not-ECT packet was incorrectly marked")
	}
}

func TestCodelAQMDropsAndMarksStandingQueue(t *testing.T) {
	var aqm codelAQM
	base := time.Unix(1000, 0)
	rtt := 40 * time.Millisecond

	// Short burst below target passes cleanly.
	if act := aqm.decide(base, base.Add(-5*time.Millisecond), rtt, buildTestTCPv4(tcpFlagACK, 1200, 0)); act != codelPass {
		t.Fatalf("low sojourn action = %v, want pass", act)
	}
	// First packet above target (25ms > 20ms) arms interval (80ms) without dropping.
	if act := aqm.decide(base, base.Add(-25*time.Millisecond), rtt, buildTestTCPv4(tcpFlagACK, 1200, 0)); act != codelPass {
		t.Fatalf("first above-target action = %v, want pass", act)
	}
	// Sustained above-target after interval drops non-ECT packet once.
	t1 := base.Add(85 * time.Millisecond)
	if act := aqm.decide(t1, t1.Add(-25*time.Millisecond), rtt, buildTestTCPv4(tcpFlagACK, 1200, 0)); act != codelDropTarget {
		t.Fatalf("sustained non-ECT action = %v, want target drop", act)
	}
	// Immediate next packet passes until dropNext.
	if act := aqm.decide(t1.Add(1*time.Millisecond), t1.Add(-24*time.Millisecond), rtt, buildTestTCPv4(tcpFlagACK, 1200, 0)); act != codelPass {
		t.Fatalf("between drops action = %v, want pass", act)
	}
	// Stale packet (> maxAge = 180ms) drops immediately.
	if act := aqm.decide(t1, t1.Add(-250*time.Millisecond), rtt, buildTestTCPv4(tcpFlagACK, 1200, 0x02)); act != codelDropMaxAge {
		t.Fatalf("stale packet action = %v, want maxAge drop", act)
	}
}

func TestClassifyL3PacketKeepsFINRSTFragmentAndLargeICMPInBulk(t *testing.T) {
	for _, flags := range []byte{
		tcpFlagFIN,
		tcpFlagFIN | tcpFlagACK,
		0x08 | tcpFlagFIN | tcpFlagACK,
		tcpFlagRST,
		tcpFlagRST | tcpFlagACK,
	} {
		if got := classifyL3Packet(buildTestTCPv4(flags, 0, 0)); got != l3ClassBulk {
			t.Fatalf("zero-payload flags 0x%02x class = %v, want bulk to preserve flow order", flags, got)
		}
		if got := classifyL3Packet(buildTestTCPv4(flags, 64, 0)); got != l3ClassBulk {
			t.Fatalf("payload flags 0x%02x class = %v, want bulk", flags, got)
		}
	}

	// IPv4 first fragment (MF=1, offset=0) must stay in bulk with trailing fragments.
	frag0 := buildTestTCPv4(tcpFlagACK, 0, 0)
	frag0[6] = 0x20
	if got := classifyL3Packet(frag0); got != l3ClassBulk {
		t.Fatalf("IPv4 first fragment class = %v, want bulk", got)
	}

	// Large ICMP payload (> 128B) must not starve bulk traffic.
	largeICMP := make([]byte, 20+8+200)
	largeICMP[0] = 0x45
	binary.BigEndian.PutUint16(largeICMP[2:4], uint16(len(largeICMP)))
	largeICMP[9] = ipProtoICMP
	if got := classifyL3Packet(largeICMP); got != l3ClassBulk {
		t.Fatalf("large ICMP class = %v, want bulk", got)
	}
}

func TestCodelAQMPreservesPreExistingCEAndUpdatesLastCount(t *testing.T) {
	var aqm codelAQM
	now := time.Unix(2000, 0)
	rtt := 40 * time.Millisecond

	// Arm interval, then advance past interval so CoDel triggers congestion signaling.
	_ = aqm.decide(now, now.Add(-25*time.Millisecond), rtt, buildTestTCPv4(tcpFlagACK, 1200, 0x03))
	now = now.Add(85 * time.Millisecond)

	// Packet already carrying ECN CE (0x03) must pass on ordinary CoDel mark rather than dropping.
	cePkt := buildTestTCPv4(tcpFlagACK, 1200, 0x03)
	if act := aqm.decide(now, now.Add(-25*time.Millisecond), rtt, cePkt); act != codelPass {
		t.Fatalf("pre-existing CE packet action = %v, want pass", act)
	}
	// Hard sojourn ceiling (> maxAge = 180ms) still drops CE packets.
	if act := aqm.decide(now, now.Add(-250*time.Millisecond), rtt, cePkt); act != codelDropMaxAge {
		t.Fatalf("stale CE packet action = %v, want maxAge drop", act)
	}

	// Drive additional drops so count reaches >= 5, drain below target to exit dropping, then re-enter quickly.
	for i := 0; i < 5; i++ {
		now = aqm.dropNext.Add(time.Millisecond)
		_ = aqm.decide(now, now.Add(-25*time.Millisecond), rtt, buildTestTCPv4(tcpFlagACK, 1200, 0))
	}
	if aqm.count < 5 {
		t.Fatalf("expected count >= 5 during sustained dropping, got %d", aqm.count)
	}
	// Drain queue below target -> exits dropping and saves lastCount.
	now = now.Add(2 * time.Millisecond)
	if act := aqm.decide(now, now.Add(-2*time.Millisecond), rtt, buildTestTCPv4(tcpFlagACK, 1200, 0)); act != codelPass {
		t.Fatalf("drained packet action = %v, want pass", act)
	}
	if aqm.lastCount < 5 {
		t.Fatalf("lastCount = %d after leaving dropping, want >= 5", aqm.lastCount)
	}
	// Re-enter above target and sustain past interval within 8*interval -> count ramps up via lastCount - 2.
	now = now.Add(5 * time.Millisecond)
	_ = aqm.decide(now, now.Add(-25*time.Millisecond), rtt, buildTestTCPv4(tcpFlagACK, 1200, 0))
	now = now.Add(85 * time.Millisecond)
	_ = aqm.decide(now, now.Add(-25*time.Millisecond), rtt, buildTestTCPv4(tcpFlagACK, 1200, 0))
	if aqm.count <= 1 {
		t.Fatalf("re-entered count = %d, want > 1 from lastCount=%d ramp", aqm.count, aqm.lastCount)
	}
}
