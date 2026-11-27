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
	if act := aqm.decide(t1, t1.Add(-25*time.Millisecond), rtt, buildTestTCPv4(tcpFlagACK, 1200, 0)); act != codelDrop {
		t.Fatalf("sustained non-ECT action = %v, want drop", act)
	}
	// Immediate next packet passes until dropNext.
	if act := aqm.decide(t1.Add(1*time.Millisecond), t1.Add(-24*time.Millisecond), rtt, buildTestTCPv4(tcpFlagACK, 1200, 0)); act != codelPass {
		t.Fatalf("between drops action = %v, want pass", act)
	}
	// Stale packet (> maxAge = 180ms) drops immediately.
	if act := aqm.decide(t1, t1.Add(-250*time.Millisecond), rtt, buildTestTCPv4(tcpFlagACK, 1200, 0x02)); act != codelDrop {
		t.Fatalf("stale packet action = %v, want drop", act)
	}
}
