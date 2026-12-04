/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package tun

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

const (
	offset = virtioNetHdrLen
)

var (
	ip4PortA = netip.MustParseAddrPort("192.0.2.1:1")
	ip4PortB = netip.MustParseAddrPort("192.0.2.2:1")
	ip4PortC = netip.MustParseAddrPort("192.0.2.3:1")
	ip6PortA = netip.MustParseAddrPort("[2001:db8::1]:1")
	ip6PortB = netip.MustParseAddrPort("[2001:db8::2]:1")
	ip6PortC = netip.MustParseAddrPort("[2001:db8::3]:1")
)

func udpPacket(src, dst netip.AddrPort, payloadLen int) []byte {
	segment := make([]byte, udphLen+payloadLen)
	binary.BigEndian.PutUint16(segment[0:2], src.Port())
	binary.BigEndian.PutUint16(segment[2:4], dst.Port())
	binary.BigEndian.PutUint16(segment[4:6], uint16(len(segment)))
	return ipPacket(src.Addr(), dst.Addr(), unix.IPPROTO_UDP, segment, 6)
}

func tcpPacket(src, dst netip.AddrPort, flags byte, payloadLen int, seq uint32) []byte {
	segment := make([]byte, 20+payloadLen)
	binary.BigEndian.PutUint16(segment[0:2], src.Port())
	binary.BigEndian.PutUint16(segment[2:4], dst.Port())
	binary.BigEndian.PutUint32(segment[4:8], seq)
	binary.BigEndian.PutUint32(segment[8:12], 1) // acknowledgment number
	segment[12] = 5 << 4                         // data offset in 32-bit words
	segment[13] = flags
	binary.BigEndian.PutUint16(segment[14:16], 3000) // window size
	return ipPacket(src.Addr(), dst.Addr(), unix.IPPROTO_TCP, segment, 16)
}

func ipPacket(src, dst netip.Addr, protocol byte, segment []byte, checksumOffset int) []byte {
	srcAddr, dstAddr := src.AsSlice(), dst.AsSlice()
	pseudoSum := pseudoHeaderChecksumRefNoFold(protocol, srcAddr, dstAddr, uint16(len(segment)))
	binary.BigEndian.PutUint16(segment[checksumOffset:], ^checksumRef(segment, pseudoSum))

	var header []byte
	if src.Is4() {
		header = make([]byte, 20)
		header[0] = 0x45
		binary.BigEndian.PutUint16(header[2:4], uint16(len(header)+len(segment)))
		header[8], header[9] = 64, protocol
		copy(header[12:16], srcAddr)
		copy(header[16:20], dstAddr)
		binary.BigEndian.PutUint16(header[10:12], ^checksumRef(header, 0))
	} else {
		header = make([]byte, 40)
		header[0] = 0x60
		binary.BigEndian.PutUint16(header[4:6], uint16(len(segment)))
		header[6], header[7] = protocol, 64
		copy(header[8:24], srcAddr)
		copy(header[24:40], dstAddr)
	}
	packet := make([]byte, offset, 65535) // room for the virtio header and GRO
	packet = append(packet, header...)
	return append(packet, segment...)
}

// withIPHeaderByte changes fields outside the transport pseudo-header.
func withIPHeaderByte(packet []byte, index int, value byte) []byte {
	ip := packet[offset:]
	ip[index] = value
	if ip[0]>>4 == 4 {
		clear(ip[10:12])
		binary.BigEndian.PutUint16(ip[10:12], ^checksumRef(ip[:20], 0))
	}
	return packet
}

func Test_handleVirtioRead(t *testing.T) {
	tests := []struct {
		name     string
		hdr      virtioNetHdr
		pktIn    []byte
		wantLens []int
		wantErr  bool
	}{
		{
			"tcp4",
			virtioNetHdr{
				flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
				gsoType:    unix.VIRTIO_NET_HDR_GSO_TCPV4,
				gsoSize:    100,
				hdrLen:     40,
				csumStart:  20,
				csumOffset: 16,
			},
			tcpPacket(ip4PortA, ip4PortB, tcpFlagACK|tcpFlagPSH, 200, 1),
			[]int{140, 140},
			false,
		},
		{
			"tcp6",
			virtioNetHdr{
				flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
				gsoType:    unix.VIRTIO_NET_HDR_GSO_TCPV6,
				gsoSize:    100,
				hdrLen:     60,
				csumStart:  40,
				csumOffset: 16,
			},
			tcpPacket(ip6PortA, ip6PortB, tcpFlagACK|tcpFlagPSH, 200, 1),
			[]int{160, 160},
			false,
		},
		{
			"udp4",
			virtioNetHdr{
				flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
				gsoType:    unix.VIRTIO_NET_HDR_GSO_UDP_L4,
				gsoSize:    100,
				hdrLen:     28,
				csumStart:  20,
				csumOffset: 6,
			},
			udpPacket(ip4PortA, ip4PortB, 200),
			[]int{128, 128},
			false,
		},
		{
			"udp6",
			virtioNetHdr{
				flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
				gsoType:    unix.VIRTIO_NET_HDR_GSO_UDP_L4,
				gsoSize:    100,
				hdrLen:     48,
				csumStart:  40,
				csumOffset: 6,
			},
			udpPacket(ip6PortA, ip6PortB, 200),
			[]int{148, 148},
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := make([][]byte, IdealBatchSize)
			sizes := make([]int, IdealBatchSize)
			for i := range out {
				out[i] = make([]byte, 65535)
			}
			tt.hdr.encode(tt.pktIn)
			n, err := handleVirtioRead(tt.pktIn, out, sizes, offset)
			if err != nil {
				if tt.wantErr {
					return
				}
				t.Fatalf("got err: %v", err)
			}
			if n != len(tt.wantLens) {
				t.Fatalf("got %d packets, wanted %d", n, len(tt.wantLens))
			}
			for i := range tt.wantLens {
				if tt.wantLens[i] != sizes[i] {
					t.Fatalf("wantLens[%d]: %d != outSizes: %d", i, tt.wantLens[i], sizes[i])
				}
			}
		})
	}
}

func flipTCP4Checksum(b []byte) []byte {
	at := virtioNetHdrLen + 20 + 16 // 20 byte ipv4 header; tcp csum offset is 16
	b[at] ^= 0xFF
	b[at+1] ^= 0xFF
	return b
}

func flipUDP4Checksum(b []byte) []byte {
	at := virtioNetHdrLen + 20 + 6 // 20 byte ipv4 header; udp csum offset is 6
	b[at] ^= 0xFF
	b[at+1] ^= 0xFF
	return b
}

func Fuzz_handleGRO(f *testing.F) {
	pkt0 := tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 1)
	pkt1 := tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 101)
	pkt2 := tcpPacket(ip4PortA, ip4PortC, tcpFlagACK, 100, 201)
	pkt3 := tcpPacket(ip6PortA, ip6PortB, tcpFlagACK, 100, 1)
	pkt4 := tcpPacket(ip6PortA, ip6PortB, tcpFlagACK, 100, 101)
	pkt5 := tcpPacket(ip6PortA, ip6PortC, tcpFlagACK, 100, 201)
	pkt6 := udpPacket(ip4PortA, ip4PortB, 100)
	pkt7 := udpPacket(ip4PortA, ip4PortB, 100)
	pkt8 := udpPacket(ip4PortA, ip4PortC, 100)
	pkt9 := udpPacket(ip6PortA, ip6PortB, 100)
	pkt10 := udpPacket(ip6PortA, ip6PortB, 100)
	pkt11 := udpPacket(ip6PortA, ip6PortC, 100)
	f.Add(pkt0, pkt1, pkt2, pkt3, pkt4, pkt5, pkt6, pkt7, pkt8, pkt9, pkt10, pkt11, true, offset)
	f.Fuzz(func(t *testing.T, pkt0, pkt1, pkt2, pkt3, pkt4, pkt5, pkt6, pkt7, pkt8, pkt9, pkt10, pkt11 []byte, canUDPGRO bool, offset int) {
		pkts := [][]byte{pkt0, pkt1, pkt2, pkt3, pkt4, pkt5, pkt6, pkt7, pkt8, pkt9, pkt10, pkt11}
		toWrite := make([]int, 0, len(pkts))
		handleGRO(pkts, offset, newTCPGROTable(), newUDPGROTable(), canUDPGRO, &toWrite)
		if len(toWrite) > len(pkts) {
			t.Errorf("len(toWrite): %d > len(pkts): %d", len(toWrite), len(pkts))
		}
		seenWriteI := make(map[int]bool)
		for _, writeI := range toWrite {
			if writeI < 0 || writeI > len(pkts)-1 {
				t.Errorf("toWrite value (%d) outside bounds of len(pkts): %d", writeI, len(pkts))
			}
			if seenWriteI[writeI] {
				t.Errorf("duplicate toWrite value: %d", writeI)
			}
			seenWriteI[writeI] = true
		}
	})
}

func Test_handleGRO(t *testing.T) {
	tests := []struct {
		name        string
		pktsIn      [][]byte
		canUDPGRO   bool
		wantToWrite []int
		wantLens    []int
		wantErr     bool
	}{
		{
			"multiple protocols and flows",
			[][]byte{
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 1),   // tcp4 flow 1
				udpPacket(ip4PortA, ip4PortB, 100),                  // udp4 flow 1
				udpPacket(ip4PortA, ip4PortC, 100),                  // udp4 flow 2
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 101), // tcp4 flow 1
				tcpPacket(ip4PortA, ip4PortC, tcpFlagACK, 100, 201), // tcp4 flow 2
				tcpPacket(ip6PortA, ip6PortB, tcpFlagACK, 100, 1),   // tcp6 flow 1
				tcpPacket(ip6PortA, ip6PortB, tcpFlagACK, 100, 101), // tcp6 flow 1
				tcpPacket(ip6PortA, ip6PortC, tcpFlagACK, 100, 201), // tcp6 flow 2
				udpPacket(ip4PortA, ip4PortB, 100),                  // udp4 flow 1
				udpPacket(ip6PortA, ip6PortB, 100),                  // udp6 flow 1
				udpPacket(ip6PortA, ip6PortB, 100),                  // udp6 flow 1
			},
			true,
			[]int{0, 1, 2, 4, 5, 7, 9},
			[]int{240, 228, 128, 140, 260, 160, 248},
			false,
		},
		{
			"multiple protocols and flows no UDP GRO",
			[][]byte{
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 1),   // tcp4 flow 1
				udpPacket(ip4PortA, ip4PortB, 100),                  // udp4 flow 1
				udpPacket(ip4PortA, ip4PortC, 100),                  // udp4 flow 2
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 101), // tcp4 flow 1
				tcpPacket(ip4PortA, ip4PortC, tcpFlagACK, 100, 201), // tcp4 flow 2
				tcpPacket(ip6PortA, ip6PortB, tcpFlagACK, 100, 1),   // tcp6 flow 1
				tcpPacket(ip6PortA, ip6PortB, tcpFlagACK, 100, 101), // tcp6 flow 1
				tcpPacket(ip6PortA, ip6PortC, tcpFlagACK, 100, 201), // tcp6 flow 2
				udpPacket(ip4PortA, ip4PortB, 100),                  // udp4 flow 1
				udpPacket(ip6PortA, ip6PortB, 100),                  // udp6 flow 1
				udpPacket(ip6PortA, ip6PortB, 100),                  // udp6 flow 1
			},
			false,
			[]int{0, 1, 2, 4, 5, 7, 8, 9, 10},
			[]int{240, 128, 128, 140, 260, 160, 128, 148, 148},
			false,
		},
		{
			"PSH interleaved",
			[][]byte{
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 1),              // v4 flow 1
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK|tcpFlagPSH, 100, 101), // v4 flow 1
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 201),            // v4 flow 1
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 301),            // v4 flow 1
				tcpPacket(ip6PortA, ip6PortB, tcpFlagACK, 100, 1),              // v6 flow 1
				tcpPacket(ip6PortA, ip6PortB, tcpFlagACK|tcpFlagPSH, 100, 101), // v6 flow 1
				tcpPacket(ip6PortA, ip6PortB, tcpFlagACK, 100, 201),            // v6 flow 1
				tcpPacket(ip6PortA, ip6PortB, tcpFlagACK, 100, 301),            // v6 flow 1
			},
			true,
			[]int{0, 2, 4, 6},
			[]int{240, 240, 260, 260},
			false,
		},
		{
			"coalesceItemInvalidCSum",
			[][]byte{
				flipTCP4Checksum(tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 1)), // v4 flow 1 seq 1 len 100
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 101),                 // v4 flow 1 seq 101 len 100
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 201),                 // v4 flow 1 seq 201 len 100
				flipUDP4Checksum(udpPacket(ip4PortA, ip4PortB, 100)),
				udpPacket(ip4PortA, ip4PortB, 100),
				udpPacket(ip4PortA, ip4PortB, 100),
			},
			true,
			[]int{0, 1, 3, 4},
			[]int{140, 240, 128, 228},
			false,
		},
		{
			"out of order",
			[][]byte{
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 101), // v4 flow 1 seq 101 len 100
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 1),   // v4 flow 1 seq 1 len 100
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 201), // v4 flow 1 seq 201 len 100
			},
			true,
			[]int{0},
			[]int{340},
			false,
		},
		{
			"unequal TTL",
			[][]byte{
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 1),
				withIPHeaderByte(tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 101), 8, 65), // TTL
				udpPacket(ip4PortA, ip4PortB, 100),
				withIPHeaderByte(udpPacket(ip4PortA, ip4PortB, 100), 8, 65), // TTL
			},
			true,
			[]int{0, 1, 2, 3},
			[]int{140, 140, 128, 128},
			false,
		},
		{
			"unequal ToS",
			[][]byte{
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 1),
				withIPHeaderByte(tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 101), 1, 1), // ToS
				udpPacket(ip4PortA, ip4PortB, 100),
				withIPHeaderByte(udpPacket(ip4PortA, ip4PortB, 100), 1, 1), // ToS
			},
			true,
			[]int{0, 1, 2, 3},
			[]int{140, 140, 128, 128},
			false,
		},
		{
			"unequal flags more fragments set",
			[][]byte{
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 1),
				withIPHeaderByte(tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 101), 6, 0x20), // more fragments
				udpPacket(ip4PortA, ip4PortB, 100),
				withIPHeaderByte(udpPacket(ip4PortA, ip4PortB, 100), 6, 0x20), // more fragments
			},
			true,
			[]int{0, 1, 2, 3},
			[]int{140, 140, 128, 128},
			false,
		},
		{
			"unequal flags DF set",
			[][]byte{
				tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 1),
				withIPHeaderByte(tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 101), 6, 0x40), // don’t fragment
				udpPacket(ip4PortA, ip4PortB, 100),
				withIPHeaderByte(udpPacket(ip4PortA, ip4PortB, 100), 6, 0x40), // don’t fragment
			},
			true,
			[]int{0, 1, 2, 3},
			[]int{140, 140, 128, 128},
			false,
		},
		{
			"ipv6 unequal hop limit",
			[][]byte{
				tcpPacket(ip6PortA, ip6PortB, tcpFlagACK, 100, 1),
				withIPHeaderByte(tcpPacket(ip6PortA, ip6PortB, tcpFlagACK, 100, 101), 7, 65), // hop limit
				udpPacket(ip6PortA, ip6PortB, 100),
				withIPHeaderByte(udpPacket(ip6PortA, ip6PortB, 100), 7, 65), // hop limit
			},
			true,
			[]int{0, 1, 2, 3},
			[]int{160, 160, 148, 148},
			false,
		},
		{
			"ipv6 unequal traffic class",
			[][]byte{
				tcpPacket(ip6PortA, ip6PortB, tcpFlagACK, 100, 1),
				withIPHeaderByte(tcpPacket(ip6PortA, ip6PortB, tcpFlagACK, 100, 101), 1, 0x10), // traffic class 1
				udpPacket(ip6PortA, ip6PortB, 100),
				withIPHeaderByte(udpPacket(ip6PortA, ip6PortB, 100), 1, 0x10), // traffic class 1
			},
			true,
			[]int{0, 1, 2, 3},
			[]int{160, 160, 148, 148},
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			toWrite := make([]int, 0, len(tt.pktsIn))
			err := handleGRO(tt.pktsIn, offset, newTCPGROTable(), newUDPGROTable(), tt.canUDPGRO, &toWrite)
			if err != nil {
				if tt.wantErr {
					return
				}
				t.Fatalf("got err: %v", err)
			}
			if len(toWrite) != len(tt.wantToWrite) {
				t.Fatalf("got %d packets, wanted %d", len(toWrite), len(tt.wantToWrite))
			}
			for i, pktI := range tt.wantToWrite {
				if tt.wantToWrite[i] != toWrite[i] {
					t.Fatalf("wantToWrite[%d]: %d != toWrite: %d", i, tt.wantToWrite[i], toWrite[i])
				}
				if tt.wantLens[i] != len(tt.pktsIn[pktI][offset:]) {
					t.Errorf("wanted len %d packet at %d, got: %d", tt.wantLens[i], i, len(tt.pktsIn[pktI][offset:]))
				}
			}
		})
	}
}

func Test_packetIsGROCandidate(t *testing.T) {
	tcp4 := tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 1)[virtioNetHdrLen:]
	tcp4TooShort := tcp4[:39]
	ip4InvalidHeaderLen := make([]byte, len(tcp4))
	copy(ip4InvalidHeaderLen, tcp4)
	ip4InvalidHeaderLen[0] = 0x46
	ip4InvalidProtocol := make([]byte, len(tcp4))
	copy(ip4InvalidProtocol, tcp4)
	ip4InvalidProtocol[9] = unix.IPPROTO_GRE

	tcp6 := tcpPacket(ip6PortA, ip6PortB, tcpFlagACK, 100, 1)[virtioNetHdrLen:]
	tcp6TooShort := tcp6[:59]
	ip6InvalidProtocol := make([]byte, len(tcp6))
	copy(ip6InvalidProtocol, tcp6)
	ip6InvalidProtocol[6] = unix.IPPROTO_GRE

	udp4 := udpPacket(ip4PortA, ip4PortB, 100)[virtioNetHdrLen:]
	udp4TooShort := udp4[:27]

	udp6 := udpPacket(ip6PortA, ip6PortB, 100)[virtioNetHdrLen:]
	udp6TooShort := udp6[:47]

	tests := []struct {
		name      string
		b         []byte
		canUDPGRO bool
		want      groCandidateType
	}{
		{
			"tcp4",
			tcp4,
			true,
			tcp4GROCandidate,
		},
		{
			"tcp6",
			tcp6,
			true,
			tcp6GROCandidate,
		},
		{
			"udp4",
			udp4,
			true,
			udp4GROCandidate,
		},
		{
			"udp4 no support",
			udp4,
			false,
			notGROCandidate,
		},
		{
			"udp6",
			udp6,
			true,
			udp6GROCandidate,
		},
		{
			"udp6 no support",
			udp6,
			false,
			notGROCandidate,
		},
		{
			"udp4 too short",
			udp4TooShort,
			true,
			notGROCandidate,
		},
		{
			"udp6 too short",
			udp6TooShort,
			true,
			notGROCandidate,
		},
		{
			"tcp4 too short",
			tcp4TooShort,
			true,
			notGROCandidate,
		},
		{
			"tcp6 too short",
			tcp6TooShort,
			true,
			notGROCandidate,
		},
		{
			"invalid IP version",
			[]byte{0x00},
			true,
			notGROCandidate,
		},
		{
			"invalid IP header len",
			ip4InvalidHeaderLen,
			true,
			notGROCandidate,
		},
		{
			"ip4 invalid protocol",
			ip4InvalidProtocol,
			true,
			notGROCandidate,
		},
		{
			"ip6 invalid protocol",
			ip6InvalidProtocol,
			true,
			notGROCandidate,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := packetIsGROCandidate(tt.b, tt.canUDPGRO); got != tt.want {
				t.Errorf("packetIsGROCandidate() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_udpPacketsCanCoalesce(t *testing.T) {
	udp4a := udpPacket(ip4PortA, ip4PortB, 100)
	udp4b := udpPacket(ip4PortA, ip4PortB, 100)
	udp4c := udpPacket(ip4PortA, ip4PortB, 110)

	type args struct {
		pkt        []byte
		iphLen     uint8
		gsoSize    uint16
		item       udpGROItem
		bufs       [][]byte
		bufsOffset int
	}
	tests := []struct {
		name string
		args args
		want canCoalesce
	}{
		{
			"coalesceAppend equal gso",
			args{
				pkt:     udp4a[offset:],
				iphLen:  20,
				gsoSize: 100,
				item: udpGROItem{
					gsoSize: 100,
					iphLen:  20,
				},
				bufs: [][]byte{
					udp4a,
					udp4b,
				},
				bufsOffset: offset,
			},
			coalesceAppend,
		},
		{
			"coalesceAppend smaller gso",
			args{
				pkt:     udp4a[offset : len(udp4a)-90],
				iphLen:  20,
				gsoSize: 10,
				item: udpGROItem{
					gsoSize: 100,
					iphLen:  20,
				},
				bufs: [][]byte{
					udp4a,
					udp4b,
				},
				bufsOffset: offset,
			},
			coalesceAppend,
		},
		{
			"coalesceUnavailable smaller gso previously appended",
			args{
				pkt:     udp4a[offset:],
				iphLen:  20,
				gsoSize: 100,
				item: udpGROItem{
					gsoSize: 100,
					iphLen:  20,
				},
				bufs: [][]byte{
					udp4c,
					udp4b,
				},
				bufsOffset: offset,
			},
			coalesceUnavailable,
		},
		{
			"coalesceUnavailable larger following smaller",
			args{
				pkt:     udp4c[offset:],
				iphLen:  20,
				gsoSize: 110,
				item: udpGROItem{
					gsoSize: 100,
					iphLen:  20,
				},
				bufs: [][]byte{
					udp4a,
					udp4c,
				},
				bufsOffset: offset,
			},
			coalesceUnavailable,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := udpPacketsCanCoalesce(tt.args.pkt, tt.args.iphLen, tt.args.gsoSize, tt.args.item, tt.args.bufs, tt.args.bufsOffset); got != tt.want {
				t.Errorf("udpPacketsCanCoalesce() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_handleGRO_invalidItemCsumClearsVirtioNetHdr(t *testing.T) {
	pkts := [][]byte{
		flipTCP4Checksum(tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 1)),
		tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 101),
		tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 100, 201),
	}
	// Poison the virtioNetHdr region of pkts[0] so a missing clear() is detectable.
	for i := 0; i < virtioNetHdrLen; i++ {
		pkts[0][i] = 0xAB
	}

	table := newTCPGROTable()
	toWrite := make([]int, 0, len(pkts))
	if err := handleGRO(pkts, virtioNetHdrLen, table, newUDPGROTable(), false, &toWrite); err != nil {
		t.Fatal(err)
	}

	// Verify pkts[0] is in toWrite where we expect
	if toWrite[0] != 0 {
		t.Fatal("pkts[0] not found in toWrite at expected, zero index")
	}

	// Verify pkts[0] is not in tcpGROTable
	if len(table.itemsByFlow) != 1 {
		t.Fatalf("unexpected tcpGROTable items len: %d", len(table.itemsByFlow))
	}
	for _, v := range table.itemsByFlow {
		if len(v) != 1 {
			t.Fatalf("unexpected tcpGROItems slice len: %d", len(v))
		}
		item := v[0]
		if item.sentSeq != 101 {
			t.Fatalf("unexpected starting seq num in tcpGROTable: %d", item.sentSeq)
		}
		if item.numMerged != 1 {
			t.Fatalf("unexpected numMerged in tcpGROTable: %d", item.numMerged)
		}
	}

	// pkt 0 is in toWrite and not present in tcpGROTable, so its virtioNetHdr
	// must have been cleared.
	for i, b := range pkts[0][:virtioNetHdrLen] {
		if b != 0 {
			t.Fatalf("pkts[0] virtioNetHdr[%d] = 0x%x, want 0", i, b)
		}
	}
}

func TestGSOSplitIPv6ExtensionHeaderSingleSlotAndBounds(t *testing.T) {
	t.Run("ipv6 extension header preserves payload length", func(t *testing.T) {
		const extLen = 8
		const payloadLen = 100
		const gsoSize = 50
		udp := make([]byte, udphLen+payloadLen)
		binary.BigEndian.PutUint16(udp[0:2], ip6PortA.Port())
		binary.BigEndian.PutUint16(udp[2:4], ip6PortB.Port())
		binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
		for i := range payloadLen {
			udp[udphLen+i] = byte(i + 1)
		}
		pkt := make([]byte, offset+40+extLen+len(udp))
		ip := pkt[offset:]
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:6], uint16(extLen+len(udp)))
		ip[6] = 60 // Destination Options header
		ip[7] = 64
		copy(ip[8:24], ip6PortA.Addr().AsSlice())
		copy(ip[24:40], ip6PortB.Addr().AsSlice())
		ip[40] = unix.IPPROTO_UDP
		ip[41] = 0 // 8-byte extension header
		copy(ip[48:], udp)

		hdr := virtioNetHdr{
			flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
			gsoType:    unix.VIRTIO_NET_HDR_GSO_UDP_L4,
			gsoSize:    gsoSize,
			hdrLen:     40 + extLen + udphLen,
			csumStart:  40 + extLen,
			csumOffset: 6,
		}
		hdr.encode(pkt)

		out := [][]byte{make([]byte, 2048), make([]byte, 2048)}
		sizes := make([]int, 2)
		n, err := handleVirtioRead(pkt, out, sizes, offset)
		if err != nil {
			t.Fatalf("handleVirtioRead: %v", err)
		}
		if n != 2 {
			t.Fatalf("got %d segments, want 2", n)
		}
		for segIdx := range 2 {
			seg := out[segIdx][offset : offset+sizes[segIdx]]
			wantTotal := 40 + extLen + udphLen + gsoSize
			if len(seg) != wantTotal {
				t.Fatalf("segment %d len = %d, want %d", segIdx, len(seg), wantTotal)
			}
			gotPayloadLen := int(binary.BigEndian.Uint16(seg[4:6]))
			if gotPayloadLen != wantTotal-40 {
				t.Fatalf("segment %d IPv6 Payload Length = %d, want %d", segIdx, gotPayloadLen, wantTotal-40)
			}
			if !checksumValid(seg, 40+extLen, unix.IPPROTO_UDP, true) {
				t.Fatalf("segment %d UDP checksum invalid", segIdx)
			}
		}
	})

	t.Run("single output slot returns populated count with ErrTooManySegments", func(t *testing.T) {
		pkt := udpPacket(ip4PortA, ip4PortB, 156)
		hdr := virtioNetHdr{
			flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
			gsoType:    unix.VIRTIO_NET_HDR_GSO_UDP_L4,
			gsoSize:    78,
			hdrLen:     28,
			csumStart:  20,
			csumOffset: 6,
		}
		hdr.encode(pkt)
		out := [][]byte{make([]byte, 2048)}
		sizes := make([]int, 1)
		n, err := handleVirtioRead(pkt, out, sizes, offset)
		if !errors.Is(err, ErrTooManySegments) {
			t.Fatalf("err = %v, want ErrTooManySegments", err)
		}
		if n != 1 || sizes[0] != 28+78 {
			t.Fatalf("got n=%d size=%d, want n=1 size=106", n, sizes[0])
		}
	})

	t.Run("malformed and oversized virtio inputs return ErrPacketDrop without panic", func(t *testing.T) {
		pkt := udpPacket(ip4PortA, ip4PortB, 200)
		hdr := virtioNetHdr{
			flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
			gsoType:    unix.VIRTIO_NET_HDR_GSO_UDP_L4,
			gsoSize:    100,
			hdrLen:     28,
			csumStart:  20,
			csumOffset: 6,
		}
		hdr.encode(pkt)
		smallOut := [][]byte{make([]byte, offset+100), make([]byte, offset+100)}
		sizes := make([]int, 2)
		if _, err := handleVirtioRead(pkt, smallOut, sizes, offset); !errors.Is(err, ErrPacketDrop) {
			t.Fatalf("oversized segment err = %v, want ErrPacketDrop", err)
		}

		var emptyGSO [virtioNetHdrLen]byte
		emptyHdr := virtioNetHdr{gsoType: unix.VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 100}
		emptyHdr.encode(emptyGSO[:])
		if _, err := handleVirtioRead(emptyGSO[:], smallOut, sizes, offset); !errors.Is(err, ErrPacketDrop) {
			t.Fatalf("empty GSO err = %v, want ErrPacketDrop", err)
		}

		csumPkt := udpPacket(ip4PortA, ip4PortB, 32)
		csumHdr := virtioNetHdr{
			flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
			gsoType:    unix.VIRTIO_NET_HDR_GSO_NONE,
			csumStart:  65530,
			csumOffset: 10, // wraps uint16 to 4 if unchecked
		}
		csumHdr.encode(csumPkt)
		if _, err := handleVirtioRead(csumPkt, [][]byte{make([]byte, 2048)}, make([]int, 1), offset); !errors.Is(err, ErrPacketDrop) {
			t.Fatalf("wrapped gsoNoneChecksum err = %v, want ErrPacketDrop", err)
		}
	})
}

func BenchmarkHandleGROWideCapBatch16(b *testing.B) {
	const batch = 16
	templates := make([][]byte, batch)
	for i := range batch {
		templates[i] = tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 1380, uint32(1+i*1380))
	}
	bufs := make([][]byte, batch)
	backing := make([][]byte, batch)
	for i := range batch {
		backing[i] = make([]byte, 65535)
	}
	tcpTable := newTCPGROTable()
	udpTable := newUDPGROTable()
	toWrite := make([]int, 0, batch)
	b.SetBytes(batch * 1420)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for j := range batch {
			n := copy(backing[j], templates[j])
			bufs[j] = backing[j][:n]
		}
		toWrite = toWrite[:0]
		_ = handleGRO(bufs, offset, tcpTable, udpTable, true, &toWrite)
		tcpTable.reset()
		udpTable.reset()
	}
}

func BenchmarkHandleGROTightCapBatch16(b *testing.B) {
	const batch = 16
	const headroom = 16
	templates := make([][]byte, batch)
	for i := range batch {
		raw := tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 1380, uint32(1+i*1380))[offset:]
		pkt := make([]byte, headroom+len(raw))
		copy(pkt[headroom:], raw)
		templates[i] = pkt
	}
	bufs := make([][]byte, batch)
	backing := make([][]byte, batch)
	for i := range batch {
		// Exact PacketPool capacity: headroom (16) + MTU (1420) = 1436 bytes.
		backing[i] = make([]byte, headroom+1420)
	}
	tcpTable := newTCPGROTable()
	udpTable := newUDPGROTable()
	toWrite := make([]int, 0, batch)
	b.SetBytes(batch * 1420)
	b.ReportAllocs()
	b.ResetTimer()
	var totalWrites int
	for i := 0; i < b.N; i++ {
		for j := range batch {
			n := copy(backing[j], templates[j])
			bufs[j] = backing[j][:n]
		}
		toWrite = toWrite[:0]
		_ = handleGRO(bufs, headroom, tcpTable, udpTable, true, &toWrite)
		totalWrites += len(toWrite)
		tcpTable.reset()
		udpTable.reset()
	}
	b.ReportMetric(float64(totalWrites)/float64(b.N), "writes/batch")
}

func TestHandleGROCoalescesFullMTUTightBuffers(t *testing.T) {
	const headroom = 16
	makeTight := func(raw []byte) []byte {
		ip := raw[offset:]
		tight := make([]byte, headroom+len(ip)) // exact len == cap == headroom + 1420
		copy(tight[headroom:], ip)
		return tight
	}

	// Two 1420B UDP packets (20B IPv4 + 8B UDP + 1392B payload) in exact-capacity buffers.
	u0 := makeTight(udpPacket(ip4PortA, ip4PortB, 1392))
	u1 := makeTight(udpPacket(ip4PortA, ip4PortB, 1392))
	udpBufs := [][]byte{u0, u1}
	var toWrite []int
	tcpTable := newTCPGROTable()
	udpTable := newUDPGROTable()
	if err := handleGRO(udpBufs, headroom, tcpTable, udpTable, true, &toWrite); err != nil {
		t.Fatalf("handleGRO(UDP 1420B tight) error = %v", err)
	}
	if len(toWrite) != 1 || toWrite[0] != 0 {
		t.Fatalf("UDP 1420B tight toWrite = %v, want [0] (1 TUN write instead of 2)", toWrite)
	}
	// Round-trip coalesced GSO super-packet back through handleVirtioRead.
	splitOut := [][]byte{make([]byte, 2048), make([]byte, 2048)}
	sizes := make([]int, 2)
	n, err := handleVirtioRead(udpBufs[0][headroom-virtioNetHdrLen:], splitOut, sizes, offset)
	if err != nil || n != 2 || sizes[0] != 1420 || sizes[1] != 1420 {
		t.Fatalf("round-trip GSO split = (n=%d, sizes=%v, err=%v), want 2x1420", n, sizes, err)
	}

	// Two 1420B TCP packets (20B IPv4 + 20B TCP + 1380B payload) in exact-capacity buffers.
	t0 := makeTight(tcpPacket(ip4PortA, ip4PortB, tcpFlagACK, 1380, 1))
	t1 := makeTight(tcpPacket(ip4PortA, ip4PortB, tcpFlagACK|tcpFlagPSH, 1380, 1381))
	tcpBufs := [][]byte{t0, t1}
	toWrite = toWrite[:0]
	tcpTable.reset()
	udpTable.reset()
	if err := handleGRO(tcpBufs, headroom, tcpTable, udpTable, true, &toWrite); err != nil {
		t.Fatalf("handleGRO(TCP 1420B tight) error = %v", err)
	}
	if len(toWrite) != 1 || toWrite[0] != 0 {
		t.Fatalf("TCP 1420B tight toWrite = %v, want [0] (1 TUN write instead of 2)", toWrite)
	}
}
