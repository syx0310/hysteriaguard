// SPDX-License-Identifier: MIT

package ipv4frag

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// MaxFragments bounds per-packet fragment fan-out while covering every
	// valid 65535-byte IPv4 datagram over a 1280-byte minimum tunnel MTU
	// (worst-case 60-byte IPv4 header -> ceil(65475 / 1216) = 54 fragments).
	MaxFragments = 64

	minIPv4HeaderLen = 20
	maxIPv4HeaderLen = 60
	ipv4FlagReserved = 0x8000
	ipv4FlagDF       = 0x4000
	ipv4FlagMF       = 0x2000
	ipv4OffsetMask   = 0x1fff
)

var (
	ErrNotIPv4          = errors.New("ipv4frag: packet is not IPv4")
	ErrDontFragmentSet  = errors.New("ipv4frag: IPv4 DF bit is set")
	ErrMalformedIPv4    = errors.New("ipv4frag: malformed IPv4 header or fragment")
	ErrMTUTooSmall      = errors.New("ipv4frag: target MTU cannot carry an 8-byte IPv4 fragment")
	ErrTooManyFragments = errors.New("ipv4frag: required fragment count exceeds MaxFragments")
)

// CanFragment reports whether packet is a syntactically valid IPv4 packet
// with DF == 0 whose length exceeds maxMTU.
func CanFragment(packet []byte, maxMTU int) bool {
	if maxMTU <= 0 || len(packet) <= maxMTU || len(packet) < minIPv4HeaderLen {
		return false
	}
	if packet[0]>>4 != 4 {
		return false
	}
	ihl := int(packet[0]&0x0f) * 4
	if ihl < minIPv4HeaderLen || ihl > maxIPv4HeaderLen || ihl > len(packet) {
		return false
	}
	totalLen := int(binary.BigEndian.Uint16(packet[2:4]))
	if totalLen != len(packet) {
		return false
	}
	frag := binary.BigEndian.Uint16(packet[6:8])
	if frag&(ipv4FlagReserved|ipv4FlagDF) != 0 {
		return false
	}
	origOffsetUnits := int(frag & ipv4OffsetMask)
	origMF := frag&ipv4FlagMF != 0
	payloadLen := totalLen - ihl
	if origMF && payloadLen%8 != 0 {
		return false
	}
	subsequentHdr, err := buildSubsequentHeader(packet[:ihl])
	if err != nil {
		return false
	}
	firstHdrLen := ihl
	if origOffsetUnits > 0 {
		firstHdrLen = len(subsequentHdr)
	}
	if len(subsequentHdr)+origOffsetUnits*8+payloadLen > 65535 {
		return false
	}
	return maxMTU >= firstHdrLen+8 && maxMTU >= len(subsequentHdr)+8
}

// Fragment splits an IPv4 packet with DF == 0 into RFC 791 fragments no larger
// than maxMTU bytes. Both unfragmented datagrams and pre-fragmented packets
// (MF == 1 or FragmentOffset > 0) are supported, preserving Identification,
// relative 8-byte fragment offsets, terminal MF semantics, and Copied == 1
// IPv4 options.
func Fragment(packet []byte, maxMTU int) ([][]byte, error) {
	if len(packet) < minIPv4HeaderLen || packet[0]>>4 != 4 {
		return nil, ErrNotIPv4
	}
	ihl := int(packet[0]&0x0f) * 4
	if ihl < minIPv4HeaderLen || ihl > maxIPv4HeaderLen || ihl > len(packet) {
		return nil, ErrMalformedIPv4
	}
	totalLen := int(binary.BigEndian.Uint16(packet[2:4]))
	if totalLen != len(packet) {
		return nil, ErrMalformedIPv4
	}
	fragField := binary.BigEndian.Uint16(packet[6:8])
	if fragField&ipv4FlagReserved != 0 {
		return nil, ErrMalformedIPv4
	}
	if fragField&ipv4FlagDF != 0 {
		return nil, ErrDontFragmentSet
	}

	origOffsetUnits := int(fragField & ipv4OffsetMask)
	origMF := fragField&ipv4FlagMF != 0
	payload := packet[ihl:]
	if origMF && len(payload)%8 != 0 {
		return nil, fmt.Errorf("%w: non-terminal fragment payload %d is not 8-byte aligned", ErrMalformedIPv4, len(payload))
	}
	subsequentHdr, err := buildSubsequentHeader(packet[:ihl])
	if err != nil {
		return nil, err
	}
	if len(subsequentHdr)+origOffsetUnits*8+len(payload) > 65535 {
		return nil, fmt.Errorf("%w: fragment exceeds maximum IPv4 reassembly size", ErrMalformedIPv4)
	}
	if len(packet) <= maxMTU {
		if origOffsetUnits > 0 && !bytes.Equal(subsequentHdr, packet[:ihl]) {
			// Strip non-copied options when passing through a non-initial fragment.
			out := make([]byte, len(subsequentHdr)+len(payload))
			copy(out[:len(subsequentHdr)], subsequentHdr)
			binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
			out[10], out[11] = 0, 0
			binary.BigEndian.PutUint16(out[10:12], headerChecksum(out[:len(subsequentHdr)]))
			copy(out[len(subsequentHdr):], payload)
			return [][]byte{out}, nil
		}
		out := make([]byte, len(packet))
		copy(out, packet)
		return [][]byte{out}, nil
	}

	firstHdr := packet[:ihl]
	if origOffsetUnits > 0 {
		firstHdr = subsequentHdr
	}
	if maxMTU < len(firstHdr)+8 || maxMTU < len(subsequentHdr)+8 {
		return nil, ErrMTUTooSmall
	}

	firstPayloadAligned := (maxMTU - len(firstHdr)) &^ 7
	nextPayloadAligned := (maxMTU - len(subsequentHdr)) &^ 7
	if firstPayloadAligned < 8 || nextPayloadAligned < 8 {
		return nil, ErrMTUTooSmall
	}

	// Exact fragment count pre-check before allocating payload slices.
	estimated := 1
	if !origMF && len(payload) <= maxMTU-len(firstHdr) {
		estimated = 1
	} else if remAfterFirst := len(payload) - firstPayloadAligned; remAfterFirst > 0 {
		maxSubCarry := maxMTU - len(subsequentHdr)
		if !origMF && remAfterFirst <= maxSubCarry {
			estimated = 2
		} else if !origMF {
			middle := (remAfterFirst - maxSubCarry + nextPayloadAligned - 1) / nextPayloadAligned
			estimated = 1 + middle + 1
		} else {
			estimated = 1 + (remAfterFirst+nextPayloadAligned-1)/nextPayloadAligned
		}
	}
	if estimated > MaxFragments {
		return nil, ErrTooManyFragments
	}

	out := make([][]byte, 0, estimated)
	subOffset := 0
	for fragIdx := 0; subOffset < len(payload); fragIdx++ {
		if len(out) >= MaxFragments {
			return nil, ErrTooManyFragments
		}
		hdrTemplate := subsequentHdr
		if fragIdx == 0 && origOffsetUnits == 0 {
			hdrTemplate = packet[:ihl]
		}
		hdrLen := len(hdrTemplate)
		remaining := len(payload) - subOffset
		maxCarry := maxMTU - hdrLen

		var chunkLen int
		var isLastSub bool
		if !origMF && remaining <= maxCarry {
			chunkLen = remaining
			isLastSub = true
		} else {
			alignedCarry := maxCarry &^ 7
			if alignedCarry < 8 {
				return nil, ErrMTUTooSmall
			}
			if remaining <= alignedCarry {
				chunkLen = remaining
				isLastSub = true
			} else {
				chunkLen = alignedCarry
				isLastSub = false
			}
		}

		newOffsetUnits := origOffsetUnits + subOffset/8
		if newOffsetUnits > ipv4OffsetMask {
			return nil, ErrMalformedIPv4
		}
		newFrag := uint16(newOffsetUnits)
		if !isLastSub || origMF {
			newFrag |= ipv4FlagMF
		}

		fragBuf := make([]byte, hdrLen+chunkLen)
		copy(fragBuf[:hdrLen], hdrTemplate)
		fragBuf[0] = 0x40 | byte(hdrLen/4)
		binary.BigEndian.PutUint16(fragBuf[2:4], uint16(hdrLen+chunkLen))
		binary.BigEndian.PutUint16(fragBuf[6:8], newFrag)
		fragBuf[10] = 0
		fragBuf[11] = 0
		binary.BigEndian.PutUint16(fragBuf[10:12], headerChecksum(fragBuf[:hdrLen]))
		copy(fragBuf[hdrLen:], payload[subOffset:subOffset+chunkLen])

		out = append(out, fragBuf)
		subOffset += chunkLen
	}
	return out, nil
}

func buildSubsequentHeader(origHdr []byte) ([]byte, error) {
	if len(origHdr) == minIPv4HeaderLen {
		hdr := make([]byte, minIPv4HeaderLen)
		copy(hdr, origHdr)
		return hdr, nil
	}
	var copiedOpts [40]byte
	optN := 0
	opts := origHdr[minIPv4HeaderLen:]
	for pos := 0; pos < len(opts); {
		optType := opts[pos]
		if optType == 0 {
			// End of Option List.
			break
		}
		if optType == 1 {
			// No Operation (1 byte, not copied per RFC 791).
			pos++
			continue
		}
		if pos+2 > len(opts) {
			return nil, ErrMalformedIPv4
		}
		optLen := int(opts[pos+1])
		if optLen < 2 || pos+optLen > len(opts) {
			return nil, ErrMalformedIPv4
		}
		if optType&0x80 != 0 {
			copy(copiedOpts[optN:optN+optLen], opts[pos:pos+optLen])
			optN += optLen
		}
		pos += optLen
	}
	paddedOpts := (optN + 3) &^ 3
	hdrLen := minIPv4HeaderLen + paddedOpts
	hdr := make([]byte, hdrLen)
	copy(hdr[:minIPv4HeaderLen], origHdr[:minIPv4HeaderLen])
	copy(hdr[minIPv4HeaderLen:minIPv4HeaderLen+optN], copiedOpts[:optN])
	hdr[0] = 0x40 | byte(hdrLen/4)
	return hdr, nil
}

func headerChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	if len(hdr)%2 != 0 {
		sum += uint32(hdr[len(hdr)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
