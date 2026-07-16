package connectip

import (
	"encoding/binary"
	"fmt"
	"io"
)

const maxVarint = uint64(1<<62 - 1)

func varintLen(v uint64) (int, error) {
	switch {
	case v <= 63:
		return 1, nil
	case v <= 16383:
		return 2, nil
	case v <= 1073741823:
		return 4, nil
	case v <= maxVarint:
		return 8, nil
	default:
		return 0, fmt.Errorf("%w: QUIC varint %d exceeds 62 bits", ErrMalformed, v)
	}
}

func readVarint(r io.Reader) (uint64, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return 0, err
	}
	n := 1 << (first[0] >> 6)
	var encoded [8]byte
	encoded[0] = first[0]
	if _, err := io.ReadFull(r, encoded[1:n]); err != nil {
		return 0, fmt.Errorf("%w: truncated QUIC varint: %v", ErrMalformed, err)
	}
	v, _, err := parseVarint(encoded[:n])
	return v, err
}

func appendVarint(dst []byte, v uint64) ([]byte, error) {
	n, err := varintLen(v)
	if err != nil {
		return nil, err
	}
	switch n {
	case 1:
		return append(dst, byte(v)), nil
	case 2:
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(v)|0x4000)
		return append(dst, b[:]...), nil
	case 4:
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(v)|0x80000000)
		return append(dst, b[:]...), nil
	default:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], v|0xc000000000000000)
		return append(dst, b[:]...), nil
	}
}

func parseVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, fmt.Errorf("%w: truncated QUIC varint", ErrMalformed)
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, fmt.Errorf("%w: truncated %d-byte QUIC varint", ErrMalformed, n)
	}
	switch n {
	case 1:
		return uint64(b[0] & 0x3f), n, nil
	case 2:
		return uint64(binary.BigEndian.Uint16(b[:n]) & 0x3fff), n, nil
	case 4:
		return uint64(binary.BigEndian.Uint32(b[:n]) & 0x3fffffff), n, nil
	default:
		return binary.BigEndian.Uint64(b[:n]) & maxVarint, n, nil
	}
}
