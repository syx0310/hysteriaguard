// SPDX-License-Identifier: MIT

package obfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

type udpMessages interface {
	ReadMsgUDPAddrPort([]byte, []byte) (int, int, int, netip.AddrPort, error)
	WriteMsgUDPAddrPort([]byte, []byte, netip.AddrPort) (int, int, error)
}

type batchReader interface {
	ReadBatch([]ipv4.Message, int) (int, error)
}

type udpConn struct {
	*packetConn
	socket udpMessages
	reader batchReader
}

func platformConn(c *packetConn) net.PacketConn {
	socket, ok := c.PacketConn.(udpMessages)
	if !ok {
		return c
	}
	conn := &udpConn{packetConn: c, socket: socket}
	switch raw := c.PacketConn.(type) {
	case batchReader:
		conn.reader = raw
	case *net.UDPConn:
		conn.reader = ipv4.NewPacketConn(raw)
	}
	return conn
}

func (c *udpConn) ReadMsgUDPAddrPort(b, oob []byte) (int, int, int, netip.AddrPort, error) {
	wire := wireBuffer(max(1, len(b)) + SalamanderSaltLen)
	defer wireBuffers.Put(wire)
	for {
		n, nn, flags, addr, err := c.socket.ReadMsgUDPAddrPort(*wire, oob)
		if err != nil {
			return 0, nn, flags, addr, err
		}
		if n > SalamanderSaltLen {
			return c.sal.Deobfuscate((*wire)[:n], b), nn, flags, addr, nil
		}
	}
}

func (c *udpConn) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	n, nn, flags, addr, err := c.ReadMsgUDPAddrPort(b, oob)
	if !addr.IsValid() {
		return n, nn, flags, nil, err
	}
	return n, nn, flags, net.UDPAddrFromAddrPort(addr), err
}

// quic-go supplies eight single-buffer messages. Separate kernel scratch
// buffers let us drop salt-only packets and compact into the original caller
// buffers without transferring ownership of any of them.
const readBatchSize = 8

type batchScratch struct {
	msgs [readBatchSize]ipv4.Message
	iov  [readBatchSize][1][]byte
}

var batchBuffers = sync.Pool{New: func() any { return new(batchScratch) }}

// ReadBatch intercepts quic-go's batch receive path. Without this method it
// would try to read the raw descriptor, bypassing Salamander entirely.
func (c *udpConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	if flags != 0 {
		return 0, errors.ErrUnsupported
	}

	scratch := batchBuffers.Get().(*batchScratch)
	nmsgs := min(len(ms), readBatchSize)
	if c.reader == nil {
		nmsgs = 1
	}
	wire := scratch.msgs[:nmsgs]
	defer func() {
		clear(wire) // drop references to caller OOB buffers and addresses
		batchBuffers.Put(scratch)
	}()
	for i := range wire {
		var capacity int
		for _, b := range ms[i].Buffers {
			capacity += len(b)
		}
		size := max(capacity, 1) + SalamanderSaltLen
		if cap(scratch.iov[i][0]) < size {
			scratch.iov[i][0] = make([]byte, size)
		}
		scratch.iov[i][0] = scratch.iov[i][0][:size]
		wire[i] = ipv4.Message{Buffers: scratch.iov[i][:], OOB: ms[i].OOB}
	}
	for {
		var n int
		var err error
		if c.reader != nil {
			n, err = c.reader.ReadBatch(wire, 0)
		} else {
			var addr netip.AddrPort
			w := &wire[0]
			w.N, w.NN, w.Flags, addr, err = c.socket.ReadMsgUDPAddrPort(w.Buffers[0], w.OOB)
			if err == nil {
				w.Addr, n = net.UDPAddrFromAddrPort(addr), 1
			}
		}
		if err != nil {
			return 0, err
		}

		delivered := 0
		for _, w := range wire[:n] {
			if w.N <= SalamanderSaltLen {
				continue
			}
			c.decodeMessage(w, &ms[delivered])
			delivered++
		}
		if delivered > 0 {
			return delivered, nil
		}
	}
}

func (c *udpConn) decodeMessage(w ipv4.Message, dst *ipv4.Message) {
	data := w.Buffers[0][:w.N]
	dst.Flags, dst.Addr = w.Flags, w.Addr
	dst.NN = copy(dst.OOB, w.OOB[:w.NN])
	if dst.NN < w.NN {
		dst.Flags |= unix.MSG_CTRUNC
	}
	if len(dst.Buffers) == 1 && len(dst.Buffers[0]) >= w.N-SalamanderSaltLen {
		dst.N = c.sal.Deobfuscate(data, dst.Buffers[0])
	} else {
		payload := data[SalamanderSaltLen:]
		c.sal.Deobfuscate(data, payload)
		dst.N = 0
		for _, b := range dst.Buffers {
			dst.N += copy(b, payload[dst.N:])
		}
		if dst.N < len(payload) {
			dst.Flags |= unix.MSG_TRUNC
		}
	}
}

func (c *udpConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	return c.WriteMsgUDPAddrPort(b, oob, addr.AddrPort())
}

const maxIPv4UDPPayload = 65507

func (c *udpConn) WriteMsgUDPAddrPort(b, oob []byte, addr netip.AddrPort) (int, int, error) {
	size, start, end, err := udpSegment(oob)
	if err != nil {
		return 0, 0, err
	}
	if size == 0 {
		return c.writeSingle(b, oob, addr)
	}

	count := (len(b) + size - 1) / size
	wireSize := len(b) + count*SalamanderSaltLen
	// A single datagram needs no segmentation. GSO's aggregate wire
	// payload must fit the kernel UDP length field.
	if count < 2 || wireSize > maxIPv4UDPPayload {
		control := append(bytes.Clone(oob[:start]), oob[end:]...)
		if count < 2 {
			n, _, err := c.writeSingle(b, control, addr)
			if err != nil {
				return n, 0, err
			}
			return n, len(oob), nil
		}
		sent := 0
		for sent < len(b) {
			n, _, err := c.writeSingle(b[sent:min(sent+size, len(b))], control, addr)
			sent += n
			if err != nil {
				return sent, 0, err
			}
		}
		return sent, len(oob), nil
	}

	wire := wireBuffer(wireSize)
	defer wireBuffers.Put(wire)
	pos := 0
	for segment := range count {
		offset := segment * size
		pos += c.sal.Obfuscate(b[offset:min(offset+size, len(b))], (*wire)[pos:])
	}
	control := bytes.Clone(oob)
	binary.NativeEndian.PutUint16(control[start+unix.CmsgLen(0):], uint16(size+SalamanderSaltLen))
	n, nn, err := c.socket.WriteMsgUDPAddrPort(*wire, control, addr)
	n, err = plaintextWritten(n, wireSize, len(b), err)
	return n, nn, err
}

func (c *udpConn) writeSingle(b, oob []byte, addr netip.AddrPort) (int, int, error) {
	wire := wireBuffer(len(b) + SalamanderSaltLen)
	defer wireBuffers.Put(wire)
	c.sal.Obfuscate(b, *wire)
	n, nn, err := c.socket.WriteMsgUDPAddrPort(*wire, oob, addr)
	n, err = plaintextWritten(n, len(*wire), len(b), err)
	return n, nn, err
}

// udpSegment returns the plaintext segment size and the full, padded range
// of its control message so other ancillary data can pass through intact.
func udpSegment(control []byte) (size, start, end int, err error) {
	for off := 0; off < len(control); {
		buf := control[off:]
		if len(buf) < unix.CmsgLen(0) {
			return 0, 0, 0, unix.EINVAL
		}
		h, data, rest, err := unix.ParseOneSocketControlMessage(buf)
		if err != nil {
			return 0, 0, 0, err
		}
		next := len(control) - len(rest)
		if h.Level == unix.IPPROTO_UDP && h.Type == unix.UDP_SEGMENT {
			if len(data) != 2 {
				return 0, 0, 0, unix.EINVAL
			}
			return int(binary.NativeEndian.Uint16(data)), off, next, nil
		}
		off = next
	}
	return 0, 0, 0, nil
}
