// SPDX-License-Identifier: MIT

package obfs

import (
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
)

// NewPacketConn applies Salamander framing at the UDP socket boundary.
// The caller retains access to socket options through Unwrap and SyscallConn.
func NewPacketConn(raw net.PacketConn, sal *Salamander) net.PacketConn {
	return platformConn(&packetConn{PacketConn: raw, sal: sal})
}

type packetConn struct {
	net.PacketConn
	sal *Salamander
}

func (c *packetConn) Unwrap() net.PacketConn { return c.PacketConn }

func (c *packetConn) SyscallConn() (syscall.RawConn, error) {
	if raw, ok := c.PacketConn.(syscall.Conn); ok {
		return raw.SyscallConn()
	}
	return nil, errors.ErrUnsupported
}

func (c *packetConn) SetReadBuffer(size int) error {
	if raw, ok := c.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return raw.SetReadBuffer(size)
	}
	return errors.ErrUnsupported
}

func (c *packetConn) SetWriteBuffer(size int) error {
	if raw, ok := c.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return raw.SetWriteBuffer(size)
	}
	return errors.ErrUnsupported
}

var wireBuffers = sync.Pool{New: func() any { return new([]byte) }}

func wireBuffer(n int) *[]byte {
	buf := wireBuffers.Get().(*[]byte)
	if cap(*buf) < n {
		*buf = make([]byte, n)
	}
	*buf = (*buf)[:n]
	return buf
}

func (c *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	wire := wireBuffer(max(1, len(b)) + SalamanderSaltLen)
	defer wireBuffers.Put(wire)
	for {
		n, addr, err := c.PacketConn.ReadFrom(*wire)
		if err != nil {
			return 0, addr, err
		}
		if n > SalamanderSaltLen {
			return c.sal.Deobfuscate((*wire)[:n], b), addr, nil
		}
	}
}

func (c *packetConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	wire := wireBuffer(len(b) + SalamanderSaltLen)
	defer wireBuffers.Put(wire)
	c.sal.Obfuscate(b, *wire)
	n, err := c.PacketConn.WriteTo(*wire, addr)
	return plaintextWritten(n, len(*wire), len(b), err)
}

// A UDP datagram is atomic. Only account for plaintext once its complete
// wire representation has been submitted.
func plaintextWritten(n, wireSize, plainSize int, err error) (int, error) {
	if n == wireSize {
		return plainSize, err
	}
	if err == nil {
		err = io.ErrShortWrite
	}
	return 0, err
}
