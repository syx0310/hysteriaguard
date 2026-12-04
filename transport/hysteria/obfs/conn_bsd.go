// SPDX-License-Identifier: MIT

//go:build darwin || freebsd || netbsd || openbsd

package obfs

import (
	"net"
	"net/netip"
)

type udpMessages interface {
	ReadMsgUDPAddrPort([]byte, []byte) (int, int, int, netip.AddrPort, error)
	WriteMsgUDPAddrPort([]byte, []byte, netip.AddrPort) (int, int, error)
}

type bsdUDPConn struct {
	*packetConn
	socket udpMessages
}

func platformConn(c *packetConn) net.PacketConn {
	socket, ok := c.PacketConn.(udpMessages)
	if !ok {
		return c
	}
	return &bsdUDPConn{packetConn: c, socket: socket}
}

func (c *bsdUDPConn) ReadMsgUDPAddrPort(b, oob []byte) (int, int, int, netip.AddrPort, error) {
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

func (c *bsdUDPConn) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	n, nn, flags, addr, err := c.ReadMsgUDPAddrPort(b, oob)
	if !addr.IsValid() {
		return n, nn, flags, nil, err
	}
	return n, nn, flags, net.UDPAddrFromAddrPort(addr), err
}

func (c *bsdUDPConn) WriteMsgUDPAddrPort(b, oob []byte, addr netip.AddrPort) (int, int, error) {
	wire := wireBuffer(len(b) + SalamanderSaltLen)
	defer wireBuffers.Put(wire)
	c.sal.Obfuscate(b, *wire)
	n, nn, err := c.socket.WriteMsgUDPAddrPort(*wire, oob, addr)
	n, err = plaintextWritten(n, len(*wire), len(b), err)
	return n, nn, err
}

func (c *bsdUDPConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	return c.WriteMsgUDPAddrPort(b, oob, addr.AddrPort())
}
