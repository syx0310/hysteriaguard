// SPDX-License-Identifier: MIT

//go:build !linux

package obfs

import "net"

func platformConn(c *packetConn) net.PacketConn { return c }
