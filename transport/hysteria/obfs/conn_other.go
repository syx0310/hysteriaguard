// SPDX-License-Identifier: MIT

//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd

package obfs

import "net"

func platformConn(c *packetConn) net.PacketConn { return c }
