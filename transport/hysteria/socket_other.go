// SPDX-License-Identifier: MIT
//go:build !linux && !android && !freebsd && !openbsd

package hysteria

import (
	"context"
	"net"
)

type socketSettings struct {
	mark          uint32
	bindInterface string
	receiveBytes  int
	sendBytes     int
}

func listenPacket(ctx context.Context, network, address string, _ socketSettings) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, network, address)
}

func setPacketConnMark(_ net.PacketConn, mark uint32) error {
	if mark == 0 {
		return nil
	}
	return ErrSocketOptionUnsupported
}

func bindPacketConnInterface(net.PacketConn, string) error {
	return ErrSocketOptionUnsupported
}
