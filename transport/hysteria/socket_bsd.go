// SPDX-License-Identifier: MIT
//go:build freebsd || openbsd

package hysteria

import (
	"context"
	"net"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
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

func setPacketConnMark(packetConn net.PacketConn, mark uint32) error {
	connection, ok := packetConn.(syscall.Conn)
	if !ok {
		return ErrSocketOptionUnsupported
	}
	raw, err := connection.SyscallConn()
	if err != nil {
		return err
	}
	option := 0
	switch runtime.GOOS {
	case "freebsd":
		option = 0x1015 // SO_USER_COOKIE
	case "openbsd":
		if mark > 255 {
			return ErrSocketOptionUnsupported
		}
		option = 0x1021 // SO_RTABLE
	}
	if option == 0 {
		return ErrSocketOptionUnsupported
	}
	var optionErr error
	err = raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, option, int(mark))
	})
	if err != nil {
		return err
	}
	return optionErr
}

func bindPacketConnInterface(net.PacketConn, string) error {
	return ErrSocketOptionUnsupported
}

func applyStreamSocketOptions(raw syscall.RawConn, settings socketSettings) error {
	if settings.bindInterface != "" {
		return ErrSocketOptionUnsupported
	}
	if settings.mark == 0 {
		return nil
	}
	option := 0
	switch runtime.GOOS {
	case "freebsd":
		option = 0x1015 // SO_USER_COOKIE
	case "openbsd":
		if settings.mark > 255 {
			return ErrSocketOptionUnsupported
		}
		option = 0x1021 // SO_RTABLE
	}
	if option == 0 {
		return ErrSocketOptionUnsupported
	}
	var optionErr error
	err := raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, option, int(settings.mark))
	})
	if err != nil {
		return err
	}
	return optionErr
}
