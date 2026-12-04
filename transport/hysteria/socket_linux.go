// SPDX-License-Identifier: MIT
//go:build linux || android

package hysteria

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

type socketSettings struct {
	mark          uint32
	bindInterface string
	receiveBytes  int
	sendBytes     int
}

func listenPacket(ctx context.Context, network, address string, settings socketSettings) (net.PacketConn, error) {
	listenConfig := net.ListenConfig{
		Control: func(_, _ string, raw syscall.RawConn) error {
			var optionErr error
			err := raw.Control(func(fd uintptr) {
				if settings.bindInterface != "" {
					optionErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, settings.bindInterface)
				}
			})
			if err != nil {
				return err
			}
			return optionErr
		},
	}
	return listenConfig.ListenPacket(ctx, network, address)
}

func packetConnRaw(packetConn net.PacketConn) (syscall.RawConn, error) {
	connection, ok := packetConn.(syscall.Conn)
	if !ok {
		return nil, ErrSocketOptionUnsupported
	}
	return connection.SyscallConn()
}

func setPacketConnMark(packetConn net.PacketConn, mark uint32) error {
	raw, err := packetConnRaw(packetConn)
	if err != nil {
		return err
	}
	var optionErr error
	err = raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
	})
	if err != nil {
		return err
	}
	return optionErr
}

func bindPacketConnInterface(packetConn net.PacketConn, name string) error {
	raw, err := packetConnRaw(packetConn)
	if err != nil {
		return err
	}
	var optionErr error
	err = raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, name)
	})
	if err != nil {
		return err
	}
	return optionErr
}

func applyStreamSocketOptions(raw syscall.RawConn, settings socketSettings) error {
	var optionErr error
	err := raw.Control(func(fd uintptr) {
		if settings.mark != 0 {
			if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(settings.mark)); err != nil {
				optionErr = err
				return
			}
		}
		if settings.bindInterface != "" {
			optionErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, settings.bindInterface)
		}
	})
	if err != nil {
		return err
	}
	return optionErr
}
