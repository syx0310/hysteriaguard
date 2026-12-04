// SPDX-License-Identifier: MIT

package hysteria

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria/obfs"
)

var ErrSocketOptionUnsupported = errors.New("hysteriaguard socket option is unsupported on this platform")

type socketBufferSetter interface {
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

func (m *Manager) openPacketConn(ctx context.Context, run *managerRun, network, address string, salamanderPSK []byte) (net.PacketConn, error) {
	var (
		packetConn net.PacketConn
		err        error
	)
	if m.options.ListenPacket != nil {
		packetConn, err = m.options.ListenPacket(ctx, network, address)
	} else {
		packetConn, err = listenPacket(ctx, network, address, socketSettings{
			bindInterface: run.spec.interface_.BindInterface(),
		})
	}
	if err != nil {
		return nil, err
	}
	if err := m.registerSocket(packetConn, run.spec); err != nil {
		_ = packetConn.Close()
		return nil, err
	}
	if len(salamanderPSK) != 0 {
		sal, err := obfs.NewSalamander(salamanderPSK)
		if err != nil {
			_ = m.closePacketConn(packetConn)
			return nil, err
		}
		return obfs.NewPacketConn(packetConn, sal), nil
	}
	return packetConn, nil
}

func rawPacketConn(conn net.PacketConn) net.PacketConn {
	for {
		wrapper, ok := conn.(interface{ Unwrap() net.PacketConn })
		if !ok {
			return conn
		}
		conn = wrapper.Unwrap()
	}
}

func (m *Manager) registerSocket(packetConn net.PacketConn, spec *runtimeConfig) error {
	packetConn = rawPacketConn(packetConn)
	if packetConn == nil {
		return errors.New("nil packet connection")
	}
	m.socketMu.Lock()
	defer m.socketMu.Unlock()
	settings := socketSettings{
		mark:          m.mark,
		bindInterface: spec.interface_.BindInterface(),
		receiveBytes:  spec.transport.SocketReceiveBytes(),
		sendBytes:     spec.transport.SocketSendBytes(),
	}
	if err := configurePacketConn(packetConn, settings); err != nil {
		return err
	}
	m.sockets[packetConn] = struct{}{}
	return nil
}

func (m *Manager) closePacketConn(packetConn net.PacketConn) error {
	if packetConn == nil {
		return nil
	}
	m.socketMu.Lock()
	delete(m.sockets, rawPacketConn(packetConn))
	m.socketMu.Unlock()
	return packetConn.Close()
}

func configurePacketConn(packetConn net.PacketConn, settings socketSettings) error {
	if settings.mark != 0 {
		if err := setPacketConnMark(packetConn, settings.mark); err != nil {
			return fmt.Errorf("set socket mark: %w", err)
		}
	}
	if settings.bindInterface != "" {
		if err := bindPacketConnInterface(packetConn, settings.bindInterface); err != nil {
			return fmt.Errorf("bind socket interface: %w", err)
		}
	}
	if settings.receiveBytes > 0 || settings.sendBytes > 0 {
		setter, ok := packetConn.(socketBufferSetter)
		if !ok {
			return fmt.Errorf("set socket buffers: %w", ErrSocketOptionUnsupported)
		}
		if settings.receiveBytes > 0 {
			if err := setter.SetReadBuffer(settings.receiveBytes); err != nil {
				return fmt.Errorf("set socket receive buffer: %w", err)
			}
		}
		if settings.sendBytes > 0 {
			if err := setter.SetWriteBuffer(settings.sendBytes); err != nil {
				return fmt.Errorf("set socket send buffer: %w", err)
			}
		}
	}
	return nil
}

func (m *Manager) currentSocketMark() uint32 {
	m.socketMu.Lock()
	mark := m.mark
	m.socketMu.Unlock()
	return mark
}

func (m *Manager) SetMark(mark uint32) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	if m.closing || m.terminal {
		m.mu.Unlock()
		return transport.ErrClosed
	}
	m.mu.Unlock()

	m.socketMu.Lock()
	defer m.socketMu.Unlock()
	old := m.mark
	if old == mark {
		m.markExplicit = true
		return nil
	}
	updated := make([]net.PacketConn, 0, len(m.sockets))
	for packetConn := range m.sockets {
		if err := setPacketConnMark(packetConn, mark); err != nil {
			for _, changed := range updated {
				_ = setPacketConnMark(changed, old)
			}
			return fmt.Errorf("set transport mark: %w", err)
		}
		updated = append(updated, packetConn)
	}
	m.mark = mark
	m.markExplicit = true
	return nil
}
