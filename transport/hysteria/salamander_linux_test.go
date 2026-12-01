// SPDX-License-Identifier: MIT

package hysteria

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"testing"
)

func TestSetMarkOnSalamanderSocket(t *testing.T) {
	resolved, _ := managerTestConfig(t, nil)
	m, err := NewManager(resolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	socket, err := m.openPacketConn(context.Background(), &managerRun{spec: m.spec}, "udp4", "127.0.0.1:0", []byte("mark test"))
	if err != nil {
		t.Fatal(err)
	}
	defer m.closePacketConn(socket)
	raw := rawPacketConn(socket)
	if raw == socket {
		t.Fatal("expected a wrapped socket")
	}
	fd, err := packetConnRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, mark := range []uint32{19, 0} {
		if err := m.SetMark(mark); err != nil {
			if errors.Is(err, unix.EPERM) {
				t.Skip("SO_MARK requires CAP_NET_RAW or CAP_NET_ADMIN")
			}
			t.Fatal(err)
		}
		var value int
		var sockErr error
		if err := fd.Control(func(fd uintptr) { value, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK) }); err != nil {
			t.Fatal(err)
		}
		if sockErr != nil || uint32(value) != mark {
			t.Fatalf("SO_MARK = %d, %v; want %d", value, sockErr, mark)
		}
	}
}
