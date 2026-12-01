// SPDX-License-Identifier: MIT

package obfs

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	quic "github.com/apernet/quic-go"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

var _ quic.OOBCapablePacketConn = (*udpConn)(nil)

type udpWrite struct{ payload, control []byte }

type captureUDP struct {
	*net.UDPConn
	writes    []udpWrite
	failAfter int
}

func (c *captureUDP) WriteMsgUDPAddrPort(b, oob []byte, _ netip.AddrPort) (int, int, error) {
	if c.failAfter != 0 && len(c.writes) == c.failAfter {
		return 0, 0, unix.EMSGSIZE
	}
	c.writes = append(c.writes, udpWrite{bytes.Clone(b), bytes.Clone(oob)})
	return len(b), len(oob), nil
}

func cmsg(level, typ int32, payload []byte) []byte {
	b := make([]byte, unix.CmsgSpace(len(payload)))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level, h.Type = level, typ
	h.SetLen(unix.CmsgLen(len(payload)))
	copy(b[unix.CmsgLen(0):], payload)
	return b
}

func TestSegmentedWrite(t *testing.T) {
	s, _ := NewSalamander([]byte("gso test"))
	ecn := cmsg(unix.IPPROTO_IP, unix.IP_TOS, []byte{2})
	segment := cmsg(unix.IPPROTO_UDP, unix.UDP_SEGMENT, binary.NativeEndian.AppendUint16(nil, 1200))
	const size = 1200
	for _, tc := range []struct {
		name      string
		length    int
		split     bool
		failAfter int
	}{
		{"GSO", size*3 + 17, false, 0},
		{"expanded aggregate exceeds UDP limit", 65300, true, 0},
		{"fallback partial write", 65300, true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := &captureUDP{failAfter: tc.failAfter}
			c := NewPacketConn(raw, s).(*udpConn)
			ctrl := append(bytes.Clone(segment), ecn...)
			original := bytes.Clone(ctrl)
			data := make([]byte, tc.length)
			for i := range data {
				data[i] = byte(i)
			}
			n, nn, err := c.WriteMsgUDP(data, ctrl, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 42})
			if !bytes.Equal(ctrl, original) {
				t.Fatal("mutated caller's OOB")
			}
			if tc.failAfter > 0 {
				if !errors.Is(err, unix.EMSGSIZE) || n != tc.failAfter*size {
					t.Fatalf("partial write %d %v", n, err)
				}
			} else if err != nil || n != len(data) || nn != len(ctrl) {
				t.Fatalf("write %d %d %v", n, nn, err)
			}
			salts := map[[SalamanderSaltLen]byte]bool{}
			var decoded []byte
			for _, write := range raw.writes {
				if tc.split {
					if !bytes.Equal(write.control, ecn) {
						t.Fatalf("fallback OOB %x", write.control)
					}
				} else {
					want := append(cmsg(unix.IPPROTO_UDP, unix.UDP_SEGMENT, binary.NativeEndian.AppendUint16(nil, size+SalamanderSaltLen)), ecn...)
					if len(raw.writes) != 1 || !bytes.Equal(write.control, want) {
						t.Fatalf("GSO OOB %x, %d writes", write.control, len(raw.writes))
					}
				}
				for remaining := write.payload; len(remaining) > 0; {
					packet := remaining[:min(size+SalamanderSaltLen, len(remaining))]
					salt := [SalamanderSaltLen]byte(packet[:SalamanderSaltLen])
					if salts[salt] {
						t.Fatal("segment reused salt")
					}
					salts[salt] = true
					out := make([]byte, len(packet)-SalamanderSaltLen)
					s.Deobfuscate(packet, out)
					decoded = append(decoded, out...)
					remaining = remaining[len(packet):]
				}
			}
			if !bytes.Equal(data[:n], decoded) {
				t.Fatalf("decoded %d, want %d identical bytes", len(decoded), n)
			}
		})
	}
}

func TestBatchReadDropsShortPacketsAndPreservesECN(t *testing.T) {
	s, _ := NewSalamander([]byte("recvmmsg"))
	server, client := listenUDP(t), listenUDP(t)
	c := NewPacketConn(server, s).(*udpConn)
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var optionErr error
	if err := raw.Control(func(fd uintptr) { optionErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVTOS, 1) }); err != nil || optionErr != nil {
		t.Fatalf("enable ECN %v %v", err, optionErr)
	}
	wire := make([]byte, 16)
	n := s.Obfuscate([]byte("hello"), wire)
	for _, pkt := range [][]byte{nil, make([]byte, 8), wire[:n]} {
		if _, _, err := client.WriteMsgUDP(pkt, cmsg(unix.IPPROTO_IP, unix.IP_TOS, []byte{3}), server.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
	}
	ms := make([]ipv4.Message, 3)
	for i := range ms {
		ms[i].Buffers = [][]byte{make([]byte, 3), make([]byte, 2)}
		ms[i].OOB = make([]byte, 128)
	}
	n, err = c.ReadBatch(ms, 0)
	if err != nil || n != 1 {
		t.Fatalf("ReadBatch = %d %v", n, err)
	}
	m := ms[0]
	if m.N != 5 || !bytes.Equal(bytes.Join(m.Buffers, nil), []byte("hello")) || m.Addr.String() != client.LocalAddr().String() {
		t.Fatalf("message %+v", m)
	}
	_, body, _, err := unix.ParseOneSocketControlMessage(m.OOB[:m.NN])
	if err != nil || len(body) == 0 || body[0] != 3 {
		t.Fatalf("ECN %x, %v", body, err)
	}
}

// cappedPath models a network that drops oversized UDP payloads with DF set.
// The length here includes the Salamander salt, just as it does on the wire.
type cappedPath struct {
	*net.UDPConn
	wireLimit int
	dropped   atomic.Bool
}

func (p *cappedPath) WriteMsgUDPAddrPort(b, oob []byte, dst netip.AddrPort) (int, int, error) {
	if len(b) > p.wireLimit {
		p.dropped.Store(true)
		return len(b), len(oob), nil
	}
	return p.UDPConn.WriteMsgUDPAddrPort(b, oob, dst)
}

func TestQUICDiscoversSaltAdjustedPathMTU(t *testing.T) {
	identity := httptest.NewTLSServer(http.NotFoundHandler())
	defer identity.Close()
	serverTLS := &tls.Config{Certificates: identity.TLS.Certificates, NextProtos: []string{"mtu-test"}}
	roots := x509.NewCertPool()
	roots.AddCert(identity.Certificate())
	clientTLS := &tls.Config{RootCAs: roots, ServerName: "example.com", NextProtos: serverTLS.NextProtos}

	const wireLimit = 1370
	path := &cappedPath{UDPConn: listenUDP(t), wireLimit: wireLimit}
	server := listenUDP(t)
	s, _ := NewSalamander([]byte("path mtu"))
	st := &quic.Transport{Conn: NewPacketConn(server, s)}
	ct := &quic.Transport{Conn: NewPacketConn(path, s), DisableGSO: true}
	defer st.Close()
	defer ct.Close()
	conf := &quic.Config{EnableDatagrams: true, MaxDatagramFrameSize: 65535, InitialPacketSize: 1280}
	listener, err := st.Listen(serverTLS, conf)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	conn, err := ct.Dial(ctx, server.LocalAddr(), clientTLS, conf)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	peer, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.CloseWithError(0, "")

	raw, err := path.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var df int
	var sockErr error
	if err := raw.Control(func(fd uintptr) { df, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER) }); err != nil || sockErr != nil || df != unix.IP_PMTUDISC_PROBE {
		t.Fatalf("DF socket option = %d, %v, %v", df, sockErr, err)
	}
	// Current QUIC exposes its short-header estimate through SendDatagram's
	// size error. The estimate subtracts 37 bytes. Its MTU search stops
	// when the remaining interval is at most 21 bytes.
	query := make([]byte, 65535)
	ticker := time.NewTicker(3 * time.Millisecond)
	defer ticker.Stop()
	var mtu int64
	for {
		var limit *quic.DatagramTooLargeError
		if err := conn.SendDatagram(query); !errors.As(err, &limit) {
			t.Fatalf("ceiling query: %v", err)
		}
		mtu = limit.MaxDatagramPayloadSize + 37
		if mtu > wireLimit-SalamanderSaltLen {
			t.Fatalf("acknowledged QUIC MTU %d exceeds salted path limit %d", mtu, wireLimit)
		}
		if path.dropped.Load() && mtu >= wireLimit-SalamanderSaltLen-21 {
			return
		}
		if err := conn.SendDatagram([]byte{0}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("QUIC MTU %d, saw oversized salted probe %v", mtu, path.dropped.Load())
		case <-ticker.C:
		}
	}
}
