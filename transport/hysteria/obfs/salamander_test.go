// SPDX-License-Identifier: MIT

package obfs

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net"
	"testing"
	"time"
)

func TestSalamanderGolden(t *testing.T) {
	for n := 0; n < SalamanderMinPSKLen; n++ {
		if _, err := NewSalamander(make([]byte, n)); !errors.Is(err, ErrPSKTooShort) {
			t.Fatalf("PSK of length %d: %v", n, err)
		}
	}
	psk := []byte("hysteria-test")
	s, err := NewSalamander(psk)
	if err != nil {
		t.Fatal(err)
	}
	clear(psk) // constructor owns its key
	// Generated independently with Python hashlib.blake2b(digest_size=32).
	wire, err := hex.DecodeString("0001020304050607736f952bdfed3adbec94d0b9bf1c1ad91befcd0095ff9944815e4f17c72d0c96534fb50bffcd1afbccb4f0999f3c3af9")
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, 48)
	for i := range want {
		want[i] = byte(i)
	}
	got := make([]byte, len(want))
	if n := s.Deobfuscate(wire, got); n != len(want) || !bytes.Equal(want, got) {
		t.Fatalf("golden decode: %d %x", n, got)
	}
	gotWire := make([]byte, len(wire))
	copy(gotWire, wire[:SalamanderSaltLen])
	s.xor(want, gotWire[SalamanderSaltLen:], gotWire[:SalamanderSaltLen])
	if !bytes.Equal(gotWire, wire) {
		t.Fatalf("golden encode: %x", gotWire)
	}
	for n := range SalamanderSaltLen + 1 {
		if got := s.Deobfuscate(make([]byte, n), want); got != 0 {
			t.Fatalf("short wire %d: %d", n, got)
		}
	}
	wrong, _ := NewSalamander([]byte("wrong"))
	wrong.Deobfuscate(wire, got)
	if bytes.Equal(got, want) {
		t.Fatal("wrong PSK recovered plaintext")
	}
	if s.Obfuscate(want, gotWire[:len(gotWire)-1]) != 0 || s.Deobfuscate(wire, got[:len(got)-1]) != 0 {
		t.Fatal("short output accepted")
	}
}

func listenUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	if err := raw.SetDeadline(time.Now().Add(6 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPacketConnRoundTrip(t *testing.T) {
	s, _ := NewSalamander(bytes.Repeat([]byte{0x65}, 300))
	server, client := listenUDP(t), listenUDP(t)
	wrapped := NewPacketConn(server, s)
	if wrapped.(interface{ Unwrap() net.PacketConn }).Unwrap() != server {
		t.Fatal("socket identity changed")
	}
	want := []byte("salty datagram")
	if n, err := wrapped.WriteTo(want, client.LocalAddr()); n != len(want) || err != nil {
		t.Fatalf("write = %d %v", n, err)
	}
	buf := make([]byte, 256)
	wireBytes, _, err := client.ReadFrom(buf)
	if err != nil || wireBytes != len(want)+SalamanderSaltLen {
		t.Fatalf("wire = %d %v", wireBytes, err)
	}
	for _, packet := range [][]byte{nil, make([]byte, 8), buf[:wireBytes]} {
		if _, err := client.WriteTo(packet, server.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	read, addr, err := wrapped.ReadFrom(buf[:len(want)])
	if err != nil || !bytes.Equal(buf[:read], want) || addr.String() != client.LocalAddr().String() {
		t.Fatalf("read = %x %v %v", buf[:read], addr, err)
	}
}

func BenchmarkSalamanderDeobfuscate1400(b *testing.B) {
	s, err := NewSalamander([]byte("benchmark-salamander-psk"))
	if err != nil {
		b.Fatal(err)
	}
	plain := make([]byte, 1400)
	wire := make([]byte, 1400+SalamanderSaltLen)
	out := make([]byte, 1400)
	s.Obfuscate(plain, wire)
	b.SetBytes(1400)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = s.Deobfuscate(wire, out)
	}
}
