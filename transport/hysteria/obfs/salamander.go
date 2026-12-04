// SPDX-License-Identifier: MIT

// Package obfs implements Hysteria2's Salamander UDP wire format.
package obfs

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"errors"

	"golang.org/x/crypto/blake2b"
)

const (
	SalamanderSaltLen   = 8
	SalamanderKeyLen    = blake2b.Size256
	SalamanderMinPSKLen = 4
)

var ErrPSKTooShort = errors.New("Salamander PSK must be at least four bytes")

type Salamander struct {
	psk []byte
}

func NewSalamander(psk []byte) (*Salamander, error) {
	if len(psk) < SalamanderMinPSKLen {
		return nil, ErrPSKTooShort
	}
	return &Salamander{psk: bytes.Clone(psk)}, nil
}

func (s *Salamander) key(salt []byte) [SalamanderKeyLen]byte {
	var scratch [256 + SalamanderSaltLen]byte
	input := append(scratch[:0], s.psk...)
	return blake2b.Sum256(append(input, salt...))
}

// Obfuscate writes a freshly salted datagram into out. The buffers must be
// disjoint. A zero return value indicates insufficient output space.
func (s *Salamander) Obfuscate(in, out []byte) int {
	if len(out)-SalamanderSaltLen < len(in) {
		return 0
	}
	salt := out[:SalamanderSaltLen]
	rand.Read(salt)
	s.xor(in, out[SalamanderSaltLen:], salt)
	return SalamanderSaltLen + len(in)
}

// Deobfuscate returns the plaintext length, or zero for an empty, truncated
// or salt-only datagram. QUIC authenticates the decoded packet.
func (s *Salamander) Deobfuscate(in, out []byte) int {
	size := len(in) - SalamanderSaltLen
	if size <= 0 || size > len(out) {
		return 0
	}
	s.xor(in[SalamanderSaltLen:], out, in[:SalamanderSaltLen])
	return size
}

func (s *Salamander) xor(in, out, salt []byte) {
	key := s.key(salt)
	for len(in) >= SalamanderKeyLen {
		subtle.XORBytes(out[:SalamanderKeyLen], in[:SalamanderKeyLen], key[:])
		in = in[SalamanderKeyLen:]
		out = out[SalamanderKeyLen:]
	}
	if len(in) > 0 {
		subtle.XORBytes(out[:len(in)], in, key[:len(in)])
	}
}
