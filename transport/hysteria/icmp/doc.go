// SPDX-License-Identifier: MIT

// Package icmp builds the Packet Too Big control packets required by the
// native CONNECT-IP data path. It never fragments an inner packet or moves it
// to a reliable QUIC stream.
package icmp
