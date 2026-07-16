// Package session implements native CONNECT-IP sessions over HTTP/3.
//
// IP packets are carried as HTTP Datagrams with Context ID 0. The request
// stream carries CONNECT-IP capsules. This package does not add another packet
// framing layer and does not tunnel WireGuard UDP packets through QUIC.
package session
