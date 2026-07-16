// Package connectip implements the protocol-only parts of RFC 9484 CONNECT-IP.
//
// It deliberately has no dependency on a QUIC or HTTP/3 implementation. The
// transport integration is responsible for the Quarter Stream ID and passes
// this package the HTTP Datagram payload beginning with the Context ID.
//
// Portions of the capsule codec are derived from quic-go/connect-ip-go. See
// LICENSE.connect-ip-go in this directory for the original MIT license.
package connectip
