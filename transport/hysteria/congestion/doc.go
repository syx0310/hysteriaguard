// Package congestion selects and installs the congestion controller for one
// authenticated HysteriaGuard QUIC sending direction.
//
// A controller is connection-local. Callers must never share one controller
// between peers or between the client-to-server and server-to-client paths.
// QUIC stream flow control doesn't cover DATAGRAM frames, so receive-side rate
// enforcement is provided separately by Policer.
package congestion
