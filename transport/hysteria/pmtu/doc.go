// SPDX-License-Identifier: MIT

// Package pmtu verifies the inner-packet ceiling of a CONNECT-IP HTTP
// Datagram session. Probes use an unregistered, non-zero Context ID and are
// therefore never delivered to the tunnel data plane.
package pmtu
