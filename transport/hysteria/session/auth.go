package session

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"

	quic "github.com/apernet/quic-go"
)

// AuthenticationContext is a read-only snapshot of the connection that
// carried an authentication request. It intentionally doesn't expose the
// mutable *quic.Conn. Callers can use the TLS peer certificates for SPKI
// binding and RemoteAddr for source-aware rate limits and audit records.
type AuthenticationContext struct {
	state      quic.ConnectionState
	localAddr  netip.AddrPort
	remoteAddr netip.AddrPort
}

func newAuthenticationContext(conn *quic.Conn) AuthenticationContext {
	state := conn.ConnectionState()
	state.TLS = cloneTLSConnectionState(state.TLS)
	return AuthenticationContext{
		state:      state,
		localAddr:  addrPort(conn.LocalAddr()),
		remoteAddr: addrPort(conn.RemoteAddr()),
	}
}

func (c AuthenticationContext) ConnectionState() quic.ConnectionState {
	state := c.state
	state.TLS = cloneTLSConnectionState(state.TLS)
	return state
}

func (c AuthenticationContext) TLSConnectionState() tls.ConnectionState {
	return cloneTLSConnectionState(c.state.TLS)
}

func (c AuthenticationContext) LocalAddr() netip.AddrPort  { return c.localAddr }
func (c AuthenticationContext) RemoteAddr() netip.AddrPort { return c.remoteAddr }

func addrPort(addr net.Addr) netip.AddrPort {
	if addr == nil {
		return netip.AddrPort{}
	}
	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		return udpAddr.AddrPort()
	}
	parsed, _ := netip.ParseAddrPort(addr.String())
	return parsed
}

func cloneTLSConnectionState(state tls.ConnectionState) tls.ConnectionState {
	state.PeerCertificates = append([]*x509.Certificate(nil), state.PeerCertificates...)
	state.VerifiedChains = append([][]*x509.Certificate(nil), state.VerifiedChains...)
	for index := range state.VerifiedChains {
		state.VerifiedChains[index] = append([]*x509.Certificate(nil), state.VerifiedChains[index]...)
	}
	state.SignedCertificateTimestamps = append([][]byte(nil), state.SignedCertificateTimestamps...)
	for index := range state.SignedCertificateTimestamps {
		state.SignedCertificateTimestamps[index] = append([]byte(nil), state.SignedCertificateTimestamps[index]...)
	}
	state.OCSPResponse = append([]byte(nil), state.OCSPResponse...)
	state.TLSUnique = append([]byte(nil), state.TLSUnique...)
	return state
}
