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
	cloned := make(map[string]*x509.Certificate)
	cloneCertificate := func(certificate *x509.Certificate) *x509.Certificate {
		if certificate == nil {
			return nil
		}
		key := string(certificate.Raw)
		if existing := cloned[key]; existing != nil {
			return existing
		}
		parsed, err := x509.ParseCertificate(append([]byte(nil), certificate.Raw...))
		if err != nil {
			// TLS only exposes successfully parsed peer certificates. Preserve a
			// detached Raw value if a custom TLS implementation violates that contract.
			parsed = &x509.Certificate{Raw: append([]byte(nil), certificate.Raw...)}
		}
		cloned[key] = parsed
		return parsed
	}
	peerCertificates := state.PeerCertificates
	verifiedChains := state.VerifiedChains
	state.PeerCertificates = make([]*x509.Certificate, len(peerCertificates))
	for index, certificate := range peerCertificates {
		state.PeerCertificates[index] = cloneCertificate(certificate)
	}
	state.VerifiedChains = make([][]*x509.Certificate, len(verifiedChains))
	for chainIndex, chain := range verifiedChains {
		state.VerifiedChains[chainIndex] = make([]*x509.Certificate, len(chain))
		for certificateIndex, certificate := range chain {
			state.VerifiedChains[chainIndex][certificateIndex] = cloneCertificate(certificate)
		}
	}
	state.SignedCertificateTimestamps = append([][]byte(nil), state.SignedCertificateTimestamps...)
	for index := range state.SignedCertificateTimestamps {
		state.SignedCertificateTimestamps[index] = append([]byte(nil), state.SignedCertificateTimestamps[index]...)
	}
	state.OCSPResponse = append([]byte(nil), state.OCSPResponse...)
	state.TLSUnique = append([]byte(nil), state.TLSUnique...)
	return state
}
