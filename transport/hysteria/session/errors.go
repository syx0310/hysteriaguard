package session

import (
	"errors"
	"fmt"
	"net/http"
)

var (
	ErrClosed                    = errors.New("connect-ip session: closed")
	ErrDatagramsDisabled         = errors.New("connect-ip session: HTTP datagrams not negotiated")
	ErrExtendedConnect           = errors.New("connect-ip session: extended CONNECT not negotiated")
	ErrDuplicateSession          = errors.New("connect-ip session: connection already has an active CONNECT-IP stream")
	ErrPeerIdentityChanged       = errors.New("connect-ip session: connection peer identity changed")
	ErrAuthentication            = errors.New("connect-ip session: authentication failed")
	ErrOwnedDatagramsUnsupported = errors.New("connect-ip session: owned datagrams unsupported")
	ErrDirectReceiveUnsupported  = errors.New("connect-ip session: direct datagram receive unsupported")
	// ErrPacketValidation marks an outbound packet rejected locally before it
	// reached the HTTP/3 stream. The wrapped CONNECT-IP error remains available
	// through errors.Is.
	ErrPacketValidation = errors.New("connect-ip session: outbound packet validation failed")
)

// ResponseError reports a CONNECT response that was not a valid 233 success.
// Header is cloned and can be retained by the caller.
type ResponseError struct {
	StatusCode int
	Header     http.Header
	Err        error
}

func (e *ResponseError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Err != nil {
		return fmt.Sprintf("connect-ip session: response status %d: %v", e.StatusCode, e.Err)
	}
	return fmt.Sprintf("connect-ip session: response status %d", e.StatusCode)
}

func (e *ResponseError) Unwrap() error { return e.Err }
