package session

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
)

const (
	DefaultStreamDatagramQueueLen   = 512
	DefaultStreamDatagramQueueBytes = 768 << 10
)

// ClientConfig controls creation of one QUIC and HTTP/3 connection. Transport
// and its PacketConn remain owned by the caller.
type ClientConfig struct {
	TLSConfig                   *tls.Config
	QUICConfig                  *quic.Config
	Limits                      Limits
	MaxStreamDatagramQueueLen   int
	MaxStreamDatagramQueueBytes int
}

// RequestConfig contains CONNECT-IP request metadata. SessionMarkers must be
// shared across reconnects when replay detection is required across them.
type RequestConfig struct {
	Authority      string
	Path           string
	Version        string
	Auth           connectip.AuthRequest
	SessionMarkers connectip.SessionMarkerClaimer
}

// Client owns one QUIC connection and its HTTP/3 ClientConn. A successful
// session exclusively owns that connection, and closing the session closes the
// connection so blocked DATAGRAM sends can always be interrupted. Client does
// not own the quic.Transport supplied to DialClient.
type Client struct {
	conn   *quic.Conn
	h3conn *http3.ClientConn
	limits Limits

	mu        sync.Mutex
	closed    bool
	sessions  map[*Session]struct{}
	closeOnce sync.Once
}

func DialClient(ctx context.Context, transport *quic.Transport, remote net.Addr, config ClientConfig) (*Client, error) {
	if ctx == nil {
		return nil, fmt.Errorf("dial CONNECT-IP client: nil context")
	}
	if transport == nil || remote == nil {
		return nil, fmt.Errorf("dial CONNECT-IP client: transport and remote address are required")
	}
	if config.TLSConfig == nil {
		return nil, fmt.Errorf("dial CONNECT-IP client: TLS config is required")
	}
	limits, err := normalizeLimits(config.Limits)
	if err != nil {
		return nil, fmt.Errorf("dial CONNECT-IP client: %w", err)
	}
	quicConfig := cloneQUICConfig(config.QUICConfig)
	tlsConfig := http3.ConfigureTLSConfig(config.TLSConfig)
	conn, err := transport.Dial(ctx, remote, tlsConfig, quicConfig)
	if err != nil {
		return nil, fmt.Errorf("dial CONNECT-IP client: %w", err)
	}
	if conn.ConnectionState().Used0RTT {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeGeneralProtocolError), "CONNECT-IP forbids 0-RTT")
		return nil, fmt.Errorf("dial CONNECT-IP client: 0-RTT was used")
	}
	streamQueueLen := config.MaxStreamDatagramQueueLen
	if streamQueueLen <= 0 {
		streamQueueLen = DefaultStreamDatagramQueueLen
	}
	streamQueueBytes := config.MaxStreamDatagramQueueBytes
	if streamQueueBytes <= 0 {
		streamQueueBytes = DefaultStreamDatagramQueueBytes
	}
	h3transport := &http3.Transport{
		EnableDatagrams:             true,
		MaxStreamDatagramQueueLen:   streamQueueLen,
		MaxStreamDatagramQueueBytes: streamQueueBytes,
		MaxResponseHeaderBytes:      limits.MaxHeaderBytes,
		DisableCompression:          true,
	}
	h3conn := h3transport.NewClientConn(conn)
	client := &Client{conn: conn, h3conn: h3conn, limits: limits, sessions: make(map[*Session]struct{})}
	if err := client.waitForSettings(ctx); err != nil {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeSettingsError), "required HTTP/3 settings missing")
		return nil, err
	}
	return client, nil
}

func (c *Client) QUICConn() *quic.Conn                  { return c.conn }
func (c *Client) LocalAddr() net.Addr                   { return c.conn.LocalAddr() }
func (c *Client) RemoteAddr() net.Addr                  { return c.conn.RemoteAddr() }
func (c *Client) ConnectionState() quic.ConnectionState { return c.conn.ConnectionState() }

func (c *Client) OpenSession(ctx context.Context, config RequestConfig) (*Session, error) {
	if ctx == nil {
		return nil, fmt.Errorf("open CONNECT-IP session: nil context")
	}
	if config.Authority == "" {
		return nil, fmt.Errorf("open CONNECT-IP session: authority is required")
	}
	if config.Path == "" {
		config.Path = connectip.DefaultPath
	}
	if config.Version == "" {
		config.Version = connectip.CurrentVersion
	}
	if config.SessionMarkers == nil {
		return nil, fmt.Errorf("open CONNECT-IP session: session marker checker is required")
	}
	if err := c.checkOpen(); err != nil {
		return nil, err
	}
	headers, err := connectip.BuildRequestHeaders(config.Auth, config.Version, c.limits.Metadata)
	if err != nil {
		return nil, fmt.Errorf("open CONNECT-IP session: request metadata: %w", err)
	}
	requestURL := &url.URL{Scheme: "https", Host: config.Authority, Path: config.Path}
	req := &http.Request{
		Method:     http.MethodConnect,
		URL:        requestURL,
		Host:       config.Authority,
		Proto:      connectip.Protocol,
		Header:     headers,
		Body:       nil,
		GetBody:    nil,
		RequestURI: "",
	}
	req = req.WithContext(ctx)
	stream, err := c.h3conn.OpenRequestStream(ctx)
	if err != nil {
		return nil, fmt.Errorf("open CONNECT-IP request stream: %w", err)
	}
	var abortOnce sync.Once
	abort := func() {
		abortOnce.Do(func() {
			stream.CancelRead(requestCanceledCode)
			stream.CancelWrite(requestCanceledCode)
			_ = stream.Close()
		})
	}
	cancelDone := make(chan struct{})
	stopCancellation := context.AfterFunc(ctx, func() {
		abort()
		close(cancelDone)
	})
	stopWaitingForCancellation := func() error {
		if stopCancellation() {
			return ctx.Err()
		}
		<-cancelDone
		return ctx.Err()
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := stream.SetDeadline(deadline); err != nil {
			_ = stopWaitingForCancellation()
			abort()
			return nil, fmt.Errorf("set CONNECT-IP handshake deadline: %w", err)
		}
	}
	if err := stream.SendRequestHeader(req); err != nil {
		cancelErr := stopWaitingForCancellation()
		abort()
		if cancelErr != nil {
			return nil, cancelErr
		}
		return nil, fmt.Errorf("send CONNECT-IP request: %w", err)
	}
	response, err := stream.ReadResponse()
	if err != nil {
		cancelErr := stopWaitingForCancellation()
		abort()
		if cancelErr != nil {
			return nil, cancelErr
		}
		return nil, fmt.Errorf("read CONNECT-IP response: %w", err)
	}
	if err := stopWaitingForCancellation(); err != nil {
		abort()
		return nil, err
	}
	if err := stream.SetDeadline(time.Time{}); err != nil {
		abort()
		return nil, fmt.Errorf("clear CONNECT-IP handshake deadline: %w", err)
	}
	authResponse, err := connectip.ValidateSuccessResponse(connectip.ResponseMetadata{
		Status: response.StatusCode,
		Header: response.Header,
	}, config.Version, c.limits.Metadata, config.SessionMarkers)
	if err != nil {
		_ = response.Body.Close()
		abort()
		return nil, &ResponseError{StatusCode: response.StatusCode, Header: response.Header.Clone(), Err: err}
	}
	s, err := newSession(c.conn, stream, c.limits, config.Auth.PeerID, config.Auth, authResponse, c.removeSession)
	if err != nil {
		abort()
		return nil, fmt.Errorf("create CONNECT-IP session: %w", err)
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = s.Close()
		return nil, ErrClosed
	}
	c.sessions[s] = struct{}{}
	s.start()
	c.mu.Unlock()
	return s, nil
}

func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		sessions := make([]*Session, 0, len(c.sessions))
		for s := range c.sessions {
			sessions = append(sessions, s)
		}
		c.mu.Unlock()
		for _, s := range sessions {
			_ = s.Close()
		}
		_ = c.conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
	})
	return nil
}

func (c *Client) waitForSettings(ctx context.Context) error {
	select {
	case <-c.h3conn.ReceivedSettings():
	case <-ctx.Done():
		return fmt.Errorf("wait for HTTP/3 settings: %w", ctx.Err())
	case <-c.conn.Context().Done():
		return fmt.Errorf("wait for HTTP/3 settings: %w", context.Cause(c.conn.Context()))
	}
	settings := c.h3conn.Settings()
	if !settings.EnableExtendedConnect {
		return ErrExtendedConnect
	}
	if !settings.EnableDatagrams {
		return ErrDatagramsDisabled
	}
	state := c.conn.ConnectionState()
	if !state.SupportsDatagrams.Local || !state.SupportsDatagrams.Remote {
		return ErrDatagramsDisabled
	}
	return nil
}

func (c *Client) checkOpen() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	select {
	case <-c.conn.Context().Done():
		return fmt.Errorf("%w: %v", ErrClosed, context.Cause(c.conn.Context()))
	default:
		return nil
	}
}

func (c *Client) removeSession(s *Session) {
	c.mu.Lock()
	delete(c.sessions, s)
	c.mu.Unlock()
}

func cloneQUICConfig(config *quic.Config) *quic.Config {
	if config == nil {
		config = &quic.Config{}
	} else {
		config = config.Clone()
	}
	config.Allow0RTT = false
	config.EnableDatagrams = true
	return config
}
