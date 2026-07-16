package session

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"golang.zx2c4.com/wireguard/transport/hysteria/connectip"
)

// AuthenticateFunc maps trusted connection and request credentials to a
// stable authoritative PeerID and response metadata.
type AuthenticateFunc func(context.Context, AuthenticationContext, connectip.AuthRequest) (Authentication, error)

// Authentication is the authoritative identity and negotiated response data.
// AuthenticateFunc must derive PeerID from trusted credentials. It must equal
// the PeerID claimed in the CONNECT request before the server accepts it.
type Authentication struct {
	PeerID           connectip.PeerID
	ReceiveBandwidth connectip.BandwidthResponse
	Padding          string
}

// ServerConfig controls one HTTP/3 CONNECT-IP listener. Transport and its
// PacketConn remain owned by the caller.
type ServerConfig struct {
	TLSConfig    *tls.Config
	QUICConfig   *quic.Config
	Authority    string
	Path         string
	Version      string
	Limits       Limits
	Authenticate AuthenticateFunc
	Masquerade   http.Handler
}

type connContextKey struct{}

type serverConnState struct {
	conn    *quic.Conn
	authCtx AuthenticationContext

	mu       sync.Mutex
	bound    bool
	peerID   connectip.PeerID
	reserved bool
	active   *Session
}

func (s *serverConnState) reserve(peerID connectip.PeerID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bound && s.peerID != peerID {
		return ErrPeerIdentityChanged
	}
	if s.reserved || s.active != nil {
		return ErrDuplicateSession
	}
	if !s.bound {
		s.bound = true
		s.peerID = peerID
	}
	s.reserved = true
	return nil
}

func (s *serverConnState) activate(session *Session) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.reserved || s.active != nil {
		return false
	}
	s.reserved = false
	s.active = session
	return true
}

func (s *serverConnState) release(session *Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if session == nil {
		s.reserved = false
		return
	}
	if s.active == session {
		s.active = nil
	}
}

// Server accepts authenticated CONNECT-IP sessions. It doesn't close the
// quic.Transport passed to ListenServer.
type Server struct {
	listener *quic.Listener
	h3server *http3.Server
	config   ServerConfig
	limits   Limits

	accepted  chan *Session
	pending   chan struct{}
	stop      chan struct{}
	serveDone chan struct{}

	closed    atomic.Bool
	closeOnce sync.Once
	stopOnce  sync.Once

	mu          sync.Mutex
	serveErr    error
	connections map[*serverConnState]struct{}
	sessions    map[*Session]struct{}
}

func ListenServer(transport *quic.Transport, config ServerConfig) (*Server, error) {
	if transport == nil {
		return nil, fmt.Errorf("listen CONNECT-IP server: transport is required")
	}
	if config.TLSConfig == nil {
		return nil, fmt.Errorf("listen CONNECT-IP server: TLS config is required")
	}
	if config.Authority == "" {
		return nil, fmt.Errorf("listen CONNECT-IP server: authority is required")
	}
	if config.Authenticate == nil {
		return nil, fmt.Errorf("listen CONNECT-IP server: authenticator is required")
	}
	if config.Path == "" {
		config.Path = connectip.DefaultPath
	}
	if config.Version == "" {
		config.Version = connectip.CurrentVersion
	}
	if config.Masquerade == nil {
		config.Masquerade = http.NotFoundHandler()
	}
	limits, err := normalizeLimits(config.Limits)
	if err != nil {
		return nil, fmt.Errorf("listen CONNECT-IP server: %w", err)
	}
	quicConfig := cloneQUICConfig(config.QUICConfig)
	listener, err := transport.Listen(http3.ConfigureTLSConfig(config.TLSConfig), quicConfig)
	if err != nil {
		return nil, fmt.Errorf("listen CONNECT-IP server: %w", err)
	}
	s := &Server{
		listener:    listener,
		config:      config,
		limits:      limits,
		accepted:    make(chan *Session, limits.MaxPendingSessions),
		pending:     make(chan struct{}, limits.MaxPendingSessions),
		stop:        make(chan struct{}),
		serveDone:   make(chan struct{}),
		connections: make(map[*serverConnState]struct{}),
		sessions:    make(map[*Session]struct{}),
	}
	s.h3server = &http3.Server{
		TLSConfig:       config.TLSConfig,
		QUICConfig:      quicConfig,
		Handler:         http.HandlerFunc(s.handleRequest),
		EnableDatagrams: true,
		MaxHeaderBytes:  limits.MaxHeaderBytes,
		ConnContext:     s.connectionContext,
	}
	go s.serve()
	return s, nil
}

func (s *Server) Addr() net.Addr { return s.listener.Addr() }

func (s *Server) Accept(ctx context.Context) (*Session, error) {
	if ctx == nil {
		return nil, fmt.Errorf("accept CONNECT-IP session: nil context")
	}
	for {
		if s.closed.Load() {
			return nil, ErrClosed
		}
		select {
		case <-s.stop:
			if err := s.error(); err != nil {
				return nil, err
			}
			return nil, ErrClosed
		default:
		}
		select {
		case session := <-s.accepted:
			<-s.pending
			select {
			case <-session.Done():
				continue
			default:
			}
			return session, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.stop:
			if err := s.error(); err != nil {
				return nil, err
			}
			return nil, ErrClosed
		}
	}
}

func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.signalStop()
		s.mu.Lock()
		sessions := make([]*Session, 0, len(s.sessions))
		for session := range s.sessions {
			sessions = append(sessions, session)
		}
		connections := make([]*quic.Conn, 0, len(s.connections))
		for state := range s.connections {
			connections = append(connections, state.conn)
		}
		s.mu.Unlock()
		for _, session := range sessions {
			_ = session.Close()
		}
		for _, conn := range connections {
			_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		}
		_ = s.listener.Close()
		_ = s.h3server.Close()
		<-s.serveDone
	})
	return nil
}

func (s *Server) serve() {
	err := s.h3server.ServeListener(s.listener)
	unexpected := !s.closed.Load()
	if err != nil && !errors.Is(err, http.ErrServerClosed) && unexpected {
		s.mu.Lock()
		s.serveErr = fmt.Errorf("serve CONNECT-IP: %w", err)
		s.mu.Unlock()
	}
	s.signalStop()
	close(s.serveDone)
	if unexpected {
		go s.Close()
	}
}

func (s *Server) connectionContext(ctx context.Context, conn *quic.Conn) context.Context {
	state := &serverConnState{conn: conn, authCtx: newAuthenticationContext(conn)}
	s.mu.Lock()
	s.connections[state] = struct{}{}
	s.mu.Unlock()
	go func() {
		<-conn.Context().Done()
		s.mu.Lock()
		delete(s.connections, state)
		s.mu.Unlock()
	}()
	return context.WithValue(ctx, connContextKey{}, state)
}

func (s *Server) handleRequest(w http.ResponseWriter, request *http.Request) {
	state, ok := request.Context().Value(connContextKey{}).(*serverConnState)
	if !ok || state == nil {
		http.Error(w, "connection context unavailable", http.StatusInternalServerError)
		return
	}
	if state.conn.ConnectionState().Used0RTT {
		http.Error(w, "0-RTT is not accepted", http.StatusTooEarly)
		return
	}
	settingser, ok := w.(http3.Settingser)
	if !ok {
		http.Error(w, "HTTP/3 settings unavailable", http.StatusInternalServerError)
		return
	}
	select {
	case <-settingser.ReceivedSettings():
	case <-request.Context().Done():
		return
	case <-s.stop:
		http.Error(w, "server closing", http.StatusServiceUnavailable)
		return
	}
	connectionState := state.conn.ConnectionState()
	if !settingser.Settings().EnableDatagrams || !connectionState.SupportsDatagrams.Local || !connectionState.SupportsDatagrams.Remote {
		http.Error(w, "HTTP datagrams required", http.StatusMisdirectedRequest)
		return
	}
	authRequest, err := connectip.ParseRequestMetadata(connectip.RequestMetadata{
		Method:    request.Method,
		Protocol:  request.Proto,
		Scheme:    request.URL.Scheme,
		Path:      request.URL.Path,
		Authority: request.Host,
		Header:    request.Header,
	}, connectip.RequestExpectation{
		Authority: s.config.Authority,
		Path:      s.config.Path,
		Version:   s.config.Version,
		Limits:    s.limits.Metadata,
	})
	if err != nil {
		http.Error(w, "invalid CONNECT-IP request", http.StatusBadRequest)
		return
	}
	authentication, err := s.config.Authenticate(request.Context(), state.authCtx, authRequest)
	if err != nil || authentication.PeerID != authRequest.PeerID {
		s.serveMasquerade(w, request)
		return
	}
	select {
	case <-s.stop:
		http.Error(w, "server closing", http.StatusServiceUnavailable)
		return
	default:
	}
	marker, err := connectip.NewSessionMarker()
	if err != nil {
		http.Error(w, "session setup failed", http.StatusInternalServerError)
		return
	}
	authResponse := connectip.AuthResponse{
		ReceiveBandwidth: authentication.ReceiveBandwidth,
		SessionMarker:    marker,
		Padding:          authentication.Padding,
	}
	headers, err := connectip.BuildSuccessResponseHeaders(authResponse, s.config.Version, s.limits.Metadata)
	if err != nil {
		http.Error(w, "session setup failed", http.StatusInternalServerError)
		return
	}
	select {
	case s.pending <- struct{}{}:
	default:
		http.Error(w, "session queue full", http.StatusServiceUnavailable)
		return
	}
	releasePending := true
	defer func() {
		if releasePending {
			<-s.pending
		}
	}()
	if err := state.reserve(authentication.PeerID); err != nil {
		s.writeReservationError(w, err)
		return
	}
	releaseReservation := true
	defer func() {
		if releaseReservation {
			state.release(nil)
		}
	}()
	select {
	case <-s.stop:
		http.Error(w, "server closing", http.StatusServiceUnavailable)
		return
	default:
	}
	streamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		http.Error(w, "HTTP/3 stream unavailable", http.StatusInternalServerError)
		return
	}
	for name, values := range headers {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(connectip.SuccessStatus)
	stream := streamer.HTTPStream()
	session, err := newSession(state.conn, stream, s.limits, authentication.PeerID, authRequest, authResponse, func(closed *Session) {
		state.release(closed)
		s.removeSession(closed)
	})
	if err != nil {
		state.conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeInternalError), "CONNECT-IP session setup failed")
		return
	}
	if !state.activate(session) {
		_ = session.Close()
		return
	}
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		_ = session.Close()
		return
	}
	s.sessions[session] = struct{}{}
	s.mu.Unlock()
	session.start()
	releaseReservation = false
	select {
	case s.accepted <- session:
		releasePending = false
	case <-s.stop:
		_ = session.Close()
	}
}

func (s *Server) removeSession(session *Session) {
	s.mu.Lock()
	delete(s.sessions, session)
	s.mu.Unlock()
}

func (s *Server) serveMasquerade(w http.ResponseWriter, request *http.Request) {
	masqueradeRequest := request.Clone(request.Context())
	masqueradeRequest.Header = request.Header.Clone()
	for name := range masqueradeRequest.Header {
		if strings.HasPrefix(strings.ToLower(name), "hysteriaguard-") || strings.EqualFold(name, connectip.HeaderCapsuleProtocol) {
			delete(masqueradeRequest.Header, name)
		}
	}
	s.config.Masquerade.ServeHTTP(&noSuccessResponseWriter{ResponseWriter: w}, masqueradeRequest)
}

func (s *Server) writeReservationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrPeerIdentityChanged):
		http.Error(w, "connection identity mismatch", http.StatusForbidden)
	case errors.Is(err, ErrDuplicateSession):
		http.Error(w, "CONNECT-IP stream already active", http.StatusConflict)
	default:
		http.Error(w, "session setup failed", http.StatusInternalServerError)
	}
}

func (s *Server) error() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.serveErr
}

func (s *Server) signalStop() { s.stopOnce.Do(func() { close(s.stop) }) }

// noSuccessResponseWriter prevents a failed authentication path from ever
// being represented as a successful CONNECT-IP response.
type noSuccessResponseWriter struct {
	http.ResponseWriter
	wroteFinalHeader bool
}

func (w *noSuccessResponseWriter) WriteHeader(status int) {
	if status >= 100 && status < 200 {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	if w.wroteFinalHeader {
		return
	}
	w.wroteFinalHeader = true
	if status == connectip.SuccessStatus {
		status = http.StatusNotFound
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *noSuccessResponseWriter) Write(data []byte) (int, error) {
	if !w.wroteFinalHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}

func (w *noSuccessResponseWriter) Flush() {
	if !w.wroteFinalHeader {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}
