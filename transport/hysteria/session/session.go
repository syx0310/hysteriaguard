package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"golang.zx2c4.com/wireguard/transport/hysteria/connectip"
)

const requestCanceledCode = quic.StreamErrorCode(http3.ErrCodeRequestCanceled)

// probeContextID is deliberately not exported or registered. Peers discard
// these datagrams instead of forwarding their padding as IP packets.
const probeContextID byte = 1

type sessionStream interface {
	io.ReadWriteCloser
	CancelRead(quic.StreamErrorCode)
	CancelWrite(quic.StreamErrorCode)
	Context() context.Context
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	StreamID() quic.StreamID
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
}

// StreamInfo is stable transport information used by congestion and PMTU
// management. Conn is the actual QUIC connection, not a copied configuration.
type StreamInfo struct {
	Conn       *quic.Conn
	StreamID   quic.StreamID
	LocalAddr  net.Addr
	RemoteAddr net.Addr
}

// Session is one active CONNECT-IP request stream.
//
// SendPacket copies packet before returning. ReceivePacket returns a new buffer
// owned by the caller and silently discards bounded unknown Context IDs.
// Datagram operations and capsule operations are serialized independently in
// each direction. Canceling an in-progress capsule operation aborts the
// session, because cancellation of a QUIC stream direction is irreversible.
type Session struct {
	conn   *quic.Conn
	stream sessionStream
	limits Limits

	peerID   connectip.PeerID
	request  connectip.AuthRequest
	response connectip.AuthResponse

	decoder *connectip.Decoder
	encoder *connectip.Encoder

	sendDatagram chan struct{}
	recvDatagram chan struct{}
	sendCapsule  chan struct{}
	recvCapsule  chan struct{}

	done      chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
	startOnce sync.Once
	errMu     sync.Mutex
	err       error
	onClose   func(*Session)
}

func newSession(conn *quic.Conn, stream sessionStream, limits Limits, peerID connectip.PeerID, request connectip.AuthRequest, response connectip.AuthResponse, onClose func(*Session)) (*Session, error) {
	decoder, err := connectip.NewDecoder(stream, limits.Capsule)
	if err != nil {
		return nil, err
	}
	encoder, err := connectip.NewEncoder(stream, limits.Capsule)
	if err != nil {
		return nil, err
	}
	// Active sessions retain transport metadata, never reusable credentials.
	request.Auth = ""
	request.Padding = ""
	s := &Session{
		conn:         conn,
		stream:       stream,
		limits:       limits,
		peerID:       peerID,
		request:      request,
		response:     response,
		decoder:      decoder,
		encoder:      encoder,
		sendDatagram: make(chan struct{}, 1),
		recvDatagram: make(chan struct{}, 1),
		sendCapsule:  make(chan struct{}, 1),
		recvCapsule:  make(chan struct{}, 1),
		done:         make(chan struct{}),
		onClose:      onClose,
	}
	s.sendDatagram <- struct{}{}
	s.recvDatagram <- struct{}{}
	s.sendCapsule <- struct{}{}
	s.recvCapsule <- struct{}{}
	return s, nil
}

func (s *Session) start() {
	s.startOnce.Do(func() { go s.watchStream() })
}

func (s *Session) PeerID() connectip.PeerID { return s.peerID }

// Request returns the request metadata needed for transport negotiation. Auth
// and Padding are always empty because Session doesn't retain credentials.
func (s *Session) Request() connectip.AuthRequest        { return s.request }
func (s *Session) Response() connectip.AuthResponse      { return s.response }
func (s *Session) QUICConn() *quic.Conn                  { return s.conn }
func (s *Session) StreamID() quic.StreamID               { return s.stream.StreamID() }
func (s *Session) Done() <-chan struct{}                 { return s.done }
func (s *Session) LocalAddr() net.Addr                   { return s.conn.LocalAddr() }
func (s *Session) RemoteAddr() net.Addr                  { return s.conn.RemoteAddr() }
func (s *Session) ConnectionState() quic.ConnectionState { return s.conn.ConnectionState() }

func (s *Session) Info() StreamInfo {
	return StreamInfo{Conn: s.conn, StreamID: s.stream.StreamID(), LocalAddr: s.conn.LocalAddr(), RemoteAddr: s.conn.RemoteAddr()}
}

func (s *Session) Err() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.err
}

func (s *Session) SendPacket(ctx context.Context, packet []byte) error {
	if ctx == nil {
		return fmt.Errorf("send packet: nil context")
	}
	if _, err := connectip.ParseIPPacket(packet, connectip.IPParseLimits{
		MaxPacketBytes:      s.limits.MaxPacketBytes,
		MaxExtensionHeaders: s.limits.MaxIPv6ExtensionHeaders,
	}); err != nil {
		return fmt.Errorf("send packet: %w", err)
	}
	wire, err := connectip.AppendIPDatagram(nil, packet, s.limits.MaxPacketBytes)
	if err != nil {
		return fmt.Errorf("send packet: %w", err)
	}
	if len(wire) > s.limits.MaxDatagramBytes {
		return fmt.Errorf("send packet: %w: datagram is %d bytes, limit is %d", connectip.ErrLimitExceeded, len(wire), s.limits.MaxDatagramBytes)
	}
	if err := s.acquire(ctx, s.sendDatagram); err != nil {
		return err
	}
	defer s.release(s.sendDatagram)
	if err := s.checkOpen(); err != nil {
		return err
	}
	if err := s.stream.SendDatagram(wire); err != nil {
		return fmt.Errorf("send packet: %w", err)
	}
	return nil
}

// ProbeDatagram sends an HTTP Datagram of exactly totalPayloadBytes bytes.
// The size includes the one-byte, unregistered Context ID and excludes the
// HTTP/3 Quarter Stream ID added by the HTTP/3 implementation. The remaining
// bytes are zero padding. A *quic.DatagramTooLargeError from the transport is
// returned unchanged so PMTU discovery can inspect it with errors.As.
func (s *Session) ProbeDatagram(ctx context.Context, totalPayloadBytes int) error {
	if ctx == nil {
		return fmt.Errorf("probe datagram: nil context")
	}
	if totalPayloadBytes < 1 || totalPayloadBytes > s.limits.MaxDatagramBytes {
		return fmt.Errorf("probe datagram: %w: payload is %d bytes, limit is %d", connectip.ErrLimitExceeded, totalPayloadBytes, s.limits.MaxDatagramBytes)
	}
	wire := make([]byte, totalPayloadBytes)
	wire[0] = probeContextID // Values below 64 are canonical one-byte QUIC varints.
	if err := s.acquire(ctx, s.sendDatagram); err != nil {
		return err
	}
	defer s.release(s.sendDatagram)
	if err := s.checkOpen(); err != nil {
		return err
	}
	return s.stream.SendDatagram(wire)
}

func (s *Session) ReceivePacket(ctx context.Context) ([]byte, error) {
	if ctx == nil {
		return nil, fmt.Errorf("receive packet: nil context")
	}
	if err := s.acquire(ctx, s.recvDatagram); err != nil {
		return nil, err
	}
	defer s.release(s.recvDatagram)
	for {
		if err := s.checkOpen(); err != nil {
			return nil, err
		}
		wire, err := s.stream.ReceiveDatagram(ctx)
		if err != nil {
			return nil, fmt.Errorf("receive packet: %w", err)
		}
		packet, known, err := connectip.ParseIPDatagramWithLimits(wire, connectip.IPDatagramLimits{
			MaxDatagramBytes: s.limits.MaxDatagramBytes,
			MaxPacketBytes:   s.limits.MaxPacketBytes,
		})
		if err != nil {
			return nil, fmt.Errorf("receive packet: %w", err)
		}
		if !known {
			continue
		}
		if _, err := connectip.ParseIPPacket(packet, connectip.IPParseLimits{
			MaxPacketBytes:      s.limits.MaxPacketBytes,
			MaxExtensionHeaders: s.limits.MaxIPv6ExtensionHeaders,
		}); err != nil {
			return nil, fmt.Errorf("receive packet: %w", err)
		}
		return append([]byte(nil), packet...), nil
	}
}

func (s *Session) SendCapsule(ctx context.Context, capsule connectip.Capsule) error {
	if ctx == nil {
		return fmt.Errorf("send capsule: nil context")
	}
	if err := s.acquire(ctx, s.sendCapsule); err != nil {
		return err
	}
	defer s.release(s.sendCapsule)
	if err := s.checkOpen(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { s.finish(ctx.Err()) })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := s.stream.SetWriteDeadline(deadline); err != nil {
			return fmt.Errorf("send capsule: setting deadline: %w", err)
		}
		defer s.stream.SetWriteDeadline(time.Time{})
	}
	if err := s.encoder.Encode(capsule); err != nil {
		return fmt.Errorf("send capsule: %w", err)
	}
	return nil
}

func (s *Session) ReceiveCapsule(ctx context.Context) (connectip.Capsule, error) {
	if ctx == nil {
		return nil, fmt.Errorf("receive capsule: nil context")
	}
	if err := s.acquire(ctx, s.recvCapsule); err != nil {
		return nil, err
	}
	defer s.release(s.recvCapsule)
	if err := s.checkOpen(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { s.finish(ctx.Err()) })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := s.stream.SetReadDeadline(deadline); err != nil {
			return nil, fmt.Errorf("receive capsule: setting deadline: %w", err)
		}
		defer s.stream.SetReadDeadline(time.Time{})
	}
	capsule, err := s.decoder.Decode()
	if err != nil {
		return nil, fmt.Errorf("receive capsule: %w", err)
	}
	return capsule, nil
}

func (s *Session) Close() error {
	s.finish(ErrClosed)
	return nil
}

func (s *Session) watchStream() {
	select {
	case <-s.stream.Context().Done():
		err := context.Cause(s.stream.Context())
		if err == nil {
			err = s.stream.Context().Err()
		}
		s.finish(err)
	case <-s.done:
	}
}

func (s *Session) finish(err error) {
	s.closeOnce.Do(func() {
		if err == nil {
			err = ErrClosed
		}
		s.errMu.Lock()
		s.err = err
		s.errMu.Unlock()
		s.closed.Store(true)
		s.stream.CancelRead(requestCanceledCode)
		s.stream.CancelWrite(requestCanceledCode)
		_ = s.stream.Close()
		if s.onClose != nil {
			s.onClose(s)
		}
		close(s.done)
	})
}

func (s *Session) checkOpen() error {
	if !s.closed.Load() {
		return nil
	}
	err := s.Err()
	if err == nil || errors.Is(err, context.Canceled) {
		return ErrClosed
	}
	return fmt.Errorf("%w: %w", ErrClosed, err)
}

func (s *Session) acquire(ctx context.Context, gate chan struct{}) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		return s.checkOpen()
	case <-gate:
		if err := ctx.Err(); err != nil {
			gate <- struct{}{}
			return err
		}
		return nil
	}
}

func (*Session) release(gate chan struct{}) { gate <- struct{}{} }
