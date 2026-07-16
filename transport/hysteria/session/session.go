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

const (
	// The fork derives DatagramTooLargeError from outer MTU minus these 37
	// bytes: one short-header type byte, a maximum 20-byte CID, and a 16-byte
	// authentication tag.
	forkShortHeaderEstimateOverhead = 37
	// That estimate omits a maximum four-byte packet number and the three-byte
	// DATAGRAM frame header used at normal path MTUs. Until the fork exposes a
	// packer-confirmed payload limit, keep this margin so a successful probe
	// can't sit at the known silent-drop boundary.
	probePackerSafetyMargin = 7
)

var transportCeilingProbe [AbsoluteMaxDatagramBytes]byte

type datagramSendRequest struct {
	payload []byte
	result  chan error
}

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

// Session is one active CONNECT-IP request stream and exclusively owns its
// QUIC connection. Close terminates the complete connection, not just the
// request stream; callers must dial a new Client for a replacement session.
//
// SendPacket copies packet before returning. ReceivePacket returns a new buffer
// owned by the caller and silently discards bounded unknown Context IDs.
// Datagram operations and capsule operations are serialized independently in
// each direction. Canceling an in-progress capsule send aborts the session,
// because cancellation of a QUIC write direction is irreversible. Canceling a
// ReceiveCapsule call only stops that waiter; the bounded reader pump remains
// active so it can reliably observe protocol errors and receive-side FIN.
type Session struct {
	conn   *quic.Conn
	stream sessionStream
	limits Limits

	peerID   connectip.PeerID
	request  connectip.AuthRequest
	response connectip.AuthResponse

	decoder *connectip.Decoder
	encoder *connectip.Encoder

	datagramRequests chan datagramSendRequest
	capsules         chan connectip.Capsule
	sendDatagram     chan struct{}
	recvDatagram     chan struct{}
	sendCapsule      chan struct{}
	recvCapsule      chan struct{}

	done      chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
	startOnce sync.Once
	workers   sync.WaitGroup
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
		conn:             conn,
		stream:           stream,
		limits:           limits,
		peerID:           peerID,
		request:          request,
		response:         response,
		decoder:          decoder,
		encoder:          encoder,
		datagramRequests: make(chan datagramSendRequest),
		capsules:         make(chan connectip.Capsule, limits.MaxPendingCapsules),
		sendDatagram:     make(chan struct{}, 1),
		recvDatagram:     make(chan struct{}, 1),
		sendCapsule:      make(chan struct{}, 1),
		recvCapsule:      make(chan struct{}, 1),
		done:             make(chan struct{}),
		onClose:          onClose,
	}
	s.sendDatagram <- struct{}{}
	s.recvDatagram <- struct{}{}
	s.sendCapsule <- struct{}{}
	s.recvCapsule <- struct{}{}
	return s, nil
}

func (s *Session) start() {
	s.startOnce.Do(func() {
		s.workers.Add(3)
		go s.runWorker(s.watchStream)
		go s.runWorker(s.readCapsules)
		go s.runWorker(s.sendDatagrams)
	})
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
	if err := s.sendDatagramPayload(ctx, wire); err != nil {
		return fmt.Errorf("send packet: %w", err)
	}
	return nil
}

// ProbeDatagram sends an HTTP Datagram of exactly totalPayloadBytes bytes.
// The size includes the one-byte, unregistered Context ID and excludes the
// HTTP/3 Quarter Stream ID added by the HTTP/3 implementation. The remaining
// bytes are zero padding. A *quic.DatagramTooLargeError from the transport is
// returned unchanged so PMTU discovery can inspect it with errors.As. Its
// MaxDatagramPayloadSize is the QUIC DATAGRAM payload ceiling and includes the
// HTTP/3 Quarter Stream ID; use ProbePayloadCeiling to obtain this method's
// payload ceiling.
func (s *Session) ProbeDatagram(ctx context.Context, totalPayloadBytes int) error {
	if ctx == nil {
		return fmt.Errorf("probe datagram: nil context")
	}
	if totalPayloadBytes < 1 || totalPayloadBytes > s.limits.MaxDatagramBytes {
		return fmt.Errorf("probe datagram: %w: payload is %d bytes, limit is %d", connectip.ErrLimitExceeded, totalPayloadBytes, s.limits.MaxDatagramBytes)
	}
	wire := make([]byte, totalPayloadBytes)
	wire[0] = probeContextID // Values below 64 are canonical one-byte QUIC varints.
	return s.sendDatagramPayload(ctx, wire)
}

// ProbeInnerPacketSize probes an inner IP packet size without exposing
// CONNECT-IP or HTTP/3 framing arithmetic to the PMTU discoverer. The Session
// adds its fixed one-byte probe Context ID and a packer safety margin, and
// HTTP/3 adds the Quarter Stream ID. The safety padding makes a nil return prove
// that an ordinary Context ID 0 packet of innerBytes has enough room even if
// the probe itself reaches the fork's known silent-drop boundary.
func (s *Session) ProbeInnerPacketSize(ctx context.Context, innerBytes int) error {
	if ctx == nil {
		return fmt.Errorf("probe inner packet size: nil context")
	}
	if innerBytes < 0 || innerBytes > s.limits.MaxPacketBytes {
		return fmt.Errorf("probe inner packet size: %w: inner packet is %d bytes, limit is %d", connectip.ErrLimitExceeded, innerBytes, s.limits.MaxPacketBytes)
	}
	return s.ProbeDatagram(ctx, innerBytes+1+probePackerSafetyMargin)
}

// MaximumProbeInnerPacketSize is the largest inner size that can be tested
// without exceeding this Session's bounded probe allocation.
func (s *Session) MaximumProbeInnerPacketSize() int {
	ceiling := s.limits.MaxDatagramBytes - 1 - probePackerSafetyMargin
	if ceiling > s.limits.MaxPacketBytes {
		ceiling = s.limits.MaxPacketBytes
	}
	if ceiling < 0 {
		return 0
	}
	return ceiling
}

// ProbePayloadCeiling converts a QUIC DATAGRAM size error into the maximum
// totalPayloadBytes accepted by ProbeDatagram for this request stream. The
// result also respects the configured session allocation limit.
func (s *Session) ProbePayloadCeiling(sizeError *quic.DatagramTooLargeError) int {
	if sizeError == nil || sizeError.MaxDatagramPayloadSize <= 0 {
		return 0
	}
	ceiling := sizeError.MaxDatagramPayloadSize - int64(quicVarintLen(uint64(s.StreamID()/4)))
	if ceiling <= 0 {
		return 0
	}
	if ceiling > int64(s.limits.MaxDatagramBytes) {
		return s.limits.MaxDatagramBytes
	}
	return int(ceiling)
}

// ProbeOuterPacketCeiling converts the fork's conservative QUIC DATAGRAM
// payload estimate back to its current outer packet-size estimate. This relies
// on the pinned fork's 37-byte formula and is not a delivery acknowledgement.
// Congestion controllers consume this outer estimate, not an inner size.
func (s *Session) ProbeOuterPacketCeiling(sizeError *quic.DatagramTooLargeError) int {
	if sizeError == nil || sizeError.MaxDatagramPayloadSize <= 0 {
		return 0
	}
	return int(sizeError.MaxDatagramPayloadSize) + forkShortHeaderEstimateOverhead
}

// CurrentDatagramSizeError asks the pinned fork for its current QUIC DATAGRAM
// payload estimate without coupling the query to the configured inner-packet
// allocation bound. The deliberately oversized static buffer is never queued
// by the pinned fork; a nil error is treated as an incompatible fork behavior.
func (s *Session) CurrentDatagramSizeError() (*quic.DatagramTooLargeError, error) {
	if err := s.checkOpen(); err != nil {
		return nil, err
	}
	if s.conn == nil {
		return nil, errors.New("QUIC connection is unavailable")
	}
	err := s.conn.SendDatagram(transportCeilingProbe[:])
	var sizeError *quic.DatagramTooLargeError
	if !errors.As(err, &sizeError) {
		if err == nil {
			return nil, errors.New("QUIC transport accepted the ceiling query probe")
		}
		return nil, err
	}
	return sizeError, nil
}

// ProbeInnerPacketCeiling returns the largest innerBytes value implied by a
// QUIC DATAGRAM size error, after removing Quarter Stream ID, probe Context ID,
// and the fork packer's omitted packet-number and DATAGRAM-frame overhead.
func (s *Session) ProbeInnerPacketCeiling(sizeError *quic.DatagramTooLargeError) int {
	ceiling := s.ProbePayloadCeiling(sizeError)
	if ceiling <= 1+probePackerSafetyMargin {
		return 0
	}
	ceiling -= 1 + probePackerSafetyMargin
	if allocationCeiling := s.limits.MaxDatagramBytes - 1 - probePackerSafetyMargin; ceiling > allocationCeiling {
		ceiling = allocationCeiling
	}
	if ceiling > s.limits.MaxPacketBytes {
		return s.limits.MaxPacketBytes
	}
	return ceiling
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
		err = fmt.Errorf("send capsule: %w", err)
		s.finish(err)
		return err
	}
	return nil
}

func (s *Session) ReceiveCapsule(ctx context.Context) (connectip.Capsule, error) {
	if ctx == nil {
		return nil, fmt.Errorf("receive capsule: nil context")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.recvCapsule:
	}
	defer s.release(s.recvCapsule)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case capsule := <-s.capsules:
		return capsule, nil
	default:
	}
	if err := s.checkOpen(); err != nil {
		return nil, err
	}
	select {
	case capsule := <-s.capsules:
		return capsule, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		// A decoded capsule is queued before a following FIN is observed.
		select {
		case capsule := <-s.capsules:
			return capsule, nil
		default:
			return nil, s.checkOpen()
		}
	}
}

func (s *Session) Close() error {
	s.finish(ErrClosed)
	s.workers.Wait()
	return nil
}

func (s *Session) runWorker(worker func()) {
	defer s.workers.Done()
	worker()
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

func (s *Session) readCapsules() {
	for {
		capsule, err := s.decoder.Decode()
		if err != nil {
			s.finish(fmt.Errorf("receive capsule: %w", err))
			return
		}
		select {
		case s.capsules <- capsule:
		case <-s.done:
			return
		default:
			s.finish(fmt.Errorf("receive capsule: %w: pending capsule queue is full", connectip.ErrLimitExceeded))
			return
		}
	}
}

func (s *Session) sendDatagrams() {
	for {
		select {
		case request := <-s.datagramRequests:
			request.result <- s.stream.SendDatagram(request.payload)
		case <-s.done:
			return
		}
	}
}

func (s *Session) sendDatagramPayload(ctx context.Context, payload []byte) error {
	if err := s.acquire(ctx, s.sendDatagram); err != nil {
		return err
	}
	defer s.release(s.sendDatagram)
	if err := s.checkOpen(); err != nil {
		return err
	}
	request := datagramSendRequest{payload: payload, result: make(chan error, 1)}
	select {
	case s.datagramRequests <- request:
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		return s.checkOpen()
	}
	select {
	case err := <-request.result:
		if s.closed.Load() {
			return s.checkOpen()
		}
		return err
	case <-ctx.Done():
		select {
		case err := <-request.result:
			return err
		default:
		}
		s.finish(ctx.Err())
		<-request.result // Never leave a blocked fork SendDatagram behind.
		return ctx.Err()
	case <-s.done:
		<-request.result
		return s.checkOpen()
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
		if s.conn != nil {
			code := quic.ApplicationErrorCode(http3.ErrCodeMessageError)
			if errors.Is(err, ErrClosed) || errors.Is(err, io.EOF) {
				code = quic.ApplicationErrorCode(http3.ErrCodeNoError)
			}
			_ = s.conn.CloseWithError(code, "CONNECT-IP session closed")
		}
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

func quicVarintLen(value uint64) int {
	switch {
	case value < 1<<6:
		return 1
	case value < 1<<14:
		return 2
	case value < 1<<30:
		return 4
	default:
		return 8
	}
}
