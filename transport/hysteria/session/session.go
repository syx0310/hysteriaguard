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
	"github.com/apernet/quic-go/quicvarint"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/fec"
	"github.com/syx0310/hysteriaguard/transport/hysteria/pmtu"
)

const requestCanceledCode = quic.StreamErrorCode(http3.ErrCodeRequestCanceled)

// probeContextID is deliberately not exported or registered. Peers discard
// these datagrams instead of forwarding their padding as IP packets.
const probeContextID byte = 1

const (
	// quic-go estimates the packet payload from the outer MTU minus these 37
	// bytes: one short-header type byte, a maximum 20-byte CID, and a 16-byte
	// authentication tag.
	shortHeaderEstimateOverhead = 37
	// That estimate omits a maximum four-byte packet number and the three-byte
	// DATAGRAM frame header used at normal path MTUs. Until quic-go exposes a
	// packer-confirmed payload limit, keep this margin so a successful probe
	// can't sit at the known silent-drop boundary.
	probePackerSafetyMargin = 7
)

var transportCeilingProbe [AbsoluteMaxDatagramBytes]byte

type batchReceiveStream interface {
	ReceiveDatagramBatch(context.Context, [][]byte) (int, error)
}

type tryBatchReceiveStream interface {
	TryReceiveDatagramBatch([][]byte) int
}

type headroomSendStream interface {
	SendDatagramWithHeadroom(buf []byte, payloadOffset int) error
}

// HeadroomPacket references an IP packet at Buf[Offset:], with Buf[:Offset]
// owned by the caller as scratch headroom for Context ID 0 and HTTP/3 QSID framing.
type HeadroomPacket struct {
	Buf         []byte
	Offset      int
	ValidatedIP bool
}

type streamDatagramStatser interface {
	DatagramStats() http3.StreamDatagramStats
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
// owned by the caller and silently discards bounded unknown Context IDs and
// malformed Context 0 IP packets. Repeated malformed IP packets are bounded
// by an abuse threshold that closes the session.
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

	capsules         chan connectip.Capsule
	sendDatagram     chan struct{}
	controlSendMu    sync.RWMutex
	recvDatagram     chan struct{}
	sendCapsule      chan struct{}
	recvCapsule      chan struct{}
	sendBuffer       []byte // framing scratch protected by sendDatagram
	receiveCounters  connectIPReceiveCounters
	fecReceive       atomic.Pointer[fecReceiveConfig]
	oversizedInbound atomic.Pointer[OversizedInboundHandler]
	fecPending       [][]byte
	pendingRecvErr   error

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
		conn:         conn,
		stream:       stream,
		limits:       limits,
		peerID:       peerID,
		request:      request,
		response:     response,
		decoder:      decoder,
		encoder:      encoder,
		capsules:     make(chan connectip.Capsule, limits.MaxPendingCapsules),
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
	s.startOnce.Do(func() {
		s.workers.Add(2)
		go s.runWorker(s.watchStream)
		go s.runWorker(s.readCapsules)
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
func (s *Session) MaxDatagramBytes() int                 { return s.limits.MaxDatagramBytes }

// FECNegotiated reports whether both endpoints negotiated RS-v1 FEC.
func (s *Session) FECNegotiated() bool {
	return s != nil && s.request.FEC == connectip.FECProtocolRSv1 && s.response.FEC == connectip.FECProtocolRSv1
}

type OversizedInboundHandler func(packet []byte) (fragments [][]byte, handled bool)

// EnableOversizedInboundHandler installs a callback invoked when a syntactically
// valid Context 0 IP packet exceeds s.limits.MaxPacketBytes (up to AbsoluteMaxPacketBytes),
// allowing the active session to fragment IPv4 DF=0 packets inbound or emit an
// in-band ICMP/ICMPv6 Packet Too Big instead of terminating the connection.
func (s *Session) EnableOversizedInboundHandler(fn OversizedInboundHandler) {
	if s == nil || fn == nil {
		return
	}
	s.oversizedInbound.Store(&fn)
}

// session receive path. Must be called before starting packet reception.
func (s *Session) EnableFECReceive(
	decoder *fec.Decoder,
	clock func() time.Time,
	onFeedback func(fec.Feedback),
	onSendFeedback func([]byte),
	onRecovered func(int),
) {
	if s == nil || decoder == nil {
		return
	}
	s.fecReceive.Store(&fecReceiveConfig{
		decoder:        decoder,
		clock:          clock,
		onFeedback:     onFeedback,
		onSendFeedback: onSendFeedback,
		onRecovered:    onRecovered,
	})
}

func (s *Session) Info() StreamInfo {
	return StreamInfo{Conn: s.conn, StreamID: s.stream.StreamID(), LocalAddr: s.conn.LocalAddr(), RemoteAddr: s.conn.RemoteAddr()}
}

func (s *Session) Err() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.err
}

func (s *Session) SendPacket(ctx context.Context, packet []byte) error {
	batch := [1][]byte{packet}
	_, err := s.SendPackets(ctx, batch[:])
	return err
}

// SendControlPacket transmits a single internal control or PMTU probe IP packet
// over Context ID 0 via the QUIC connection's priority datagram lane without
// acquiring s.sendDatagram or blocking behind queued bulk traffic.
func (s *Session) SendControlPacket(ctx context.Context, packet []byte) error {
	if ctx == nil {
		return fmt.Errorf("send control datagram: nil context")
	}
	if err := s.checkOpen(); err != nil {
		return err
	}
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if _, err := connectip.ParseIPPacket(packet, connectip.IPParseLimits{
		MaxPacketBytes:      s.limits.MaxPacketBytes,
		MaxExtensionHeaders: s.limits.MaxIPv6ExtensionHeaders,
	}); err != nil {
		return outboundPacketValidationError(0, err)
	}
	wireLen := 1 + len(packet)
	if wireLen > s.limits.MaxDatagramBytes {
		err := fmt.Errorf("%w: datagram is %d bytes, limit is %d", connectip.ErrLimitExceeded, wireLen, s.limits.MaxDatagramBytes)
		return outboundPacketValidationError(0, err)
	}
	if s.conn != nil && s.stream != nil {
		return s.sendPriorityWire(ctx, byte(connectip.IPContextID), packet)
	}
	return s.SendPacket(ctx, packet)
}

func (s *Session) sendPriorityWire(ctx context.Context, contextID byte, payload []byte) error {
	s.controlSendMu.RLock()
	defer s.controlSendMu.RUnlock()
	if err := s.checkOpen(); err != nil {
		return err
	}
	if ctx != nil {
		if err := context.Cause(ctx); err != nil {
			return err
		}
	}
	if err := context.Cause(s.stream.Context()); err != nil {
		return err
	}
	data := make([]byte, 0, 8+1+len(payload))
	data = quicvarint.Append(data, uint64(s.stream.StreamID()/4))
	data = append(data, contextID)
	data = append(data, payload...)
	if err := s.conn.SendPriorityDatagram(data); err != nil {
		if s.closed.Load() {
			return s.checkOpen()
		}
		return fmt.Errorf("send control datagram: %w", err)
	}
	return s.checkOpen()
}

// SendExtensionDatagrams sends pre-framed RFC 9484 CONNECT-IP extension
// datagrams (each already beginning with its Context ID varint, e.g. FEC data,
// parity, or feedback) over the HTTP/3 datagram stream.
func (s *Session) SendExtensionDatagrams(ctx context.Context, datagrams [][]byte) (int, error) {
	return s.sendDatagrams(ctx, datagrams, false)
}

// SendPackets validates and submits packets in order while acquiring the
// datagram send gate only once. The returned count is the number of packets
// accepted by the underlying HTTP/3 stream before the first error.
func (s *Session) SendPackets(ctx context.Context, packets [][]byte) (int, error) {
	return s.sendDatagrams(ctx, packets, true)
}

// ValidateOutboundIP checks whether ipPayload satisfies this session's inner IP
// packet size and header rules, skipping re-parsing when validatedIP is set and
// MaxIPv6ExtensionHeaders >= 16.
func (s *Session) ValidateOutboundIP(ipPayload []byte, validatedIP bool) error {
	if len(ipPayload) > s.limits.MaxPacketBytes {
		return fmt.Errorf("%w: IP packet is %d bytes, limit is %d", connectip.ErrLimitExceeded, len(ipPayload), s.limits.MaxPacketBytes)
	}
	if validatedIP && s.limits.MaxIPv6ExtensionHeaders >= 16 {
		return nil
	}
	_, err := connectip.ParseIPPacket(ipPayload, connectip.IPParseLimits{
		MaxPacketBytes:      s.limits.MaxPacketBytes,
		MaxExtensionHeaders: s.limits.MaxIPv6ExtensionHeaders,
	})
	return err
}

// SendPacketsWithHeadroom validates and transmits IP packets in-place using
// each packet's leading headroom for the 1-byte Context ID 0 and HTTP/3
// QuarterStreamID varint, eliminating per-packet HG and HTTP/3 slice allocations.
func (s *Session) SendPacketsWithHeadroom(ctx context.Context, packets []HeadroomPacket) (sent int, resultErr error) {
	if ctx == nil {
		return 0, fmt.Errorf("send datagrams: nil context")
	}
	if len(packets) == 0 {
		return 0, nil
	}
	if err := s.acquire(ctx, s.sendDatagram); err != nil {
		return 0, err
	}
	defer s.release(s.sendDatagram)
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() { s.finish(context.Cause(ctx)) })
		defer func() {
			if !stop() || ctx.Err() != nil {
				resultErr = context.Cause(ctx)
				s.finish(resultErr)
			}
		}()
	}

	parseLimits := connectip.IPParseLimits{
		MaxPacketBytes:      s.limits.MaxPacketBytes,
		MaxExtensionHeaders: s.limits.MaxIPv6ExtensionHeaders,
	}
	hrSender, hasHR := s.stream.(headroomSendStream)
	canTrustPrevalidated := s.limits.MaxIPv6ExtensionHeaders >= 16

	for index, pkt := range packets {
		if err := s.checkOpen(); err != nil {
			return index, err
		}
		if ctx.Err() != nil {
			return index, context.Cause(ctx)
		}
		if pkt.Offset < 0 || pkt.Offset > len(pkt.Buf) {
			return index, outboundPacketValidationError(index, connectip.ErrMalformed)
		}
		ipPayload := pkt.Buf[pkt.Offset:]
		if len(ipPayload) > s.limits.MaxPacketBytes {
			err := fmt.Errorf("%w: IP packet is %d bytes, limit is %d", connectip.ErrLimitExceeded, len(ipPayload), s.limits.MaxPacketBytes)
			return index, outboundPacketValidationError(index, err)
		}
		if !(pkt.ValidatedIP && canTrustPrevalidated) {
			if _, err := connectip.ParseIPPacket(ipPayload, parseLimits); err != nil {
				return index, outboundPacketValidationError(index, err)
			}
		}
		wireLen := 1 + len(ipPayload)
		if wireLen > s.limits.MaxDatagramBytes {
			err := fmt.Errorf("%w: datagram is %d bytes, limit is %d", connectip.ErrLimitExceeded, wireLen, s.limits.MaxDatagramBytes)
			return index, outboundPacketValidationError(index, err)
		}
		var sendErr error
		if hasHR && pkt.Offset >= 1 {
			pkt.Buf[pkt.Offset-1] = byte(connectip.IPContextID)
			sendErr = hrSender.SendDatagramWithHeadroom(pkt.Buf, pkt.Offset-1)
		} else {
			wire, err := connectip.AppendIPDatagram(s.sendBuffer[:0], ipPayload, s.limits.MaxPacketBytes)
			if err != nil {
				return index, outboundPacketValidationError(index, err)
			}
			s.sendBuffer = wire
			sendErr = s.stream.SendDatagram(wire)
		}
		if sendErr != nil {
			if s.closed.Load() {
				return index, s.checkOpen()
			}
			return index, fmt.Errorf("send datagram %d: %w", index, sendErr)
		}
	}
	return len(packets), s.checkOpen()
}

// SendExtensionHeadroom sends pre-framed CONNECT-IP extension datagrams using
// leading headroom for HTTP/3 QuarterStreamID framing when available.
func (s *Session) SendExtensionHeadroom(ctx context.Context, frames []fec.HeadroomFrame) (sent int, resultErr error) {
	if ctx == nil {
		return 0, fmt.Errorf("send datagrams: nil context")
	}
	if len(frames) == 0 {
		return 0, nil
	}
	if err := s.acquire(ctx, s.sendDatagram); err != nil {
		return 0, err
	}
	defer s.release(s.sendDatagram)
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() { s.finish(context.Cause(ctx)) })
		defer func() {
			if !stop() || ctx.Err() != nil {
				resultErr = context.Cause(ctx)
				s.finish(resultErr)
			}
		}()
	}

	hrSender, hasHR := s.stream.(headroomSendStream)
	for index, f := range frames {
		if err := s.checkOpen(); err != nil {
			return index, err
		}
		if ctx.Err() != nil {
			return index, context.Cause(ctx)
		}
		if f.Offset < 0 || f.Offset >= len(f.Buf) {
			return index, outboundPacketValidationError(index, fmt.Errorf("%w: empty extension datagram", connectip.ErrMalformed))
		}
		wireLen := len(f.Buf) - f.Offset
		if wireLen > s.limits.MaxDatagramBytes {
			err := fmt.Errorf("%w: datagram is %d bytes, limit is %d", connectip.ErrLimitExceeded, wireLen, s.limits.MaxDatagramBytes)
			return index, outboundPacketValidationError(index, err)
		}
		var sendErr error
		if hasHR && f.Offset > 0 {
			sendErr = hrSender.SendDatagramWithHeadroom(f.Buf, f.Offset)
		} else {
			sendErr = s.stream.SendDatagram(f.Buf[f.Offset:])
		}
		if sendErr != nil {
			if s.closed.Load() {
				return index, s.checkOpen()
			}
			return index, fmt.Errorf("send datagram %d: %w", index, sendErr)
		}
	}
	return len(frames), s.checkOpen()
}

func (s *Session) sendDatagrams(ctx context.Context, payloads [][]byte, frameIP bool) (sent int, resultErr error) {
	if ctx == nil {
		return 0, fmt.Errorf("send datagrams: nil context")
	}
	if len(payloads) == 0 {
		return 0, nil
	}
	if err := s.acquire(ctx, s.sendDatagram); err != nil {
		return 0, err
	}
	defer s.release(s.sendDatagram)
	if ctx.Done() != nil {
		// A full QUIC send queue can block. Closing the connection releases it.
		stop := context.AfterFunc(ctx, func() { s.finish(context.Cause(ctx)) })
		defer func() {
			if !stop() || ctx.Err() != nil {
				resultErr = context.Cause(ctx)
				s.finish(resultErr)
			}
		}()
	}

	parseLimits := connectip.IPParseLimits{
		MaxPacketBytes:      s.limits.MaxPacketBytes,
		MaxExtensionHeaders: s.limits.MaxIPv6ExtensionHeaders,
	}
	for index, payload := range payloads {
		if err := s.checkOpen(); err != nil {
			return index, err
		}
		if ctx.Err() != nil {
			return index, context.Cause(ctx)
		}
		if frameIP {
			if _, err := connectip.ParseIPPacket(payload, parseLimits); err != nil {
				return index, outboundPacketValidationError(index, err)
			}
			wire, err := connectip.AppendIPDatagram(s.sendBuffer[:0], payload, s.limits.MaxPacketBytes)
			if err != nil {
				return index, outboundPacketValidationError(index, err)
			}
			s.sendBuffer = wire
			payload = wire
		} else if len(payload) == 0 {
			return index, outboundPacketValidationError(index, fmt.Errorf("%w: empty extension datagram", connectip.ErrMalformed))
		}
		if len(payload) > s.limits.MaxDatagramBytes {
			err := fmt.Errorf("%w: datagram is %d bytes, limit is %d", connectip.ErrLimitExceeded, len(payload), s.limits.MaxDatagramBytes)
			return index, outboundPacketValidationError(index, err)
		}
		if err := s.stream.SendDatagram(payload); err != nil {
			if s.closed.Load() {
				return index, s.checkOpen()
			}
			return index, fmt.Errorf("send datagram %d: %w", index, err)
		}
	}
	return len(payloads), s.checkOpen()
}

func outboundPacketValidationError(index int, err error) error {
	return fmt.Errorf("send packet %d: %w: %w", index, ErrPacketValidation, err)
}

// WakePathMTUDiscovery queues the smallest reserved-context datagram to
// wake the QUIC send loop after it rejected an oversized first packet.
func (s *Session) WakePathMTUDiscovery(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("probe datagram: nil context")
	}
	if s != nil && s.conn != nil && s.stream != nil {
		return s.sendPriorityWire(ctx, probeContextID, nil)
	}
	return s.ProbeDatagram(ctx, 1)
}

// TryWakePathMTUDiscovery sends a 1-byte reserved-context wake datagram via the
// nonblocking priority lane (or only if the session send gate is immediately
// available when running against a synthetic stream without a QUIC Conn).
func (s *Session) TryWakePathMTUDiscovery() error {
	if s == nil || s.closed.Load() {
		return nil
	}
	if s.conn != nil && s.stream != nil {
		return s.sendPriorityWire(nil, probeContextID, nil)
	}
	select {
	case <-s.sendDatagram:
	default:
		return nil
	}
	defer s.release(s.sendDatagram)
	if err := s.checkOpen(); err != nil {
		return err
	}
	var wake [1]byte
	wake[0] = probeContextID
	return s.stream.SendDatagram(wake[:])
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
// the probe itself reaches the packer's size boundary.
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
	ceiling := s.TransportPayloadCeiling(sizeError)
	if ceiling > s.limits.MaxDatagramBytes {
		return s.limits.MaxDatagramBytes
	}
	return ceiling
}

// TransportPayloadCeiling returns the QUIC connection's maximum HTTP/3
// datagram payload (excluding QSID), unclamped by the session's packet/datagram
// allocation limits.
func (s *Session) TransportPayloadCeiling(sizeError *quic.DatagramTooLargeError) int {
	if sizeError == nil || sizeError.MaxDatagramPayloadSize <= 0 {
		return 0
	}
	ceiling := sizeError.MaxDatagramPayloadSize - int64(quicVarintLen(uint64(s.StreamID()/4)))
	if ceiling <= 0 {
		return 0
	}
	if ceiling > int64(AbsoluteMaxDatagramBytes) {
		return AbsoluteMaxDatagramBytes
	}
	return int(ceiling)
}

// TransportInnerCeiling returns the largest inner packet size supported by the
// QUIC connection's outer path MTU (after removing QSID, 1-byte Context ID, and
// probePackerSafetyMargin), unclamped by s.limits.MaxPacketBytes.
func (s *Session) TransportInnerCeiling(sizeError *quic.DatagramTooLargeError) int {
	ceiling := s.TransportPayloadCeiling(sizeError)
	if ceiling <= 1+probePackerSafetyMargin {
		return 0
	}
	return ceiling - 1 - probePackerSafetyMargin
}

// ProbeOuterPacketCeiling adds back quic-go's short-header estimate. SendDatagram
// reports the smaller of that payload limit and the peer's DATAGRAM frame
// limit, so a peer-imposed cap can yield an estimate below the path MTU.
func (s *Session) ProbeOuterPacketCeiling(sizeError *quic.DatagramTooLargeError) int {
	if sizeError == nil || sizeError.MaxDatagramPayloadSize <= 0 {
		return 0
	}
	return int(sizeError.MaxDatagramPayloadSize) + shortHeaderEstimateOverhead
}

// CurrentDatagramSizeError asks the QUIC transport for its current QUIC DATAGRAM
// payload estimate without coupling the query to the configured inner-packet
// allocation bound. The deliberately oversized static buffer is never queued
// by the QUIC transport; a nil error is treated as an invalid estimate.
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
// and quic-go's omitted packet-number and DATAGRAM-frame overhead.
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

// RawInnerPacketCeiling returns the largest inner IP packet implied by a QUIC
// DATAGRAM size error after removing Quarter Stream ID and Context ID 0,
// without deducting probePackerSafetyMargin. When ProbeInnerPacketCeiling < 1280
// <= RawInnerPacketCeiling, the path sits in the borderline zone where actual
// bidirectional 1280-byte delivery should be verified before closing.
func (s *Session) RawInnerPacketCeiling(sizeError *quic.DatagramTooLargeError) int {
	ceiling := s.ProbePayloadCeiling(sizeError)
	if ceiling <= 1 {
		return 0
	}
	ceiling -= 1
	if allocationCeiling := s.limits.MaxDatagramBytes - 1; ceiling > allocationCeiling {
		ceiling = allocationCeiling
	}
	if ceiling > s.limits.MaxPacketBytes {
		return s.limits.MaxPacketBytes
	}
	return ceiling
}

func (s *Session) ReceivePacket(ctx context.Context) ([]byte, error) {
	packet, err := s.ReceivePacketBorrowed(ctx)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), packet...), nil
}

// ReceivePacketBorrowed returns the transport-owned packet buffer without an
// additional copy. The caller must copy or consume it before making another
// receive call and must not retain or modify it.
func (s *Session) ReceivePacketBorrowed(ctx context.Context) ([]byte, error) {
	var packets [1][]byte
	_, err := s.ReceivePacketsBorrowedBatch(ctx, packets[:])
	return packets[0], err
}

// ReceivePacketsBorrowedBatch waits for a deliverable packet. A single FEC
// datagram can also produce recovered packets. Consume or copy the returned
// buffers before the next receive call.
func (s *Session) ReceivePacketsBorrowedBatch(ctx context.Context, dst [][]byte) (int, error) {
	if ctx == nil {
		return 0, fmt.Errorf("receive packets: nil context")
	}
	if len(dst) == 0 {
		return 0, nil
	}
	if err := s.acquireRecv(ctx); err != nil {
		return 0, err
	}
	defer s.release(s.recvDatagram)
	for {
		if err := context.Cause(ctx); err != nil {
			return 0, err
		}
		if len(s.fecPending) > 0 {
			n := copy(dst, s.fecPending)
			clear(s.fecPending[:n])
			s.fecPending = s.fecPending[n:]
			if len(s.fecPending) == 0 {
				s.fecPending = nil
			}
			return n, nil
		}
		if s.pendingRecvErr != nil {
			err := s.pendingRecvErr
			s.pendingRecvErr = nil
			return 0, fmt.Errorf("receive packet: %w", err)
		}
		if err := s.checkOpen(); err != nil {
			return 0, err
		}
		fecCfg := s.fecReceive.Load()
		wireCap := min(len(dst), 64)
		var wireBuf [64][]byte
		wires := wireBuf[:wireCap]
		var wireCount int
		var err error

		// Non-blocking drain fast path: process any datagrams already queued on
		// the HTTP/3 stream before checking FEC group expiry or arming a timer.
		if tryBatcher, ok := s.stream.(tryBatchReceiveStream); ok {
			wireCount = tryBatcher.TryReceiveDatagramBatch(wires)
		}
		var cancelWait context.CancelFunc
		var fecDeadline time.Time
		if wireCount == 0 {
			recvCtx := ctx
			if fecCfg != nil && fecCfg.decoder != nil {
				if deadline, ok := fecCfg.decoder.NextDeadline(); ok {
					now := fecCfg.now()
					if !now.Before(deadline) {
						if n, done, flushErr := s.flushFECExpired(fecCfg, now, dst); done {
							return n, flushErr
						}
						continue
					}
					fecDeadline = deadline
					wait := deadline.Sub(now)
					if wait < time.Millisecond {
						wait = time.Millisecond
					}
					recvCtx, cancelWait = context.WithTimeout(ctx, wait)
				}
			}
			if batcher, ok := s.stream.(batchReceiveStream); ok {
				wireCount, err = batcher.ReceiveDatagramBatch(recvCtx, wires)
			} else {
				var single []byte
				single, err = s.stream.ReceiveDatagram(recvCtx)
				if err == nil {
					wires[0] = single
					wireCount = 1
				}
			}
			if cancelWait != nil {
				cancelWait()
			}
		}
		if err != nil && wireCount == 0 {
			if cause := context.Cause(ctx); cause != nil {
				return 0, cause
			}
			if cancelWait != nil && errors.Is(err, context.DeadlineExceeded) {
				if tryBatcher, ok := s.stream.(tryBatchReceiveStream); ok {
					wireCount = tryBatcher.TryReceiveDatagramBatch(wires)
				}
				if wireCount == 0 {
					flushNow := fecCfg.now()
					if flushNow.Before(fecDeadline) {
						flushNow = fecDeadline
					}
					if n, done, flushErr := s.flushFECExpired(fecCfg, flushNow, dst); done {
						return n, flushErr
					}
					continue
				}
				err = nil
			} else {
				if s.closed.Load() {
					return 0, s.checkOpen()
				}
				return 0, fmt.Errorf("receive packet: %w", err)
			}
		}
		if fecCfg == nil {
			fecCfg = s.fecReceive.Load()
		}
		outCount := 0
		if fecCfg == nil {
			for i := 0; i < wireCount; i++ {
				packet, frags, disposition, valErr := s.classifyReceivedDatagramWithOversized(wires[i])
				switch disposition {
				case receiveDatagramFatal:
					s.finish(fmt.Errorf("receive packet: %w", valErr))
					clear(wires[:wireCount])
					if len(s.fecPending) > 0 {
						return outCount, nil
					}
					return outCount, s.checkOpen()
				case receiveDatagramValid:
					if len(s.fecPending) == 0 && outCount < len(dst) {
						dst[outCount] = packet
						outCount++
					} else {
						s.fecPending = append(s.fecPending, append([]byte(nil), packet...))
					}
				case receiveDatagramFECPackets:
					for _, fp := range frags {
						if len(s.fecPending) == 0 && outCount < len(dst) {
							dst[outCount] = fp
							outCount++
						} else {
							s.fecPending = append(s.fecPending, append([]byte(nil), fp...))
						}
					}
				}
			}
			clear(wires[:wireCount])
			if err != nil && !errors.Is(err, context.DeadlineExceeded) {
				if outCount > 0 {
					s.pendingRecvErr = err
					return outCount, nil
				}
				if s.closed.Load() {
					return 0, s.checkOpen()
				}
				return 0, fmt.Errorf("receive packet: %w", err)
			}
			if outCount > 0 {
				return outCount, nil
			}
			continue
		}

		appendDelivered := func(pkt []byte) {
			if len(s.fecPending) == 0 && outCount < len(dst) {
				dst[outCount] = pkt
				outCount++
				return
			}
			s.fecPending = append(s.fecPending, append([]byte(nil), pkt...))
		}
		for i := 0; i < wireCount; i++ {
			packet, fecPackets, disposition, valErr := s.classifyReceivedDatagramFEC(wires[i], fecCfg)
			switch disposition {
			case receiveDatagramFatal:
				for _, fp := range fecPackets {
					appendDelivered(fp)
				}
				s.finish(fmt.Errorf("receive packet: %w", valErr))
				clear(wires[:wireCount])
				if len(s.fecPending) > 0 {
					return outCount, nil
				}
				return outCount, s.checkOpen()
			case receiveDatagramValid:
				appendDelivered(packet)
			case receiveDatagramFECPackets:
				for _, fp := range fecPackets {
					appendDelivered(fp)
				}
			}
		}
		clear(wires[:wireCount])
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			if outCount > 0 {
				s.pendingRecvErr = err
				return outCount, nil
			}
			if s.closed.Load() {
				return 0, s.checkOpen()
			}
			return 0, fmt.Errorf("receive packet: %w", err)
		}
		if outCount > 0 {
			return outCount, nil
		}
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
	stop := context.AfterFunc(ctx, func() { s.finish(context.Cause(ctx)) })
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
		return nil, context.Cause(ctx)
	case <-s.recvCapsule:
	}
	defer s.release(s.recvCapsule)
	if err := context.Cause(ctx); err != nil {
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
		return nil, context.Cause(ctx)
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

func (s *Session) flushFECExpired(cfg *fecReceiveConfig, now time.Time, dst [][]byte) (int, bool, error) {
	if cfg == nil || cfg.decoder == nil {
		return 0, false, nil
	}
	res := cfg.decoder.FlushExpired(now)
	fecPackets, disposition, err := s.finalizeFECDecodeResult(res, cfg)
	switch disposition {
	case receiveDatagramFatal:
		s.finish(fmt.Errorf("receive packet: %w", err))
		if len(fecPackets) > 0 {
			n := copy(dst, fecPackets)
			if n < len(fecPackets) {
				clear(fecPackets[:n])
				s.fecPending = fecPackets[n:]
			}
			s.pendingRecvErr = err
			return n, true, nil
		}
		return 0, true, s.checkOpen()
	case receiveDatagramFECPackets:
		n := copy(dst, fecPackets)
		if n < len(fecPackets) {
			clear(fecPackets[:n])
			s.fecPending = fecPackets[n:]
		}
		return n, true, nil
	default:
		return 0, false, nil
	}
}

// StreamDatagramStats snapshots HTTP/3 stream-level datagram receive overflow counters.
func (s *Session) StreamDatagramStats() http3.StreamDatagramStats {
	if s == nil || s.stream == nil {
		return http3.StreamDatagramStats{}
	}
	if statser, ok := s.stream.(streamDatagramStatser); ok {
		return statser.DatagramStats()
	}
	return http3.StreamDatagramStats{}
}

func (s *Session) Close() error {
	return s.CloseWithError(ErrClosed)
}

func (s *Session) CloseWithError(err error) error {
	if err == nil {
		err = ErrClosed
	}
	s.finish(err)
	// A blocked SendDatagram owns this token until closing the stream wakes it.
	// Taking it here preserves Close's guarantee that no sender is left behind.
	<-s.sendDatagram
	s.release(s.sendDatagram)
	s.controlSendMu.Lock()
	s.controlSendMu.Unlock()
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

func (s *Session) sendDatagramPayload(ctx context.Context, payload []byte) error {
	if err := s.acquire(ctx, s.sendDatagram); err != nil {
		return err
	}
	defer s.release(s.sendDatagram)
	if err := s.checkOpen(); err != nil {
		return err
	}
	return s.sendDatagramPayloadLocked(ctx, payload)
}

// The QUIC transport copies payload before SendDatagram returns. A cancellation
// closes the session from a separate goroutine so a full queue cannot
// leave the synchronous call blocked.
func (s *Session) sendDatagramPayloadLocked(ctx context.Context, payload []byte) error {
	if ctx.Done() == nil {
		err := s.stream.SendDatagram(payload)
		if s.closed.Load() {
			return s.checkOpen()
		}
		return err
	}
	stopCancellation := context.AfterFunc(ctx, func() { s.finish(context.Cause(ctx)) })
	err := s.stream.SendDatagram(payload)
	if !stopCancellation() {
		// sync.Once waits for an already-running finish callback to complete.
		s.finish(context.Cause(ctx))
	}
	if ctxErr := context.Cause(ctx); ctxErr != nil {
		s.finish(ctxErr)
		return ctxErr
	}
	if s.closed.Load() {
		return s.checkOpen()
	}
	return err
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
		if s.conn != nil && errors.Is(err, pmtu.ErrMinimumMTUUnavailable) {
			_ = s.conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeMessageError), pmtu.ErrMinimumMTUUnavailable.Error())
		}
		s.stream.CancelRead(requestCanceledCode)
		s.stream.CancelWrite(requestCanceledCode)
		_ = s.stream.Close()
		if s.conn != nil && !errors.Is(err, pmtu.ErrMinimumMTUUnavailable) {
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

func (s *Session) acquireRecv(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-s.recvDatagram:
		if err := context.Cause(ctx); err != nil {
			s.recvDatagram <- struct{}{}
			return err
		}
		return nil
	default:
	}
	return s.acquire(ctx, s.recvDatagram)
}

func (s *Session) acquire(ctx context.Context, gate chan struct{}) error {
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-s.done:
		return s.checkOpen()
	case <-gate:
		if err := context.Cause(ctx); err != nil {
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
