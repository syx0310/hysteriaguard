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
	"golang.zx2c4.com/wireguard/transport/hysteria/fec"
)

const requestCanceledCode = quic.StreamErrorCode(http3.ErrCodeRequestCanceled)

const (
	nativeDatagramBatchSize = 32
	// This retains a typical 32 x ~1200-byte batch while bounding the
	// theoretical backing storage across 4096 sessions to 256 MiB.
	nativeBatchRetainedWireBytes = 64 << 10
)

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

// nativeBatchDatagramStream is implemented by the pinned QUIC fork. Keeping it
// optional lets Session retain compatibility with the upstream single-message
// interface. Implementations must honor ctx and copy accepted send payloads
// before the call returns.
type nativeBatchDatagramStream interface {
	SendDatagramsBatch(context.Context, [][]byte) (int, error)
	ReceiveDatagramsBatch(context.Context, [][]byte) (int, error)
}

type nativeBatchWireBuffer struct {
	data     []byte
	payloads [nativeDatagramBatchSize][]byte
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

	capsules        chan connectip.Capsule
	sendDatagram    chan struct{}
	recvDatagram    chan struct{}
	sendCapsule     chan struct{}
	recvCapsule     chan struct{}
	wireBuffers     sync.Pool
	batchBuffers    sync.Pool
	recvBatches     sync.Pool
	ownedBatch      [nativeDatagramBatchSize]http3.OwnedDatagram
	receiveCounters connectIPReceiveCounters
	fecReceive      atomic.Pointer[fecReceiveConfig]
	fecPending      [][]byte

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
	s.wireBuffers.New = func() any {
		buffer := make([]byte, 0, limits.MaxDatagramBytes)
		return &buffer
	}
	s.batchBuffers.New = func() any {
		return &nativeBatchWireBuffer{}
	}
	s.recvBatches.New = func() any {
		return new([nativeDatagramBatchSize][]byte)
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

// EnableFECReceive attaches RS-v1 FEC decoding and feedback hooks to the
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

// SendExtensionDatagrams sends pre-framed RFC 9484 CONNECT-IP extension
// datagrams (each already beginning with its Context ID varint, e.g. FEC data,
// parity, or feedback) over the HTTP/3 datagram stream.
func (s *Session) SendExtensionDatagrams(ctx context.Context, datagrams [][]byte) (sent int, resultErr error) {
	if ctx == nil {
		return 0, fmt.Errorf("send extension datagrams: nil context")
	}
	if len(datagrams) == 0 {
		return 0, nil
	}
	batchStream, nativeBatch := s.stream.(nativeBatchDatagramStream)
	if err := s.acquire(ctx, s.sendDatagram); err != nil {
		if nativeBatch {
			if cause := context.Cause(ctx); cause != nil {
				return 0, cause
			}
		}
		return 0, err
	}
	defer s.release(s.sendDatagram)
	if err := s.checkOpen(); err != nil {
		return 0, err
	}
	if nativeBatch {
		for chunkStart := 0; chunkStart < len(datagrams); {
			chunkEnd := min(chunkStart+nativeDatagramBatchSize, len(datagrams))
			validEnd := chunkStart
			var validationErr error
			for ; validEnd < chunkEnd; validEnd++ {
				dg := datagrams[validEnd]
				if len(dg) == 0 {
					validationErr = outboundPacketValidationError(validEnd, fmt.Errorf("%w: empty extension datagram", connectip.ErrMalformed))
					break
				}
				if len(dg) > s.limits.MaxDatagramBytes {
					err := fmt.Errorf("%w: datagram is %d bytes, limit is %d", connectip.ErrLimitExceeded, len(dg), s.limits.MaxDatagramBytes)
					validationErr = outboundPacketValidationError(validEnd, err)
					break
				}
			}
			validCount := validEnd - chunkStart
			if validCount == 0 {
				if cause := context.Cause(ctx); cause != nil {
					s.finish(cause)
					return sent, cause
				}
				if s.closed.Load() {
					return sent, s.checkOpen()
				}
				return sent, validationErr
			}
			accepted, err := batchStream.SendDatagramsBatch(ctx, datagrams[chunkStart:validEnd])
			if accepted < 0 || accepted > validCount {
				return sent, fmt.Errorf("send extension datagrams: native batch accepted %d of %d", accepted, validCount)
			}
			sent += accepted
			if cause := context.Cause(ctx); cause != nil {
				s.finish(cause)
				return sent, cause
			}
			if s.closed.Load() {
				return sent, s.checkOpen()
			}
			if err != nil {
				return sent, fmt.Errorf("send extension datagram %d: %w", sent, err)
			}
			if accepted != validCount {
				return sent, fmt.Errorf("send extension datagram %d: %w", sent, io.ErrShortWrite)
			}
			if validationErr != nil {
				return sent, validationErr
			}
			chunkStart = validEnd
		}
		return sent, nil
	}
	var stopCancellation func() bool
	if ctx.Done() != nil {
		stopCancellation = context.AfterFunc(ctx, func() { s.finish(ctx.Err()) })
		defer func() {
			if !stopCancellation() {
				s.finish(ctx.Err())
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				s.finish(ctxErr)
				resultErr = ctxErr
			} else if s.closed.Load() {
				resultErr = s.checkOpen()
			}
		}()
	}
	for index, dg := range datagrams {
		if len(dg) == 0 {
			return index, outboundPacketValidationError(index, fmt.Errorf("%w: empty extension datagram", connectip.ErrMalformed))
		}
		if len(dg) > s.limits.MaxDatagramBytes {
			err := fmt.Errorf("%w: datagram is %d bytes, limit is %d", connectip.ErrLimitExceeded, len(dg), s.limits.MaxDatagramBytes)
			return index, outboundPacketValidationError(index, err)
		}
		if err := s.stream.SendDatagram(dg); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				s.finish(ctxErr)
				return sent, ctxErr
			}
			if s.closed.Load() {
				return sent, s.checkOpen()
			}
			return index, fmt.Errorf("send extension datagram %d: %w", index, err)
		}
		sent = index + 1
		if ctxErr := ctx.Err(); ctxErr != nil {
			s.finish(ctxErr)
			return sent, ctxErr
		}
		if s.closed.Load() {
			return sent, s.checkOpen()
		}
	}
	return sent, nil
}

// SendPackets validates and submits packets in order while acquiring the
// datagram send gate only once. The returned count is the number of packets
// accepted by the underlying HTTP/3 stream before the first error.
func (s *Session) SendPackets(ctx context.Context, packets [][]byte) (sent int, resultErr error) {
	if ctx == nil {
		return 0, fmt.Errorf("send packets: nil context")
	}
	if len(packets) == 0 {
		return 0, nil
	}
	batchStream, nativeBatch := s.stream.(nativeBatchDatagramStream)
	if err := s.acquire(ctx, s.sendDatagram); err != nil {
		if nativeBatch {
			if cause := context.Cause(ctx); cause != nil {
				return 0, cause
			}
		}
		return 0, err
	}
	defer s.release(s.sendDatagram)
	if err := s.checkOpen(); err != nil {
		return 0, err
	}
	if nativeBatch {
		return s.sendPacketsNativeLocked(ctx, batchStream, packets)
	}
	buffer := s.wireBuffers.Get().(*[]byte)
	wire := (*buffer)[:0]
	defer func() {
		*buffer = wire[:0]
		s.wireBuffers.Put(buffer)
	}()
	var stopCancellation func() bool
	if ctx.Done() != nil {
		stopCancellation = context.AfterFunc(ctx, func() { s.finish(ctx.Err()) })
		defer func() {
			if !stopCancellation() {
				// sync.Once waits for an already-running finish callback.
				s.finish(ctx.Err())
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				s.finish(ctxErr)
				resultErr = ctxErr
			} else if s.closed.Load() {
				resultErr = s.checkOpen()
			}
		}()
	}
	for index, packet := range packets {
		if _, err := connectip.ParseIPPacket(packet, connectip.IPParseLimits{
			MaxPacketBytes:      s.limits.MaxPacketBytes,
			MaxExtensionHeaders: s.limits.MaxIPv6ExtensionHeaders,
		}); err != nil {
			return index, outboundPacketValidationError(index, err)
		}
		var err error
		wire, err = connectip.AppendIPDatagram(wire[:0], packet, s.limits.MaxPacketBytes)
		if err != nil {
			return index, outboundPacketValidationError(index, err)
		}
		if len(wire) > s.limits.MaxDatagramBytes {
			err := fmt.Errorf("%w: datagram is %d bytes, limit is %d", connectip.ErrLimitExceeded, len(wire), s.limits.MaxDatagramBytes)
			return index, outboundPacketValidationError(index, err)
		}
		if err := s.stream.SendDatagram(wire); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				s.finish(ctxErr)
				return sent, ctxErr
			}
			if s.closed.Load() {
				return sent, s.checkOpen()
			}
			return index, fmt.Errorf("send packet %d: %w", index, err)
		}
		sent = index + 1
		if ctxErr := ctx.Err(); ctxErr != nil {
			s.finish(ctxErr)
			return sent, ctxErr
		}
		if s.closed.Load() {
			return sent, s.checkOpen()
		}
	}
	return sent, nil
}

func (s *Session) sendPacketsNativeLocked(ctx context.Context, stream nativeBatchDatagramStream, packets [][]byte) (int, error) {
	sent := 0
	buffer := s.batchBuffers.Get().(*nativeBatchWireBuffer)
	defer s.releaseNativeBatchWireBuffer(buffer)

	parseLimits := connectip.IPParseLimits{
		MaxPacketBytes:      s.limits.MaxPacketBytes,
		MaxExtensionHeaders: s.limits.MaxIPv6ExtensionHeaders,
	}
	for chunkStart := 0; chunkStart < len(packets); {
		chunkEnd := chunkStart + nativeDatagramBatchSize
		if chunkEnd > len(packets) {
			chunkEnd = len(packets)
		}

		validEnd := chunkStart
		totalWireBytes := 0
		var validationErr error
		for ; validEnd < chunkEnd; validEnd++ {
			packet := packets[validEnd]
			if _, err := connectip.ParseIPPacket(packet, parseLimits); err != nil {
				validationErr = outboundPacketValidationError(validEnd, err)
				break
			}
			wireBytes := len(packet) + 1 // Context ID 0 is a canonical one-byte varint.
			if wireBytes > s.limits.MaxDatagramBytes {
				err := fmt.Errorf("%w: datagram is %d bytes, limit is %d", connectip.ErrLimitExceeded, wireBytes, s.limits.MaxDatagramBytes)
				validationErr = outboundPacketValidationError(validEnd, err)
				break
			}
			totalWireBytes += wireBytes
		}
		validCount := validEnd - chunkStart
		if validCount == 0 {
			if cause := context.Cause(ctx); cause != nil {
				s.finish(cause)
				return sent, cause
			}
			if s.closed.Load() {
				return sent, s.checkOpen()
			}
			return sent, validationErr
		}

		if cap(buffer.data) < totalWireBytes {
			buffer.data = make([]byte, 0, totalWireBytes)
		} else {
			buffer.data = buffer.data[:0]
		}
		for batchIndex, packet := range packets[chunkStart:validEnd] {
			wireStart := len(buffer.data)
			buffer.data = append(buffer.data, byte(connectip.IPContextID))
			buffer.data = append(buffer.data, packet...)
			wireEnd := len(buffer.data)
			buffer.payloads[batchIndex] = buffer.data[wireStart:wireEnd:wireEnd]
		}

		accepted, err := stream.SendDatagramsBatch(ctx, buffer.payloads[:validCount])
		for index := range validCount {
			buffer.payloads[index] = nil
		}
		if accepted < 0 || accepted > validCount {
			return sent, fmt.Errorf("send packets: native batch accepted %d of %d packets", accepted, validCount)
		}
		sent += accepted
		if cause := context.Cause(ctx); cause != nil {
			s.finish(cause)
			return sent, cause
		}
		if s.closed.Load() {
			return sent, s.checkOpen()
		}
		if err != nil {
			return sent, fmt.Errorf("send packet %d: %w", sent, err)
		}
		if accepted != validCount {
			return sent, fmt.Errorf("send packet %d: %w", sent, io.ErrShortWrite)
		}
		if validationErr != nil {
			return sent, validationErr
		}
		chunkStart = validEnd
	}
	return sent, nil
}

func (s *Session) releaseNativeBatchWireBuffer(buffer *nativeBatchWireBuffer) {
	resetNativeBatchWireBuffer(buffer)
	s.batchBuffers.Put(buffer)
}

func resetNativeBatchWireBuffer(buffer *nativeBatchWireBuffer) {
	for index := range buffer.payloads {
		buffer.payloads[index] = nil
	}
	if cap(buffer.data) <= nativeBatchRetainedWireBytes {
		buffer.data = buffer.data[:0]
	} else {
		// A legal jumbo batch can approach 2 MiB. Don't retain it per session.
		buffer.data = nil
	}
}

func outboundPacketValidationError(index int, err error) error {
	return fmt.Errorf("send packet %d: %w: %w", index, ErrPacketValidation, err)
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
	packet, err := s.receivePacket(ctx)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), packet...), nil
}

// ReceivePacketBorrowed returns the transport-owned packet buffer without an
// additional copy. The caller must copy or consume it before making another
// receive call and must not retain or modify it.
func (s *Session) ReceivePacketBorrowed(ctx context.Context) ([]byte, error) {
	return s.receivePacket(ctx)
}

// ReceivePacketsBorrowedBatch waits for at least one known CONNECT-IP packet
// and returns up to 32 currently queued packets. Returned packet buffers are
// owned by the transport and must be consumed or copied before another receive
// call. Unknown Context IDs are discarded and compacted out of dst. Streams
// without the optional native interface return one packet without performing
// an additional potentially blocking receive.
func (s *Session) ReceivePacketsBorrowedBatch(ctx context.Context, dst [][]byte) (int, error) {
	if ctx == nil {
		return 0, fmt.Errorf("receive packets: nil context")
	}
	if len(dst) == 0 {
		return 0, nil
	}
	batchStream, nativeBatch := s.stream.(nativeBatchDatagramStream)
	if err := s.acquire(ctx, s.recvDatagram); err != nil {
		if nativeBatch {
			if cause := context.Cause(ctx); cause != nil {
				return 0, cause
			}
		}
		return 0, err
	}
	defer s.release(s.recvDatagram)
	if err := s.checkOpen(); err != nil {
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
	if !nativeBatch {
		return s.receivePacketsFallbackLocked(ctx, dst)
	}

	batchLimit := len(dst)
	if batchLimit > nativeDatagramBatchSize {
		batchLimit = nativeDatagramBatchSize
	}
	wire := s.recvBatches.Get().(*[nativeDatagramBatchSize][]byte)
	defer func() {
		for index := range wire {
			wire[index] = nil
		}
		s.recvBatches.Put(wire)
	}()
	for {
		for index := range wire[:batchLimit] {
			wire[index] = nil
		}
		received, receiveErr := batchStream.ReceiveDatagramsBatch(ctx, wire[:batchLimit])
		if received < 0 || received > batchLimit {
			return 0, fmt.Errorf("receive packets: native batch returned %d of %d packets", received, batchLimit)
		}
		fecCfg := s.fecReceive.Load()
		accepted := 0
		for wireIndex, datagram := range wire[:received] {
			if fecCfg == nil {
				packet, disposition, err := s.classifyReceivedDatagram(datagram)
				switch disposition {
				case receiveDatagramFatal:
					s.finish(fmt.Errorf("receive packet %d: %w", wireIndex, err))
					return accepted, s.checkOpen()
				case receiveDatagramUnknown, receiveDatagramMalformed:
					continue
				case receiveDatagramValid:
					dst[accepted] = packet
					accepted++
				}
				continue
			}
			packet, fecPackets, disposition, err := s.classifyReceivedDatagramFEC(datagram, fecCfg)
			switch disposition {
			case receiveDatagramFatal:
				for _, pkt := range fecPackets {
					if accepted < len(dst) {
						dst[accepted] = pkt
						accepted++
					} else {
						s.fecPending = append(s.fecPending, pkt)
					}
				}
				s.finish(fmt.Errorf("receive packet %d: %w", wireIndex, err))
				return accepted, s.checkOpen()
			case receiveDatagramUnknown, receiveDatagramMalformed, receiveDatagramConsumed:
				continue
			case receiveDatagramValid:
				if accepted < len(dst) {
					dst[accepted] = packet
					accepted++
				} else {
					s.fecPending = append(s.fecPending, append([]byte(nil), packet...))
				}
			case receiveDatagramFECPackets:
				for _, pkt := range fecPackets {
					if accepted < len(dst) {
						dst[accepted] = pkt
						accepted++
					} else {
						s.fecPending = append(s.fecPending, pkt)
					}
				}
			}
		}
		if accepted > 0 {
			if receiveErr != nil {
				return accepted, fmt.Errorf("receive packets: %w", receiveErr)
			}
			return accepted, nil
		}
		if receiveErr != nil {
			if s.closed.Load() {
				return 0, s.checkOpen()
			}
			return 0, fmt.Errorf("receive packets: %w", receiveErr)
		}
		if received == 0 {
			return 0, fmt.Errorf("receive packets: %w", io.ErrNoProgress)
		}
	}
}

func (s *Session) receivePacketsFallbackLocked(ctx context.Context, dst [][]byte) (int, error) {
	for {
		if err := s.checkOpen(); err != nil {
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
		wire, err := s.stream.ReceiveDatagram(ctx)
		if err != nil {
			return 0, fmt.Errorf("receive packet: %w", err)
		}
		fecCfg := s.fecReceive.Load()
		if fecCfg == nil {
			packet, disposition, err := s.classifyReceivedDatagram(wire)
			switch disposition {
			case receiveDatagramFatal:
				s.finish(fmt.Errorf("receive packet: %w", err))
				return 0, s.checkOpen()
			case receiveDatagramUnknown, receiveDatagramMalformed:
				continue
			case receiveDatagramValid:
				dst[0] = packet
				return 1, nil
			}
			continue
		}
		packet, fecPackets, disposition, err := s.classifyReceivedDatagramFEC(wire, fecCfg)
		switch disposition {
		case receiveDatagramFatal:
			s.finish(fmt.Errorf("receive packet: %w", err))
			return 0, s.checkOpen()
		case receiveDatagramUnknown, receiveDatagramMalformed, receiveDatagramConsumed:
			continue
		case receiveDatagramValid:
			dst[0] = packet
			return 1, nil
		case receiveDatagramFECPackets:
			n := copy(dst, fecPackets)
			if n < len(fecPackets) {
				s.fecPending = append(s.fecPending, fecPackets[n:]...)
			}
			return n, nil
		}
	}
}

func (s *Session) receivePacket(ctx context.Context) ([]byte, error) {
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
		if len(s.fecPending) > 0 {
			pkt := s.fecPending[0]
			s.fecPending[0] = nil
			s.fecPending = s.fecPending[1:]
			if len(s.fecPending) == 0 {
				s.fecPending = nil
			}
			return pkt, nil
		}
		wire, err := s.stream.ReceiveDatagram(ctx)
		if err != nil {
			return nil, fmt.Errorf("receive packet: %w", err)
		}
		fecCfg := s.fecReceive.Load()
		if fecCfg == nil {
			packet, disposition, err := s.classifyReceivedDatagram(wire)
			switch disposition {
			case receiveDatagramFatal:
				s.finish(fmt.Errorf("receive packet: %w", err))
				return nil, s.checkOpen()
			case receiveDatagramUnknown, receiveDatagramMalformed:
				continue
			case receiveDatagramValid:
				return packet, nil
			}
			continue
		}
		packet, fecPackets, disposition, err := s.classifyReceivedDatagramFEC(wire, fecCfg)
		switch disposition {
		case receiveDatagramFatal:
			s.finish(fmt.Errorf("receive packet: %w", err))
			return nil, s.checkOpen()
		case receiveDatagramUnknown, receiveDatagramMalformed, receiveDatagramConsumed:
			continue
		case receiveDatagramValid:
			return packet, nil
		case receiveDatagramFECPackets:
			if len(fecPackets) > 1 {
				s.fecPending = append(s.fecPending, fecPackets[1:]...)
			}
			return fecPackets[0], nil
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
	// A blocked SendDatagram owns this token until closing the stream wakes it.
	// Taking it here preserves Close's guarantee that no sender is left behind.
	<-s.sendDatagram
	s.release(s.sendDatagram)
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

// The pinned fork copies payload before SendDatagram returns. A cancellation
// closes the session from a separate goroutine so a full fork queue cannot
// leave the synchronous call blocked.
func (s *Session) sendDatagramPayloadLocked(ctx context.Context, payload []byte) error {
	if ctx.Done() == nil {
		err := s.stream.SendDatagram(payload)
		if s.closed.Load() {
			return s.checkOpen()
		}
		return err
	}
	stopCancellation := context.AfterFunc(ctx, func() { s.finish(ctx.Err()) })
	err := s.stream.SendDatagram(payload)
	if !stopCancellation() {
		// sync.Once waits for an already-running finish callback to complete.
		s.finish(ctx.Err())
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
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
