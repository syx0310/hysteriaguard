package connectip

import "fmt"

const (
	IPContextID uint64 = 0

	// DefaultMaxIPDatagramBytes is a fail-safe bound for the complete HTTP
	// Datagram payload, including the Context ID.
	DefaultMaxIPDatagramBytes = 65535
)

// IPDatagramLimits separates the outer HTTP Datagram allocation bound from
// the inner IP packet MTU. Unknown contexts are subject only to the outer
// bound because their payload format and size are extension-defined.
type IPDatagramLimits struct {
	MaxDatagramBytes int
	MaxPacketBytes   int
}

// Datagram is an RFC 9484 HTTP Datagram payload. Payload aliases the input to
// ParseDatagram and must not outlive or mutate it unexpectedly.
type Datagram struct {
	ContextID uint64
	Payload   []byte
}

// AppendDatagram appends a Context ID and payload. The HTTP/3 implementation
// adds the Quarter Stream ID outside this package.
func AppendDatagram(dst []byte, contextID uint64, payload []byte, maxPayload int) ([]byte, error) {
	if maxPayload < 0 || len(payload) > maxPayload {
		return nil, fmt.Errorf("%w: datagram payload is %d bytes, limit is %d", ErrLimitExceeded, len(payload), maxPayload)
	}
	var err error
	dst, err = appendVarint(dst, contextID)
	if err != nil {
		return nil, err
	}
	return append(dst, payload...), nil
}

func AppendIPDatagram(dst, packet []byte, maxPacket int) ([]byte, error) {
	return AppendDatagram(dst, IPContextID, packet, maxPacket)
}

func ParseDatagram(data []byte, maxPayload int) (Datagram, error) {
	contextID, n, err := parseVarint(data)
	if err != nil {
		return Datagram{}, err
	}
	payload := data[n:]
	if maxPayload < 0 || len(payload) > maxPayload {
		return Datagram{}, fmt.Errorf("%w: datagram payload is %d bytes, limit is %d", ErrLimitExceeded, len(payload), maxPayload)
	}
	return Datagram{ContextID: contextID, Payload: payload}, nil
}

// ParseIPDatagram returns known=false for non-zero Context IDs so callers can
// silently drop them as required by RFC 9484 without treating them as a
// connection error.
func ParseIPDatagram(data []byte, maxPacket int) (packet []byte, known bool, err error) {
	return ParseIPDatagramWithLimits(data, IPDatagramLimits{
		MaxDatagramBytes: DefaultMaxIPDatagramBytes,
		MaxPacketBytes:   maxPacket,
	})
}

// ParseIPDatagramWithLimits parses the Context ID before applying the inner IP
// packet limit. This lets callers silently discard bounded extension contexts
// even when their payload is larger than the negotiated IP MTU.
func ParseIPDatagramWithLimits(data []byte, limits IPDatagramLimits) (packet []byte, known bool, err error) {
	if limits.MaxDatagramBytes < 0 || limits.MaxPacketBytes < 0 {
		return nil, false, fmt.Errorf("%w: invalid IP datagram limits", ErrLimitExceeded)
	}
	contextID, n, err := parseVarint(data)
	if err != nil {
		return nil, false, err
	}
	if len(data) > limits.MaxDatagramBytes {
		return nil, false, fmt.Errorf("%w: datagram is %d bytes, limit is %d", ErrLimitExceeded, len(data), limits.MaxDatagramBytes)
	}
	if contextID != IPContextID {
		return nil, false, nil
	}
	packet = data[n:]
	if len(packet) > limits.MaxPacketBytes {
		return nil, false, fmt.Errorf("%w: IP packet is %d bytes, limit is %d", ErrLimitExceeded, len(packet), limits.MaxPacketBytes)
	}
	return packet, true, nil
}
