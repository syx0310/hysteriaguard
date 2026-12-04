package connectip

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
)

type CapsuleType uint64

const (
	CapsuleTypeAddressAssign      CapsuleType = 0x01
	CapsuleTypeAddressRequest     CapsuleType = 0x02
	CapsuleTypeRouteAdvertisement CapsuleType = 0x03
)

type Capsule interface {
	Type() CapsuleType
}

type Address struct {
	RequestID uint64
	Prefix    netip.Prefix
}

type AddressAssign struct {
	Addresses []Address
}

func (*AddressAssign) Type() CapsuleType { return CapsuleTypeAddressAssign }

type AddressRequest struct {
	Addresses []Address
}

func (*AddressRequest) Type() CapsuleType { return CapsuleTypeAddressRequest }

type Route struct {
	Start    netip.Addr
	End      netip.Addr
	Protocol uint8 // zero allows all upper-layer protocols
}

type RouteAdvertisement struct {
	Routes []Route
}

func (*RouteAdvertisement) Type() CapsuleType { return CapsuleTypeRouteAdvertisement }

// UnknownCapsule preserves an extension capsule. Payload aliases the input to
// ParseCapsule; callers that retain it must clone it.
type UnknownCapsule struct {
	CapsuleType CapsuleType
	Payload     []byte
}

func (c *UnknownCapsule) Type() CapsuleType { return c.CapsuleType }

type CapsuleLimits struct {
	MaxPayloadBytes       int
	MaxAssignedAddresses  int
	MaxRequestedAddresses int
	MaxRoutes             int
	MaxRequestIDs         int
	MaxStateBytes         int
	MaxUnknownPayload     int
}

// Absolute capsule limits bound decoder allocations and retained state for
// callers that construct CapsuleLimits directly.
const (
	AbsoluteMaxCapsulePayloadBytes        = 1 << 20
	AbsoluteMaxAssignedAddresses          = 4096
	AbsoluteMaxRequestedAddresses         = 4096
	AbsoluteMaxRoutes                     = 4096
	AbsoluteMaxRequestIDs                 = 16 << 10
	AbsoluteMaxCapsuleStateBytes          = 4 << 20
	AbsoluteMaxUnknownCapsulePayloadBytes = 64 << 10
)

func DefaultCapsuleLimits() CapsuleLimits {
	return CapsuleLimits{
		MaxPayloadBytes:       64 << 10,
		MaxAssignedAddresses:  256,
		MaxRequestedAddresses: 256,
		MaxRoutes:             1024,
		MaxRequestIDs:         4096,
		MaxStateBytes:         256 << 10,
		MaxUnknownPayload:     4096,
	}
}

func (l CapsuleLimits) Validate() error {
	if l.MaxPayloadBytes < 0 || l.MaxAssignedAddresses < 0 || l.MaxRequestedAddresses < 0 ||
		l.MaxRoutes < 0 || l.MaxRequestIDs < 0 || l.MaxStateBytes < 0 || l.MaxUnknownPayload < 0 ||
		l.MaxUnknownPayload > l.MaxPayloadBytes ||
		l.MaxPayloadBytes > AbsoluteMaxCapsulePayloadBytes ||
		l.MaxAssignedAddresses > AbsoluteMaxAssignedAddresses ||
		l.MaxRequestedAddresses > AbsoluteMaxRequestedAddresses ||
		l.MaxRoutes > AbsoluteMaxRoutes || l.MaxRequestIDs > AbsoluteMaxRequestIDs ||
		l.MaxStateBytes > AbsoluteMaxCapsuleStateBytes ||
		l.MaxUnknownPayload > AbsoluteMaxUnknownCapsulePayloadBytes {
		return fmt.Errorf("%w: invalid capsule limits", ErrLimitExceeded)
	}
	return nil
}

// ParseCapsule parses one capsule and returns the number of consumed bytes.
// It checks the declared payload length before allocating entry slices.
func ParseCapsule(data []byte, limits CapsuleLimits) (Capsule, int, error) {
	if err := limits.Validate(); err != nil {
		return nil, 0, err
	}
	typ, tn, err := parseVarint(data)
	if err != nil {
		return nil, 0, err
	}
	length, ln, err := parseVarint(data[tn:])
	if err != nil {
		return nil, 0, err
	}
	if length > uint64(limits.MaxPayloadBytes) {
		return nil, 0, fmt.Errorf("%w: capsule payload is %d bytes, limit is %d", ErrLimitExceeded, length, limits.MaxPayloadBytes)
	}
	headerLen := tn + ln
	if length > uint64(len(data)-headerLen) {
		return nil, 0, fmt.Errorf("%w: truncated capsule payload", ErrMalformed)
	}
	payloadLen := int(length)
	payload := data[headerLen : headerLen+payloadLen]
	capsule, err := parseCapsulePayload(CapsuleType(typ), payload, limits)
	if err != nil {
		return nil, 0, err
	}
	return capsule, headerLen + payloadLen, nil
}

func parseCapsulePayload(typ CapsuleType, payload []byte, limits CapsuleLimits) (Capsule, error) {
	var capsule Capsule
	var err error
	switch typ {
	case CapsuleTypeAddressAssign:
		capsule, err = parseAddressAssign(payload, limits)
	case CapsuleTypeAddressRequest:
		capsule, err = parseAddressRequest(payload, limits)
	case CapsuleTypeRouteAdvertisement:
		capsule, err = parseRouteAdvertisement(payload, limits)
	default:
		if len(payload) > limits.MaxUnknownPayload {
			return nil, fmt.Errorf("%w: unknown capsule payload is %d bytes, limit is %d", ErrLimitExceeded, len(payload), limits.MaxUnknownPayload)
		}
		capsule = &UnknownCapsule{CapsuleType: typ, Payload: payload}
	}
	if err != nil {
		return nil, err
	}
	return capsule, nil
}

func MarshalCapsule(c Capsule, limits CapsuleLimits) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: nil capsule", ErrMalformed)
	}
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	payload, err := appendCapsulePayload(nil, c, limits)
	if err != nil {
		return nil, err
	}
	if len(payload) > limits.MaxPayloadBytes {
		return nil, fmt.Errorf("%w: capsule payload is %d bytes, limit is %d", ErrLimitExceeded, len(payload), limits.MaxPayloadBytes)
	}
	if _, ok := c.(*UnknownCapsule); ok && len(payload) > limits.MaxUnknownPayload {
		return nil, fmt.Errorf("%w: unknown capsule payload is too large", ErrLimitExceeded)
	}
	buf, err := appendVarint(nil, uint64(c.Type()))
	if err != nil {
		return nil, err
	}
	buf, err = appendVarint(buf, uint64(len(payload)))
	if err != nil {
		return nil, err
	}
	return append(buf, payload...), nil
}

func parseAddressAssign(payload []byte, limits CapsuleLimits) (*AddressAssign, error) {
	addresses, err := parseAddresses(payload, limits.MaxAssignedAddresses, false)
	if err != nil {
		return nil, fmt.Errorf("connect-ip: parsing ADDRESS_ASSIGN: %w", err)
	}
	for _, address := range addresses {
		if address.RequestID == 0 && isAddressRejection(address.Prefix) {
			return nil, fmt.Errorf("%w: ADDRESS_ASSIGN rejection has zero request ID", ErrMalformed)
		}
	}
	return &AddressAssign{Addresses: addresses}, nil
}

func parseAddressRequest(payload []byte, limits CapsuleLimits) (*AddressRequest, error) {
	addresses, err := parseAddresses(payload, limits.MaxRequestedAddresses, true)
	if err != nil {
		return nil, fmt.Errorf("connect-ip: parsing ADDRESS_REQUEST: %w", err)
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("%w: ADDRESS_REQUEST must contain at least one address", ErrMalformed)
	}
	return &AddressRequest{Addresses: addresses}, nil
}

func parseAddresses(payload []byte, maxEntries int, request bool) ([]Address, error) {
	addresses := make([]Address, 0, min(maxEntries, len(payload)/7))
	seen := make(map[uint64]struct{})
	for len(payload) > 0 {
		if len(addresses) >= maxEntries {
			return nil, fmt.Errorf("%w: too many address entries", ErrLimitExceeded)
		}
		requestID, n, err := parseVarint(payload)
		if err != nil {
			return nil, err
		}
		payload = payload[n:]
		if request && requestID == 0 {
			return nil, fmt.Errorf("%w: ADDRESS_REQUEST request ID is zero", ErrMalformed)
		}
		if request {
			if _, ok := seen[requestID]; ok {
				return nil, fmt.Errorf("%w: duplicate request ID %d", ErrMalformed, requestID)
			}
			seen[requestID] = struct{}{}
		}
		prefix, consumed, err := parsePrefix(payload)
		if err != nil {
			return nil, err
		}
		payload = payload[consumed:]
		addresses = append(addresses, Address{RequestID: requestID, Prefix: prefix})
	}
	return addresses, nil
}

func parsePrefix(data []byte) (netip.Prefix, int, error) {
	if len(data) == 0 {
		return netip.Prefix{}, 0, fmt.Errorf("%w: missing IP version", ErrMalformed)
	}
	version := data[0]
	addressLen := 0
	switch version {
	case 4:
		addressLen = 4
	case 6:
		addressLen = 16
	default:
		return netip.Prefix{}, 0, fmt.Errorf("%w: invalid IP version %d", ErrMalformed, version)
	}
	entryLen := 1 + addressLen + 1
	if len(data) < entryLen {
		return netip.Prefix{}, 0, fmt.Errorf("%w: truncated IP prefix", ErrMalformed)
	}
	addr, ok := netip.AddrFromSlice(data[1 : 1+addressLen])
	if !ok {
		return netip.Prefix{}, 0, fmt.Errorf("%w: invalid IP address", ErrMalformed)
	}
	bits := int(data[1+addressLen])
	if bits > addr.BitLen() {
		return netip.Prefix{}, 0, fmt.Errorf("%w: prefix length %d exceeds address length", ErrMalformed, bits)
	}
	prefix := netip.PrefixFrom(addr, bits)
	if prefix != prefix.Masked() {
		return netip.Prefix{}, 0, fmt.Errorf("%w: prefix has non-zero host bits", ErrMalformed)
	}
	return prefix, entryLen, nil
}

func parseRouteAdvertisement(payload []byte, limits CapsuleLimits) (*RouteAdvertisement, error) {
	routes := make([]Route, 0, min(limits.MaxRoutes, len(payload)/10))
	for len(payload) > 0 {
		if len(routes) >= limits.MaxRoutes {
			return nil, fmt.Errorf("%w: too many route entries", ErrLimitExceeded)
		}
		route, consumed, err := parseRoute(payload)
		if err != nil {
			return nil, fmt.Errorf("connect-ip: parsing ROUTE_ADVERTISEMENT: %w", err)
		}
		payload = payload[consumed:]
		routes = append(routes, route)
	}
	if err := validateRouteOrder(routes); err != nil {
		return nil, err
	}
	return &RouteAdvertisement{Routes: routes}, nil
}

func parseRoute(data []byte) (Route, int, error) {
	if len(data) == 0 {
		return Route{}, 0, fmt.Errorf("%w: missing route IP version", ErrMalformed)
	}
	addressLen := 0
	switch data[0] {
	case 4:
		addressLen = 4
	case 6:
		addressLen = 16
	default:
		return Route{}, 0, fmt.Errorf("%w: invalid route IP version %d", ErrMalformed, data[0])
	}
	entryLen := 1 + 2*addressLen + 1
	if len(data) < entryLen {
		return Route{}, 0, fmt.Errorf("%w: truncated route", ErrMalformed)
	}
	start, ok := netip.AddrFromSlice(data[1 : 1+addressLen])
	if !ok {
		return Route{}, 0, fmt.Errorf("%w: invalid route start address", ErrMalformed)
	}
	end, ok := netip.AddrFromSlice(data[1+addressLen : 1+2*addressLen])
	if !ok {
		return Route{}, 0, fmt.Errorf("%w: invalid route end address", ErrMalformed)
	}
	if start.Compare(end) > 0 {
		return Route{}, 0, fmt.Errorf("%w: route start is greater than end", ErrMalformed)
	}
	return Route{Start: start, End: end, Protocol: data[entryLen-1]}, entryLen, nil
}

func appendCapsulePayload(dst []byte, c Capsule, limits CapsuleLimits) ([]byte, error) {
	switch c := c.(type) {
	case *AddressAssign:
		if c == nil {
			return nil, fmt.Errorf("%w: nil ADDRESS_ASSIGN capsule", ErrMalformed)
		}
		if len(c.Addresses) > limits.MaxAssignedAddresses {
			return nil, fmt.Errorf("%w: too many assigned addresses", ErrLimitExceeded)
		}
		for _, address := range c.Addresses {
			if address.RequestID == 0 && isAddressRejection(address.Prefix) {
				return nil, fmt.Errorf("%w: ADDRESS_ASSIGN rejection has zero request ID", ErrMalformed)
			}
			var err error
			dst, err = appendAddress(dst, address, false)
			if err != nil {
				return nil, err
			}
		}
	case *AddressRequest:
		if c == nil {
			return nil, fmt.Errorf("%w: nil ADDRESS_REQUEST capsule", ErrMalformed)
		}
		if len(c.Addresses) == 0 {
			return nil, fmt.Errorf("%w: ADDRESS_REQUEST must not be empty", ErrMalformed)
		}
		if len(c.Addresses) > limits.MaxRequestedAddresses {
			return nil, fmt.Errorf("%w: too many requested addresses", ErrLimitExceeded)
		}
		seen := make(map[uint64]struct{}, len(c.Addresses))
		for _, address := range c.Addresses {
			if address.RequestID == 0 {
				return nil, fmt.Errorf("%w: ADDRESS_REQUEST request ID is zero", ErrMalformed)
			}
			if _, ok := seen[address.RequestID]; ok {
				return nil, fmt.Errorf("%w: duplicate request ID %d", ErrMalformed, address.RequestID)
			}
			seen[address.RequestID] = struct{}{}
			var err error
			dst, err = appendAddress(dst, address, true)
			if err != nil {
				return nil, err
			}
		}
	case *RouteAdvertisement:
		if c == nil {
			return nil, fmt.Errorf("%w: nil ROUTE_ADVERTISEMENT capsule", ErrMalformed)
		}
		if len(c.Routes) > limits.MaxRoutes {
			return nil, fmt.Errorf("%w: too many routes", ErrLimitExceeded)
		}
		if err := validateRouteOrder(c.Routes); err != nil {
			return nil, err
		}
		for _, route := range c.Routes {
			var err error
			dst, err = appendRoute(dst, route)
			if err != nil {
				return nil, err
			}
		}
	case *UnknownCapsule:
		if c == nil {
			return nil, fmt.Errorf("%w: nil unknown capsule", ErrMalformed)
		}
		if isKnownCapsuleType(c.CapsuleType) {
			return nil, fmt.Errorf("%w: known capsule type used as unknown", ErrMalformed)
		}
		dst = append(dst, c.Payload...)
	default:
		return nil, fmt.Errorf("%w: unsupported capsule %T", ErrMalformed, c)
	}
	return dst, nil
}

func isKnownCapsuleType(typ CapsuleType) bool {
	return typ == CapsuleTypeAddressAssign || typ == CapsuleTypeAddressRequest || typ == CapsuleTypeRouteAdvertisement
}

// Decoder incrementally reads capsules from a request stream. It rejects a
// declared payload that exceeds the configured limit before allocating or
// reading that payload.
type Decoder struct {
	r      io.Reader
	limits CapsuleLimits
}

func NewDecoder(r io.Reader, limits CapsuleLimits) (*Decoder, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: nil capsule reader", ErrMalformed)
	}
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	return &Decoder{r: r, limits: limits}, nil
}

func (d *Decoder) Decode() (Capsule, error) {
	for {
		typ, err := readVarint(d.r)
		if err != nil {
			return nil, err
		}
		length, err := readVarint(d.r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, fmt.Errorf("%w: truncated capsule length: %v", ErrMalformed, err)
		}
		if !isKnownCapsuleType(CapsuleType(typ)) {
			if length <= uint64(d.limits.MaxUnknownPayload) {
				payload := make([]byte, int(length))
				if _, err := io.ReadFull(d.r, payload); err != nil {
					return nil, fmt.Errorf("%w: truncated capsule payload: %v", ErrMalformed, err)
				}
				return &UnknownCapsule{CapsuleType: CapsuleType(typ), Payload: payload}, nil
			}
			// RFC 9297 §3.2: unknown capsule types must be skipped without aborting
			// the stream even when their payload exceeds the buffered unknown limit.
			if length > uint64(^uint(0)>>1) {
				return nil, fmt.Errorf("%w: capsule length %d overflows stream skip", ErrMalformed, length)
			}
			if _, err := io.CopyN(io.Discard, d.r, int64(length)); err != nil {
				if errors.Is(err, io.EOF) {
					err = io.ErrUnexpectedEOF
				}
				return nil, fmt.Errorf("%w: truncated capsule payload: %v", ErrMalformed, err)
			}
			continue
		}
		if length > uint64(d.limits.MaxPayloadBytes) {
			return nil, fmt.Errorf("%w: capsule payload is %d bytes, limit is %d", ErrLimitExceeded, length, d.limits.MaxPayloadBytes)
		}
		payload := make([]byte, int(length))
		if _, err := io.ReadFull(d.r, payload); err != nil {
			return nil, fmt.Errorf("%w: truncated capsule payload: %v", ErrMalformed, err)
		}
		return parseCapsulePayload(CapsuleType(typ), payload, d.limits)
	}
}

type Encoder struct {
	w      io.Writer
	limits CapsuleLimits
}

func NewEncoder(w io.Writer, limits CapsuleLimits) (*Encoder, error) {
	if w == nil {
		return nil, fmt.Errorf("%w: nil capsule writer", ErrMalformed)
	}
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	return &Encoder{w: w, limits: limits}, nil
}

func (e *Encoder) Encode(c Capsule) error {
	data, err := MarshalCapsule(c, e.limits)
	if err != nil {
		return err
	}
	for len(data) > 0 {
		n, err := e.w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func appendAddress(dst []byte, address Address, _ bool) ([]byte, error) {
	if !address.Prefix.IsValid() || address.Prefix.Addr().Zone() != "" || address.Prefix != address.Prefix.Masked() {
		return nil, fmt.Errorf("%w: invalid or unmasked prefix %s", ErrMalformed, address.Prefix)
	}
	var err error
	dst, err = appendVarint(dst, address.RequestID)
	if err != nil {
		return nil, err
	}
	addr := address.Prefix.Addr()
	if addr.Is4() {
		dst = append(dst, 4)
	} else if addr.Is6() {
		dst = append(dst, 6)
	} else {
		return nil, fmt.Errorf("%w: unsupported prefix address", ErrMalformed)
	}
	dst = append(dst, addr.AsSlice()...)
	return append(dst, byte(address.Prefix.Bits())), nil
}

func appendRoute(dst []byte, route Route) ([]byte, error) {
	if err := validateRoute(route); err != nil {
		return nil, err
	}
	if route.Start.Is4() {
		dst = append(dst, 4)
	} else {
		dst = append(dst, 6)
	}
	dst = append(dst, route.Start.AsSlice()...)
	dst = append(dst, route.End.AsSlice()...)
	return append(dst, route.Protocol), nil
}

func validateRoute(route Route) error {
	if !route.Start.IsValid() || !route.End.IsValid() || route.Start.Zone() != "" || route.End.Zone() != "" || route.Start.BitLen() != route.End.BitLen() {
		return fmt.Errorf("%w: invalid route address family", ErrMalformed)
	}
	if route.Start.Compare(route.End) > 0 {
		return fmt.Errorf("%w: route start is greater than end", ErrMalformed)
	}
	return nil
}

func validateRouteOrder(routes []Route) error {
	var allProtocols4, allProtocols6 []Route
	for i, route := range routes {
		if err := validateRoute(route); err != nil {
			return err
		}
		if route.Protocol == 0 {
			if route.Start.Is4() {
				allProtocols4 = append(allProtocols4, route)
			} else {
				allProtocols6 = append(allProtocols6, route)
			}
		}
		if i == 0 {
			continue
		}
		prev := routes[i-1]
		prevVersion, version := addressVersion(prev.Start), addressVersion(route.Start)
		if prevVersion > version || (prevVersion == version && prev.Protocol > route.Protocol) {
			return fmt.Errorf("%w: routes are not ordered by IP version and protocol", ErrMalformed)
		}
		if prevVersion == version && prev.Protocol == route.Protocol && prev.End.Compare(route.Start) >= 0 {
			return fmt.Errorf("%w: routes with the same protocol overlap or are out of order", ErrMalformed)
		}
	}
	// Protocol zero means all protocols. The zero-protocol intervals are already
	// sorted and non-overlapping, so a binary search detects each cross-protocol
	// conflict without the previous quadratic pair scan.
	for _, route := range routes {
		if route.Protocol == 0 {
			continue
		}
		allProtocols := allProtocols6
		if route.Start.Is4() {
			allProtocols = allProtocols4
		}
		candidate := sort.Search(len(allProtocols), func(i int) bool {
			return allProtocols[i].End.Compare(route.Start) >= 0
		})
		if candidate < len(allProtocols) && rangesOverlap(allProtocols[candidate], route) {
			return fmt.Errorf("%w: all-protocol route overlaps another route", ErrMalformed)
		}
	}
	return nil
}

func rangesOverlap(a, b Route) bool {
	return a.Start.Compare(b.End) <= 0 && b.Start.Compare(a.End) <= 0
}

func addressVersion(addr netip.Addr) int {
	if addr.Is4() {
		return 4
	}
	return 6
}
