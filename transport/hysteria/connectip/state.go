package connectip

import (
	"fmt"
	"net/netip"
	"sync"
)

// CapsulePolicy is a static upper bound. Enforcement flags distinguish an
// intentionally unrestricted dimension from an empty (deny-all) ceiling.
type CapsulePolicy struct {
	EnforceAssignedPrefixes  bool
	AssignedPrefixCeiling    []netip.Prefix
	EnforceRequestedPrefixes bool
	RequestedPrefixCeiling   []netip.Prefix
	EnforceRoutes            bool
	RouteCeiling             []Route
}

type CapsuleState struct {
	mu sync.RWMutex

	limits CapsuleLimits
	policy CapsulePolicy

	assigned []Address
	routes   []Route

	requests            map[uint64]netip.Prefix
	localRequests       map[uint64]netip.Prefix
	outstandingRequests map[uint64]netip.Prefix
	rejectedRequests    map[uint64]netip.Prefix
	bytes               int
}

type CapsuleStateSnapshot struct {
	Assigned            []Address
	Routes              []Route
	Requests            map[uint64]netip.Prefix // requests received from the peer
	OutstandingRequests map[uint64]netip.Prefix
	RejectedRequests    map[uint64]netip.Prefix // original requested prefixes
	Bytes               int
}

func NewCapsuleState(limits CapsuleLimits, policy CapsulePolicy) (*CapsuleState, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if len(policy.AssignedPrefixCeiling) > AbsoluteMaxAssignedAddresses ||
		len(policy.RequestedPrefixCeiling) > AbsoluteMaxRequestedAddresses ||
		len(policy.RouteCeiling) > AbsoluteMaxRoutes {
		return nil, fmt.Errorf("%w: capsule policy exceeds the implementation maximum", ErrLimitExceeded)
	}
	if err := validatePrefixCeiling(policy.AssignedPrefixCeiling); err != nil {
		return nil, fmt.Errorf("connect-ip: invalid assigned-prefix ceiling: %w", err)
	}
	if err := validatePrefixCeiling(policy.RequestedPrefixCeiling); err != nil {
		return nil, fmt.Errorf("connect-ip: invalid requested-prefix ceiling: %w", err)
	}
	if err := validateRouteCeiling(policy.RouteCeiling); err != nil {
		return nil, fmt.Errorf("connect-ip: invalid route ceiling: %w", err)
	}
	policy.AssignedPrefixCeiling = clonePrefixes(policy.AssignedPrefixCeiling)
	policy.RequestedPrefixCeiling = clonePrefixes(policy.RequestedPrefixCeiling)
	policy.RouteCeiling = cloneRoutes(policy.RouteCeiling)
	return &CapsuleState{
		limits:              limits,
		policy:              policy,
		requests:            make(map[uint64]netip.Prefix),
		localRequests:       make(map[uint64]netip.Prefix),
		outstandingRequests: make(map[uint64]netip.Prefix),
		rejectedRequests:    make(map[uint64]netip.Prefix),
	}, nil
}

// RegisterAddressRequest atomically records a local ADDRESS_REQUEST before it
// is sent. Request IDs remain reserved for the life of the state so they can't
// be reused after either an assignment or rejection response.
func (s *CapsuleState) RegisterAddressRequest(request *AddressRequest) error {
	if _, err := MarshalCapsule(request, s.limits); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.localRequests) > s.limits.MaxRequestIDs || len(request.Addresses) > s.limits.MaxRequestIDs-len(s.localRequests) {
		return fmt.Errorf("%w: too many retained local address request IDs", ErrLimitExceeded)
	}
	for _, address := range request.Addresses {
		if _, exists := s.localRequests[address.RequestID]; exists {
			return fmt.Errorf("%w: local address request ID %d was reused", ErrMalformed, address.RequestID)
		}
	}

	localRequests := cloneRequests(s.localRequests)
	outstandingRequests := cloneRequests(s.outstandingRequests)
	for _, address := range request.Addresses {
		localRequests[address.RequestID] = address.Prefix
		outstandingRequests[address.RequestID] = address.Prefix
	}
	stateBytes, err := capsuleStateSize(
		s.assigned,
		s.routes,
		s.requests,
		localRequests,
		outstandingRequests,
		s.rejectedRequests,
		s.limits.MaxStateBytes,
	)
	if err != nil {
		return err
	}
	s.localRequests = localRequests
	s.outstandingRequests = outstandingRequests
	s.bytes = stateBytes
	return nil
}

// Apply validates a complete capsule and atomically installs its state. Assign
// and route capsules replace prior lists, as required by RFC 9484. Request IDs
// are retained to prevent reuse and therefore fail closed at the configured
// resource bound.
func (s *CapsuleState) Apply(c Capsule) error {
	if _, err := MarshalCapsule(c, s.limits); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	assigned := s.assigned
	routes := s.routes
	requests := s.requests
	localRequests := s.localRequests
	outstandingRequests := s.outstandingRequests
	rejectedRequests := s.rejectedRequests

	switch c := c.(type) {
	case *AddressAssign:
		nextAssigned := make([]Address, 0, len(c.Addresses))
		nextOutstanding := cloneRequests(outstandingRequests)
		nextRejected := cloneRequests(rejectedRequests)
		responded := make(map[uint64]struct{}, len(c.Addresses))
		for _, address := range c.Addresses {
			rejection := isAddressRejection(address.Prefix)
			if rejection && address.RequestID == 0 {
				return fmt.Errorf("%w: ADDRESS_ASSIGN rejection has zero request ID", ErrMalformed)
			}
			if address.RequestID != 0 {
				if _, duplicate := responded[address.RequestID]; duplicate {
					return fmt.Errorf("%w: ADDRESS_ASSIGN repeats request ID %d", ErrMalformed, address.RequestID)
				}
				responded[address.RequestID] = struct{}{}
				requested, known := localRequests[address.RequestID]
				if !known {
					return fmt.Errorf("%w: ADDRESS_ASSIGN request ID %d has no matching local request", ErrMalformed, address.RequestID)
				}
				if requested.Addr().BitLen() != address.Prefix.Addr().BitLen() {
					return fmt.Errorf("%w: ADDRESS_ASSIGN request ID %d changes address family", ErrMalformed, address.RequestID)
				}
				if rejection {
					if _, outstanding := outstandingRequests[address.RequestID]; !outstanding {
						return fmt.Errorf("%w: ADDRESS_ASSIGN rejection request ID %d is not outstanding", ErrMalformed, address.RequestID)
					}
					delete(nextOutstanding, address.RequestID)
					nextRejected[address.RequestID] = requested
					continue
				}
				delete(nextOutstanding, address.RequestID)
				delete(nextRejected, address.RequestID)
			}
			if s.policy.EnforceAssignedPrefixes && !PrefixWithinCeiling(address.Prefix, s.policy.AssignedPrefixCeiling) {
				return fmt.Errorf("%w: assigned prefix %s exceeds static ceiling", ErrPolicyDenied, address.Prefix)
			}
			nextAssigned = append(nextAssigned, address)
		}
		assigned = nextAssigned
		outstandingRequests = nextOutstanding
		rejectedRequests = nextRejected
	case *AddressRequest:
		if len(requests) > s.limits.MaxRequestIDs || len(c.Addresses) > s.limits.MaxRequestIDs-len(requests) {
			return fmt.Errorf("%w: too many retained address request IDs", ErrLimitExceeded)
		}
		for _, address := range c.Addresses {
			if _, exists := requests[address.RequestID]; exists {
				return fmt.Errorf("%w: address request ID %d was reused", ErrMalformed, address.RequestID)
			}
			if s.policy.EnforceRequestedPrefixes && !address.Prefix.Addr().IsUnspecified() && !PrefixWithinCeiling(address.Prefix, s.policy.RequestedPrefixCeiling) {
				return fmt.Errorf("%w: requested prefix %s exceeds static ceiling", ErrPolicyDenied, address.Prefix)
			}
		}
		requests = cloneRequests(requests)
		for _, address := range c.Addresses {
			requests[address.RequestID] = address.Prefix
		}
	case *RouteAdvertisement:
		for _, route := range c.Routes {
			if s.policy.EnforceRoutes && !RouteWithinCeiling(route, s.policy.RouteCeiling) {
				return fmt.Errorf("%w: advertised route %s-%s protocol %d exceeds static ceiling", ErrPolicyDenied, route.Start, route.End, route.Protocol)
			}
		}
		routes = cloneRoutes(c.Routes)
	case *UnknownCapsule:
		return nil
	default:
		return fmt.Errorf("%w: unsupported capsule state %T", ErrMalformed, c)
	}

	stateBytes, err := capsuleStateSize(
		assigned,
		routes,
		requests,
		localRequests,
		outstandingRequests,
		rejectedRequests,
		s.limits.MaxStateBytes,
	)
	if err != nil {
		return err
	}
	s.assigned = assigned
	s.routes = routes
	s.requests = requests
	s.localRequests = localRequests
	s.outstandingRequests = outstandingRequests
	s.rejectedRequests = rejectedRequests
	s.bytes = stateBytes
	return nil
}

func (s *CapsuleState) Snapshot() CapsuleStateSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return CapsuleStateSnapshot{
		Assigned:            cloneAddresses(s.assigned),
		Routes:              cloneRoutes(s.routes),
		Requests:            cloneRequests(s.requests),
		OutstandingRequests: cloneRequests(s.outstandingRequests),
		RejectedRequests:    cloneRequests(s.rejectedRequests),
		Bytes:               s.bytes,
	}
}

func isAddressRejection(prefix netip.Prefix) bool {
	return prefix.IsValid() && prefix.Bits() == prefix.Addr().BitLen() && prefix.Addr().IsUnspecified()
}

func PrefixWithinCeiling(prefix netip.Prefix, ceiling []netip.Prefix) bool {
	if !prefix.IsValid() || prefix.Addr().Zone() != "" || prefix != prefix.Masked() {
		return false
	}
	for _, allowed := range ceiling {
		if allowed.IsValid() && allowed.Addr().BitLen() == prefix.Addr().BitLen() &&
			prefix.Bits() >= allowed.Bits() && allowed.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

func RouteWithinCeiling(route Route, ceiling []Route) bool {
	if validateRoute(route) != nil {
		return false
	}
	for _, allowed := range ceiling {
		if validateRoute(allowed) != nil || route.Start.BitLen() != allowed.Start.BitLen() {
			continue
		}
		if route.Start.Compare(allowed.Start) < 0 || route.End.Compare(allowed.End) > 0 {
			continue
		}
		if allowed.Protocol == 0 || allowed.Protocol == route.Protocol {
			return true
		}
	}
	return false
}

func validatePrefixCeiling(prefixes []netip.Prefix) error {
	for _, prefix := range prefixes {
		if !prefix.IsValid() || prefix.Addr().Zone() != "" || prefix != prefix.Masked() {
			return fmt.Errorf("%w: invalid prefix %s", ErrMalformed, prefix)
		}
	}
	return nil
}

func validateRouteCeiling(routes []Route) error {
	for _, route := range routes {
		if err := validateRoute(route); err != nil {
			return err
		}
	}
	return nil
}

func capsuleStateSize(
	assigned []Address,
	routes []Route,
	requests map[uint64]netip.Prefix,
	localRequests map[uint64]netip.Prefix,
	outstandingRequests map[uint64]netip.Prefix,
	rejectedRequests map[uint64]netip.Prefix,
	maxBytes int,
) (int, error) {
	total := 0
	add := func(n int) error {
		if n < 0 || total > maxBytes || n > maxBytes-total {
			return fmt.Errorf("%w: capsule state exceeds %d bytes", ErrLimitExceeded, maxBytes)
		}
		total += n
		return nil
	}
	for _, address := range assigned {
		n, err := addressSize(address)
		if err != nil {
			return 0, err
		}
		if err := add(n); err != nil {
			return 0, err
		}
	}
	for _, route := range routes {
		n := 34
		if route.Start.Is4() {
			n = 10
		}
		if err := add(n); err != nil {
			return 0, err
		}
	}
	for _, requestMap := range []map[uint64]netip.Prefix{
		requests,
		localRequests,
		outstandingRequests,
		rejectedRequests,
	} {
		for id, prefix := range requestMap {
			n, err := addressSize(Address{RequestID: id, Prefix: prefix})
			if err != nil {
				return 0, err
			}
			if err := add(n); err != nil {
				return 0, err
			}
		}
	}
	return total, nil
}

func addressSize(address Address) (int, error) {
	n, err := varintLen(address.RequestID)
	if err != nil {
		return 0, err
	}
	if !address.Prefix.IsValid() {
		return 0, fmt.Errorf("%w: invalid prefix", ErrMalformed)
	}
	return n + 2 + address.Prefix.Addr().BitLen()/8, nil
}

func cloneAddresses(in []Address) []Address {
	return append([]Address(nil), in...)
}

func cloneRoutes(in []Route) []Route {
	return append([]Route(nil), in...)
}

func clonePrefixes(in []netip.Prefix) []netip.Prefix {
	return append([]netip.Prefix(nil), in...)
}

func cloneRequests(in map[uint64]netip.Prefix) map[uint64]netip.Prefix {
	out := make(map[uint64]netip.Prefix, len(in))
	for id, prefix := range in {
		out[id] = prefix
	}
	return out
}
