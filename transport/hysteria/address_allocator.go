// SPDX-License-Identifier: MIT

package hysteria

import (
	"errors"
	"net/netip"
	"sort"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
)

var ErrInvalidAddressRequest = errors.New("invalid CONNECT-IP address request")

// addressAllocator binds each static AssignedToPeer pool entry to at most one
// Request ID for a session. Unbound entries remain unprompted assignments with
// Request ID zero, preserving the static configuration semantics.
type addressAllocator struct {
	pool     []netip.Prefix
	bindings []uint64
}

func newAddressAllocator(pool []netip.Prefix) *addressAllocator {
	return &addressAllocator{
		pool:     append([]netip.Prefix(nil), pool...),
		bindings: make([]uint64, len(pool)),
	}
}

func (a *addressAllocator) assign(request *connectip.AddressRequest) (*connectip.AddressAssign, error) {
	if a == nil || request == nil || len(request.Addresses) == 0 {
		return nil, ErrInvalidAddressRequest
	}
	requested := append([]connectip.Address(nil), request.Addresses...)
	seenRequestIDs := make(map[uint64]struct{}, len(requested))
	for _, preference := range requested {
		if preference.RequestID == 0 || !preference.Prefix.IsValid() || preference.Prefix.Addr().Zone() != "" || preference.Prefix != preference.Prefix.Masked() {
			return nil, ErrInvalidAddressRequest
		}
		if _, exists := seenRequestIDs[preference.RequestID]; exists {
			return nil, ErrInvalidAddressRequest
		}
		seenRequestIDs[preference.RequestID] = struct{}{}
	}
	// Wire order and Request ID carry no priority. Concrete preferences are
	// considered before no-preference requests, then canonical prefix order
	// makes allocation deterministic.
	sort.SliceStable(requested, func(first, second int) bool {
		firstNoPreference := requested[first].Prefix.Addr().IsUnspecified()
		secondNoPreference := requested[second].Prefix.Addr().IsUnspecified()
		if firstNoPreference != secondNoPreference {
			return !firstNoPreference
		}
		if requested[first].Prefix.Addr().BitLen() != requested[second].Prefix.Addr().BitLen() {
			return requested[first].Prefix.Addr().BitLen() < requested[second].Prefix.Addr().BitLen()
		}
		if comparison := requested[first].Prefix.Addr().Compare(requested[second].Prefix.Addr()); comparison != 0 {
			return comparison < 0
		}
		if requested[first].Prefix.Bits() != requested[second].Prefix.Bits() {
			return requested[first].Prefix.Bits() < requested[second].Prefix.Bits()
		}
		return requested[first].RequestID < requested[second].RequestID
	})

	rejections := make([]connectip.Address, 0, len(requested))
	for _, preference := range requested {
		index := a.selectPoolEntry(preference.Prefix)
		if index < 0 {
			rejections = append(rejections, connectip.Address{
				RequestID: preference.RequestID,
				Prefix:    addressRejection(preference.Prefix.Addr().BitLen()),
			})
			continue
		}
		a.bindings[index] = preference.RequestID
	}

	// Every response is a complete assignment snapshot. Rejections are appended
	// only to this response and are never retained in the allocator state.
	addresses := make([]connectip.Address, 0, len(a.pool)+len(rejections))
	for index, prefix := range a.pool {
		addresses = append(addresses, connectip.Address{RequestID: a.bindings[index], Prefix: prefix})
	}
	addresses = append(addresses, rejections...)
	return &connectip.AddressAssign{Addresses: addresses}, nil
}

func (a *addressAllocator) selectPoolEntry(preference netip.Prefix) int {
	if !preference.IsValid() {
		return -1
	}
	noPreference := preference.Addr().IsUnspecified()
	if !noPreference {
		for index, candidate := range a.pool {
			if a.bindings[index] == 0 && candidate == preference {
				return index
			}
		}
		for index, candidate := range a.pool {
			if a.bindings[index] == 0 && prefixesOverlap(candidate, preference) {
				return index
			}
		}
	}
	for index, candidate := range a.pool {
		if a.bindings[index] == 0 && candidate.Addr().BitLen() == preference.Addr().BitLen() && candidate.Bits() == preference.Bits() {
			return index
		}
	}
	for index, candidate := range a.pool {
		if a.bindings[index] == 0 && candidate.Addr().BitLen() == preference.Addr().BitLen() {
			return index
		}
	}
	return -1
}

func prefixesOverlap(first, second netip.Prefix) bool {
	return first.IsValid() && second.IsValid() && first.Addr().BitLen() == second.Addr().BitLen() &&
		(first.Contains(second.Addr()) || second.Contains(first.Addr()))
}

func addressRejection(bitLength int) netip.Prefix {
	if bitLength == 32 {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 32)
	}
	return netip.PrefixFrom(netip.IPv6Unspecified(), 128)
}
