/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 HysteriaGuard Authors. All Rights Reserved.
 */

package device

import (
	"errors"
	"net/netip"
	"sync"

	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
)

const maxRawPolicyEntries = 4096

var (
	ErrInvalidPrefix    = errors.New("invalid IP prefix")
	ErrInvalidRoute     = errors.New("invalid inbound IP route")
	ErrPolicyLimit      = errors.New("raw peer policy exceeds implementation limit")
	ErrRawRouteConflict = errors.New("raw outbound route already belongs to another peer")
)

type RawInboundRoute struct {
	Prefix   netip.Prefix
	Protocol uint8 // zero permits all upper-layer protocols
}

type prefixNode[T comparable] struct {
	child [2]*prefixNode[T]
	value T
	set   bool
}

// prefixTable resolves addresses to the owner of their longest matching prefix.
type prefixTable[T comparable] struct {
	mu      sync.RWMutex
	root4   *prefixNode[T]
	root6   *prefixNode[T]
	byValue map[T]map[netip.Prefix]struct{}
}

func normalizePrefix(prefix netip.Prefix) (netip.Prefix, error) {
	if !prefix.IsValid() {
		return netip.Prefix{}, ErrInvalidPrefix
	}
	addr := prefix.Addr()
	bits := prefix.Bits()
	if addr.Is4In6() || !addr.Is4() && !addr.Is6() {
		return netip.Prefix{}, ErrInvalidPrefix
	}
	return netip.PrefixFrom(addr, bits).Masked(), nil
}

func normalizePrefixes(prefixes []netip.Prefix) ([]netip.Prefix, error) {
	normalized := make([]netip.Prefix, 0, len(prefixes))
	seen := make(map[netip.Prefix]struct{}, len(prefixes))
	for _, prefix := range prefixes {
		prefix, err := normalizePrefix(prefix)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[prefix]; ok {
			continue
		}
		seen[prefix] = struct{}{}
		normalized = append(normalized, prefix)
	}
	return normalized, nil
}

func prefixBit(addr netip.Addr, bit int) int {
	if addr.Is4() {
		bytes := addr.As4()
		return int((bytes[bit/8] >> (7 - uint(bit%8))) & 1)
	}
	bytes := addr.As16()
	return int((bytes[bit/8] >> (7 - uint(bit%8))) & 1)
}

func (t *prefixTable[T]) rootFor(prefix netip.Prefix) **prefixNode[T] {
	if prefix.Addr().Is4() {
		return &t.root4
	}
	return &t.root6
}

func (t *prefixTable[T]) insertLocked(prefix netip.Prefix, value T) {
	root := t.rootFor(prefix)
	if *root == nil {
		*root = new(prefixNode[T])
	}
	node := *root
	for bit := 0; bit < prefix.Bits(); bit++ {
		direction := prefixBit(prefix.Addr(), bit)
		if node.child[direction] == nil {
			node.child[direction] = new(prefixNode[T])
		}
		node = node.child[direction]
	}
	if node.set {
		oldPrefixes := t.byValue[node.value]
		delete(oldPrefixes, prefix)
		if len(oldPrefixes) == 0 {
			delete(t.byValue, node.value)
		}
	}
	node.value = value
	node.set = true
	if t.byValue == nil {
		t.byValue = make(map[T]map[netip.Prefix]struct{})
	}
	if t.byValue[value] == nil {
		t.byValue[value] = make(map[netip.Prefix]struct{})
	}
	t.byValue[value][prefix] = struct{}{}
}

func (t *prefixTable[T]) Insert(prefix netip.Prefix, value T) error {
	prefix, err := normalizePrefix(prefix)
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.insertLocked(prefix, value)
	t.mu.Unlock()
	return nil
}

func (t *prefixTable[T]) lookup(addr netip.Addr) (T, bool) {
	var zero T
	if !addr.Is4() && !addr.Is6() {
		return zero, false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	node := t.root6
	bits := 128
	if addr.Is4() {
		node = t.root4
		bits = 32
	}
	var found T
	foundOK := false
	for bit := 0; node != nil; bit++ {
		if node.set {
			found = node.value
			foundOK = true
		}
		if bit == bits {
			break
		}
		node = node.child[prefixBit(addr, bit)]
	}
	return found, foundOK
}

func (t *prefixTable[T]) exact(prefix netip.Prefix) (T, bool) {
	var zero T
	t.mu.RLock()
	defer t.mu.RUnlock()
	root := t.root4
	if prefix.Addr().Is6() {
		root = t.root6
	}
	node := root
	for bit := 0; node != nil && bit < prefix.Bits(); bit++ {
		node = node.child[prefixBit(prefix.Addr(), bit)]
	}
	if node == nil || !node.set {
		return zero, false
	}
	return node.value, true
}

func (t *prefixTable[T]) removePrefixLocked(prefix netip.Prefix, expected T) {
	root := t.rootFor(prefix)
	if *root == nil {
		return
	}
	nodes := make([]*prefixNode[T], prefix.Bits()+1)
	directions := make([]int, prefix.Bits())
	nodes[0] = *root
	node := *root
	for bit := 0; bit < prefix.Bits(); bit++ {
		direction := prefixBit(prefix.Addr(), bit)
		directions[bit] = direction
		node = node.child[direction]
		if node == nil {
			return
		}
		nodes[bit+1] = node
	}
	if !node.set || node.value != expected {
		return
	}
	node.set = false
	var zero T
	node.value = zero
	for depth := prefix.Bits(); depth > 0; depth-- {
		node = nodes[depth]
		if node.set || node.child[0] != nil || node.child[1] != nil {
			break
		}
		nodes[depth-1].child[directions[depth-1]] = nil
	}
	rootNode := *root
	if rootNode != nil && !rootNode.set && rootNode.child[0] == nil && rootNode.child[1] == nil {
		*root = nil
	}
}

func (t *prefixTable[T]) ReplaceValue(value T, prefixes []netip.Prefix) error {
	normalized, err := normalizePrefixes(prefixes)
	if err != nil {
		return err
	}
	t.replaceNormalizedValue(value, normalized)
	return nil
}

func (t *prefixTable[T]) replaceNormalizedValue(value T, prefixes []netip.Prefix) {
	t.mu.Lock()
	for prefix := range t.byValue[value] {
		t.removePrefixLocked(prefix, value)
	}
	delete(t.byValue, value)
	for _, prefix := range prefixes {
		t.insertLocked(prefix, value)
	}
	t.mu.Unlock()
}

func (t *prefixTable[T]) RemoveValue(value T) {
	t.mu.Lock()
	for prefix := range t.byValue[value] {
		t.removePrefixLocked(prefix, value)
	}
	delete(t.byValue, value)
	t.mu.Unlock()
}

type inboundPacketPolicy struct {
	requireSourceRoute         bool
	sources                    []netip.Prefix
	destinations               []connectip.Route
	allowLinkLocal             bool
	allowUninspectableFragment bool
}

func newInboundPacketPolicy(config RawPeerConfig) (*inboundPacketPolicy, error) {
	if len(config.InboundSources) > maxRawPolicyEntries || len(config.InboundRoutes) > maxRawPolicyEntries ||
		len(config.InboundSources)+len(config.InboundRoutes) > maxRawPolicyEntries {
		return nil, ErrPolicyLimit
	}
	sources, err := normalizePrefixes(config.InboundSources)
	if err != nil {
		return nil, err
	}
	destinations, err := normalizeInboundRoutes(config.InboundRoutes)
	if err != nil {
		return nil, err
	}
	return &inboundPacketPolicy{
		requireSourceRoute:         config.RequireSourceRoute,
		sources:                    sources,
		destinations:               destinations,
		allowLinkLocal:             config.AllowLinkLocal,
		allowUninspectableFragment: config.AllowUninspectableFragments,
	}, nil
}

func normalizeInboundRoutes(routes []RawInboundRoute) ([]connectip.Route, error) {
	destinations := make([]connectip.Route, 0, len(routes))
	seen := make(map[RawInboundRoute]struct{}, len(routes))
	for _, route := range routes {
		prefix, err := normalizePrefix(route.Prefix)
		if err != nil {
			return nil, ErrInvalidRoute
		}
		route.Prefix = prefix
		if _, ok := seen[route]; ok {
			continue
		}
		seen[route] = struct{}{}
		start, end := prefixRange(prefix)
		destinations = append(destinations, connectip.Route{Start: start, End: end, Protocol: route.Protocol})
	}
	return destinations, nil
}

func prefixRange(prefix netip.Prefix) (netip.Addr, netip.Addr) {
	prefix = prefix.Masked()
	start := prefix.Addr()
	if start.Is4() {
		end := start.As4()
		for bit := prefix.Bits(); bit < 32; bit++ {
			end[bit/8] |= 1 << (7 - uint(bit%8))
		}
		return start, netip.AddrFrom4(end)
	}
	end := start.As16()
	for bit := prefix.Bits(); bit < 128; bit++ {
		end[bit/8] |= 1 << (7 - uint(bit%8))
	}
	return start, netip.AddrFrom16(end)
}

type rawPolicies struct {
	snapshotMu     sync.RWMutex
	outboundRoutes prefixTable[transport.PeerID]
	inbound        map[transport.PeerID]*inboundPacketPolicy
}

type preparedRawPolicy struct {
	outbound []netip.Prefix
	inbound  *inboundPacketPolicy
}

func prepareRawPolicy(config RawPeerConfig) (*preparedRawPolicy, error) {
	// A bidirectional policy can use the full prefix budget plus one
	// destination route for each IP family.
	extraRoutes := 0
	if config.RequireSourceRoute {
		extraRoutes = min(len(config.InboundRoutes), 2)
	}
	if len(config.OutboundRoutes)+len(config.InboundSources)+len(config.InboundRoutes)-extraRoutes > maxRawPolicyEntries {
		return nil, ErrPolicyLimit
	}
	routes, err := normalizePrefixes(config.OutboundRoutes)
	if err != nil {
		return nil, err
	}
	inbound, err := newInboundPacketPolicy(config)
	if err != nil {
		return nil, err
	}
	return &preparedRawPolicy{outbound: routes, inbound: inbound}, nil
}

func (p *rawPolicies) installPreparedPeer(id transport.PeerID, prepared *preparedRawPolicy) {
	p.snapshotMu.Lock()
	defer p.snapshotMu.Unlock()
	p.outboundRoutes.replaceNormalizedValue(id, prepared.outbound)
	if p.inbound == nil {
		p.inbound = make(map[transport.PeerID]*inboundPacketPolicy)
	}
	p.inbound[id] = prepared.inbound
}

func (p *rawPolicies) outboundConflict(id transport.PeerID, prepared *preparedRawPolicy) (netip.Prefix, bool) {
	p.snapshotMu.RLock()
	defer p.snapshotMu.RUnlock()
	for _, prefix := range prepared.outbound {
		owner, ok := p.outboundRoutes.exact(prefix)
		if ok && owner != id {
			return prefix, true
		}
	}
	return netip.Prefix{}, false
}

func (p *rawPolicies) setPeer(id transport.PeerID, config RawPeerConfig) error {
	prepared, err := prepareRawPolicy(config)
	if err != nil {
		return err
	}
	p.installPreparedPeer(id, prepared)
	return nil
}

func (p *rawPolicies) removePeer(id transport.PeerID) {
	p.snapshotMu.Lock()
	p.outboundRoutes.RemoveValue(id)
	delete(p.inbound, id)
	p.snapshotMu.Unlock()
}

func (p *rawPolicies) route(destination netip.Addr) (transport.PeerID, bool) {
	p.snapshotMu.RLock()
	id, ok := p.outboundRoutes.lookup(destination)
	p.snapshotMu.RUnlock()
	return id, ok
}

func (p *rawPolicies) permitsPacket(id transport.PeerID, info connectip.PacketInfo) bool {
	p.snapshotMu.RLock()
	defer p.snapshotMu.RUnlock()
	policy := p.inbound[id]
	if !p.permitsSourceLocked(policy, id, info.Source) {
		return false
	}
	return connectip.CheckPacketPolicy(info, connectip.PacketPolicy{
		EnforceDestination:         true,
		AllowedDestinations:        policy.destinations,
		RejectInvalidSource:        true,
		RejectLinkLocal:            !policy.allowLinkLocal,
		AllowUninspectableFragment: policy.allowUninspectableFragment,
	}) == nil
}

func (p *rawPolicies) permitsSource(id transport.PeerID, source netip.Addr) bool {
	p.snapshotMu.RLock()
	defer p.snapshotMu.RUnlock()
	return p.permitsSourceLocked(p.inbound[id], id, source)
}

func (p *rawPolicies) permitsSourceLocked(policy *inboundPacketPolicy, id transport.PeerID, source netip.Addr) bool {
	if policy == nil {
		return false
	}
	if policy.requireSourceRoute {
		owner, ok := p.outboundRoutes.lookup(source)
		if !ok || owner != id {
			return false
		}
		if len(policy.sources) == 0 {
			return true
		}
	}
	return connectip.AddressInPrefixes(source, policy.sources)
}
