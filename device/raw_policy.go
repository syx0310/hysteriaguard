/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 HysteriaGuard Authors. All Rights Reserved.
 */

package device

import (
	"errors"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/transport"
)

var ErrInvalidPrefix = errors.New("invalid IP prefix")

type prefixNode[T comparable] struct {
	child [2]*prefixNode[T]
	value T
	set   bool
}

// prefixTable is a straightforward generic radix trie. It intentionally does
// not reuse AllowedIPs' Peer pointers: raw transport routes and source
// authorization have separate ownership and cannot widen one another.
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
	if addr.Is4In6() {
		if bits < 96 {
			return netip.Prefix{}, ErrInvalidPrefix
		}
		addr = addr.Unmap()
		bits -= 96
	}
	if !addr.Is4() && !addr.Is6() {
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
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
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

type sourcePolicy struct {
	prefixes prefixTable[struct{}]
}

func newSourcePolicy(prefixes []netip.Prefix) (*sourcePolicy, error) {
	policy := new(sourcePolicy)
	for _, prefix := range prefixes {
		if err := policy.prefixes.Insert(prefix, struct{}{}); err != nil {
			return nil, err
		}
	}
	return policy, nil
}

func (p *sourcePolicy) permits(addr netip.Addr) bool {
	if p == nil {
		return false
	}
	_, ok := p.prefixes.lookup(addr)
	return ok
}

type rawPolicies struct {
	snapshotMu     sync.RWMutex
	outboundRoutes prefixTable[transport.PeerID]
	inboundMu      sync.RWMutex
	inbound        map[transport.PeerID]*sourcePolicy
}

type preparedRawPolicy struct {
	outbound []netip.Prefix
	inbound  *sourcePolicy
}

func prepareRawPolicy(outbound, inbound []netip.Prefix) (*preparedRawPolicy, error) {
	routes, err := normalizePrefixes(outbound)
	if err != nil {
		return nil, err
	}
	sources, err := newSourcePolicy(inbound)
	if err != nil {
		return nil, err
	}
	return &preparedRawPolicy{outbound: routes, inbound: sources}, nil
}

func (p *rawPolicies) installPreparedPeer(id transport.PeerID, prepared *preparedRawPolicy) {
	p.snapshotMu.Lock()
	defer p.snapshotMu.Unlock()
	p.outboundRoutes.replaceNormalizedValue(id, prepared.outbound)
	p.inboundMu.Lock()
	if p.inbound == nil {
		p.inbound = make(map[transport.PeerID]*sourcePolicy)
	}
	p.inbound[id] = prepared.inbound
	p.inboundMu.Unlock()
}

func (p *rawPolicies) setPeer(id transport.PeerID, outbound, inbound []netip.Prefix) error {
	prepared, err := prepareRawPolicy(outbound, inbound)
	if err != nil {
		return err
	}
	p.installPreparedPeer(id, prepared)
	return nil
}

func (p *rawPolicies) setOutbound(id transport.PeerID, prefixes []netip.Prefix) error {
	normalized, err := normalizePrefixes(prefixes)
	if err != nil {
		return err
	}
	p.snapshotMu.Lock()
	p.outboundRoutes.replaceNormalizedValue(id, normalized)
	p.snapshotMu.Unlock()
	return nil
}

func (p *rawPolicies) setInbound(id transport.PeerID, prefixes []netip.Prefix) error {
	sources, err := newSourcePolicy(prefixes)
	if err != nil {
		return err
	}
	p.snapshotMu.Lock()
	p.inboundMu.Lock()
	if p.inbound == nil {
		p.inbound = make(map[transport.PeerID]*sourcePolicy)
	}
	p.inbound[id] = sources
	p.inboundMu.Unlock()
	p.snapshotMu.Unlock()
	return nil
}

func (p *rawPolicies) removePeer(id transport.PeerID) {
	p.snapshotMu.Lock()
	p.outboundRoutes.RemoveValue(id)
	p.inboundMu.Lock()
	delete(p.inbound, id)
	p.inboundMu.Unlock()
	p.snapshotMu.Unlock()
}

func (p *rawPolicies) route(destination netip.Addr) (transport.PeerID, bool) {
	p.snapshotMu.RLock()
	id, ok := p.outboundRoutes.lookup(destination)
	p.snapshotMu.RUnlock()
	return id, ok
}

func (p *rawPolicies) permitsSource(id transport.PeerID, source netip.Addr) bool {
	p.snapshotMu.RLock()
	p.inboundMu.RLock()
	policy := p.inbound[id]
	p.inboundMu.RUnlock()
	permitted := policy.permits(source)
	p.snapshotMu.RUnlock()
	return permitted
}
