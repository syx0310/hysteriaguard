// SPDX-License-Identifier: MIT

package hysteria

import (
	"context"
	"fmt"
	"math"
	"math/bits"
	randv2 "math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport"
)

const (
	ddnsResolveTimeout         = 5 * time.Second
	ddnsCachedAddrsMaxAge      = 3 * time.Second
	ddnsLivenessEchoThreshold  = 8 * time.Second
	ddnsUnansweredTXThreshold  = 10 * time.Second
	ddnsImmediateCheckCooldown = 5 * time.Second
)

// DDNSReresolveResult reports the outcome of an explicit endpoint re-resolution
// for one dialing peer.
type DDNSReresolveResult struct {
	PeerID       string `json:"peer_id"`
	Endpoint     string `json:"endpoint"`
	PreviousAddr string `json:"previous_addr,omitempty"`
	ResolvedAddr string `json:"resolved_addr,omitempty"`
	Switched     bool   `json:"switched"`
	Error        string `json:"error,omitempty"`
}

type peerDDNSState struct {
	lastResolvedAddr       netip.AddrPort
	lastResolvedAt         time.Time
	lastError              string
	cachedAddrs            []netip.AddrPort
	cachedEndpoint         config.HostPort
	cachedAt               time.Time
	lastImmediateTriggerAt time.Time
	pendingWakeCheck       bool
}

func (p *managedPeer) notifyDDNSConfigChanged() {
	if p == nil || p.ddnsWake == nil {
		return
	}
	select {
	case p.ddnsWake <- struct{}{}:
	default:
	}
}

func (p *managedPeer) requestImmediateDDNSCheck(now time.Time) {
	if p == nil || p.ddnsWake == nil {
		return
	}
	p.mu.Lock()
	if !p.ddns.lastImmediateTriggerAt.IsZero() && now.Sub(p.ddns.lastImmediateTriggerAt) < ddnsImmediateCheckCooldown {
		p.mu.Unlock()
		return
	}
	p.ddns.lastImmediateTriggerAt = now
	p.ddns.pendingWakeCheck = true
	p.mu.Unlock()
	select {
	case p.ddnsWake <- struct{}{}:
	default:
	}
}

func (p *managedPeer) consumePendingDDNSWakeCheck() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	pending := p.ddns.pendingWakeCheck
	p.ddns.pendingWakeCheck = false
	p.mu.Unlock()
	return pending
}

func (p *managedPeer) takeCachedDDNSAddrs(now time.Time, endpoint config.HostPort) []netip.AddrPort {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.ddns.cachedAddrs) == 0 {
		return nil
	}
	addrs := p.ddns.cachedAddrs
	cachedEndpoint := p.ddns.cachedEndpoint
	cachedAt := p.ddns.cachedAt
	p.ddns.cachedAddrs = nil
	p.ddns.cachedEndpoint = config.HostPort{}
	p.ddns.cachedAt = time.Time{}
	if cachedEndpoint != endpoint {
		return nil
	}
	if !cachedAt.IsZero() && now.Sub(cachedAt) > ddnsCachedAddrsMaxAge {
		return nil
	}
	return addrs
}

func (m *Manager) clockNow() time.Time {
	if m != nil && m.options.Clock != nil {
		return m.options.Clock()
	}
	return time.Now()
}

// resolvePeerEndpoint resolves endpoint with an optional per-lookup timeout
// while distinguishing genuine DNS timeouts/errors from parent-context teardown.
func (m *Manager) resolvePeerEndpoint(parentCtx context.Context, timeout time.Duration, peer *managedPeer, endpoint config.HostPort) ([]netip.AddrPort, error) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	isDomain := endpoint.IsDomain()
	if isDomain && peer != nil {
		peer.metrics.ddnsResolutions.Add(1)
	}
	lookupCtx := parentCtx
	var cancel context.CancelFunc
	if timeout > 0 {
		lookupCtx, cancel = context.WithTimeout(parentCtx, timeout)
		defer cancel()
	}
	addresses, err := m.resolveEndpoint(lookupCtx, endpoint)
	if !isDomain || peer == nil {
		return addresses, err
	}
	now := m.clockNow()
	if err != nil {
		// Record failures whenever the parent session/request context is still
		// alive (including when the per-lookup timeout expired).
		if parentCtx.Err() == nil {
			peer.metrics.ddnsFailures.Add(1)
			peer.mu.Lock()
			peer.ddns.lastError = err.Error()
			peer.mu.Unlock()
		}
		return nil, err
	}
	if len(addresses) > 0 {
		peer.mu.Lock()
		if !peer.removed && peer.spec.Endpoint() == endpoint {
			peer.ddns.lastResolvedAddr = addresses[0]
			peer.ddns.lastResolvedAt = now
			peer.ddns.lastError = ""
		}
		peer.mu.Unlock()
	}
	return addresses, nil
}

func (m *Manager) jitterDDNSInterval(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	// Uniform factor in [0.9, 1.1) so multiple peers do not synchronize DNS queries.
	const parts = uint64(1_000_000)
	factor := uint64(900_000) + randv2.Uint64N(200_000)
	high, low := bits.Mul64(uint64(base), factor)
	value, _ := bits.Div64(high, low, parts)
	if value > math.MaxInt64 {
		return time.Duration(math.MaxInt64)
	}
	if value == 0 {
		return base
	}
	return time.Duration(value)
}

func parseNetAddrPort(raw string) (netip.AddrPort, bool) {
	if raw == "" {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(raw)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().WithZone("").Unmap(), ap.Port()), true
}

func (a *activeSession) remoteAddrString() string {
	if a == nil {
		return ""
	}
	if ptr := a.remoteAddrPtr.Load(); ptr != nil {
		return *ptr
	}
	return a.lastRemoteAddr
}

func (a *activeSession) localAddrString() string {
	if a == nil {
		return ""
	}
	if ptr := a.localAddrPtr.Load(); ptr != nil {
		return *ptr
	}
	return a.lastLocalAddr
}

func (a *activeSession) remoteAddrPort() (netip.AddrPort, bool) {
	return parseNetAddrPort(a.remoteAddrString())
}

func (a *activeSession) sendDDNSLivenessEcho() {
	if a == nil || a.ctx.Err() != nil {
		return
	}
	seq := uint16(a.pmtuSeq.Add(1))
	nonce := uint64(a.clockNow().UnixNano())
	probe := buildPMTUProbeEcho(
		pmtuProbeFallbackClient,
		pmtuProbeFallbackServer,
		icmpv6TypeEchoRequest,
		seq,
		nonce,
		pmtuProbeHeaderLen,
	)
	_ = a.sendControlPacket(probe)
}

func (a *activeSession) watchDDNS() {
	if a == nil || a.server || a.peer == nil {
		return
	}
	for {
		a.peer.mu.Lock()
		spec := a.peer.spec
		removed := a.peer.removed
		dialSeq := a.peer.dialSeq
		incarnation := a.peer.config.Incarnation
		a.peer.mu.Unlock()
		if removed || incarnation != a.incarnation {
			return
		}
		endpoint := spec.Endpoint()
		if !endpoint.IsDomain() {
			return
		}
		interval := spec.DDNSInterval()
		if interval <= 0 {
			// Polling is disabled; wait only for session teardown or a live
			// ReloadConfig notification that re-enables DDNSInterval.
			select {
			case <-a.ctx.Done():
				return
			case <-a.session.Done():
				return
			case <-a.peer.ddnsWake:
				_ = a.peer.consumePendingDDNSWakeCheck()
				continue
			}
		}

		wait := a.manager.jitterDDNSInterval(interval)
		timer := time.NewTimer(wait)
		runCheck := false
		select {
		case <-a.ctx.Done():
			timer.Stop()
			return
		case <-a.session.Done():
			timer.Stop()
			return
		case <-timer.C:
			_ = a.peer.consumePendingDDNSWakeCheck()
			runCheck = true
		case <-a.peer.ddnsWake:
			timer.Stop()
			runCheck = a.peer.consumePendingDDNSWakeCheck()
		}
		if !runCheck {
			continue
		}
		if a.checkDDNSOnce(endpoint, dialSeq) {
			return
		}
	}
}

func (a *activeSession) checkDDNSOnce(endpoint config.HostPort, observedDialSeq uint64) (switched bool) {
	timeout := ddnsResolveTimeout
	if hs := a.run.spec.transport.HandshakeTimeout(); hs > 0 && hs < timeout {
		timeout = hs
	}
	addrs, err := a.manager.resolvePeerEndpoint(a.ctx, timeout, a.peer, endpoint)
	if err != nil {
		if a.ctx.Err() == nil {
			a.manager.logger.Debug("DDNS endpoint resolution failed; keeping active session",
				"peer_id", encodeTransportPeerID(a.peer.id),
				"endpoint", endpoint.String(),
				"error", err,
			)
		}
		return false
	}
	if len(addrs) == 0 {
		return false
	}
	target := addrs[0]
	current, ok := a.remoteAddrPort()
	if !ok || current == target {
		return false
	}
	now := a.clockNow()
	a.peer.mu.Lock()
	if a.peer.removed || a.peer.config.Incarnation != a.incarnation || a.peer.active != a ||
		a.peer.dialSeq != observedDialSeq || a.peer.spec.Endpoint() != endpoint || a.peer.spec.DDNSInterval() <= 0 {
		a.peer.mu.Unlock()
		return false
	}
	a.peer.ddns.cachedAddrs = slices.Clone(addrs)
	a.peer.ddns.cachedEndpoint = endpoint
	a.peer.ddns.cachedAt = now
	a.peer.dialSettingsChanged()
	a.peer.mu.Unlock()

	a.peer.metrics.ddnsSwitches.Add(1)
	a.manager.logger.Info("DDNS endpoint address changed; reconnecting",
		"peer_id", encodeTransportPeerID(a.peer.id),
		"endpoint", endpoint.String(),
		"previous_remote", current.String(),
		"resolved_remote", target.String(),
	)
	a.cancel()
	return true
}

// ReresolvePeers immediately resolves hostname endpoints for matching dial
// peers and triggers reconnection when the primary resolved IP changed or force
// is set. An empty peerFilter targets all hostname-backed dial peers.
func (m *Manager) ReresolvePeers(ctx context.Context, peerFilter string, force bool) ([]DDNSReresolveResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.closing || m.terminal {
		m.mu.Unlock()
		return nil, transport.ErrClosed
	}
	if !m.running {
		m.mu.Unlock()
		return nil, transport.ErrNotRunning
	}
	type candidate struct {
		peer      *managedPeer
		encodedID string
		spec      config.ResolvedPeer
	}
	var matched []candidate
	filter := strings.TrimSpace(peerFilter)
	for _, peer := range m.peers {
		encoded := encodeTransportPeerID(peer.id)
		peer.mu.Lock()
		spec := peer.spec
		removed := peer.removed
		peer.mu.Unlock()
		if removed {
			continue
		}
		if filter != "" {
			if encoded == filter || strings.HasPrefix(encoded, filter) {
				matched = append(matched, candidate{peer: peer, encodedID: encoded, spec: spec})
			}
			continue
		}
		if spec.Role() == config.RoleDial && spec.Endpoint().IsDomain() {
			matched = append(matched, candidate{peer: peer, encodedID: encoded, spec: spec})
		}
	}
	m.mu.Unlock()

	slices.SortFunc(matched, func(a, b candidate) int {
		return strings.Compare(a.encodedID, b.encodedID)
	})

	if filter != "" {
		if len(matched) == 0 {
			return nil, fmt.Errorf("%w: %s", transport.ErrUnknownPeer, filter)
		}
		if len(matched) > 1 && matched[0].encodedID != filter {
			return nil, fmt.Errorf("ambiguous peer prefix %q matches %d peers", filter, len(matched))
		}
	}

	results := make([]DDNSReresolveResult, 0, len(matched))
	for _, item := range matched {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		endpoint := item.spec.Endpoint()
		if item.spec.Role() != config.RoleDial || !endpoint.IsDomain() {
			return nil, fmt.Errorf("peer %s does not use a hostname Endpoint", item.encodedID)
		}

		item.peer.mu.Lock()
		active := item.peer.active
		prevResolved := item.peer.ddns.lastResolvedAddr
		observedSeq := item.peer.dialSeq
		observedInc := item.peer.config.Incarnation
		removed := item.peer.removed
		item.peer.mu.Unlock()
		if removed {
			continue
		}

		prevAddr := ""
		var currentAddr netip.AddrPort
		hasActiveAddr := false
		if active != nil {
			if ap, ok := active.remoteAddrPort(); ok {
				currentAddr = ap
				hasActiveAddr = true
				prevAddr = ap.String()
			}
		}
		if prevAddr == "" && prevResolved.IsValid() {
			prevAddr = prevResolved.String()
		}

		addrs, err := m.resolvePeerEndpoint(ctx, ddnsResolveTimeout, item.peer, endpoint)
		if err != nil {
			results = append(results, DDNSReresolveResult{
				PeerID:       item.encodedID,
				Endpoint:     endpoint.String(),
				PreviousAddr: prevAddr,
				Error:        err.Error(),
			})
			continue
		}
		target := addrs[0]
		isDormant := item.peer.dormant.Load()
		ipChanged := (hasActiveAddr && currentAddr != target) || (!hasActiveAddr && prevResolved.IsValid() && prevResolved != target)
		// Do not wake a dormant peer when force is false and its address did not change.
		shouldReconnect := force || ipChanged || (active == nil && !isDormant)
		switched := false
		if shouldReconnect {
			now := m.clockNow()
			item.peer.mu.Lock()
			stillSameAttempt := !item.peer.removed &&
				item.peer.config.Incarnation == observedInc &&
				item.peer.dialSeq == observedSeq &&
				item.peer.spec.Endpoint() == endpoint
			if stillSameAttempt {
				item.peer.ddns.cachedAddrs = slices.Clone(addrs)
				item.peer.ddns.cachedEndpoint = endpoint
				item.peer.ddns.cachedAt = now
				item.peer.dialSettingsChanged()
				if hasActiveAddr && currentAddr != target {
					item.peer.metrics.ddnsSwitches.Add(1)
				}
				if active != nil && (force || currentAddr != target) {
					switched = true
				} else if active == nil {
					switched = true
				}
			}
			item.peer.mu.Unlock()
			if switched && active != nil {
				active.cancel()
			}
		}
		results = append(results, DDNSReresolveResult{
			PeerID:       item.encodedID,
			Endpoint:     endpoint.String(),
			PreviousAddr: prevAddr,
			ResolvedAddr: target.String(),
			Switched:     switched,
		})
	}
	return results, nil
}
