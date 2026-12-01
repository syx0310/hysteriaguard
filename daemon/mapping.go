// SPDX-License-Identifier: MIT

package daemon

import (
	"bytes"
	"errors"
	"net/netip"
	"sort"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/device"
	"github.com/syx0310/hysteriaguard/transport"
)

var ErrNilResolvedConfig = errors.New("nil resolved configuration")

// PeerCatalog is the complete raw-device policy snapshot for one resolved
// configuration. Values are cloned whenever they cross the daemon boundary.
type PeerCatalog map[transport.PeerID]device.RawPeerConfig

// MapPeers uses each peer’s AllowedIPs for outbound routing and authenticated source lookup.
func MapPeers(resolved *config.ResolvedConfig) (PeerCatalog, error) {
	if resolved == nil {
		return nil, ErrNilResolvedConfig
	}
	peers := resolved.Peers()
	catalog := make(PeerCatalog, len(peers))
	for _, peer := range peers {
		id := transport.PeerID(peer.PeerID())
		allowed := peer.AllowedIPs()
		var ipv4, ipv6 bool
		for _, prefix := range allowed {
			if prefix.Addr().Is4() {
				ipv4 = true
			} else {
				ipv6 = true
			}
		}
		var destinations []device.RawInboundRoute
		if ipv4 {
			destinations = append(destinations, device.RawInboundRoute{Prefix: netip.PrefixFrom(netip.IPv4Unspecified(), 0)})
		}
		if ipv6 {
			destinations = append(destinations, device.RawInboundRoute{Prefix: netip.PrefixFrom(netip.IPv6Unspecified(), 0)})
		}
		catalog[id] = device.RawPeerConfig{
			Transport:                   transport.PeerConfig{TxQueueBytes: peer.QueueBytes()},
			OutboundRoutes:              allowed,
			RequireSourceRoute:          true,
			AllowLinkLocal:              peer.AllowLinkLocal(),
			AllowUninspectableFragments: peer.AllowUninspectableFragments(),
			InboundRoutes:               destinations,
		}
	}
	return catalog, nil
}

func cloneCatalog(source PeerCatalog) PeerCatalog {
	clone := make(PeerCatalog, len(source))
	for id, peer := range source {
		peer.OutboundRoutes = append([]netip.Prefix(nil), peer.OutboundRoutes...)
		peer.InboundSources = append([]netip.Prefix(nil), peer.InboundSources...)
		peer.InboundRoutes = append([]device.RawInboundRoute(nil), peer.InboundRoutes...)
		clone[id] = peer
	}
	return clone
}

func sortedPeerIDs(catalog PeerCatalog) []transport.PeerID {
	ids := make([]transport.PeerID, 0, len(catalog))
	for id := range catalog {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		return bytes.Compare(ids[i][:], ids[j][:]) < 0
	})
	return ids
}
