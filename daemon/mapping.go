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

// MapPeers keeps routing and authorization directions deliberately separate.
// In particular, AllowedIPs never grant inbound source authority.
func MapPeers(resolved *config.ResolvedConfig) (PeerCatalog, error) {
	if resolved == nil {
		return nil, ErrNilResolvedConfig
	}
	peers := resolved.Peers()
	catalog := make(PeerCatalog, len(peers))
	for _, peer := range peers {
		id := transport.PeerID(peer.PeerID())
		assigned := peer.AssignedToPeer()
		sources := peer.SourceIPs()
		if len(assigned) != 0 {
			sources = intersectPrefixSets(sources, assigned)
		}
		routesToPeer := peer.RoutesToPeer()
		inboundRoutes := make([]device.RawInboundRoute, len(routesToPeer))
		for index, prefix := range routesToPeer {
			inboundRoutes[index] = device.RawInboundRoute{Prefix: prefix, Protocol: 0}
		}
		catalog[id] = device.RawPeerConfig{
			Transport: transport.PeerConfig{
				TxQueueBytes: peer.QueueBytes(),
			},
			OutboundRoutes:              peer.AllowedIPs(),
			InboundSources:              sources,
			InboundRoutes:               inboundRoutes,
			AllowLinkLocal:              peer.AllowLinkLocal(),
			AllowUninspectableFragments: peer.AllowUninspectableFragments(),
		}
	}
	return catalog, nil
}

func intersectPrefixSets(first, second []netip.Prefix) []netip.Prefix {
	result := make([]netip.Prefix, 0, len(first))
	seen := make(map[netip.Prefix]struct{})
	for _, left := range first {
		left = left.Masked()
		for _, right := range second {
			right = right.Masked()
			if left.Addr().BitLen() != right.Addr().BitLen() {
				continue
			}
			var intersection netip.Prefix
			switch {
			case left.Contains(right.Addr()):
				intersection = right
			case right.Contains(left.Addr()):
				intersection = left
			default:
				continue
			}
			if _, exists := seen[intersection]; exists {
				continue
			}
			seen[intersection] = struct{}{}
			result = append(result, intersection)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if comparison := result[i].Addr().Compare(result[j].Addr()); comparison != 0 {
			return comparison < 0
		}
		return result[i].Bits() < result[j].Bits()
	})
	return result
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
