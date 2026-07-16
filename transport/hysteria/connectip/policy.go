package connectip

import (
	"fmt"
	"net/netip"
)

type PacketPolicy struct {
	EnforceSource              bool
	AllowedSources             []netip.Prefix
	EnforceDestination         bool
	AllowedDestinations        []Route
	RejectInvalidSource        bool
	RejectLinkLocal            bool
	AllowUninspectableFragment bool
}

func CheckPacketPolicy(info PacketInfo, policy PacketPolicy) error {
	if policy.RejectInvalidSource && !IsValidUnicastSource(info.Source) {
		return fmt.Errorf("%w: invalid source address %s", ErrPolicyDenied, info.Source)
	}
	if policy.RejectLinkLocal && (isLinkLocal(info.Source) || isLinkLocal(info.Destination)) {
		return fmt.Errorf("%w: link-local traffic is not allowed", ErrPolicyDenied)
	}
	if policy.EnforceSource && !AddressInPrefixes(info.Source, policy.AllowedSources) {
		return fmt.Errorf("%w: source address %s is not allowed", ErrPolicyDenied, info.Source)
	}
	if !info.ProtocolHeaderInspectable && !policy.AllowUninspectableFragment {
		return fmt.Errorf("%w: fragmented packet protocol is not inspectable", ErrPolicyDenied)
	}
	if policy.EnforceDestination && !RouteAllowsPacket(info, policy.AllowedDestinations) {
		return fmt.Errorf("%w: destination %s protocol %d is not allowed", ErrPolicyDenied, info.Destination, info.Protocol)
	}
	return nil
}

func AddressInPrefixes(address netip.Addr, prefixes []netip.Prefix) bool {
	if !address.IsValid() || address.Zone() != "" {
		return false
	}
	for _, prefix := range prefixes {
		if prefix.IsValid() && prefix.Contains(address) {
			return true
		}
	}
	return false
}

func RouteAllowsPacket(info PacketInfo, routes []Route) bool {
	for _, route := range routes {
		if validateRoute(route) != nil || info.Destination.BitLen() != route.Start.BitLen() {
			continue
		}
		if info.Destination.Compare(route.Start) < 0 || info.Destination.Compare(route.End) > 0 {
			continue
		}
		if route.Protocol == 0 {
			return true
		}
		if !info.ProtocolHeaderInspectable {
			continue
		}
		if route.Protocol == info.Protocol || isICMP(info.Version, info.Protocol) {
			return true
		}
	}
	return false
}

func IsValidUnicastSource(address netip.Addr) bool {
	if !address.IsValid() || address.Zone() != "" || address.Is4In6() || address.IsUnspecified() || address.IsMulticast() || address.IsLoopback() {
		return false
	}
	return address != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func isLinkLocal(address netip.Addr) bool {
	return address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast()
}

func isICMP(version, protocol uint8) bool {
	return version == 4 && protocol == IPProtocolICMP || version == 6 && protocol == IPProtocolICMPv6
}
