package session

import (
	"fmt"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
)

const (
	DefaultMaxDatagramBytes             = connectip.DefaultMaxIPDatagramBytes
	DefaultMaxPacketBytes               = DefaultMaxDatagramBytes - 1 // Context ID 0 uses one byte.
	DefaultMaxIPv6ExtensionHeaders      = 16
	DefaultMaxHeaderBytes               = 16 << 10
	DefaultMaxPendingSessions           = 64
	DefaultMaxPendingCapsules           = 16
	DefaultMaxConcurrentAuthentications = 64
)

// Absolute limits bound allocations even when callers construct Limits
// directly instead of going through the configuration package.
const (
	AbsoluteMaxDatagramBytes             = connectip.DefaultMaxIPDatagramBytes
	AbsoluteMaxPacketBytes               = AbsoluteMaxDatagramBytes - 1
	AbsoluteMaxIPv6ExtensionHeaders      = 64
	AbsoluteMaxHeaderBytes               = 64 << 10
	AbsoluteMaxPendingSessions           = 1024
	AbsoluteMaxPendingCapsules           = 64
	AbsoluteMaxConcurrentAuthentications = 1024
)

// Limits contains fail-safe allocation and parser bounds. A completely zero
// value selects DefaultLimits. Partially populated values are rejected so a
// missing bound cannot silently become unlimited.
type Limits struct {
	Metadata                     connectip.MetadataLimits
	Capsule                      connectip.CapsuleLimits
	MaxDatagramBytes             int
	MaxPacketBytes               int
	MaxIPv6ExtensionHeaders      int
	MaxHeaderBytes               int
	MaxPendingSessions           int
	MaxPendingCapsules           int
	MaxConcurrentAuthentications int
}

func DefaultLimits() Limits {
	return Limits{
		Metadata:                     connectip.DefaultMetadataLimits(),
		Capsule:                      connectip.DefaultCapsuleLimits(),
		MaxDatagramBytes:             DefaultMaxDatagramBytes,
		MaxPacketBytes:               DefaultMaxPacketBytes,
		MaxIPv6ExtensionHeaders:      DefaultMaxIPv6ExtensionHeaders,
		MaxHeaderBytes:               DefaultMaxHeaderBytes,
		MaxPendingSessions:           DefaultMaxPendingSessions,
		MaxPendingCapsules:           DefaultMaxPendingCapsules,
		MaxConcurrentAuthentications: DefaultMaxConcurrentAuthentications,
	}
}

func (l Limits) Validate() error {
	if l.MaxDatagramBytes <= 0 || l.MaxPacketBytes <= 0 || l.MaxPacketBytes > l.MaxDatagramBytes-1 {
		return fmt.Errorf("session limits: packet and datagram bounds are inconsistent")
	}
	if l.MaxIPv6ExtensionHeaders < 0 || l.MaxHeaderBytes <= 0 || l.MaxPendingSessions <= 0 || l.MaxPendingCapsules <= 0 || l.MaxConcurrentAuthentications <= 0 {
		return fmt.Errorf("session limits: non-positive parser or queue bound")
	}
	if l.MaxDatagramBytes > AbsoluteMaxDatagramBytes || l.MaxPacketBytes > AbsoluteMaxPacketBytes ||
		l.MaxIPv6ExtensionHeaders > AbsoluteMaxIPv6ExtensionHeaders || l.MaxHeaderBytes > AbsoluteMaxHeaderBytes ||
		l.MaxPendingSessions > AbsoluteMaxPendingSessions || l.MaxPendingCapsules > AbsoluteMaxPendingCapsules ||
		l.MaxConcurrentAuthentications > AbsoluteMaxConcurrentAuthentications {
		return fmt.Errorf("session limits: parser or queue bound exceeds the implementation maximum")
	}
	if err := l.Metadata.Validate(); err != nil {
		return fmt.Errorf("session limits: metadata: %w", err)
	}
	if err := l.Capsule.Validate(); err != nil {
		return fmt.Errorf("session limits: capsule: %w", err)
	}
	return nil
}

func normalizeLimits(l Limits) (Limits, error) {
	if l == (Limits{}) {
		l = DefaultLimits()
	}
	return l, l.Validate()
}
