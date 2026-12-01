// SPDX-License-Identifier: MIT

// Package config loads the WireGuard-shaped TOML configuration used by
// HysteriaGuard. AllowedIPs and SourceIPs deliberately remain separate:
// AllowedIPs selects an outbound peer, while SourceIPs authorizes inbound
// source addresses from that peer.
package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	toml "github.com/pelletier/go-toml/v2"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/session"
)

const (
	CurrentVersion                 = 1
	DefaultMTU                     = 1280
	MaxConfigSize                  = 1 << 20
	DefaultQueueBytes              = 4 << 20
	DefaultMaxCapsuleBytes         = 64 << 10
	DefaultMaxCapsuleStateBytes    = 256 << 10
	DefaultMaxUnauthenticatedConns = 256
	DefaultAuthAttemptsPerSecond   = 128
	DefaultAuthBurst               = 256
	DefaultConnectIPPath           = "/.well-known/masque/ip/*/*/"
	MaxPeers                       = 4096
	MaxPrefixesPerPeer             = 4096
	MaxTotalPolicyPrefixes         = 16_384
	MaxInterfaceAddresses          = 256
	MinMTU                         = 1280
	MaxMTU                         = session.AbsoluteMaxPacketBytes
	MaxQueueBytes                  = 64 << 20
	// MaxTotalPeerQueueBytes bounds aggregate peer-owned TX backing storage.
	MaxTotalPeerQueueBytes         = 256 << 20
	MaxConfiguredCapsuleBytes      = 1 << 20
	MaxConfiguredCapsuleStateBytes = connectip.AbsoluteMaxCapsuleStateBytes
	MaxUnauthenticatedConnections  = 4096
	MaxAuthAttemptsPerSecond       = 100_000
	MaxAuthBurst                   = 100_000
	MaxSocketBufferBytes           = 64 << 20
)

type Role string

const (
	RoleDial   Role = "dial"
	RoleAccept Role = "accept"
)

type AuthProfile string

const (
	ProfileSecureMTLS      AuthProfile = "secure-mtls"
	ProfileMasqueradeToken AuthProfile = "masquerade-token"
)

type Config struct {
	Version   int             `toml:"Version"`
	Interface InterfaceConfig `toml:"Interface"`
	Transport TransportConfig `toml:"Transport"`
	Peers     []PeerConfig    `toml:"Peer"`
}

// InterfaceConfig mirrors the familiar WireGuard [Interface] table while
// replacing WireGuard keys and UDP listen fields with QUIC/TLS identity.
type InterfaceConfig struct {
	Salamander     SalamanderPassword `toml:"Salamander,omitempty"`
	Name           string             `toml:"Name"`
	Address        []string           `toml:"Address,omitempty"`
	MTU            int                `toml:"MTU,omitempty"`
	PeerID         string             `toml:"PeerID"`
	ListenAddress  string             `toml:"ListenAddress,omitempty"`
	AuthProfile    AuthProfile        `toml:"AuthProfile,omitempty"`
	TLSCertificate string             `toml:"TLSCertificate,omitempty"`
	TLSPrivateKey  string             `toml:"TLSPrivateKey,omitempty"`
	ClientCA       string             `toml:"ClientCA,omitempty"`
	MasqueradeURL  string             `toml:"MasqueradeURL,omitempty"`
	FwMark         uint32             `toml:"FwMark,omitempty"`
	BindInterface  string             `toml:"BindInterface,omitempty"`
}

type TransportConfig struct {
	HandshakeTimeout              Duration `toml:"HandshakeTimeout"`
	IdleTimeout                   Duration `toml:"IdleTimeout"`
	KeepAlive                     Duration `toml:"KeepAlive"`
	DisableKeepAlive              bool     `toml:"DisableKeepAlive,omitempty"`
	DisablePMTUD                  bool     `toml:"DisablePMTUD,omitempty"`
	IgnoreClientBandwidth         bool     `toml:"IgnoreClientBandwidth,omitempty"`
	QueueBytes                    int      `toml:"QueueBytes,omitempty"`
	InboundQueueBytes             int      `toml:"InboundQueueBytes,omitempty"`
	MaxCapsuleBytes               int      `toml:"MaxCapsuleBytes,omitempty"`
	MaxCapsuleStateBytes          int      `toml:"MaxCapsuleStateBytes,omitempty"`
	MaxUnauthenticatedConnections int      `toml:"MaxUnauthenticatedConnections,omitempty"`
	AuthAttemptsPerSecond         int      `toml:"AuthAttemptsPerSecond,omitempty"`
	AuthBurst                     int      `toml:"AuthBurst,omitempty"`
	ConnectIPPath                 string   `toml:"ConnectIPPath,omitempty"`
	SocketReceiveBytes            int      `toml:"SocketReceiveBytes,omitempty"`
	SocketSendBytes               int      `toml:"SocketSendBytes,omitempty"`
	MetricsListenAddress          string   `toml:"MetricsListenAddress,omitempty"`
	QLogDirectory                 string   `toml:"QLogDirectory,omitempty"`
}

// PeerConfig is a repeated [[Peer]] table. AllowedIPs has the same routing
// meaning users expect from WireGuard. SourceIPs is a separate authorization
// boundary and must never be inferred from AllowedIPs.
type PeerConfig struct {
	Salamander     SalamanderPassword `toml:"Salamander,omitempty"`
	PeerID         string             `toml:"PeerID"`
	Role           Role               `toml:"Role"`
	AuthProfile    AuthProfile        `toml:"AuthProfile"`
	Endpoint       string             `toml:"Endpoint,omitempty"`
	ServerName     string             `toml:"ServerName,omitempty"`
	CAFile         string             `toml:"CAFile,omitempty"`
	SPKIPin        string             `toml:"SPKIPin,omitempty"`
	TLSCertificate string             `toml:"TLSCertificate,omitempty"`
	TLSPrivateKey  string             `toml:"TLSPrivateKey,omitempty"`
	Token          SecretRef          `toml:"Token,omitempty"`
	AllowedIPs     []string           `toml:"AllowedIPs"`
	SourceIPs      []string           `toml:"SourceIPs"`
	// AssignedToPeer and RoutesToPeer are static values this endpoint sends.
	// AssignedByPeer and RoutesByPeer are the maximum static ceilings accepted
	// from the peer. Dynamic capsules may only narrow these ceilings.
	AssignedToPeer []string `toml:"AssignedToPeer,omitempty"`
	AssignedByPeer []string `toml:"AssignedByPeer,omitempty"`
	RoutesToPeer   []string `toml:"RoutesToPeer,omitempty"`
	RoutesByPeer   []string `toml:"RoutesByPeer,omitempty"`
	// These flags permit incoming capsules; they never authorize expansion
	// beyond AssignedByPeer or RoutesByPeer.
	AcceptDynamicAddressCapsules bool      `toml:"AcceptDynamicAddressCapsules,omitempty"`
	AcceptDynamicRouteCapsules   bool      `toml:"AcceptDynamicRouteCapsules,omitempty"`
	AllowLinkLocal               bool      `toml:"AllowLinkLocal,omitempty"`
	AllowUninspectableFragments  bool      `toml:"AllowUninspectableFragments,omitempty"`
	MaxTx                        Bandwidth `toml:"MaxTx,omitempty"`
	MaxRx                        Bandwidth `toml:"MaxRx,omitempty"`
	FallbackCongestion           string    `toml:"FallbackCongestion,omitempty"`
	BBRProfile                   string    `toml:"BBRProfile,omitempty"`
	DisableLossCompensation      bool      `toml:"DisableLossCompensation,omitempty"`
	QueueBytes                   int       `toml:"QueueBytes,omitempty"`
	ReconnectMin                 Duration  `toml:"ReconnectMin,omitempty"`
	ReconnectMax                 Duration  `toml:"ReconnectMax,omitempty"`
	DuplicateSessionPolicy       string    `toml:"DuplicateSessionPolicy,omitempty"`
}

func Load(data []byte) (*Config, error) {
	if len(data) > MaxConfigSize {
		return nil, fmt.Errorf("configuration exceeds %d bytes", MaxConfigSize)
	}
	decoder := toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields()
	var cfg Config
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode configuration: %w", err)
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func LoadFile(path string) (*Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, MaxConfigSize+1))
	if err != nil {
		return nil, err
	}
	return Load(data)
}

func Marshal(cfg *Config) ([]byte, error) {
	if cfg == nil {
		return nil, errors.New("nil configuration")
	}
	copy := *cfg
	copy.Peers = append([]PeerConfig(nil), cfg.Peers...)
	if err := copy.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	return toml.Marshal(&copy)
}

func (c *Config) NormalizeAndValidate() error {
	if c == nil {
		return errors.New("nil configuration")
	}
	if c.Version != CurrentVersion {
		return fmt.Errorf("Version must be %d", CurrentVersion)
	}
	if _, err := ParsePeerID(c.Interface.PeerID); err != nil {
		return fmt.Errorf("Interface.PeerID: %w", err)
	}
	if err := c.Interface.Salamander.validate(); err != nil {
		return fmt.Errorf("Interface.Salamander: %w", err)
	}
	if c.Interface.Name == "" {
		return errors.New("Interface.Name is required")
	}
	if c.Interface.MTU == 0 {
		c.Interface.MTU = DefaultMTU
	}
	if c.Interface.MTU < MinMTU || c.Interface.MTU > MaxMTU {
		return fmt.Errorf("Interface.MTU must be between %d and %d", MinMTU, MaxMTU)
	}
	if len(c.Interface.Address) > MaxInterfaceAddresses {
		return fmt.Errorf("Interface.Address must not contain more than %d entries", MaxInterfaceAddresses)
	}
	if err := validateAddresses("Interface.Address", c.Interface.Address); err != nil {
		return err
	}
	if err := c.Transport.normalizeAndValidate(c.Interface.MTU); err != nil {
		return err
	}
	if len(c.Peers) == 0 {
		return errors.New("configuration must contain at least one peer")
	}
	if len(c.Peers) > MaxPeers {
		return fmt.Errorf("configuration must not contain more than %d peers", MaxPeers)
	}

	seen := make(map[[32]byte]struct{}, len(c.Peers))
	allowedOwners := make(map[netip.Prefix]int)
	routeByOwners := make(map[netip.Prefix]int)
	var assignedOwners []assignedPrefixOwner
	totalPolicyPrefixes := 0
	totalPeerQueueBytes := uint64(0)
	acceptProfile := AuthProfile("")
	for i := range c.Peers {
		peer := &c.Peers[i]
		id, err := ParsePeerID(peer.PeerID)
		if err != nil {
			return fmt.Errorf("Peer[%d].PeerID: %w", i, err)
		}
		if _, ok := seen[id]; ok {
			return fmt.Errorf("Peer[%d].PeerID is duplicated", i)
		}
		seen[id] = struct{}{}
		if err := peer.normalizeAndValidate(i, c.Transport.QueueBytes, c.Interface.MTU); err != nil {
			return err
		}
		if uint64(peer.QueueBytes) > uint64(MaxTotalPeerQueueBytes)-totalPeerQueueBytes {
			return fmt.Errorf("combined Peer.QueueBytes must not exceed %d bytes", MaxTotalPeerQueueBytes)
		}
		totalPeerQueueBytes += uint64(peer.QueueBytes)
		totalPolicyPrefixes += peer.policyPrefixCount()
		if totalPolicyPrefixes > MaxTotalPolicyPrefixes {
			return fmt.Errorf("configuration must not contain more than %d policy prefixes", MaxTotalPolicyPrefixes)
		}
		if err := rejectCrossPeerDuplicates("AllowedIPs", i, peer.AllowedIPs, allowedOwners); err != nil {
			return err
		}
		if err := rejectCrossPeerDuplicates("RoutesByPeer", i, peer.RoutesByPeer, routeByOwners); err != nil {
			return err
		}
		for _, direction := range []struct {
			name   string
			values []string
		}{
			{name: "AssignedToPeer", values: peer.AssignedToPeer},
			{name: "AssignedByPeer", values: peer.AssignedByPeer},
		} {
			for _, value := range direction.values {
				prefix, _ := netip.ParsePrefix(value)
				prefix, _ = canonicalConfigPrefix(prefix)
				for _, existing := range assignedOwners {
					if prefixesOverlap(prefix, existing.prefix) {
						return fmt.Errorf("Peer[%d].%s overlaps assigned address %s from %s", i, direction.name, prefix, existing.owner)
					}
				}
				assignedOwners = append(assignedOwners, assignedPrefixOwner{
					prefix: prefix,
					owner:  fmt.Sprintf("Peer[%d].%s", i, direction.name),
				})
			}
		}
		if peer.Role == RoleAccept {
			if acceptProfile == "" {
				acceptProfile = peer.AuthProfile
			} else if acceptProfile != peer.AuthProfile {
				return errors.New("one listener cannot mix secure-mtls and masquerade-token accept peers")
			}
		}
	}
	if acceptProfile != "" {
		if err := c.Interface.validateListener(acceptProfile); err != nil {
			return err
		}
	} else if c.Interface.hasListenerConfiguration() {
		return errors.New("Interface listener fields are configured without an accept peer")
	}
	return nil
}

func (t *TransportConfig) normalizeAndValidate(mtu int) error {
	if t.HandshakeTimeout == 0 {
		t.HandshakeTimeout = Duration(10 * time.Second)
	}
	if t.IdleTimeout == 0 {
		t.IdleTimeout = Duration(30 * time.Second)
	}
	if t.KeepAlive == 0 {
		if !t.DisableKeepAlive {
			t.KeepAlive = Duration(10 * time.Second)
		}
	} else if t.DisableKeepAlive {
		return errors.New("Transport.DisableKeepAlive and Transport.KeepAlive are mutually exclusive")
	}
	if t.HandshakeTimeout < 0 || t.IdleTimeout < 0 || t.KeepAlive < 0 {
		return errors.New("Transport durations must not be negative")
	}
	if t.QueueBytes == 0 {
		t.QueueBytes = DefaultQueueBytes
	}
	if t.InboundQueueBytes == 0 {
		t.InboundQueueBytes = DefaultQueueBytes
	}
	if t.MaxCapsuleBytes == 0 {
		t.MaxCapsuleBytes = DefaultMaxCapsuleBytes
	}
	if t.MaxCapsuleStateBytes == 0 {
		t.MaxCapsuleStateBytes = DefaultMaxCapsuleStateBytes
	}
	if t.MaxUnauthenticatedConnections == 0 {
		t.MaxUnauthenticatedConnections = DefaultMaxUnauthenticatedConns
	}
	if t.AuthAttemptsPerSecond == 0 {
		t.AuthAttemptsPerSecond = DefaultAuthAttemptsPerSecond
	}
	if t.AuthBurst == 0 {
		t.AuthBurst = DefaultAuthBurst
	}
	if t.ConnectIPPath == "" {
		t.ConnectIPPath = DefaultConnectIPPath
	}
	if t.QueueBytes <= 0 || t.InboundQueueBytes <= 0 || t.MaxCapsuleBytes <= 0 || t.MaxCapsuleStateBytes <= 0 ||
		t.MaxUnauthenticatedConnections <= 0 || t.AuthAttemptsPerSecond <= 0 || t.AuthBurst <= 0 ||
		t.SocketReceiveBytes < 0 || t.SocketSendBytes < 0 {
		return errors.New("Transport queue, capsule, connection, and authentication limits must be positive")
	}
	if t.QueueBytes > MaxQueueBytes || t.InboundQueueBytes > MaxQueueBytes {
		return fmt.Errorf("Transport queue limits must not exceed %d bytes", MaxQueueBytes)
	}
	if t.QueueBytes < mtu || t.InboundQueueBytes < mtu {
		return fmt.Errorf("Transport queue limits must each retain at least one %d-byte MTU backing buffer", mtu)
	}
	if t.MaxCapsuleBytes > MaxConfiguredCapsuleBytes {
		return fmt.Errorf("Transport.MaxCapsuleBytes must not exceed %d", MaxConfiguredCapsuleBytes)
	}
	if t.MaxCapsuleStateBytes > MaxConfiguredCapsuleStateBytes {
		return fmt.Errorf("Transport.MaxCapsuleStateBytes must not exceed %d", MaxConfiguredCapsuleStateBytes)
	}
	if t.MaxUnauthenticatedConnections > MaxUnauthenticatedConnections {
		return fmt.Errorf("Transport.MaxUnauthenticatedConnections must not exceed %d", MaxUnauthenticatedConnections)
	}
	if t.AuthAttemptsPerSecond > MaxAuthAttemptsPerSecond || t.AuthBurst > MaxAuthBurst {
		return errors.New("Transport authentication rate limits exceed the implementation maximum")
	}
	if t.SocketReceiveBytes > MaxSocketBufferBytes || t.SocketSendBytes > MaxSocketBufferBytes {
		return fmt.Errorf("Transport socket buffers must not exceed %d bytes", MaxSocketBufferBytes)
	}
	if t.MetricsListenAddress != "" {
		if err := validateNumericListenAddress(t.MetricsListenAddress); err != nil {
			return fmt.Errorf("Transport.MetricsListenAddress: %w", err)
		}
	}
	if err := validateConnectIPPath(t.ConnectIPPath); err != nil {
		return fmt.Errorf("Transport.ConnectIPPath: %w", err)
	}
	return nil
}

func (p *PeerConfig) normalizeAndValidate(index, defaultQueueBytes, mtu int) error {
	field := fmt.Sprintf("Peer[%d]", index)
	if p.Role != RoleDial && p.Role != RoleAccept {
		return fmt.Errorf("%s.Role must be dial or accept", field)
	}
	if p.Role == RoleAccept && p.Salamander != "" {
		return fmt.Errorf("%s.Salamander is only valid for a dial peer", field)
	}
	if err := p.Salamander.validate(); err != nil {
		return fmt.Errorf("%s.Salamander: %w", field, err)
	}
	if p.AuthProfile != ProfileSecureMTLS && p.AuthProfile != ProfileMasqueradeToken {
		return fmt.Errorf("%s.AuthProfile is invalid", field)
	}
	prefixCount := p.policyPrefixCount()
	if prefixCount > MaxPrefixesPerPeer {
		return fmt.Errorf("%s must not contain more than %d policy prefixes", field, MaxPrefixesPerPeer)
	}
	if err := validatePrefixes(field+".AllowedIPs", p.AllowedIPs); err != nil {
		return err
	}
	if err := validatePrefixes(field+".SourceIPs", p.SourceIPs); err != nil {
		return err
	}
	if err := validatePrefixes(field+".AssignedToPeer", p.AssignedToPeer); err != nil {
		return err
	}
	if err := validatePrefixes(field+".AssignedByPeer", p.AssignedByPeer); err != nil {
		return err
	}
	if err := validatePrefixes(field+".RoutesToPeer", p.RoutesToPeer); err != nil {
		return err
	}
	if err := validatePrefixes(field+".RoutesByPeer", p.RoutesByPeer); err != nil {
		return err
	}
	if len(p.AllowedIPs) == 0 && len(p.SourceIPs) == 0 {
		return fmt.Errorf("%s must define AllowedIPs or SourceIPs", field)
	}
	if len(p.SourceIPs) != 0 && len(p.RoutesToPeer) == 0 {
		return fmt.Errorf("%s.RoutesToPeer is required when SourceIPs is configured", field)
	}
	if err := validateAssignedSourceCeiling(field, p.AssignedToPeer, p.SourceIPs); err != nil {
		return err
	}
	if uint64(p.MaxTx) > MaxBandwidthBytesPerSecond || uint64(p.MaxRx) > MaxBandwidthBytesPerSecond {
		return fmt.Errorf("%s bandwidth must not exceed %d bytes per second", field, MaxBandwidthBytesPerSecond)
	}
	if p.QueueBytes == 0 {
		p.QueueBytes = defaultQueueBytes
	}
	if p.QueueBytes <= 0 {
		return fmt.Errorf("%s.QueueBytes must be positive", field)
	}
	if p.QueueBytes > MaxQueueBytes {
		return fmt.Errorf("%s.QueueBytes must not exceed %d", field, MaxQueueBytes)
	}
	if p.QueueBytes < mtu {
		return fmt.Errorf("%s.QueueBytes must retain at least one %d-byte MTU backing buffer", field, mtu)
	}
	if p.FallbackCongestion == "" {
		p.FallbackCongestion = "bbr"
	}
	if p.FallbackCongestion != "bbr" && p.FallbackCongestion != "reno" {
		return fmt.Errorf("%s.FallbackCongestion must be bbr or reno", field)
	}
	if p.BBRProfile == "" {
		p.BBRProfile = "standard"
	}
	if p.BBRProfile != "standard" && p.BBRProfile != "conservative" && p.BBRProfile != "aggressive" {
		return fmt.Errorf("%s.BBRProfile must be standard, conservative, or aggressive", field)
	}
	if p.DuplicateSessionPolicy == "" {
		p.DuplicateSessionPolicy = "replace-old"
	}
	if p.DuplicateSessionPolicy != "replace-old" && p.DuplicateSessionPolicy != "reject-new" {
		return fmt.Errorf("%s.DuplicateSessionPolicy is invalid", field)
	}
	if p.ReconnectMin == 0 {
		p.ReconnectMin = Duration(time.Second)
	}
	if p.ReconnectMax == 0 {
		p.ReconnectMax = Duration(30 * time.Second)
	}
	if p.ReconnectMin < 0 || p.ReconnectMax < p.ReconnectMin {
		return fmt.Errorf("%s reconnect bounds are invalid", field)
	}

	if p.Role == RoleDial {
		if err := validateDialAddress(p.Endpoint); err != nil {
			return fmt.Errorf("%s.Endpoint: %w", field, err)
		}
		if p.ServerName == "" {
			return fmt.Errorf("%s.ServerName is required for dial peers", field)
		}
		if p.CAFile == "" && p.SPKIPin == "" {
			return fmt.Errorf("%s must configure CAFile or SPKIPin", field)
		}
		if p.SPKIPin != "" {
			if err := validateSPKIPin(p.SPKIPin); err != nil {
				return fmt.Errorf("%s.SPKIPin: %w", field, err)
			}
		}
	} else if p.Endpoint != "" || p.ServerName != "" || p.CAFile != "" || p.SPKIPin != "" {
		return fmt.Errorf("%s contains dial-only fields for an accept peer", field)
	}

	switch p.AuthProfile {
	case ProfileMasqueradeToken:
		if p.Token.IsZero() {
			return fmt.Errorf("%s.Token is required for masquerade-token", field)
		}
		if p.TLSCertificate != "" || p.TLSPrivateKey != "" {
			return fmt.Errorf("%s cannot configure a client certificate in masquerade-token mode", field)
		}
	case ProfileSecureMTLS:
		if !p.Token.IsZero() {
			return fmt.Errorf("%s cannot configure Token in secure-mtls mode", field)
		}
		if p.Role == RoleDial && (p.TLSCertificate == "" || p.TLSPrivateKey == "") {
			return fmt.Errorf("%s requires TLSCertificate and TLSPrivateKey", field)
		}
		if p.Role == RoleAccept && (p.TLSCertificate != "" || p.TLSPrivateKey != "") {
			return fmt.Errorf("%s client certificate belongs on the dialing peer", field)
		}
	}
	if (p.TLSCertificate == "") != (p.TLSPrivateKey == "") {
		return fmt.Errorf("%s TLSCertificate and TLSPrivateKey must be configured together", field)
	}
	return nil
}

func (p *PeerConfig) policyPrefixCount() int {
	return len(p.AllowedIPs) + len(p.SourceIPs) + len(p.AssignedToPeer) +
		len(p.AssignedByPeer) + len(p.RoutesToPeer) + len(p.RoutesByPeer)
}

func (i *InterfaceConfig) validateListener(profile AuthProfile) error {
	if err := validateListenAddress(i.ListenAddress); err != nil {
		return fmt.Errorf("Interface.ListenAddress: %w", err)
	}
	if i.AuthProfile != profile {
		return errors.New("Interface.AuthProfile must match all accept peers")
	}
	if i.TLSCertificate == "" || i.TLSPrivateKey == "" {
		return errors.New("Interface.TLSCertificate and Interface.TLSPrivateKey are required")
	}
	if profile == ProfileSecureMTLS {
		if i.ClientCA == "" {
			return errors.New("Interface.ClientCA is required for secure-mtls")
		}
		if i.MasqueradeURL != "" {
			return errors.New("secure-mtls listener cannot promise an HTTP masquerade")
		}
	} else if i.ClientCA != "" {
		return errors.New("masquerade-token listener must not request a client certificate")
	}
	if i.MasqueradeURL != "" {
		u, err := url.Parse(i.MasqueradeURL)
		if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("Interface.MasqueradeURL must be an absolute HTTP(S) URL")
		}
	}
	return nil
}

func (i *InterfaceConfig) hasListenerConfiguration() bool {
	return i.ListenAddress != "" || i.AuthProfile != "" || i.TLSCertificate != "" ||
		i.TLSPrivateKey != "" || i.ClientCA != "" || i.MasqueradeURL != ""
}

func ParsePeerID(value string) ([32]byte, error) {
	var id [32]byte
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != len(id) || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return id, errors.New("must be canonical unpadded base64url encoding of 32 bytes")
	}
	copy(id[:], decoded)
	return id, nil
}

func validateDialAddress(value string) error {
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" || port == "" {
		return errors.New("must be host:port")
	}
	return validatePort(port)
}

func validateListenAddress(value string) error {
	_, port, err := net.SplitHostPort(value)
	if err != nil || port == "" {
		return errors.New("must be [host]:port")
	}
	return validatePort(port)
}

func validateNumericListenAddress(value string) error {
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" || port == "" {
		return errors.New("must be numeric host:port")
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return errors.New("host must be a numeric IP address")
	}
	return validatePort(port)
}

func validatePort(value string) error {
	port, err := strconv.ParseUint(value, 10, 16)
	if err != nil || port == 0 {
		return errors.New("port must be a number between 1 and 65535")
	}
	return nil
}

func validateConnectIPPath(value string) error {
	if !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "?#") {
		return errors.New("must be an absolute path without query or fragment")
	}
	for _, r := range value {
		if r < 0x21 || r == 0x7f {
			return errors.New("contains a non-header-safe character")
		}
	}
	u, err := url.ParseRequestURI(value)
	if err != nil || u.IsAbs() || u.Host != "" {
		return errors.New("must be a valid absolute request path")
	}
	return nil
}

func validatePrefixes(field string, values []string) error {
	for index, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return fmt.Errorf("%s[%d]: %w", field, index, err)
		}
		if _, err := canonicalConfigPrefix(prefix); err != nil {
			return fmt.Errorf("%s[%d]: %w", field, index, err)
		}
		if prefix != prefix.Masked() {
			return fmt.Errorf("%s[%d] must use a masked network prefix", field, index)
		}
	}
	return nil
}

func validateAddresses(field string, values []string) error {
	for index, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return fmt.Errorf("%s[%d]: %w", field, index, err)
		}
		if prefix.Addr().Is4In6() {
			return fmt.Errorf("%s[%d] must not use an IPv4-mapped IPv6 address", field, index)
		}
		if !connectip.IsValidUnicastSource(prefix.Addr()) {
			return fmt.Errorf("%s[%d] must use a valid unicast host address", field, index)
		}
	}
	return nil
}

func validateAssignedSourceCeiling(field string, assigned, sources []string) error {
	parsedSources := make([]netip.Prefix, len(sources))
	for index, value := range sources {
		parsedSources[index], _ = netip.ParsePrefix(value)
	}
	for _, value := range assigned {
		prefix, _ := netip.ParsePrefix(value)
		covered := false
		for _, source := range parsedSources {
			if source.Addr().BitLen() == prefix.Addr().BitLen() &&
				source.Bits() <= prefix.Bits() && source.Contains(prefix.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			return fmt.Errorf("%s.AssignedToPeer prefix %s is outside SourceIPs", field, prefix)
		}
	}
	return nil
}

func rejectCrossPeerDuplicates(field string, peerIndex int, values []string, owners map[netip.Prefix]int) error {
	for _, value := range values {
		prefix, _ := netip.ParsePrefix(value)
		prefix, _ = canonicalConfigPrefix(prefix)
		if owner, exists := owners[prefix]; exists {
			return fmt.Errorf("Peer[%d].%s duplicates %s from Peer[%d]", peerIndex, field, prefix, owner)
		}
		owners[prefix] = peerIndex
	}
	return nil
}

type assignedPrefixOwner struct {
	prefix netip.Prefix
	owner  string
}

func canonicalConfigPrefix(prefix netip.Prefix) (netip.Prefix, error) {
	addr := prefix.Addr()
	if addr.Is4In6() {
		return netip.Prefix{}, errors.New("IPv4-mapped IPv6 prefixes are not supported")
	}
	return netip.PrefixFrom(addr, prefix.Bits()).Masked(), nil
}

func prefixesOverlap(first, second netip.Prefix) bool {
	return first.Addr().BitLen() == second.Addr().BitLen() &&
		(first.Contains(second.Addr()) || second.Contains(first.Addr()))
}

func validateSPKIPin(value string) error {
	encoded, ok := strings.CutPrefix(value, "sha256:")
	if !ok {
		return errors.New("must start with sha256:")
	}
	decoded, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil || len(decoded) != 32 || base64.RawStdEncoding.EncodeToString(decoded) != encoded {
		return errors.New("must contain a canonical unpadded base64 SHA-256 digest")
	}
	return nil
}

func RedactedSummary(c *Config) string {
	if c == nil {
		return "<nil>"
	}
	peers := make([]string, 0, len(c.Peers))
	for _, peer := range c.Peers {
		peers = append(peers, fmt.Sprintf("%s:%s", peer.PeerID, peer.Role))
	}
	return fmt.Sprintf("interface=%s mtu=%d peers=[%s]", c.Interface.Name, c.Interface.MTU, strings.Join(peers, ","))
}

func (c Config) String() string { return RedactedSummary(&c) }
func (c Config) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, c.String())
}
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }
func (c Config) MarshalJSON() ([]byte, error) {
	return json.Marshal(c.String())
}

func (i InterfaceConfig) String() string {
	return fmt.Sprintf("interface=%s peer_id=%s tls=<redacted>", i.Name, i.PeerID)
}
func (i InterfaceConfig) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, i.String())
}
func (i InterfaceConfig) LogValue() slog.Value { return slog.StringValue(i.String()) }
func (i InterfaceConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(i.String())
}

func (p PeerConfig) String() string {
	return fmt.Sprintf("peer_id=%s role=%s credentials=<redacted>", p.PeerID, p.Role)
}
func (p PeerConfig) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, p.String())
}
func (p PeerConfig) LogValue() slog.Value { return slog.StringValue(p.String()) }
func (p PeerConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.String())
}
