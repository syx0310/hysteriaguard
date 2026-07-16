// SPDX-License-Identifier: MIT

// Package config loads the WireGuard-shaped TOML configuration used by
// HysteriaGuard. AllowedIPs and SourceIPs deliberately remain separate:
// AllowedIPs selects an outbound peer, while SourceIPs authorizes inbound
// source addresses from that peer.
package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	toml "github.com/pelletier/go-toml/v2"
)

const (
	CurrentVersion = 1
	DefaultMTU     = 1280
	MaxConfigSize  = 1 << 20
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
	Name           string      `toml:"Name"`
	Address        []string    `toml:"Address,omitempty"`
	MTU            int         `toml:"MTU,omitempty"`
	PeerID         string      `toml:"PeerID"`
	ListenAddress  string      `toml:"ListenAddress,omitempty"`
	AuthProfile    AuthProfile `toml:"AuthProfile,omitempty"`
	TLSCertificate string      `toml:"TLSCertificate,omitempty"`
	TLSPrivateKey  string      `toml:"TLSPrivateKey,omitempty"`
	ClientCA       string      `toml:"ClientCA,omitempty"`
	MasqueradeURL  string      `toml:"MasqueradeURL,omitempty"`
	FwMark         uint32      `toml:"FwMark,omitempty"`
	BindInterface  string      `toml:"BindInterface,omitempty"`
}

type TransportConfig struct {
	HandshakeTimeout   Duration `toml:"HandshakeTimeout"`
	IdleTimeout        Duration `toml:"IdleTimeout"`
	KeepAlive          Duration `toml:"KeepAlive"`
	DisablePMTUD       bool     `toml:"DisablePMTUD,omitempty"`
	QueueBytes         int      `toml:"QueueBytes,omitempty"`
	MaxCapsuleBytes    int      `toml:"MaxCapsuleBytes,omitempty"`
	SocketReceiveBytes int      `toml:"SocketReceiveBytes,omitempty"`
	SocketSendBytes    int      `toml:"SocketSendBytes,omitempty"`
	QLogDirectory      string   `toml:"QLogDirectory,omitempty"`
}

// PeerConfig is a repeated [[Peer]] table. AllowedIPs has the same routing
// meaning users expect from WireGuard. SourceIPs is a separate authorization
// boundary and must never be inferred from AllowedIPs.
type PeerConfig struct {
	PeerID                  string      `toml:"PeerID"`
	Role                    Role        `toml:"Role"`
	AuthProfile             AuthProfile `toml:"AuthProfile"`
	Endpoint                string      `toml:"Endpoint,omitempty"`
	ServerName              string      `toml:"ServerName,omitempty"`
	CAFile                  string      `toml:"CAFile,omitempty"`
	SPKIPin                 string      `toml:"SPKIPin,omitempty"`
	TLSCertificate          string      `toml:"TLSCertificate,omitempty"`
	TLSPrivateKey           string      `toml:"TLSPrivateKey,omitempty"`
	Token                   SecretRef   `toml:"Token,omitempty"`
	AllowedIPs              []string    `toml:"AllowedIPs"`
	SourceIPs               []string    `toml:"SourceIPs"`
	AssignedIPs             []string    `toml:"AssignedIPs,omitempty"`
	MaxTx                   Bandwidth   `toml:"MaxTx,omitempty"`
	MaxRx                   Bandwidth   `toml:"MaxRx,omitempty"`
	FallbackCongestion      string      `toml:"FallbackCongestion,omitempty"`
	BBRProfile              string      `toml:"BBRProfile,omitempty"`
	DisableLossCompensation bool        `toml:"DisableLossCompensation,omitempty"`
	QueueBytes              int         `toml:"QueueBytes,omitempty"`
	ReconnectMin            Duration    `toml:"ReconnectMin,omitempty"`
	ReconnectMax            Duration    `toml:"ReconnectMax,omitempty"`
	DuplicateSessionPolicy  string      `toml:"DuplicateSessionPolicy,omitempty"`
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
	if c.Interface.Name == "" {
		return errors.New("Interface.Name is required")
	}
	if c.Interface.MTU == 0 {
		c.Interface.MTU = DefaultMTU
	}
	if c.Interface.MTU < 1280 || c.Interface.MTU > 65535 {
		return errors.New("Interface.MTU must be between 1280 and 65535")
	}
	if err := validateAddresses("Interface.Address", c.Interface.Address); err != nil {
		return err
	}
	if err := c.Transport.normalizeAndValidate(); err != nil {
		return err
	}

	seen := make(map[[32]byte]struct{}, len(c.Peers))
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
		if err := peer.normalizeAndValidate(i, c.Transport.QueueBytes); err != nil {
			return err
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

func (t *TransportConfig) normalizeAndValidate() error {
	if t.HandshakeTimeout == 0 {
		t.HandshakeTimeout = Duration(10 * time.Second)
	}
	if t.IdleTimeout == 0 {
		t.IdleTimeout = Duration(30 * time.Second)
	}
	if t.KeepAlive == 0 {
		t.KeepAlive = Duration(10 * time.Second)
	}
	if t.HandshakeTimeout < 0 || t.IdleTimeout < 0 || t.KeepAlive < 0 {
		return errors.New("Transport durations must not be negative")
	}
	if t.QueueBytes == 0 {
		t.QueueBytes = 4 << 20
	}
	if t.MaxCapsuleBytes == 0 {
		t.MaxCapsuleBytes = 64 << 10
	}
	if t.QueueBytes <= 0 || t.MaxCapsuleBytes <= 0 || t.SocketReceiveBytes < 0 || t.SocketSendBytes < 0 {
		return errors.New("Transport byte limits must not be negative and queue/capsule limits must be positive")
	}
	return nil
}

func (p *PeerConfig) normalizeAndValidate(index, defaultQueueBytes int) error {
	field := fmt.Sprintf("Peer[%d]", index)
	if p.Role != RoleDial && p.Role != RoleAccept {
		return fmt.Errorf("%s.Role must be dial or accept", field)
	}
	if p.AuthProfile != ProfileSecureMTLS && p.AuthProfile != ProfileMasqueradeToken {
		return fmt.Errorf("%s.AuthProfile is invalid", field)
	}
	if err := validatePrefixes(field+".AllowedIPs", p.AllowedIPs); err != nil {
		return err
	}
	if err := validatePrefixes(field+".SourceIPs", p.SourceIPs); err != nil {
		return err
	}
	if err := validatePrefixes(field+".AssignedIPs", p.AssignedIPs); err != nil {
		return err
	}
	if len(p.AllowedIPs) == 0 && len(p.SourceIPs) == 0 {
		return fmt.Errorf("%s must define AllowedIPs or SourceIPs", field)
	}
	if p.QueueBytes == 0 {
		p.QueueBytes = defaultQueueBytes
	}
	if p.QueueBytes <= 0 {
		return fmt.Errorf("%s.QueueBytes must be positive", field)
	}
	if p.FallbackCongestion == "" {
		p.FallbackCongestion = "bbr"
	}
	if p.FallbackCongestion != "bbr" && p.FallbackCongestion != "reno" {
		return fmt.Errorf("%s.FallbackCongestion must be bbr or reno", field)
	}
	if p.BBRProfile == "" {
		p.BBRProfile = "default"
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
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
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
	return nil
}

func validateListenAddress(value string) error {
	_, port, err := net.SplitHostPort(value)
	if err != nil || port == "" {
		return errors.New("must be [host]:port")
	}
	return nil
}

func validatePrefixes(field string, values []string) error {
	for index, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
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
		if _, err := netip.ParsePrefix(value); err != nil {
			return fmt.Errorf("%s[%d]: %w", field, index, err)
		}
	}
	return nil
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
