// SPDX-License-Identifier: MIT

// Package config loads and validates HysteriaGuard WireGuard-style configuration files.
package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/session"
)

const (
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
	Interface InterfaceConfig
	Peers     []PeerConfig
}

type InterfaceConfig struct {
	Name                             string
	Address                          []string
	MTU                              int
	ListenPort                       uint16
	ListenAddress                    string
	TLSCert                          string
	TLSKey                           string
	ClientCA                         string
	Salamander                       SalamanderPassword
	MasqueradeURL                    string
	FwMark                           uint32
	Table                            string
	PreUp, PostUp, PreDown, PostDown []string

	BindInterface         string
	MetricsListenAddress  string
	IgnoreClientBandwidth bool
	IdleTimeout           Duration
	DisablePMTUD          bool
	DatagramGSO           bool
	QLogDirectory         string
}

type PeerConfig struct {
	Endpoint            string
	Token               SecretRef
	AllowedIPs          []string
	MaxTx, MaxRx        Bandwidth
	PersistentKeepalive Duration
	ServerName          string
	CAFile              string
	SPKIPin             string
	Insecure            bool
	TLSCert, TLSKey     string
	Salamander          SalamanderPassword
	BBRProfile          string
	FECWarmup           bool
	DDNSInterval        DDNSInterval
}

func (p PeerConfig) role() Role {
	if p.Endpoint == "" {
		return RoleAccept
	}
	return RoleDial
}

func (p PeerConfig) authProfile() AuthProfile {
	if p.Token.IsZero() {
		return ProfileSecureMTLS
	}
	return ProfileMasqueradeToken
}

func ValidateInterfaceName(name string) error {
	if name == "" || strings.HasPrefix(name, "-") || strings.IndexFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-')
	}) >= 0 {
		return errors.New("invalid interface name")
	}
	return nil
}

func (c *Config) NormalizeAndValidate() error {
	if c == nil {
		return errors.New("nil configuration")
	}
	iface := &c.Interface
	if iface.Name == "" {
		iface.Name = defaultInterfaceName("")
	}
	if err := ValidateInterfaceName(iface.Name); err != nil {
		return err
	}
	if iface.MTU == 0 {
		iface.MTU = DefaultMTU
	}
	if iface.MTU < MinMTU || iface.MTU > MaxMTU {
		return fmt.Errorf("Interface.MTU must be between %d and %d", MinMTU, MaxMTU)
	}
	table, err := normalizeTable(iface.Table)
	if err != nil {
		return err
	}
	iface.Table = table
	if len(iface.Address) > MaxInterfaceAddresses {
		return errors.New("too many interface addresses")
	}
	if err := normalizeAddresses("Interface.Address", iface.Address); err != nil {
		return err
	}
	if iface.ListenPort != 0 {
		if iface.ListenAddress != "" {
			return errors.New("choose either ListenPort or ListenAddress")
		}
		iface.ListenAddress = ":" + strconv.Itoa(int(iface.ListenPort))
		iface.ListenPort = 0
	}
	if iface.IdleTimeout < 0 {
		return errors.New("Interface.IdleTimeout must be positive")
	}
	if iface.IdleTimeout == 0 {
		iface.IdleTimeout = Duration(90 * time.Second)
	}
	if err := iface.Salamander.validate(); err != nil {
		return fmt.Errorf("Interface.Salamander: %w", err)
	}
	if iface.MetricsListenAddress != "" {
		if err := validateNumericListenAddress(iface.MetricsListenAddress); err != nil {
			return fmt.Errorf("Interface.MetricsListenAddress: %w", err)
		}
	}
	for _, hooks := range [][]string{iface.PreUp, iface.PostUp, iface.PreDown, iface.PostDown} {
		for _, cmd := range hooks {
			if strings.TrimSpace(cmd) == "" || strings.ContainsAny(cmd, "\r\n\x00") {
				return errors.New("hook must be a non-empty single-line command")
			}
		}
	}
	if len(c.Peers) == 0 || len(c.Peers) > MaxPeers {
		return fmt.Errorf("expected between 1 and %d [Peer] sections", MaxPeers)
	}
	if uint64(len(c.Peers))*DefaultQueueBytes > MaxTotalPeerQueueBytes {
		return fmt.Errorf("combined peer queues exceed %d bytes", MaxTotalPeerQueueBytes)
	}
	owners := make(map[netip.Prefix]int)
	var total int
	var listens bool
	for n := range c.Peers {
		p := &c.Peers[n]
		if err := p.normalizeAndValidate(iface); err != nil {
			return fmt.Errorf("Peer[%d]: %w", n, err)
		}
		total += len(p.AllowedIPs)
		if total > MaxTotalPolicyPrefixes {
			return errors.New("too many AllowedIPs prefixes across peers")
		}
		if err := rejectCrossPeerDuplicates("AllowedIPs", n, p.AllowedIPs, owners); err != nil {
			return err
		}
		if p.role() == RoleAccept {
			listens = true
		}
	}
	if listens {
		if iface.ListenAddress == "" {
			return errors.New("accept peers require Interface.ListenPort or ListenAddress")
		}
		if err := validateListenAddress(iface.ListenAddress); err != nil {
			return fmt.Errorf("Interface.ListenAddress: %w", err)
		}
		if iface.TLSCert == "" || iface.TLSKey == "" {
			return errors.New("listener requires Interface.TLSCert and TLSKey")
		}
	} else if iface.ListenAddress != "" || iface.TLSCert != "" || iface.TLSKey != "" || iface.ClientCA != "" || iface.MasqueradeURL != "" {
		return errors.New("Interface listener settings require an accept peer")
	}
	if iface.MasqueradeURL != "" {
		u, err := url.Parse(iface.MasqueradeURL)
		if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("Interface.MasqueradeURL must be an absolute HTTP(S) URL without credentials")
		}
	}
	return nil
}

func (p *PeerConfig) normalizeAndValidate(iface *InterfaceConfig) error {
	if len(p.AllowedIPs) == 0 || len(p.AllowedIPs) > MaxPrefixesPerPeer {
		return fmt.Errorf("expected between 1 and %d AllowedIPs prefixes", MaxPrefixesPerPeer)
	}
	if err := normalizePrefixes("AllowedIPs", p.AllowedIPs); err != nil {
		return err
	}
	if uint64(p.MaxRx) > MaxBandwidthBytesPerSecond || uint64(p.MaxTx) > MaxBandwidthBytesPerSecond {
		return errors.New("bandwidth exceeds implementation limit")
	}
	if p.PersistentKeepalive < 0 {
		return errors.New("PersistentKeepalive must be nonnegative")
	}
	if p.BBRProfile == "" {
		p.BBRProfile = "standard"
	}
	if p.BBRProfile != "standard" && p.BBRProfile != "conservative" && p.BBRProfile != "aggressive" {
		return errors.New("BBRProfile must be standard, conservative, or aggressive")
	}
	if p.SPKIPin != "" {
		if _, err := parseSPKIPin(p.SPKIPin); err != nil {
			return fmt.Errorf("SPKIPin: %w", err)
		}
	}
	if p.Insecure && p.SPKIPin == "" {
		return errors.New("Insecure requires SPKIPin")
	}
	if p.role() == RoleAccept {
		if p.Insecure || p.CAFile != "" || p.ServerName != "" || p.TLSCert != "" || p.TLSKey != "" || p.Salamander != "" || p.DDNSInterval != 0 {
			return errors.New("dial-only TLS, Salamander, or DDNS settings require an Endpoint")
		}
		if p.Token.IsZero() {
			if iface.ClientCA == "" || p.SPKIPin == "" {
				return errors.New("accept peer requires Token, or Interface.ClientCA and peer SPKIPin")
			}
		} else if p.SPKIPin != "" {
			return errors.New("accept peer must choose Token or mTLS SPKIPin")
		}
		return nil
	}
	if err := validateDialAddress(p.Endpoint); err != nil {
		return fmt.Errorf("Endpoint: %w", err)
	}
	endpointHost, _, _ := net.SplitHostPort(p.Endpoint)
	if p.ServerName == "" {
		p.ServerName = endpointHost
	}
	if _, err := netip.ParseAddr(endpointHost); err == nil {
		if p.DDNSInterval != 0 {
			return errors.New("DDNSInterval requires a hostname Endpoint")
		}
	} else {
		switch {
		case p.DDNSInterval == 0:
			p.DDNSInterval = DDNSInterval(DefaultDDNSInterval)
		case p.DDNSInterval == DDNSIntervalOff:
		case p.DDNSInterval < 0 || time.Duration(p.DDNSInterval) < MinDDNSInterval:
			return fmt.Errorf("DDNSInterval: must be off, 0, or at least %s", MinDDNSInterval)
		}
	}
	if err := p.Salamander.validate(); err != nil {
		return fmt.Errorf("Salamander: %w", err)
	}
	if p.Token.IsZero() {
		if p.TLSCert == "" || p.TLSKey == "" {
			return errors.New("dial peer requires Token, or TLSCert and TLSKey")
		}
	} else if p.TLSCert != "" || p.TLSKey != "" {
		return errors.New("dial peer must choose Token or client TLSCert and TLSKey")
	}
	return nil
}

func validateDialAddress(value string) error {
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" || port == "" {
		return errors.New("must be host:port")
	}
	if strings.Trim(host, " \t") != host || strings.ContainsAny(host, " \t\r\n\x00") {
		return errors.New("host must not contain whitespace or control characters")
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

func normalizeTable(value string) (string, error) {
	switch {
	case value == "" || strings.EqualFold(value, "auto"):
		return "auto", nil
	case strings.EqualFold(value, "off"):
		return "off", nil
	case strings.Trim(value, "0123456789") == "":
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil || n == 0 {
			return "", errors.New("Interface.Table ID must be between 1 and 4294967295")
		}
		return strconv.FormatUint(n, 10), nil
	case len(value) > 64 || ValidateInterfaceName(value) != nil:
		return "", errors.New("invalid Interface.Table name")
	default:
		return value, nil
	}
}

func normalizePrefixes(field string, values []string) error {
	for index, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return fmt.Errorf("%s[%d]: %w", field, index, err)
		}
		if prefix.Addr().Is4In6() {
			return fmt.Errorf("%s[%d] must not use an IPv4-mapped IPv6 prefix", field, index)
		}
		values[index] = prefix.Masked().String()
	}
	return nil
}

func normalizeAddresses(field string, values []string) error {
	for index, value := range values {
		var prefix netip.Prefix
		var err error
		if strings.Contains(value, "/") {
			prefix, err = netip.ParsePrefix(value)
		} else {
			var addr netip.Addr
			addr, err = netip.ParseAddr(value)
			if addr.Zone() != "" {
				return fmt.Errorf("%s[%d] must not include a zone", field, index)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if err != nil {
			return fmt.Errorf("%s[%d]: %w", field, index, err)
		}
		if prefix.Addr().Is4In6() {
			return fmt.Errorf("%s[%d] must not use an IPv4-mapped IPv6 address", field, index)
		}
		if !connectip.IsValidUnicastSource(prefix.Addr()) {
			return fmt.Errorf("%s[%d] must use a valid unicast host address", field, index)
		}
		values[index] = prefix.String()
	}
	return nil
}

func rejectCrossPeerDuplicates(field string, peerIndex int, values []string, owners map[netip.Prefix]int) error {
	for _, value := range values {
		prefix := netip.MustParsePrefix(value)
		if owner, exists := owners[prefix]; exists {
			return fmt.Errorf("Peer[%d].%s duplicates %s from Peer[%d]", peerIndex, field, prefix, owner)
		}
		owners[prefix] = peerIndex
	}
	return nil
}

func parseSPKIPin(value string) ([32]byte, error) {
	var pin [32]byte
	encoded, ok := strings.CutPrefix(value, "sha256:")
	if !ok {
		return pin, errors.New("must start with sha256:")
	}
	encoding := base64.RawStdEncoding
	if strings.HasSuffix(encoded, "=") {
		encoding = base64.StdEncoding
	}
	decoded, err := encoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) != len(pin) || encoding.EncodeToString(decoded) != encoded {
		return pin, errors.New("expected base64-encoded SHA-256 digest")
	}
	copy(pin[:], decoded)
	return pin, nil
}

func RedactedSummary(c *Config) string {
	if c == nil {
		return "<nil>"
	}
	return fmt.Sprintf("interface=%s mtu=%d peers=%d credentials=<redacted>", c.Interface.Name, c.Interface.MTU, len(c.Peers))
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
	return fmt.Sprintf("interface=%s credentials=<redacted>", i.Name)
}
func (i InterfaceConfig) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, i.String())
}
func (i InterfaceConfig) LogValue() slog.Value { return slog.StringValue(i.String()) }
func (i InterfaceConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(i.String())
}

func (p PeerConfig) String() string {
	return fmt.Sprintf("role=%s credentials=<redacted>", p.role())
}
func (p PeerConfig) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, p.String())
}
func (p PeerConfig) LogValue() slog.Value { return slog.StringValue(p.String()) }
func (p PeerConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.String())
}
