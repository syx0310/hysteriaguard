// SPDX-License-Identifier: MIT

package config

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

const (
	MaxTLSMaterialSize         = 1 << 20
	MaxCredentialMaterialBytes = 16 << 20
)

var ErrSPKIPinMismatch = errors.New("TLS peer certificate SPKI does not match the configured pin")

// ResolveOptions contains injectable process inputs. Nil functions select the
// process environment. Credential files always use bounded reads.
type ResolveOptions struct {
	LookupEnv func(string) (string, bool)
}

// HostPort is a validated endpoint with a numeric, non-zero port.
type HostPort struct {
	host string
	port uint16
}

func (h HostPort) Host() string { return h.host }
func (h HostPort) Port() uint16 { return h.port }

func (h HostPort) IsDomain() bool {
	if h.host == "" {
		return false
	}
	_, err := netip.ParseAddr(h.host)
	return err != nil
}

func (h HostPort) String() string {
	if h.port == 0 {
		return ""
	}
	return net.JoinHostPort(h.host, strconv.Itoa(int(h.port)))
}

type credentialBlob struct {
	data []byte
}

type cachedCertPool struct {
	pool   *x509.CertPool
	digest [32]byte
}

type keyPairCacheKey struct {
	certificate *credentialBlob
	privateKey  *credentialBlob
}

type cachedKeyPair struct {
	pair       resolvedKeyPair
	spkiDigest [32]byte
}

type credentialResolver struct {
	remaining int
	files     map[string]*credentialBlob
	certPools map[*credentialBlob]cachedCertPool
	keyPairs  map[keyPairCacheKey]cachedKeyPair
}

func newCredentialResolver() *credentialResolver {
	return &credentialResolver{
		remaining: MaxCredentialMaterialBytes,
		files:     make(map[string]*credentialBlob),
		certPools: make(map[*credentialBlob]cachedCertPool),
		keyPairs:  make(map[keyPairCacheKey]cachedKeyPair),
	}
}

func (r *credentialResolver) consume(size int) error {
	if size < 0 || size > r.remaining {
		return errors.New("total credential material exceeds the implementation limit")
	}
	r.remaining -= size
	return nil
}

func (r *credentialResolver) readFile(path string, limit int) (*credentialBlob, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, errors.New("credential file path cannot be resolved")
	}
	if cached := r.files[absolute]; cached != nil {
		if len(cached.data) == 0 || len(cached.data) > limit {
			return nil, errors.New("credential file has an invalid size")
		}
		return cached, nil
	}
	file, err := openRegularCredentialFile(absolute)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, errors.New("credential file cannot be read")
	}
	if len(data) == 0 || len(data) > limit {
		clear(data)
		return nil, errors.New("credential file has an invalid size")
	}
	if err := r.consume(len(data)); err != nil {
		clear(data)
		return nil, err
	}
	blob := &credentialBlob{data: data}
	r.files[absolute] = blob
	return blob, nil
}

type resolvedKeyPair struct {
	certificatePEM *credentialBlob
	privateKeyPEM  *credentialBlob
	parsed         *tls.Certificate
}

func (p resolvedKeyPair) clone() resolvedKeyPair {
	return p
}

func (p resolvedKeyPair) certificate() (*tls.Certificate, bool) {
	if p.parsed == nil {
		return nil, false
	}
	cloned := *p.parsed
	cloned.Certificate = make([][]byte, len(p.parsed.Certificate))
	for i, der := range p.parsed.Certificate {
		cloned.Certificate[i] = bytes.Clone(der)
	}
	return &cloned, true
}

// ResolvedInterface is an immutable, typed interface snapshot. Slice and TLS
// getters return defensive copies.
type ResolvedInterface struct {
	salamander    []byte // Immutable, shared with dial peers that inherit the interface PSK.
	name          string
	addresses     []netip.Prefix
	mtu           int
	preUp         []string
	postUp        []string
	preDown       []string
	postDown      []string
	listenAddress HostPort
	clientAuth    tls.ClientAuthType
	serverKeyPair resolvedKeyPair
	clientCAs     *x509.CertPool
	masqueradeURL string
	fwMark        uint32
	table         string
	bindInterface string
}

func (i ResolvedInterface) Salamander() []byte        { return bytes.Clone(i.salamander) }
func (i ResolvedInterface) HasSalamander() bool       { return len(i.salamander) > 0 }
func (i ResolvedInterface) Name() string              { return i.name }
func (i ResolvedInterface) MTU() int                  { return i.mtu }
func (i ResolvedInterface) PreUp() []string           { return slicesClone(i.preUp) }
func (i ResolvedInterface) PostUp() []string          { return slicesClone(i.postUp) }
func (i ResolvedInterface) PreDown() []string         { return slicesClone(i.preDown) }
func (i ResolvedInterface) PostDown() []string        { return slicesClone(i.postDown) }
func (i ResolvedInterface) ListenAddress() HostPort   { return i.listenAddress }
func (i ResolvedInterface) MasqueradeURL() string     { return i.masqueradeURL }
func (i ResolvedInterface) Table() string             { return i.table }
func (i ResolvedInterface) FwMark() uint32            { return i.fwMark }
func (i ResolvedInterface) BindInterface() string     { return i.bindInterface }
func (i ResolvedInterface) Addresses() []netip.Prefix { return slicesClone(i.addresses) }
func (i ResolvedInterface) String() string {
	return fmt.Sprintf("interface=%s credentials=<redacted>", i.name)
}
func (i ResolvedInterface) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, i.String())
}
func (i ResolvedInterface) LogValue() slog.Value { return slog.StringValue(i.String()) }
func (i ResolvedInterface) MarshalJSON() ([]byte, error) {
	return json.Marshal(i.String())
}
func (i ResolvedInterface) TLSCertificate() (*tls.Certificate, bool) {
	return i.serverKeyPair.certificate()
}

func (i ResolvedInterface) ClientCAs() (*x509.CertPool, bool) {
	if i.clientCAs == nil {
		return nil, false
	}
	return i.clientCAs.Clone(), true
}

// ServerTLSConfig returns a fresh TLS configuration for the listener.
func (i ResolvedInterface) ServerTLSConfig() (*tls.Config, bool) {
	certificate, ok := i.TLSCertificate()
	if !ok {
		return nil, false
	}
	config := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{*certificate},
	}
	if i.clientAuth != tls.NoClientCert {
		config.ClientAuth = i.clientAuth
		config.ClientCAs, _ = i.ClientCAs()
	}
	return config, true
}

func (i ResolvedInterface) clone() ResolvedInterface {
	i.addresses = slicesClone(i.addresses)
	i.serverKeyPair = i.serverKeyPair.clone()
	return i
}

// ResolvedTransport contains process-wide runtime limits.
type ResolvedTransport struct {
	idleTimeout           time.Duration
	disablePMTUD          bool
	datagramGSO           bool
	ignoreClientBandwidth bool
	metricsListenAddress  string
	qlogDirectory         string
}

func (t ResolvedTransport) HandshakeTimeout() time.Duration { return 10 * time.Second }
func (t ResolvedTransport) IdleTimeout() time.Duration      { return t.idleTimeout }
func (t ResolvedTransport) DisablePMTUD() bool              { return t.disablePMTUD }
func (t ResolvedTransport) DatagramGSO() bool               { return t.datagramGSO }
func (t ResolvedTransport) IgnoreClientBandwidth() bool     { return t.ignoreClientBandwidth }
func (t ResolvedTransport) QueueBytes() int                 { return DefaultQueueBytes }
func (t ResolvedTransport) InboundQueueBytes() int          { return DefaultQueueBytes }
func (t ResolvedTransport) MaxCapsuleBytes() int            { return DefaultMaxCapsuleBytes }
func (t ResolvedTransport) MaxCapsuleStateBytes() int       { return DefaultMaxCapsuleStateBytes }
func (t ResolvedTransport) MaxUnauthenticatedConnections() int {
	return DefaultMaxUnauthenticatedConns
}
func (t ResolvedTransport) AuthAttemptsPerSecond() int   { return DefaultAuthAttemptsPerSecond }
func (t ResolvedTransport) AuthBurst() int               { return DefaultAuthBurst }
func (t ResolvedTransport) ConnectIPPath() string        { return DefaultConnectIPPath }
func (t ResolvedTransport) SocketReceiveBytes() int      { return 0 }
func (t ResolvedTransport) SocketSendBytes() int         { return 0 }
func (t ResolvedTransport) MetricsListenAddress() string { return t.metricsListenAddress }
func (t ResolvedTransport) QLogDirectory() string        { return t.qlogDirectory }
func (t ResolvedTransport) String() string {
	return fmt.Sprintf("transport queue_bytes=%d inbound_queue_bytes=%d qlog=<redacted>", t.QueueBytes(), t.InboundQueueBytes())
}
func (t ResolvedTransport) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, t.String())
}
func (t ResolvedTransport) LogValue() slog.Value { return slog.StringValue(t.String()) }
func (t ResolvedTransport) MarshalJSON() ([]byte, error) {
	return json.Marshal(t.String())
}

// ResolvedPeer contains one peer's complete runtime input. It retains plaintext
// tokens only for dial peers, which must send them. Accept peers keep only the
// SHA-256 digest used by constant-time matching.
type ResolvedPeer struct {
	persistentKeepalive time.Duration
	ddnsInterval        time.Duration
	insecure            bool
	salamander          []byte
	peerID              [32]byte
	role                Role
	authProfile         AuthProfile
	endpoint            HostPort
	serverName          string
	rootCAs             *x509.CertPool
	spkiPin             [32]byte
	hasSPKIPin          bool
	clientKeyPair       resolvedKeyPair
	token               []byte
	tokenDigest         [32]byte
	hasToken            bool
	allowedIPs          []netip.Prefix
	maxTx               uint64
	maxRx               uint64
	bbrProfile          string
	fecWarmup           bool
}

func (p ResolvedPeer) PersistentKeepalive() time.Duration { return p.persistentKeepalive }
func (p ResolvedPeer) DDNSInterval() time.Duration        { return p.ddnsInterval }
func (p ResolvedPeer) Salamander() []byte                 { return bytes.Clone(p.salamander) }
func (p ResolvedPeer) HasSalamander() bool                { return len(p.salamander) > 0 }
func (p ResolvedPeer) PeerID() [32]byte                   { return p.peerID }
func (p ResolvedPeer) Role() Role                         { return p.role }
func (p ResolvedPeer) AuthProfile() AuthProfile           { return p.authProfile }
func (p ResolvedPeer) Endpoint() HostPort                 { return p.endpoint }
func (p ResolvedPeer) ServerName() string                 { return p.serverName }
func (p ResolvedPeer) HasToken() bool                     { return p.hasToken }
func (p ResolvedPeer) MaxTx() uint64                      { return p.maxTx }
func (p ResolvedPeer) MaxRx() uint64                      { return p.maxRx }
func (p ResolvedPeer) FallbackCongestion() string         { return "bbr" }
func (p ResolvedPeer) BBRProfile() string                 { return p.bbrProfile }
func (p ResolvedPeer) FECWarmup() bool                    { return p.fecWarmup }
func (p ResolvedPeer) DisableLossCompensation() bool      { return false }
func (p ResolvedPeer) QueueBytes() int                    { return DefaultQueueBytes }
func (p ResolvedPeer) ReconnectMin() time.Duration        { return time.Second }
func (p ResolvedPeer) ReconnectMax() time.Duration        { return 30 * time.Second }
func (p ResolvedPeer) DuplicateSessionPolicy() string     { return "replace-old" }
func (p ResolvedPeer) AcceptDynamicAddressCapsules() bool { return false }
func (p ResolvedPeer) AcceptDynamicRouteCapsules() bool   { return false }
func (p ResolvedPeer) AllowLinkLocal() bool               { return true }
func (p ResolvedPeer) AllowUninspectableFragments() bool  { return true }
func (p ResolvedPeer) AllowedIPs() []netip.Prefix         { return slicesClone(p.allowedIPs) }
func (p ResolvedPeer) SourceIPs() []netip.Prefix          { return p.AllowedIPs() }
func (p ResolvedPeer) AssignedToPeer() []netip.Prefix     { return nil }
func (p ResolvedPeer) AssignedByPeer() []netip.Prefix     { return nil }
func (p ResolvedPeer) RoutesToPeer() []netip.Prefix       { return nil }
func (p ResolvedPeer) RoutesByPeer() []netip.Prefix       { return nil }
func (p ResolvedPeer) String() string {
	return fmt.Sprintf("peer_id=%s role=%s credentials=<redacted>", encodePeerID(p.peerID), p.role)
}
func (p ResolvedPeer) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, p.String())
}
func (p ResolvedPeer) LogValue() slog.Value { return slog.StringValue(p.String()) }
func (p ResolvedPeer) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.String())
}

func (p ResolvedPeer) RootCAs() (*x509.CertPool, bool) {
	if p.rootCAs == nil {
		return nil, false
	}
	return p.rootCAs.Clone(), true
}

func (p ResolvedPeer) SPKIPin() ([32]byte, bool) { return p.spkiPin, p.hasSPKIPin }

func (p ResolvedPeer) TLSCertificate() (*tls.Certificate, bool) {
	return p.clientKeyPair.certificate()
}

// ClientTLSConfig returns a fresh TLS configuration for explicit CA trust,
// pin-only trust, or standard CA validation with an additional SPKI pin.
func (p ResolvedPeer) ClientTLSConfig() (*tls.Config, bool) {
	if p.role != RoleDial {
		return nil, false
	}
	config := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: p.serverName,
	}
	config.RootCAs, _ = p.RootCAs()
	if certificate, ok := p.TLSCertificate(); ok {
		config.Certificates = []tls.Certificate{*certificate}
	}
	if p.hasSPKIPin {
		pin := p.spkiPin
		// Pin-only verification is an explicit opt-in. Otherwise the TLS
		// handshake verifies the chain and hostname before checking the pin.
		config.InsecureSkipVerify = p.insecure
		config.VerifyConnection = func(state tls.ConnectionState) error {
			return verifyConnectionSPKI(state, pin)
		}
	}
	return config, true
}

func verifyConnectionSPKI(state tls.ConnectionState, pin [32]byte) error {
	if len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return ErrSPKIPinMismatch
	}
	digest := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
	if subtle.ConstantTimeCompare(digest[:], pin[:]) != 1 {
		return ErrSPKIPinMismatch
	}
	return nil
}

func (p ResolvedPeer) Token() []byte { return bytes.Clone(p.token) }
func (p ResolvedPeer) TokenDigest() ([32]byte, bool) {
	return p.tokenDigest, p.hasToken
}

func (p ResolvedPeer) MatchesToken(candidate []byte) bool {
	if !p.hasToken || validateToken(candidate) != nil {
		return false
	}
	digest := sha256.Sum256(candidate)
	return subtle.ConstantTimeCompare(digest[:], p.tokenDigest[:]) == 1
}

func (p ResolvedPeer) clone() ResolvedPeer {
	p.allowedIPs = slicesClone(p.allowedIPs)
	p.token = bytes.Clone(p.token)
	p.clientKeyPair = p.clientKeyPair.clone()
	return p
}

// ResolvedConfig is immutable outside this package. All compound getters clone
// their values so a running manager can retain the snapshot across reloads.
type ResolvedConfig struct {
	interfaceConfig  ResolvedInterface
	transport        ResolvedTransport
	peers            []ResolvedPeer
	fingerprint      [32]byte
	withoutKeepAlive [32]byte
}

func (c *ResolvedConfig) Interface() ResolvedInterface {
	if c == nil {
		return ResolvedInterface{}
	}
	return c.interfaceConfig.clone()
}

func (c *ResolvedConfig) Transport() ResolvedTransport {
	if c == nil {
		return ResolvedTransport{}
	}
	return c.transport
}

func (c *ResolvedConfig) Peers() []ResolvedPeer {
	if c == nil {
		return nil
	}
	peers := make([]ResolvedPeer, len(c.peers))
	for index := range c.peers {
		peers[index] = c.peers[index].clone()
	}
	return peers
}

func (c *ResolvedConfig) Peer(id [32]byte) (ResolvedPeer, bool) {
	if c == nil {
		return ResolvedPeer{}, false
	}
	for index := range c.peers {
		if c.peers[index].peerID == id {
			return c.peers[index].clone(), true
		}
	}
	return ResolvedPeer{}, false
}

// MatchAcceptToken validates the token length, then performs the same
// amount of digest comparison work for every token-authenticated accept peer.
func (c *ResolvedConfig) MatchAcceptToken(candidate []byte) (ResolvedPeer, bool) {
	if c == nil || validateToken(candidate) != nil {
		return ResolvedPeer{}, false
	}
	digest := sha256.Sum256(candidate)
	match, found := 0, 0
	for index := range c.peers {
		peer := &c.peers[index]
		if peer.role != RoleAccept || !peer.hasToken {
			continue
		}
		equal := subtle.ConstantTimeCompare(digest[:], peer.tokenDigest[:])
		match = subtle.ConstantTimeSelect(equal, index, match)
		found |= equal
	}
	if found != 1 {
		return ResolvedPeer{}, false
	}
	return c.peers[match].clone(), true
}

func (c *ResolvedConfig) Fingerprint() [32]byte {
	if c == nil {
		return [32]byte{}
	}
	return c.fingerprint
}

// EqualExceptKeepAlive compares every normalized setting and credential except
// each peer's keepalive interval, which can change between sessions.
func (c *ResolvedConfig) EqualExceptKeepAlive(other *ResolvedConfig) bool {
	return c != nil && other != nil && c.withoutKeepAlive == other.withoutKeepAlive
}

func (c *ResolvedConfig) FingerprintString() string {
	fingerprint := c.Fingerprint()
	return hex.EncodeToString(fingerprint[:])
}

func (c *ResolvedConfig) Clone() *ResolvedConfig {
	if c == nil {
		return nil
	}
	clone := &ResolvedConfig{
		interfaceConfig:  c.interfaceConfig.clone(),
		transport:        c.transport,
		fingerprint:      c.fingerprint,
		withoutKeepAlive: c.withoutKeepAlive,
		peers:            make([]ResolvedPeer, len(c.peers)),
	}
	for index := range c.peers {
		clone.peers[index] = c.peers[index].clone()
	}
	return clone
}

func (c *ResolvedConfig) String() string {
	if c == nil {
		return "<nil>"
	}
	return fmt.Sprintf("resolved_config interface=%s peers=%d fingerprint=%s credentials=<redacted>", c.interfaceConfig.name, len(c.peers), c.FingerprintString())
}

func (c ResolvedConfig) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, (&c).String())
}
func (c ResolvedConfig) LogValue() slog.Value { return slog.StringValue((&c).String()) }
func (c ResolvedConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal((&c).String())
}

// LoadAndResolve is a pure reload primitive: it either returns a complete new
// snapshot or an error and never mutates a previously returned snapshot.
func LoadAndResolve(data []byte, options ResolveOptions) (*ResolvedConfig, error) {
	config, err := Load(data)
	if err != nil {
		return nil, err
	}
	return Resolve(config, options)
}

func LoadFileAndResolve(path string, options ResolveOptions) (*ResolvedConfig, error) {
	config, err := LoadFile(path)
	if err != nil {
		return nil, fmt.Errorf("load configuration: %w", err)
	}
	return Resolve(config, options)
}

// Resolve eagerly loads and validates every process input before returning.
// It never mutates config and retains no credential locator paths.
func Resolve(config *Config, options ResolveOptions) (*ResolvedConfig, error) {
	if config == nil {
		return nil, errors.New("nil configuration")
	}
	normalized := cloneConfig(config)
	if err := normalized.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	lookupEnv := options.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	credentials := newCredentialResolver()

	iface := normalized.Interface
	resolved := &ResolvedConfig{
		interfaceConfig: ResolvedInterface{
			name:          iface.Name,
			addresses:     mustParsePrefixes(iface.Address),
			mtu:           iface.MTU,
			preUp:         iface.PreUp,
			postUp:        iface.PostUp,
			preDown:       iface.PreDown,
			postDown:      iface.PostDown,
			masqueradeURL: iface.MasqueradeURL,
			fwMark:        iface.FwMark,
			table:         iface.Table,
			bindInterface: iface.BindInterface,
		},
		transport: ResolvedTransport{
			idleTimeout:           iface.IdleTimeout.Duration(),
			disablePMTUD:          iface.DisablePMTUD,
			datagramGSO:           iface.DatagramGSO,
			ignoreClientBandwidth: iface.IgnoreClientBandwidth,
			metricsListenAddress:  iface.MetricsListenAddress,
			qlogDirectory:         iface.QLogDirectory,
		},
		peers: make([]ResolvedPeer, 0, len(normalized.Peers)),
	}
	credentialDigests := make([][32]byte, 0, 3*len(normalized.Peers)+3)
	if iface.Salamander != "" && iface.Salamander != "none" {
		key, err := iface.Salamander.resolve(lookupEnv, credentials)
		if err != nil {
			return nil, fmt.Errorf("Interface.Salamander: %w", err)
		}
		resolved.interfaceConfig.salamander = key
		credentialDigests = append(credentialDigests, sha256.Sum256(key))
	}
	if iface.ListenAddress != "" {
		resolved.interfaceConfig.listenAddress = mustParseHostPort(iface.ListenAddress)
		pair, _, err := resolveKeyPair(credentials, "Interface TLS key pair", iface.TLSCert, iface.TLSKey)
		if err != nil {
			return nil, err
		}
		resolved.interfaceConfig.serverKeyPair = pair
		credentialDigests = append(credentialDigests, digestKeyPair(pair))
	}
	if iface.ClientCA != "" {
		pool, digest, err := resolveCertPool(credentials, "Interface.ClientCA", iface.ClientCA)
		if err != nil {
			return nil, err
		}
		resolved.interfaceConfig.clientCAs = pool
		resolved.interfaceConfig.clientAuth = tls.RequireAndVerifyClientCert
		credentialDigests = append(credentialDigests, digest)
	}

	peerOwners := make(map[[32]byte]int, len(normalized.Peers))
	for index, peer := range normalized.Peers {
		entry := ResolvedPeer{
			role:                peer.role(),
			authProfile:         peer.authProfile(),
			serverName:          peer.ServerName,
			insecure:            peer.Insecure,
			allowedIPs:          mustParsePrefixes(peer.AllowedIPs),
			maxTx:               uint64(peer.MaxTx),
			maxRx:               uint64(peer.MaxRx),
			bbrProfile:          peer.BBRProfile,
			fecWarmup:           peer.FECWarmup,
			persistentKeepalive: peer.PersistentKeepalive.Duration(),
			ddnsInterval:        peer.DDNSInterval.Duration(),
		}
		if entry.role == RoleDial {
			switch peer.Salamander {
			case "":
				entry.salamander = resolved.interfaceConfig.salamander
			case "none":
				// Explicitly disable the interface default.
			default:
				key, err := peer.Salamander.resolve(lookupEnv, credentials)
				if err != nil {
					return nil, fmt.Errorf("Peer[%d].Salamander: %w", index, err)
				}
				entry.salamander = key
				credentialDigests = append(credentialDigests, sha256.Sum256(key))
			}
		}
		if peer.Endpoint != "" {
			entry.endpoint = mustParseHostPort(peer.Endpoint)
		}
		if peer.CAFile != "" {
			pool, digest, err := resolveCertPool(credentials, fmt.Sprintf("Peer[%d].CAFile", index), peer.CAFile)
			if err != nil {
				return nil, err
			}
			entry.rootCAs = pool
			credentialDigests = append(credentialDigests, digest)
		}
		if peer.SPKIPin != "" {
			pin, err := parseSPKIPin(peer.SPKIPin)
			if err != nil {
				return nil, fmt.Errorf("Peer[%d].SPKIPin is invalid", index)
			}
			entry.spkiPin, entry.hasSPKIPin = pin, true
		}
		if entry.authProfile == ProfileMasqueradeToken {
			token, err := peer.Token.resolve(lookupEnv, MaxTokenBytes, credentials)
			if err != nil {
				return nil, fmt.Errorf("Peer[%d].Token cannot be resolved", index)
			}
			if err := validateToken(token); err != nil {
				clear(token)
				return nil, fmt.Errorf("Peer[%d].Token: %w", index, err)
			}
			digest := sha256.Sum256(token)
			entry.peerID = tokenPeerID(token)
			entry.tokenDigest, entry.hasToken = digest, true
			if entry.role == RoleDial {
				entry.token = token
			} else {
				clear(token)
				if resolved.interfaceConfig.clientCAs != nil {
					// Token peers can connect without presenting a certificate.
					resolved.interfaceConfig.clientAuth = tls.VerifyClientCertIfGiven
				}
			}
			credentialDigests = append(credentialDigests, digest)
		}
		if entry.authProfile == ProfileSecureMTLS {
			if entry.role == RoleDial {
				pair, spki, err := resolveKeyPair(credentials, fmt.Sprintf("Peer[%d] TLS key pair", index), peer.TLSCert, peer.TLSKey)
				if err != nil {
					return nil, err
				}
				entry.peerID = spki
				entry.clientKeyPair = pair
				credentialDigests = append(credentialDigests, digestKeyPair(pair))
			} else {
				entry.peerID = entry.spkiPin
			}
		}
		if owner, exists := peerOwners[entry.peerID]; exists {
			return nil, fmt.Errorf("Peer[%d] has the same derived identity as Peer[%d]; use a distinct token or client certificate", index, owner)
		}
		peerOwners[entry.peerID] = index
		resolved.peers = append(resolved.peers, entry)
	}

	var err error
	resolved.fingerprint, err = configFingerprint(&normalized, credentialDigests)
	if err != nil {
		return nil, err
	}
	for index := range normalized.Peers {
		normalized.Peers[index].PersistentKeepalive = 0
		normalized.Peers[index].DDNSInterval = 0
	}
	resolved.withoutKeepAlive, err = configFingerprint(&normalized, credentialDigests)
	if err != nil {
		return nil, err
	}
	return resolved, nil
}

func configFingerprint(normalized *Config, credentialDigests [][32]byte) ([32]byte, error) {
	canonical, err := marshalNormalized(normalized)
	if err != nil {
		return [32]byte{}, errors.New("normalized configuration cannot be fingerprinted")
	}
	hash := sha256.New()
	_, _ = hash.Write(canonical)
	clear(canonical)
	for _, digest := range credentialDigests {
		_, _ = hash.Write(digest[:])
	}
	var fingerprint [32]byte
	hash.Sum(fingerprint[:0])
	return fingerprint, nil
}

// tokenPeerID separates the public routing identity from the authentication
// digest. The same peer credential produces the same ID at both ends.
func tokenPeerID(token []byte) [32]byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte("hysteriaguard-v1-token-peer-id\x00"))
	_, _ = hash.Write(token)
	var id [32]byte
	hash.Sum(id[:0])
	return id
}

func cloneConfig(config *Config) Config {
	clone := *config
	clone.Interface.Address = slicesClone(config.Interface.Address)
	clone.Interface.PreUp = slicesClone(config.Interface.PreUp)
	clone.Interface.PostUp = slicesClone(config.Interface.PostUp)
	clone.Interface.PreDown = slicesClone(config.Interface.PreDown)
	clone.Interface.PostDown = slicesClone(config.Interface.PostDown)

	clone.Peers = append([]PeerConfig(nil), config.Peers...)
	for index := range clone.Peers {
		source := &config.Peers[index]
		destination := &clone.Peers[index]
		destination.AllowedIPs = append([]string(nil), source.AllowedIPs...)
	}
	return clone
}

func mustParsePrefixes(values []string) []netip.Prefix {
	prefixes := make([]netip.Prefix, len(values))
	for index, value := range values {
		prefixes[index] = netip.MustParsePrefix(value)
	}
	return prefixes
}

func slicesClone[T any](values []T) []T { return append([]T(nil), values...) }

func mustParseHostPort(value string) HostPort {
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		panic("config: normalized endpoint no longer parses")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		panic("config: normalized endpoint has an invalid port")
	}
	return HostPort{host: host, port: uint16(port)}
}

func validateToken(token []byte) error {
	if len(token) < MinTokenBytes || len(token) > MaxTokenBytes {
		return fmt.Errorf("must contain %d to %d bytes", MinTokenBytes, MaxTokenBytes)
	}
	return nil
}

func resolveKeyPair(resolver *credentialResolver, field, certificatePath, privateKeyPath string) (resolvedKeyPair, [32]byte, error) {
	certificatePEM, err := resolver.readFile(certificatePath, MaxTLSMaterialSize)
	if err != nil {
		return resolvedKeyPair{}, [32]byte{}, fmt.Errorf("%s certificate cannot be read", field)
	}
	privateKeyPEM, err := resolver.readFile(privateKeyPath, MaxTLSMaterialSize)
	if err != nil {
		return resolvedKeyPair{}, [32]byte{}, fmt.Errorf("%s private key cannot be read", field)
	}
	cacheKey := keyPairCacheKey{certificate: certificatePEM, privateKey: privateKeyPEM}
	if cached, ok := resolver.keyPairs[cacheKey]; ok {
		return cached.pair, cached.spkiDigest, nil
	}
	certificate, err := tls.X509KeyPair(certificatePEM.data, privateKeyPEM.data)
	if err != nil || len(certificate.Certificate) == 0 {
		return resolvedKeyPair{}, [32]byte{}, fmt.Errorf("%s is not a valid certificate/private-key pair", field)
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return resolvedKeyPair{}, [32]byte{}, fmt.Errorf("%s leaf certificate is invalid", field)
	}
	certificate.Leaf = leaf
	pair := resolvedKeyPair{
		certificatePEM: certificatePEM,
		privateKeyPEM:  privateKeyPEM,
		parsed:         &certificate,
	}
	spkiDigest := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	resolver.keyPairs[cacheKey] = cachedKeyPair{pair: pair, spkiDigest: spkiDigest}
	return pair, spkiDigest, nil
}

func resolveCertPool(resolver *credentialResolver, field, path string) (*x509.CertPool, [32]byte, error) {
	data, err := resolver.readFile(path, MaxTLSMaterialSize)
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("%s cannot be read", field)
	}
	if cached, ok := resolver.certPools[data]; ok {
		return cached.pool, cached.digest, nil
	}
	pool := x509.NewCertPool()
	rest := data.data
	certificates := 0
	for len(bytes.TrimSpace(rest)) > 0 {
		block, remaining := pem.Decode(rest)
		if block == nil {
			if bytes.Contains(rest, []byte("-----BEGIN")) || certificates == 0 {
				return nil, [32]byte{}, fmt.Errorf("%s does not contain only certificate PEM blocks", field)
			}
			break
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, [32]byte{}, fmt.Errorf("%s does not contain only certificate PEM blocks", field)
		}
		certificate, err := x509.ParseCertificate(bytes.Clone(block.Bytes))
		if err != nil {
			return nil, [32]byte{}, fmt.Errorf("%s contains an invalid certificate", field)
		}
		isValidCA := certificate.BasicConstraintsValid && certificate.IsCA
		if !isValidCA && !certificate.BasicConstraintsValid &&
			(certificate.KeyUsage == 0 || certificate.KeyUsage&x509.KeyUsageCertSign != 0) &&
			bytes.Equal(certificate.RawIssuer, certificate.RawSubject) &&
			certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature) == nil {
			isValidCA = true
		}
		if !isValidCA {
			return nil, [32]byte{}, fmt.Errorf("%s contains a certificate that is not a CA", field)
		}
		pool.AddCert(certificate)
		certificates++
		rest = remaining
	}
	if certificates == 0 {
		return nil, [32]byte{}, fmt.Errorf("%s contains no certificates", field)
	}
	digest := sha256.Sum256(data.data)
	resolver.certPools[data] = cachedCertPool{pool: pool, digest: digest}
	return pool, digest, nil
}

func digestKeyPair(pair resolvedKeyPair) [32]byte {
	hash := sha256.New()
	_, _ = hash.Write(pair.certificatePEM.data)
	_, _ = hash.Write(pair.privateKeyPEM.data)
	var digest [32]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}

func encodePeerID(id [32]byte) string { return base64.RawURLEncoding.EncodeToString(id[:]) }
