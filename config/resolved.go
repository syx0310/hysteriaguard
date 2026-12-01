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
	"strings"
	"time"

	toml "github.com/pelletier/go-toml/v2"
)

const (
	MaxTLSMaterialSize         = 1 << 20
	MaxCredentialMaterialBytes = 16 << 20
)

var (
	ErrSPKIPinMismatch   = errors.New("TLS peer certificate SPKI does not match the configured pin")
	ErrPinnedCertificate = errors.New("TLS peer certificate cannot be verified against the configured pin")
)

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
}

func (p resolvedKeyPair) clone() resolvedKeyPair {
	return p
}

func (p resolvedKeyPair) certificate() (*tls.Certificate, bool) {
	if p.certificatePEM == nil || p.privateKeyPEM == nil {
		return nil, false
	}
	certificate, err := tls.X509KeyPair(bytes.Clone(p.certificatePEM.data), bytes.Clone(p.privateKeyPEM.data))
	if err != nil {
		panic("config: previously validated TLS key pair no longer parses")
	}
	if len(certificate.Certificate) > 0 {
		certificate.Leaf, _ = x509.ParseCertificate(certificate.Certificate[0])
	}
	return &certificate, true
}

// ResolvedInterface is an immutable, typed interface snapshot. Slice and TLS
// getters return defensive copies.
type ResolvedInterface struct {
	salamander    []byte // Immutable, shared with dial peers that inherit the interface PSK.
	name          string
	addresses     []netip.Prefix
	mtu           int
	peerID        [32]byte
	listenAddress HostPort
	authProfile   AuthProfile
	serverKeyPair resolvedKeyPair
	clientCAs     *x509.CertPool
	masqueradeURL string
	fwMark        uint32
	bindInterface string
}

func (i ResolvedInterface) Salamander() []byte        { return bytes.Clone(i.salamander) }
func (i ResolvedInterface) Name() string              { return i.name }
func (i ResolvedInterface) MTU() int                  { return i.mtu }
func (i ResolvedInterface) PeerID() [32]byte          { return i.peerID }
func (i ResolvedInterface) ListenAddress() HostPort   { return i.listenAddress }
func (i ResolvedInterface) AuthProfile() AuthProfile  { return i.authProfile }
func (i ResolvedInterface) MasqueradeURL() string     { return i.masqueradeURL }
func (i ResolvedInterface) FwMark() uint32            { return i.fwMark }
func (i ResolvedInterface) BindInterface() string     { return i.bindInterface }
func (i ResolvedInterface) Addresses() []netip.Prefix { return slicesClone(i.addresses) }
func (i ResolvedInterface) String() string {
	return fmt.Sprintf("interface=%s peer_id=%s credentials=<redacted>", i.name, encodePeerID(i.peerID))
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
	if i.authProfile == ProfileSecureMTLS {
		config.ClientAuth = tls.RequireAndVerifyClientCert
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
	handshakeTimeout              time.Duration
	idleTimeout                   time.Duration
	keepAlive                     time.Duration
	disableKeepAlive              bool
	disablePMTUD                  bool
	ignoreClientBandwidth         bool
	queueBytes                    int
	inboundQueueBytes             int
	maxCapsuleBytes               int
	maxCapsuleStateBytes          int
	maxUnauthenticatedConnections int
	authAttemptsPerSecond         int
	authBurst                     int
	connectIPPath                 string
	socketReceiveBytes            int
	socketSendBytes               int
	metricsListenAddress          string
	qlogDirectory                 string
}

func (t ResolvedTransport) HandshakeTimeout() time.Duration { return t.handshakeTimeout }
func (t ResolvedTransport) IdleTimeout() time.Duration      { return t.idleTimeout }
func (t ResolvedTransport) KeepAlive() time.Duration        { return t.keepAlive }
func (t ResolvedTransport) DisableKeepAlive() bool          { return t.disableKeepAlive }
func (t ResolvedTransport) DisablePMTUD() bool              { return t.disablePMTUD }
func (t ResolvedTransport) IgnoreClientBandwidth() bool     { return t.ignoreClientBandwidth }
func (t ResolvedTransport) QueueBytes() int                 { return t.queueBytes }
func (t ResolvedTransport) InboundQueueBytes() int          { return t.inboundQueueBytes }
func (t ResolvedTransport) MaxCapsuleBytes() int            { return t.maxCapsuleBytes }
func (t ResolvedTransport) MaxCapsuleStateBytes() int       { return t.maxCapsuleStateBytes }
func (t ResolvedTransport) MaxUnauthenticatedConnections() int {
	return t.maxUnauthenticatedConnections
}
func (t ResolvedTransport) AuthAttemptsPerSecond() int   { return t.authAttemptsPerSecond }
func (t ResolvedTransport) AuthBurst() int               { return t.authBurst }
func (t ResolvedTransport) ConnectIPPath() string        { return t.connectIPPath }
func (t ResolvedTransport) SocketReceiveBytes() int      { return t.socketReceiveBytes }
func (t ResolvedTransport) SocketSendBytes() int         { return t.socketSendBytes }
func (t ResolvedTransport) MetricsListenAddress() string { return t.metricsListenAddress }
func (t ResolvedTransport) QLogDirectory() string        { return t.qlogDirectory }
func (t ResolvedTransport) String() string {
	return fmt.Sprintf("transport queue_bytes=%d inbound_queue_bytes=%d qlog=<redacted>", t.queueBytes, t.inboundQueueBytes)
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
	salamander                   []byte
	peerID                       [32]byte
	role                         Role
	authProfile                  AuthProfile
	endpoint                     HostPort
	serverName                   string
	rootCAs                      *x509.CertPool
	spkiPin                      [32]byte
	hasSPKIPin                   bool
	clientKeyPair                resolvedKeyPair
	token                        []byte
	tokenDigest                  [32]byte
	hasToken                     bool
	allowedIPs                   []netip.Prefix
	sourceIPs                    []netip.Prefix
	assignedToPeer               []netip.Prefix
	assignedByPeer               []netip.Prefix
	routesToPeer                 []netip.Prefix
	routesByPeer                 []netip.Prefix
	acceptDynamicAddressCapsules bool
	acceptDynamicRouteCapsules   bool
	allowLinkLocal               bool
	allowUninspectableFragments  bool
	maxTx                        uint64
	maxRx                        uint64
	fallbackCongestion           string
	bbrProfile                   string
	disableLossCompensation      bool
	queueBytes                   int
	reconnectMin                 time.Duration
	reconnectMax                 time.Duration
	duplicateSessionPolicy       string
}

func (p ResolvedPeer) Salamander() []byte                 { return bytes.Clone(p.salamander) }
func (p ResolvedPeer) PeerID() [32]byte                   { return p.peerID }
func (p ResolvedPeer) Role() Role                         { return p.role }
func (p ResolvedPeer) AuthProfile() AuthProfile           { return p.authProfile }
func (p ResolvedPeer) Endpoint() HostPort                 { return p.endpoint }
func (p ResolvedPeer) ServerName() string                 { return p.serverName }
func (p ResolvedPeer) HasToken() bool                     { return p.hasToken }
func (p ResolvedPeer) MaxTx() uint64                      { return p.maxTx }
func (p ResolvedPeer) MaxRx() uint64                      { return p.maxRx }
func (p ResolvedPeer) FallbackCongestion() string         { return p.fallbackCongestion }
func (p ResolvedPeer) BBRProfile() string                 { return p.bbrProfile }
func (p ResolvedPeer) DisableLossCompensation() bool      { return p.disableLossCompensation }
func (p ResolvedPeer) QueueBytes() int                    { return p.queueBytes }
func (p ResolvedPeer) ReconnectMin() time.Duration        { return p.reconnectMin }
func (p ResolvedPeer) ReconnectMax() time.Duration        { return p.reconnectMax }
func (p ResolvedPeer) DuplicateSessionPolicy() string     { return p.duplicateSessionPolicy }
func (p ResolvedPeer) AcceptDynamicAddressCapsules() bool { return p.acceptDynamicAddressCapsules }
func (p ResolvedPeer) AcceptDynamicRouteCapsules() bool   { return p.acceptDynamicRouteCapsules }
func (p ResolvedPeer) AllowLinkLocal() bool               { return p.allowLinkLocal }
func (p ResolvedPeer) AllowUninspectableFragments() bool  { return p.allowUninspectableFragments }
func (p ResolvedPeer) AllowedIPs() []netip.Prefix         { return slicesClone(p.allowedIPs) }
func (p ResolvedPeer) SourceIPs() []netip.Prefix          { return slicesClone(p.sourceIPs) }
func (p ResolvedPeer) AssignedToPeer() []netip.Prefix     { return slicesClone(p.assignedToPeer) }
func (p ResolvedPeer) AssignedByPeer() []netip.Prefix     { return slicesClone(p.assignedByPeer) }
func (p ResolvedPeer) RoutesToPeer() []netip.Prefix       { return slicesClone(p.routesToPeer) }
func (p ResolvedPeer) RoutesByPeer() []netip.Prefix       { return slicesClone(p.routesByPeer) }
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
		if config.RootCAs == nil {
			// Pin-only mode replaces the system trust decision with an explicit
			// x509 verification rooted at the pinned leaf.
			config.InsecureSkipVerify = true // verified by VerifyConnection below
			serverName := p.serverName
			config.VerifyConnection = func(state tls.ConnectionState) error {
				return verifyPinnedServerConnection(state, pin, serverName)
			}
		} else {
			config.VerifyConnection = func(state tls.ConnectionState) error {
				return verifyConnectionSPKI(state, pin)
			}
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

func verifyPinnedServerConnection(state tls.ConnectionState, pin [32]byte, serverName string) error {
	if err := verifyConnectionSPKI(state, pin); err != nil {
		return err
	}
	leaf := state.PeerCertificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	intermediates := x509.NewCertPool()
	for _, certificate := range state.PeerCertificates[1:] {
		if certificate == nil {
			return ErrPinnedCertificate
		}
		intermediates.AddCert(certificate)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       serverName,
		Intermediates: intermediates,
		Roots:         roots,
		CurrentTime:   time.Now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return ErrPinnedCertificate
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
	p.sourceIPs = slicesClone(p.sourceIPs)
	p.assignedToPeer = slicesClone(p.assignedToPeer)
	p.assignedByPeer = slicesClone(p.assignedByPeer)
	p.routesToPeer = slicesClone(p.routesToPeer)
	p.routesByPeer = slicesClone(p.routesByPeer)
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

// MatchAcceptToken validates the public token encoding, then performs the same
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
// the transport keepalive policy, which a dialer can change between sessions.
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
		return nil, errors.New("configuration file cannot be loaded")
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

	localPeerID, _ := ParsePeerID(normalized.Interface.PeerID)
	resolved := &ResolvedConfig{
		interfaceConfig: ResolvedInterface{
			name:          normalized.Interface.Name,
			addresses:     mustParseAddresses(normalized.Interface.Address),
			mtu:           normalized.Interface.MTU,
			peerID:        localPeerID,
			authProfile:   normalized.Interface.AuthProfile,
			masqueradeURL: normalized.Interface.MasqueradeURL,
			fwMark:        normalized.Interface.FwMark,
			bindInterface: normalized.Interface.BindInterface,
		},
		transport: resolvedTransport(normalized.Transport),
		peers:     make([]ResolvedPeer, 0, len(normalized.Peers)),
	}
	credentialDigests := make([][32]byte, 0, 3*len(normalized.Peers)+3)
	if normalized.Interface.Salamander != "" {
		key, err := normalized.Interface.Salamander.resolve(lookupEnv, credentials)
		if err != nil {
			return nil, fmt.Errorf("Interface.Salamander: %w", err)
		}
		resolved.interfaceConfig.salamander = key
		credentialDigests = append(credentialDigests, sha256.Sum256(key))
	}
	if normalized.Interface.ListenAddress != "" {
		resolved.interfaceConfig.listenAddress = mustParseHostPort(normalized.Interface.ListenAddress)
		pair, serverSPKI, err := resolveKeyPair(credentials, "Interface TLS key pair", normalized.Interface.TLSCertificate, normalized.Interface.TLSPrivateKey)
		if err != nil {
			return nil, err
		}
		if normalized.Interface.AuthProfile == ProfileSecureMTLS && subtle.ConstantTimeCompare(serverSPKI[:], localPeerID[:]) != 1 {
			return nil, errors.New("Interface TLS certificate identity does not match Interface.PeerID")
		}
		resolved.interfaceConfig.serverKeyPair = pair
		credentialDigests = append(credentialDigests, digestKeyPair(pair))
	}
	if normalized.Interface.ClientCA != "" {
		pool, digest, err := resolveCertPool(credentials, "Interface.ClientCA", normalized.Interface.ClientCA)
		if err != nil {
			return nil, err
		}
		resolved.interfaceConfig.clientCAs = pool
		credentialDigests = append(credentialDigests, digest)
	}

	tokenOwners := make(map[[32]byte]int)
	for index, peer := range normalized.Peers {
		peerID, _ := ParsePeerID(peer.PeerID)
		entry := ResolvedPeer{
			peerID:                       peerID,
			role:                         peer.Role,
			authProfile:                  peer.AuthProfile,
			serverName:                   peer.ServerName,
			allowedIPs:                   mustParsePrefixes(peer.AllowedIPs),
			sourceIPs:                    mustParsePrefixes(peer.SourceIPs),
			assignedToPeer:               mustParsePrefixes(peer.AssignedToPeer),
			assignedByPeer:               mustParsePrefixes(peer.AssignedByPeer),
			routesToPeer:                 mustParsePrefixes(peer.RoutesToPeer),
			routesByPeer:                 mustParsePrefixes(peer.RoutesByPeer),
			acceptDynamicAddressCapsules: peer.AcceptDynamicAddressCapsules,
			acceptDynamicRouteCapsules:   peer.AcceptDynamicRouteCapsules,
			allowLinkLocal:               peer.AllowLinkLocal,
			allowUninspectableFragments:  peer.AllowUninspectableFragments,
			maxTx:                        uint64(peer.MaxTx),
			maxRx:                        uint64(peer.MaxRx),
			fallbackCongestion:           peer.FallbackCongestion,
			bbrProfile:                   peer.BBRProfile,
			disableLossCompensation:      peer.DisableLossCompensation,
			queueBytes:                   peer.QueueBytes,
			reconnectMin:                 peer.ReconnectMin.Duration(),
			reconnectMax:                 peer.ReconnectMax.Duration(),
			duplicateSessionPolicy:       peer.DuplicateSessionPolicy,
		}
		if peer.Role == RoleDial {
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
		if peer.AuthProfile == ProfileMasqueradeToken {
			token, err := peer.Token.resolve(lookupEnv, MaxTokenBytes, credentials)
			if err != nil {
				return nil, fmt.Errorf("Peer[%d].Token cannot be resolved", index)
			}
			if err := validateToken(token); err != nil {
				clear(token)
				return nil, fmt.Errorf("Peer[%d].Token: %w", index, err)
			}
			digest := sha256.Sum256(token)
			if owner, exists := tokenOwners[digest]; exists {
				clear(token)
				return nil, fmt.Errorf("Peer[%d].Token duplicates Peer[%d].Token", index, owner)
			}
			tokenOwners[digest] = index
			entry.tokenDigest, entry.hasToken = digest, true
			if peer.Role == RoleDial {
				entry.token = bytes.Clone(token)
			}
			clear(token)
			credentialDigests = append(credentialDigests, digest)
		}
		if peer.AuthProfile == ProfileSecureMTLS && peer.Role == RoleDial {
			pair, spkiDigest, err := resolveKeyPair(credentials, fmt.Sprintf("Peer[%d] TLS key pair", index), peer.TLSCertificate, peer.TLSPrivateKey)
			if err != nil {
				return nil, err
			}
			if subtle.ConstantTimeCompare(spkiDigest[:], localPeerID[:]) != 1 {
				return nil, fmt.Errorf("Peer[%d] TLS certificate identity does not match Interface.PeerID", index)
			}
			entry.clientKeyPair = pair
			credentialDigests = append(credentialDigests, digestKeyPair(pair))
		}
		if entry.hasSPKIPin {
			credentialDigests = append(credentialDigests, entry.spkiPin)
		}
		resolved.peers = append(resolved.peers, entry)
	}

	var err error
	resolved.fingerprint, err = configFingerprint(&normalized, credentialDigests)
	if err != nil {
		return nil, err
	}
	normalized.Transport.KeepAlive = 0
	normalized.Transport.DisableKeepAlive = false
	resolved.withoutKeepAlive, err = configFingerprint(&normalized, credentialDigests)
	if err != nil {
		return nil, err
	}
	return resolved, nil
}

func configFingerprint(normalized *Config, credentialDigests [][32]byte) ([32]byte, error) {
	canonical, err := toml.Marshal(normalized)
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

func resolvedTransport(config TransportConfig) ResolvedTransport {
	return ResolvedTransport{
		handshakeTimeout:              config.HandshakeTimeout.Duration(),
		idleTimeout:                   config.IdleTimeout.Duration(),
		keepAlive:                     config.KeepAlive.Duration(),
		disableKeepAlive:              config.DisableKeepAlive,
		disablePMTUD:                  config.DisablePMTUD,
		ignoreClientBandwidth:         config.IgnoreClientBandwidth,
		queueBytes:                    config.QueueBytes,
		inboundQueueBytes:             config.InboundQueueBytes,
		maxCapsuleBytes:               config.MaxCapsuleBytes,
		maxCapsuleStateBytes:          config.MaxCapsuleStateBytes,
		maxUnauthenticatedConnections: config.MaxUnauthenticatedConnections,
		authAttemptsPerSecond:         config.AuthAttemptsPerSecond,
		authBurst:                     config.AuthBurst,
		connectIPPath:                 config.ConnectIPPath,
		socketReceiveBytes:            config.SocketReceiveBytes,
		socketSendBytes:               config.SocketSendBytes,
		metricsListenAddress:          config.MetricsListenAddress,
		qlogDirectory:                 config.QLogDirectory,
	}
}

func cloneConfig(config *Config) Config {
	clone := *config
	clone.Interface.Address = append([]string(nil), config.Interface.Address...)
	clone.Peers = append([]PeerConfig(nil), config.Peers...)
	for index := range clone.Peers {
		source := &config.Peers[index]
		destination := &clone.Peers[index]
		destination.AllowedIPs = append([]string(nil), source.AllowedIPs...)
		destination.SourceIPs = append([]string(nil), source.SourceIPs...)
		destination.AssignedToPeer = append([]string(nil), source.AssignedToPeer...)
		destination.AssignedByPeer = append([]string(nil), source.AssignedByPeer...)
		destination.RoutesToPeer = append([]string(nil), source.RoutesToPeer...)
		destination.RoutesByPeer = append([]string(nil), source.RoutesByPeer...)
	}
	return clone
}

func mustParsePrefixes(values []string) []netip.Prefix {
	prefixes := make([]netip.Prefix, len(values))
	for index, value := range values {
		prefix, _ := canonicalConfigPrefix(netip.MustParsePrefix(value))
		prefixes[index] = prefix
	}
	return prefixes
}

func mustParseAddresses(values []string) []netip.Prefix {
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
	if len(token) != TokenEncodedBytes {
		return fmt.Errorf("must contain exactly %d base64url characters", TokenEncodedBytes)
	}
	var decoded [TokenRawBytes]byte
	count, err := base64.RawURLEncoding.Decode(decoded[:], token)
	if err != nil || count != len(decoded) {
		return errors.New("must be canonical unpadded base64url encoding of 32 bytes")
	}
	var canonical [TokenEncodedBytes]byte
	base64.RawURLEncoding.Encode(canonical[:], decoded[:])
	clear(decoded[:])
	if !bytes.Equal(canonical[:], token) {
		return errors.New("must be canonical unpadded base64url encoding of 32 bytes")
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
	pair := resolvedKeyPair{
		certificatePEM: certificatePEM,
		privateKeyPEM:  privateKeyPEM,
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
		rest = bytes.TrimSpace(rest)
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, [32]byte{}, fmt.Errorf("%s does not contain only certificate PEM blocks", field)
		}
		block, remaining := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, [32]byte{}, fmt.Errorf("%s does not contain only certificate PEM blocks", field)
		}
		certificate, err := x509.ParseCertificate(bytes.Clone(block.Bytes))
		if err != nil {
			return nil, [32]byte{}, fmt.Errorf("%s contains an invalid certificate", field)
		}
		if !certificate.BasicConstraintsValid || !certificate.IsCA {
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

func parseSPKIPin(value string) ([32]byte, error) {
	var pin [32]byte
	encoded, ok := strings.CutPrefix(value, "sha256:")
	if !ok {
		return pin, errors.New("missing SHA-256 prefix")
	}
	decoded, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil || len(decoded) != len(pin) || base64.RawStdEncoding.EncodeToString(decoded) != encoded {
		return pin, errors.New("invalid SHA-256 digest")
	}
	copy(pin[:], decoded)
	return pin, nil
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
