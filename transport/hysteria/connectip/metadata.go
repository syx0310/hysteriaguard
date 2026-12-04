package connectip

import (
	"container/list"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	Protocol             = "connect-ip"
	SuccessStatus        = 233
	CurrentVersion       = "1"
	DefaultPath          = "/.well-known/masque/ip/*/*/"
	CapsuleProtocolValue = "?1"

	HeaderCapsuleProtocol = "Capsule-Protocol"
	HeaderVersion         = "HysteriaGuard-Version"
	HeaderPeerID          = "HysteriaGuard-Peer-ID"
	HeaderAuth            = "HysteriaGuard-Auth"
	HeaderCCRX            = "HysteriaGuard-CC-RX"
	HeaderSession         = "HysteriaGuard-Session"
	HeaderPadding         = "HysteriaGuard-Padding"
	HeaderFEC             = "HysteriaGuard-FEC"
	HeaderMaxPacket       = "HysteriaGuard-Max-Packet"
	FECProtocolRSv1       = "rs-v1"
)

const (
	peerIDLength          = 32
	minSessionMarkerBytes = 16
	maxSessionMarkerBytes = 64
	maxFECValueBytes      = 64

	// DefaultSessionReplayTTL bounds how long a successful session marker is
	// remembered when callers don't configure an application-specific window.
	DefaultSessionReplayTTL = 24 * time.Hour
)

// Absolute metadata limits keep direct library callers from turning header
// parsing or replay tracking into unbounded retention.
const (
	AbsoluteMaxAuthBytes      = 16 << 10
	AbsoluteMaxPaddingBytes   = 16 << 10
	AbsoluteMaxSessionMarkers = 64 << 10
)

type PeerID [peerIDLength]byte

type MetadataLimits struct {
	MaxAuthBytes      int
	MaxPaddingBytes   int
	MaxSessionMarkers int
}

func DefaultMetadataLimits() MetadataLimits {
	return MetadataLimits{
		MaxAuthBytes:      4096,
		MaxPaddingBytes:   4096,
		MaxSessionMarkers: 4096,
	}
}

func (l MetadataLimits) Validate() error {
	if l.MaxAuthBytes < 0 || l.MaxPaddingBytes < 0 || l.MaxSessionMarkers <= 0 ||
		l.MaxAuthBytes > AbsoluteMaxAuthBytes || l.MaxPaddingBytes > AbsoluteMaxPaddingBytes ||
		l.MaxSessionMarkers > AbsoluteMaxSessionMarkers {
		return fmt.Errorf("%w: invalid metadata limits", ErrLimitExceeded)
	}
	return nil
}

type RequestMetadata struct {
	Method    string
	Protocol  string
	Scheme    string
	Path      string
	Authority string
	Header    http.Header
}

type RequestExpectation struct {
	Authority string
	Path      string
	Version   string
	Limits    MetadataLimits
}

type AuthRequest struct {
	PeerID              PeerID
	Auth                string
	ReceiveBandwidth    uint64
	Padding             string
	FEC                 string
	MaxInnerPacketBytes int
}

func ParseRequestMetadata(m RequestMetadata, expected RequestExpectation) (AuthRequest, error) {
	if err := expected.normalizeAndValidate(); err != nil {
		return AuthRequest{}, err
	}
	if m.Method != http.MethodConnect {
		return AuthRequest{}, fmt.Errorf("%w: expected CONNECT method, got %q", ErrMalformed, m.Method)
	}
	if m.Protocol != Protocol {
		return AuthRequest{}, fmt.Errorf("%w: expected protocol %q, got %q", ErrMalformed, Protocol, m.Protocol)
	}
	if m.Scheme != "https" {
		return AuthRequest{}, fmt.Errorf("%w: expected https scheme, got %q", ErrMalformed, m.Scheme)
	}
	if m.Path != expected.Path {
		return AuthRequest{}, fmt.Errorf("%w: unexpected path %q", ErrMalformed, m.Path)
	}
	if m.Authority == "" || (expected.Authority != "" && m.Authority != expected.Authority) {
		return AuthRequest{}, fmt.Errorf("%w: unexpected authority %q", ErrMalformed, m.Authority)
	}
	if err := rejectCapsuleMessageContentHeaders(m.Header); err != nil {
		return AuthRequest{}, err
	}
	if err := requireExactHeader(m.Header, HeaderCapsuleProtocol, CapsuleProtocolValue); err != nil {
		return AuthRequest{}, err
	}
	if err := requireExactHeader(m.Header, HeaderVersion, expected.Version); err != nil {
		return AuthRequest{}, err
	}
	peerIDText, err := singletonHeader(m.Header, HeaderPeerID, true)
	if err != nil {
		return AuthRequest{}, err
	}
	peerID, err := parsePeerID(peerIDText)
	if err != nil {
		return AuthRequest{}, err
	}
	auth, err := singletonHeader(m.Header, HeaderAuth, false)
	if err != nil {
		return AuthRequest{}, err
	}
	if len(auth) > expected.Limits.MaxAuthBytes {
		return AuthRequest{}, fmt.Errorf("%w: authentication header is too large", ErrLimitExceeded)
	}
	rxText, err := singletonHeader(m.Header, HeaderCCRX, true)
	if err != nil {
		return AuthRequest{}, err
	}
	rx, err := ParseRequestBandwidth(rxText)
	if err != nil {
		return AuthRequest{}, err
	}
	padding, err := singletonHeader(m.Header, HeaderPadding, false)
	if err != nil {
		return AuthRequest{}, err
	}
	if len(padding) > expected.Limits.MaxPaddingBytes {
		return AuthRequest{}, fmt.Errorf("%w: padding header is too large", ErrLimitExceeded)
	}
	fecProto, err := singletonHeader(m.Header, HeaderFEC, false)
	if err != nil {
		return AuthRequest{}, err
	}
	if len(fecProto) > maxFECValueBytes {
		return AuthRequest{}, fmt.Errorf("%w: FEC header is too large", ErrLimitExceeded)
	}
	maxPktText, err := singletonHeader(m.Header, HeaderMaxPacket, false)
	if err != nil {
		return AuthRequest{}, err
	}
	maxPkt, err := parseOptionalMaxPacket(maxPktText)
	if err != nil {
		return AuthRequest{}, err
	}
	return AuthRequest{
		PeerID:              peerID,
		Auth:                auth,
		ReceiveBandwidth:    rx,
		Padding:             padding,
		FEC:                 fecProto,
		MaxInnerPacketBytes: maxPkt,
	}, nil
}

func BuildRequestHeaders(req AuthRequest, version string, limits MetadataLimits) (http.Header, error) {
	if version == "" {
		return nil, fmt.Errorf("%w: empty protocol version", ErrMalformed)
	}
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if len(req.Auth) > limits.MaxAuthBytes || len(req.Padding) > limits.MaxPaddingBytes || len(req.FEC) > maxFECValueBytes {
		return nil, fmt.Errorf("%w: request header exceeds configured limit", ErrLimitExceeded)
	}
	if req.MaxInnerPacketBytes != 0 && (req.MaxInnerPacketBytes < 1280 || req.MaxInnerPacketBytes > 65535) {
		return nil, fmt.Errorf("%w: invalid maximum inner packet size %d", ErrMalformed, req.MaxInnerPacketBytes)
	}
	h := make(http.Header)
	h.Set(HeaderCapsuleProtocol, CapsuleProtocolValue)
	h.Set(HeaderVersion, version)
	h.Set(HeaderPeerID, base64.RawURLEncoding.EncodeToString(req.PeerID[:]))
	if req.Auth != "" {
		h.Set(HeaderAuth, req.Auth)
	}
	h.Set(HeaderCCRX, FormatRequestBandwidth(req.ReceiveBandwidth))
	if req.Padding != "" {
		h.Set(HeaderPadding, req.Padding)
	}
	if req.FEC != "" {
		h.Set(HeaderFEC, req.FEC)
	}
	if req.MaxInnerPacketBytes > 0 {
		h.Set(HeaderMaxPacket, strconv.Itoa(req.MaxInnerPacketBytes))
	}
	return h, nil
}

type ResponseMetadata struct {
	Status int
	Header http.Header
}

type AuthResponse struct {
	ReceiveBandwidth    BandwidthResponse
	SessionMarker       string
	Padding             string
	FEC                 string
	MaxInnerPacketBytes int
}

type SessionMarkerClaimer interface {
	ClaimSessionMarker(string) error
}

func ValidateSuccessResponse(m ResponseMetadata, expectedVersion string, limits MetadataLimits, sessions SessionMarkerClaimer) (AuthResponse, error) {
	if m.Status != SuccessStatus {
		return AuthResponse{}, fmt.Errorf("%w: expected status %d, got %d", ErrMalformed, SuccessStatus, m.Status)
	}
	if expectedVersion == "" {
		return AuthResponse{}, fmt.Errorf("%w: empty expected protocol version", ErrMalformed)
	}
	if err := limits.Validate(); err != nil {
		return AuthResponse{}, err
	}
	if sessions == nil {
		return AuthResponse{}, fmt.Errorf("%w: session freshness checker is required", ErrMalformed)
	}
	if err := rejectCapsuleMessageContentHeaders(m.Header); err != nil {
		return AuthResponse{}, err
	}
	if err := requireExactHeader(m.Header, HeaderCapsuleProtocol, CapsuleProtocolValue); err != nil {
		return AuthResponse{}, err
	}
	if err := requireExactHeader(m.Header, HeaderVersion, expectedVersion); err != nil {
		return AuthResponse{}, err
	}
	rxText, err := singletonHeader(m.Header, HeaderCCRX, true)
	if err != nil {
		return AuthResponse{}, err
	}
	rx, err := ParseResponseBandwidth(rxText)
	if err != nil {
		return AuthResponse{}, err
	}
	marker, err := singletonHeader(m.Header, HeaderSession, true)
	if err != nil {
		return AuthResponse{}, err
	}
	if err := validateSessionMarker(marker); err != nil {
		return AuthResponse{}, err
	}
	padding, err := singletonHeader(m.Header, HeaderPadding, false)
	if err != nil {
		return AuthResponse{}, err
	}
	if len(padding) > limits.MaxPaddingBytes {
		return AuthResponse{}, fmt.Errorf("%w: padding header is too large", ErrLimitExceeded)
	}
	fecProto, err := singletonHeader(m.Header, HeaderFEC, false)
	if err != nil {
		return AuthResponse{}, err
	}
	if len(fecProto) > maxFECValueBytes {
		return AuthResponse{}, fmt.Errorf("%w: FEC header is too large", ErrLimitExceeded)
	}
	maxPktText, err := singletonHeader(m.Header, HeaderMaxPacket, false)
	if err != nil {
		return AuthResponse{}, err
	}
	maxPkt, err := parseOptionalMaxPacket(maxPktText)
	if err != nil {
		return AuthResponse{}, err
	}
	// Claim only after every other success predicate has passed.
	if err := sessions.ClaimSessionMarker(marker); err != nil {
		return AuthResponse{}, err
	}
	return AuthResponse{
		ReceiveBandwidth:    rx,
		SessionMarker:       marker,
		Padding:             padding,
		FEC:                 fecProto,
		MaxInnerPacketBytes: maxPkt,
	}, nil
}

// Capsule streams have no separately delimited HTTP message content. Reject
// fields that could make an intermediary or endpoint apply HTTP body framing
// or representation semantics to the capsule byte stream.
func rejectCapsuleMessageContentHeaders(header http.Header) error {
	for name := range header {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "content-") || lower == "transfer-encoding" || lower == "trailer" || lower == "te" {
			return fmt.Errorf("%w: forbidden capsule message-content header %q", ErrMalformed, name)
		}
	}
	return nil
}

func BuildSuccessResponseHeaders(resp AuthResponse, version string, limits MetadataLimits) (http.Header, error) {
	if version == "" {
		return nil, fmt.Errorf("%w: empty protocol version", ErrMalformed)
	}
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if err := validateSessionMarker(resp.SessionMarker); err != nil {
		return nil, err
	}
	if len(resp.Padding) > limits.MaxPaddingBytes {
		return nil, fmt.Errorf("%w: padding header is too large", ErrLimitExceeded)
	}
	if len(resp.FEC) > maxFECValueBytes {
		return nil, fmt.Errorf("%w: FEC header is too large", ErrLimitExceeded)
	}
	if resp.MaxInnerPacketBytes != 0 && (resp.MaxInnerPacketBytes < 1280 || resp.MaxInnerPacketBytes > 65535) {
		return nil, fmt.Errorf("%w: invalid maximum inner packet size %d", ErrMalformed, resp.MaxInnerPacketBytes)
	}
	rx, err := FormatResponseBandwidth(resp.ReceiveBandwidth)
	if err != nil {
		return nil, err
	}
	h := make(http.Header)
	h.Set(HeaderCapsuleProtocol, CapsuleProtocolValue)
	h.Set(HeaderVersion, version)
	h.Set(HeaderCCRX, rx)
	h.Set(HeaderSession, resp.SessionMarker)
	if resp.Padding != "" {
		h.Set(HeaderPadding, resp.Padding)
	}
	if resp.FEC != "" {
		h.Set(HeaderFEC, resp.FEC)
	}
	if resp.MaxInnerPacketBytes > 0 {
		h.Set(HeaderMaxPacket, strconv.Itoa(resp.MaxInnerPacketBytes))
	}
	return h, nil
}

func parseOptionalMaxPacket(text string) (int, error) {
	if text == "" {
		return 0, nil
	}
	if len(text) > 5 || text[0] == '0' {
		return 0, fmt.Errorf("%w: invalid %s value %q", ErrMalformed, HeaderMaxPacket, text)
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return 0, fmt.Errorf("%w: invalid %s value %q", ErrMalformed, HeaderMaxPacket, text)
		}
	}
	val, err := strconv.Atoi(text)
	if err != nil || val < 1280 || val > 65535 {
		return 0, fmt.Errorf("%w: %s %q outside [1280, 65535]", ErrMalformed, HeaderMaxPacket, text)
	}
	return val, nil
}

func NewSessionMarker() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("connect-ip: generating session marker: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// SessionMarkerSet atomically rejects replayed markers within a bounded TTL
// window. A set must be scoped to one authenticated server identity and
// service instance; sharing it across unrelated servers can cause collisions
// and weakens the meaning of the freshness check.
type SessionMarkerSet struct {
	mu       sync.Mutex
	max      int
	ttl      time.Duration
	now      func() time.Time
	clockSet bool
	lastNow  time.Time
	markers  map[string]*list.Element
	expiring list.List
}

type sessionMarkerEntry struct {
	marker    string
	expiresAt time.Time
}

// SessionMarkerSetOptions permits deterministic clocks in tests and lets an
// integration choose a replay window appropriate for its reconnect policy.
// Zero TTL and nil Now select safe defaults.
type SessionMarkerSetOptions struct {
	MaxEntries int
	TTL        time.Duration
	Now        func() time.Time
}

func NewSessionMarkerSet(max int) (*SessionMarkerSet, error) {
	return NewSessionMarkerSetWithOptions(SessionMarkerSetOptions{MaxEntries: max})
}

func NewSessionMarkerSetWithOptions(options SessionMarkerSetOptions) (*SessionMarkerSet, error) {
	if options.MaxEntries <= 0 || options.MaxEntries > AbsoluteMaxSessionMarkers {
		return nil, fmt.Errorf("%w: session marker limit must be between 1 and %d", ErrLimitExceeded, AbsoluteMaxSessionMarkers)
	}
	if options.TTL < 0 {
		return nil, fmt.Errorf("%w: session marker TTL must not be negative", ErrLimitExceeded)
	}
	if options.TTL == 0 {
		options.TTL = DefaultSessionReplayTTL
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &SessionMarkerSet{
		max:     options.MaxEntries,
		ttl:     options.TTL,
		now:     options.Now,
		markers: make(map[string]*list.Element),
	}, nil
}

func (s *SessionMarkerSet) ClaimSessionMarker(marker string) error {
	if err := validateSessionMarker(marker); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if !s.clockSet || now.After(s.lastNow) {
		s.clockSet = true
		s.lastNow = now
	} else {
		// A wall-clock rollback must not move the effective replay clock
		// backward. time.Now retains its monotonic component as an extra defense.
		now = s.lastNow
	}
	s.evictExpired(now)
	if _, ok := s.markers[marker]; ok {
		return ErrSessionReplay
	}
	if len(s.markers) >= s.max {
		return fmt.Errorf("%w: session marker set is full", ErrLimitExceeded)
	}
	element := s.expiring.PushBack(sessionMarkerEntry{
		marker:    marker,
		expiresAt: now.Add(s.ttl),
	})
	s.markers[marker] = element
	return nil
}

func (s *SessionMarkerSet) evictExpired(now time.Time) {
	for element := s.expiring.Front(); element != nil; element = s.expiring.Front() {
		entry := element.Value.(sessionMarkerEntry)
		if entry.expiresAt.After(now) {
			return
		}
		delete(s.markers, entry.marker)
		s.expiring.Remove(element)
	}
}

func (e *RequestExpectation) normalizeAndValidate() error {
	if e.Path == "" {
		e.Path = DefaultPath
	}
	if e.Version == "" {
		e.Version = CurrentVersion
	}
	return e.Limits.Validate()
}

func parsePeerID(v string) (PeerID, error) {
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(b) != peerIDLength || base64.RawURLEncoding.EncodeToString(b) != v {
		return PeerID{}, fmt.Errorf("%w: invalid peer ID", ErrMalformed)
	}
	return PeerID(b), nil
}

func validateSessionMarker(marker string) error {
	b, err := base64.RawURLEncoding.DecodeString(marker)
	if err != nil || len(b) < minSessionMarkerBytes || len(b) > maxSessionMarkerBytes || base64.RawURLEncoding.EncodeToString(b) != marker {
		return fmt.Errorf("%w: invalid session marker", ErrMalformed)
	}
	return nil
}

func requireExactHeader(h http.Header, name, expected string) error {
	v, err := singletonHeader(h, name, true)
	if err != nil {
		return err
	}
	if v != expected {
		return fmt.Errorf("%w: invalid %s value %q", ErrMalformed, name, v)
	}
	return nil
}

func singletonHeader(h http.Header, name string, required bool) (string, error) {
	values := h.Values(name)
	if len(values) == 0 {
		if required {
			return "", fmt.Errorf("%w: missing %s header", ErrMalformed, name)
		}
		return "", nil
	}
	if len(values) != 1 || values[0] == "" {
		return "", fmt.Errorf("%w: %s header must have exactly one non-empty value", ErrMalformed, name)
	}
	return values[0], nil
}
