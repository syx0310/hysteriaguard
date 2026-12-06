// SPDX-License-Identifier: MIT

package config

import (
	"bytes"
	cryptorand "crypto/rand"
	"encoding"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/syx0310/hysteriaguard/transport/hysteria/congestion/brutal"
)

const (
	TokenRawBytes              = 32
	TokenEncodedBytes          = 43
	MinTokenBytes              = 1
	MaxTokenBytes              = 256
	MaxBandwidthBytesPerSecond = brutal.MaxTargetBytesPerSecond
)

type Duration time.Duration

var (
	_ encoding.TextUnmarshaler = (*Duration)(nil)
	_ encoding.TextMarshaler   = Duration(0)
)

func (d *Duration) UnmarshalText(text []byte) error {
	value, err := time.ParseDuration(string(text))
	if err != nil {
		return err
	}
	*d = Duration(value)
	return nil
}

func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }
func (d Duration) Duration() time.Duration      { return time.Duration(d) }

const (
	DefaultDDNSInterval = 30 * time.Second
	MinDDNSInterval     = 5 * time.Second
)

// DDNSInterval configures periodic hostname endpoint re-resolution for dial
// peers. Zero means unset (defaulting to DefaultDDNSInterval for hostname
// endpoints and disabled for IP literals); DDNSIntervalOff disables polling.
type DDNSInterval int64

const DDNSIntervalOff = DDNSInterval(-1)

var (
	_ encoding.TextUnmarshaler = (*DDNSInterval)(nil)
	_ encoding.TextMarshaler   = DDNSInterval(0)
)

func ParseDDNSInterval(value string) (DDNSInterval, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return 0, errors.New("empty DDNS interval")
	}
	if strings.EqualFold(trimmed, "off") {
		return DDNSIntervalOff, nil
	}
	if n, err := strconv.ParseUint(trimmed, 10, 64); err == nil {
		if n == 0 {
			return DDNSIntervalOff, nil
		}
		if n > math.MaxInt64/uint64(time.Second) {
			return 0, errors.New("DDNS interval exceeds duration range")
		}
		d := time.Duration(n) * time.Second
		if d < MinDDNSInterval {
			return 0, fmt.Errorf("must be off, 0, or at least %s", MinDDNSInterval)
		}
		return DDNSInterval(d), nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("expected off, 0, or a duration >= %s", MinDDNSInterval)
	}
	if d == 0 {
		return DDNSIntervalOff, nil
	}
	if d < MinDDNSInterval {
		return 0, fmt.Errorf("must be off, 0, or at least %s", MinDDNSInterval)
	}
	return DDNSInterval(d), nil
}

func (d *DDNSInterval) UnmarshalText(text []byte) error {
	parsed, err := ParseDDNSInterval(string(text))
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}

func (d DDNSInterval) MarshalText() ([]byte, error) {
	switch {
	case d == 0:
		return nil, nil
	case d == DDNSIntervalOff:
		return []byte("off"), nil
	case d < 0:
		return nil, errors.New("invalid negative DDNS interval")
	default:
		return []byte(time.Duration(d).String()), nil
	}
}

func (d DDNSInterval) Duration() time.Duration {
	if d <= 0 {
		return 0
	}
	return time.Duration(d)
}

func (d DDNSInterval) Disabled() bool { return d == DDNSIntervalOff }

type Bandwidth uint64

var (
	_ encoding.TextUnmarshaler = (*Bandwidth)(nil)
	_ encoding.TextMarshaler   = Bandwidth(0)
)

func (b *Bandwidth) UnmarshalText(text []byte) error {
	value, err := ParseBandwidth(string(text))
	if err != nil {
		return err
	}
	*b = Bandwidth(value)
	return nil
}

func (b Bandwidth) MarshalText() ([]byte, error) {
	return []byte(strconv.FormatUint(uint64(b), 10) + " Bps"), nil
}

func ParseBandwidth(value string) (uint64, error) {
	normalized := strings.TrimSpace(value)
	if normalized == "" || strings.EqualFold(normalized, "auto") {
		return 0, nil
	}
	fields := strings.Fields(normalized)
	if len(fields) > 2 {
		return 0, fmt.Errorf("invalid bandwidth %q", value)
	}
	number, unit := fields[0], "Bps"
	if len(fields) == 2 {
		unit = fields[1]
	} else {
		index := 0
		for index < len(number) && ((number[index] >= '0' && number[index] <= '9') || number[index] == '.') {
			index++
		}
		if index != len(number) {
			unit = number[index:]
			number = number[:index]
		}
	}
	amount, ok := new(big.Rat).SetString(number)
	if !ok || amount.Sign() < 0 {
		return 0, fmt.Errorf("invalid bandwidth %q", value)
	}
	multiplier, divisor, ok := bandwidthUnit(unit)
	if !ok {
		return 0, fmt.Errorf("unknown bandwidth unit %q", unit)
	}
	amount.Mul(amount, new(big.Rat).SetInt64(multiplier))
	amount.Quo(amount, new(big.Rat).SetInt64(divisor))
	if !amount.IsInt() || !amount.Num().IsUint64() {
		return 0, fmt.Errorf("bandwidth %q is not an exact whole number of bytes per second", value)
	}
	bytesPerSecond := amount.Num().Uint64()
	if bytesPerSecond > MaxBandwidthBytesPerSecond {
		return 0, fmt.Errorf("bandwidth %q exceeds the implementation maximum of %d bytes per second", value, MaxBandwidthBytesPerSecond)
	}
	return bytesPerSecond, nil
}

func bandwidthUnit(unit string) (multiplier, divisor int64, ok bool) {
	switch unit {
	case "Bps", "B/s":
		return 1, 1, true
	case "KBps", "KB/s":
		return 1_000, 1, true
	case "MBps", "MB/s":
		return 1_000_000, 1, true
	case "GBps", "GB/s":
		return 1_000_000_000, 1, true
	case "bps", "bit/s":
		return 1, 8, true
	case "Kbps", "kbit/s":
		return 1_000, 8, true
	case "Mbps", "Mbit/s":
		return 1_000_000, 8, true
	case "Gbps", "Gbit/s":
		return 1_000_000_000, 8, true
	default:
		return 0, 0, false
	}
}

// SalamanderPassword is a literal PSK or an env:/file: reference. A dialing
// peer inherits the interface setting when empty and can disable it with "none".
type SalamanderPassword string

func (p SalamanderPassword) String() string {
	if p == "" {
		return "<unset>"
	}
	return "<redacted>"
}
func (p SalamanderPassword) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, p.String()) }
func (p SalamanderPassword) LogValue() slog.Value           { return slog.StringValue(p.String()) }
func (p SalamanderPassword) MarshalJSON() ([]byte, error)   { return json.Marshal(p.String()) }

func (p SalamanderPassword) reference() (SecretRef, error) {
	var ref SecretRef
	if strings.HasPrefix(string(p), "env:") || strings.HasPrefix(string(p), "file:") {
		if err := ref.UnmarshalText([]byte(p)); err != nil {
			return SecretRef{}, err
		}
	}
	return ref, nil
}

const minSalamanderPasswordBytes = 4

func (p SalamanderPassword) validate() error {
	if p == "" {
		return nil
	}
	if len(p) < minSalamanderPasswordBytes {
		return errors.New("password must contain at least four bytes")
	}
	_, err := p.reference()
	return err
}

func (p SalamanderPassword) resolve(lookupEnv func(string) (string, bool), credentials *credentialResolver) ([]byte, error) {
	ref, err := p.reference()
	if err != nil {
		return nil, err
	}
	if ref.IsZero() {
		if p == "" {
			return nil, nil
		}
		if err := credentials.consume(len(p)); err != nil {
			return nil, err
		}
		return []byte(p), nil
	}
	value, err := ref.resolve(lookupEnv, MaxConfigSize, credentials)
	if err != nil {
		return nil, err
	}
	// File-backed values are copied out of the resolver's file cache. Account
	// for each retained copy, including peers that reference the same file.
	if ref.kind == "file" {
		if err := credentials.consume(len(value)); err != nil {
			clear(value)
			return nil, err
		}
	}
	if len(value) < minSalamanderPasswordBytes {
		clear(value)
		return nil, errors.New("password must contain at least four bytes")
	}
	return value, nil
}

type SecretRef struct {
	kind  string
	value string
}

var (
	_ encoding.TextUnmarshaler = (*SecretRef)(nil)
	_ encoding.TextMarshaler   = SecretRef{}
)

func (r *SecretRef) UnmarshalText(text []byte) error {
	value := string(text)
	switch {
	case strings.HasPrefix(value, "env:"):
		if len(value) == len("env:") {
			return errors.New("secret environment variable name is empty")
		}
		*r = SecretRef{kind: "env", value: value[len("env:"):]}
	case strings.HasPrefix(value, "file:"):
		path := value[len("file:"):]
		if !filepath.IsAbs(path) {
			return errors.New("secret file path must be absolute")
		}
		*r = SecretRef{kind: "file", value: path}
	default:
		if err := validateToken(text); err != nil {
			return err
		}
		*r = SecretRef{kind: "literal", value: value}
	}
	return nil
}

func (r SecretRef) MarshalText() ([]byte, error) {
	if r.IsZero() {
		return nil, nil
	}
	if r.kind == "literal" {
		return []byte(r.value), nil
	}
	return []byte(r.kind + ":" + r.value), nil
}

func (r SecretRef) IsZero() bool { return r.kind == "" }

func (r SecretRef) String() string {
	if r.IsZero() {
		return "<unset>"
	}
	return "<redacted>"
}

func (r SecretRef) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, r.String())
}

func (r SecretRef) LogValue() slog.Value { return slog.StringValue(r.String()) }
func (r SecretRef) MarshalJSON() ([]byte, error) {
	return json.Marshal(r.String())
}

// GenerateToken reads exactly 32 bytes and returns their canonical unpadded
// base64url encoding. A nil reader uses crypto/rand.Reader.
func GenerateToken(random io.Reader) (string, error) {
	if random == nil {
		random = cryptorand.Reader
	}
	var raw [TokenRawBytes]byte
	if _, err := io.ReadFull(random, raw[:]); err != nil {
		return "", errors.New("token randomness cannot be read")
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func (r SecretRef) Resolve() ([]byte, error) {
	return r.resolve(os.LookupEnv, MaxTokenBytes, newCredentialResolver())
}

func (r SecretRef) resolve(lookupEnv func(string) (string, bool), limit int, files *credentialResolver) ([]byte, error) {
	if files == nil {
		files = newCredentialResolver()
	}
	switch r.kind {
	case "literal":
		if len(r.value) > limit {
			return nil, fmt.Errorf("secret exceeds %d bytes", limit)
		}
		if err := files.consume(len(r.value)); err != nil {
			return nil, err
		}
		return []byte(r.value), nil
	case "env":
		value, ok := lookupEnv(r.value)
		if !ok || value == "" {
			return nil, errors.New("secret environment variable is unset or empty")
		}
		if len(value) > limit {
			return nil, fmt.Errorf("secret exceeds %d bytes", limit)
		}
		if err := files.consume(len(value)); err != nil {
			return nil, err
		}
		return []byte(value), nil
	case "file":
		blob, err := files.readFile(r.value, limit+2)
		if err != nil {
			return nil, err
		}
		value := bytes.Clone(blob.data)
		value = bytes.TrimRight(value, "\r\n")
		if len(value) == 0 {
			return nil, errors.New("secret file is empty")
		}
		if len(value) > limit {
			return nil, fmt.Errorf("secret exceeds %d bytes", limit)
		}
		return value, nil
	default:
		return nil, errors.New("secret reference is unset")
	}
}
