// SPDX-License-Identifier: MIT

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// The same field inventory drives parsing and serialization. A slice field
// accepts repeated entries. Each hook line is one command, including commas.
type confField struct {
	name string
	dst  any
}

func interfaceFields(i *InterfaceConfig) []confField {
	return []confField{
		{"Name", &i.Name}, {"Address", &i.Address}, {"MTU", &i.MTU},
		{"ListenPort", &i.ListenPort}, {"ListenAddress", &i.ListenAddress},
		{"TLSCert", &i.TLSCert}, {"TLSKey", &i.TLSKey}, {"ClientCA", &i.ClientCA},
		{"Salamander", &i.Salamander}, {"MasqueradeURL", &i.MasqueradeURL}, {"FwMark", &i.FwMark}, {"Table", &i.Table},
		{"PreUp", &i.PreUp}, {"PostUp", &i.PostUp}, {"PreDown", &i.PreDown}, {"PostDown", &i.PostDown},
		{"BindInterface", &i.BindInterface}, {"MetricsListenAddress", &i.MetricsListenAddress},
		{"IgnoreClientBandwidth", &i.IgnoreClientBandwidth}, {"IdleTimeout", &i.IdleTimeout},
		{"DisablePMTUD", &i.DisablePMTUD}, {"DatagramGSO", &i.DatagramGSO}, {"QLogDirectory", &i.QLogDirectory},
	}
}

func peerFields(p *PeerConfig) []confField {
	return []confField{
		{"Endpoint", &p.Endpoint}, {"Token", &p.Token}, {"AllowedIPs", &p.AllowedIPs},
		{"MaxTx", &p.MaxTx}, {"MaxRx", &p.MaxRx}, {"PersistentKeepalive", &p.PersistentKeepalive},
		{"ServerName", &p.ServerName}, {"CAFile", &p.CAFile}, {"SPKIPin", &p.SPKIPin}, {"Insecure", &p.Insecure},
		{"TLSCert", &p.TLSCert}, {"TLSKey", &p.TLSKey}, {"Salamander", &p.Salamander}, {"BBRProfile", &p.BBRProfile}, {"FECWarmup", &p.FECWarmup}, {"DDNSInterval", &p.DDNSInterval},
	}
}

func defaultInterfaceName(path string) string {
	switch runtime.GOOS {
	case "darwin":
		return "utun"
	case "openbsd":
		return "tun"
	}
	if path == "" {
		return "hyg0"
	}
	file := filepath.Base(path)
	return strings.TrimSuffix(file, filepath.Ext(file))
}

func Load(data []byte) (*Config, error) { return parseConf(data, "") }

func LoadFile(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxConfigSize+1))
	if err != nil {
		return nil, err
	}
	return parseConf(data, path)
}

func parseConf(data []byte, path string) (*Config, error) {
	if len(data) > MaxConfigSize {
		return nil, fmt.Errorf("configuration exceeds %d bytes", MaxConfigSize)
	}
	var cfg Config
	var fields []confField
	seen := make(map[string]bool)
	var section string
	var lineNum int
	var haveInterface bool
	for raw := range bytes.SplitSeq(data, []byte{'\n'}) {
		lineNum++
		line := strings.Trim(string(bytes.TrimSuffix(raw, []byte{'\r'})), " \t")
		// Only comment detection trims all whitespace. Values keep internal punctuation.
		content := strings.TrimSpace(line)
		if content == "" || strings.HasPrefix(content, "#") || strings.HasPrefix(content, ";") {
			continue
		}
		if strings.ContainsAny(line, "\r\x00") {
			return nil, fmt.Errorf("line %d: unexpected control character", lineNum)
		}
		if strings.HasPrefix(line, "[") {
			switch {
			case strings.EqualFold(line, "[Interface]"):
				if haveInterface {
					return nil, fmt.Errorf("line %d: duplicate [Interface]", lineNum)
				}
				haveInterface = true
				fields = interfaceFields(&cfg.Interface)
			case strings.EqualFold(line, "[Peer]"):
				if len(cfg.Peers) >= MaxPeers {
					return nil, fmt.Errorf("line %d: too many peers", lineNum)
				}
				cfg.Peers = append(cfg.Peers, PeerConfig{})
				fields = peerFields(&cfg.Peers[len(cfg.Peers)-1])
			default:
				return nil, fmt.Errorf("line %d: expected [Interface] or [Peer]; TOML sections are unsupported", lineNum)
			}
			section = line
			clear(seen)
			continue
		}
		if section == "" {
			return nil, fmt.Errorf("line %d: start with [Interface] or [Peer]; remove legacy top-level keys such as Version", lineNum)
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected Key = Value", lineNum)
		}
		key = strings.Trim(key, " \t")
		value = strings.Trim(value, " \t")
		var field confField
		for _, f := range fields {
			if strings.EqualFold(f.name, key) {
				field = f
				break
			}
		}
		if field.dst == nil {
			return nil, fmt.Errorf("line %d: unknown %s key %q; check the supported .conf keys", lineNum, section, key)
		}
		key = field.name
		_, repeatable := field.dst.(*[]string)
		if seen[key] && !repeatable {
			return nil, fmt.Errorf("line %d: duplicate %s key %s", lineNum, section, key)
		}
		if key == "ListenPort" && seen["ListenAddress"] || key == "ListenAddress" && seen["ListenPort"] {
			return nil, fmt.Errorf("line %d: choose either ListenPort or ListenAddress", lineNum)
		}
		seen[key] = true
		if err := field.parse(value); err != nil {
			return nil, fmt.Errorf("line %d: %s %s: %w", lineNum, section, key, err)
		}
	}
	if !haveInterface {
		return nil, errors.New("missing [Interface] section")
	}
	if cfg.Interface.Name == "" {
		cfg.Interface.Name = defaultInterfaceName(path)
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (f confField) parse(s string) error {
	switch dst := f.dst.(type) {
	case *string:
		if f.name == "Table" && s == "" {
			return errors.New("empty routing table")
		}
		*dst = s
	case *SalamanderPassword:
		*dst = SalamanderPassword(s)
	case *SecretRef:
		return dst.UnmarshalText([]byte(s))
	case *[]string:
		if f.name == "Address" || f.name == "AllowedIPs" {
			for value := range strings.SplitSeq(s, ",") {
				value = strings.Trim(value, " \t")
				if value == "" {
					return errors.New("empty list element")
				}
				*dst = append(*dst, value)
			}
		} else {
			if s == "" {
				return errors.New("empty hook command")
			}
			*dst = append(*dst, s)
		}
	case *int: // MTU
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil || n < MinMTU || n > MaxMTU {
			return fmt.Errorf("must be between %d and %d", MinMTU, MaxMTU)
		}
		*dst = int(n)
	case *uint16: // ListenPort
		if err := validatePort(s); err != nil {
			return err
		}
		n, _ := strconv.ParseUint(s, 10, 16)
		*dst = uint16(n)
	case *uint32: // FwMark
		base := 10
		if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
			base, s = 16, s[2:]
		}
		n, err := strconv.ParseUint(s, base, 32)
		if err != nil {
			return errors.New("expected a decimal or hexadecimal uint32")
		}
		*dst = uint32(n)
	case *bool:
		switch strings.ToLower(s) {
		case "true":
			*dst = true
		case "false":
			*dst = false
		default:
			return errors.New("expected true or false")
		}
	case *Bandwidth:
		n, err := ParseBandwidth(s)
		if err != nil {
			return errors.New("invalid bandwidth")
		}
		*dst = Bandwidth(n)
	case *DDNSInterval:
		n, err := ParseDDNSInterval(s)
		if err != nil {
			return err
		}
		*dst = n
	case *Duration:
		if f.name == "PersistentKeepalive" {
			if n, err := strconv.ParseUint(s, 10, 64); err == nil {
				if n > math.MaxInt64/uint64(time.Second) {
					return errors.New("keepalive exceeds duration range")
				}
				*dst = Duration(time.Duration(n) * time.Second)
				return nil
			}
		}
		n, err := time.ParseDuration(s)
		if err != nil || n < 0 {
			return errors.New("expected a nonnegative duration")
		}
		*dst = Duration(n)
	default:
		panic("unsupported .conf field")
	}
	return nil
}

// Marshal emits a deployable .conf file and therefore includes credentials.
// Use Config.String or RedactedSummary for diagnostic output.
func Marshal(cfg *Config) ([]byte, error) {
	if cfg == nil {
		return nil, errors.New("nil configuration")
	}
	copy := cloneConfig(cfg)
	if err := copy.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	return marshalNormalized(&copy)
}

func marshalNormalized(cfg *Config) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("[Interface]\n")
	if err := writeFields(&b, interfaceFields(&cfg.Interface)); err != nil {
		return nil, err
	}
	for i := range cfg.Peers {
		b.WriteString("\n[Peer]\n")
		if err := writeFields(&b, peerFields(&cfg.Peers[i])); err != nil {
			return nil, err
		}
	}
	return b.Bytes(), nil
}

func writeFields(b *bytes.Buffer, fields []confField) error {
	for _, f := range fields {
		var values []string
		switch p := f.dst.(type) {
		case *string:
			values = []string{*p}
		case *SalamanderPassword:
			values = []string{string(*p)}
		case *SecretRef:
			v, err := p.MarshalText()
			if err != nil {
				return err
			}
			values = []string{string(v)}
		case *[]string:
			values = *p
		case *int:
			if *p != 0 {
				values = []string{strconv.Itoa(*p)}
			}
		case *uint16:
			if *p != 0 {
				values = []string{strconv.FormatUint(uint64(*p), 10)}
			}
		case *uint32:
			if *p != 0 {
				values = []string{strconv.FormatUint(uint64(*p), 10)}
			}
		case *bool:
			if *p {
				values = []string{"true"}
			}
		case *Duration:
			if *p != 0 {
				values = []string{p.Duration().String()}
			}
		case *DDNSInterval:
			if *p != 0 {
				v, err := p.MarshalText()
				if err != nil {
					return err
				}
				values = []string{string(v)}
			}
		case *Bandwidth:
			if *p != 0 {
				v, _ := p.MarshalText()
				values = []string{string(v)}
			}
		default:
			panic("unsupported .conf field")
		}
		for _, v := range values {
			if v == "" {
				continue
			}
			if strings.ContainsAny(v, "\r\n\x00") || strings.Trim(v, " \t") != v {
				return fmt.Errorf("%s contains unrepresentable whitespace or control characters", f.name)
			}
			b.WriteString(f.name)
			b.WriteString(" = ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return nil
}
