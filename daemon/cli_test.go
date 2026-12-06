// SPDX-License-Identifier: MIT

package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/device"
	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria"
	"github.com/syx0310/hysteriaguard/tun"
)

func TestCLICheckHasNoTUNSideEffects(t *testing.T) {
	resolved := mappingResolvedConfig(t)
	createdTUN := false
	managerClosed := false
	dependencies := Dependencies{
		LoadResolved: func(string, config.ResolveOptions) (*config.ResolvedConfig, error) { return resolved, nil },
		NewManager: func(*config.ResolvedConfig, hysteria.Options) (RuntimeManager, error) {
			manager := newFakeRuntimeManager(resolved)
			return &closeTrackingManager{fakeRuntimeManager: manager, closed: &managerClosed}, nil
		},
		CreateTUN: func(string, int) (tun.Device, error) {
			createdTUN = true
			return nil, errors.New("must not be called")
		},
	}
	var stdout, stderr bytes.Buffer
	code := Main([]string{"-config", "ignored.conf", "-check"}, &stdout, &stderr, "test", dependencies)
	if code != 0 || stdout.String() != "configuration OK\n" || stderr.Len() != 0 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if createdTUN || !managerClosed {
		t.Fatalf("check side effects: created_tun=%v manager_closed=%v", createdTUN, managerClosed)
	}
}

func TestCLIVersionAndRequiredConfig(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"-version"}, &stdout, &stderr, "v1.2.3", Dependencies{}); code != 0 || stdout.String() != "hyg v1.2.3\n" {
		t.Fatalf("version code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := Main([]string{"version"}, &stdout, &stderr, "v1.2.3", Dependencies{}); code != 0 || stdout.String() != "hyg v1.2.3\n" {
		t.Fatalf("version subcmd code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	// Empty args act like `hyg show` against an empty control dir and exit 0.
	emptyCtl := shortControlTempDir(t)
	if code := Main([]string{"-run-dir", emptyCtl}, &stdout, &stderr, "test", Dependencies{}); code != 0 || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("default show code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := Main([]string{"run"}, &stdout, &stderr, "test", Dependencies{}); code != 2 || !strings.Contains(stderr.String(), "configuration path or interface name is required") {
		t.Fatalf("missing run config code=%d stderr=%q", code, stderr.String())
	}
}

func TestCLISignalExitPreservesAtomicStartupOrdering(t *testing.T) {
	resolved := mappingResolvedConfig(t)
	manager := newFakeRuntimeManager(resolved)
	tunDevice := newFakeTUN("hg-actual")
	var raw *fakeRuntimeDevice
	metricsPrepared := false
	configured := false
	signalsStopped := false
	signalChannel := make(chan os.Signal, 1)
	dependencies := Dependencies{
		LoadResolved: func(string, config.ResolveOptions) (*config.ResolvedConfig, error) { return resolved, nil },
		NewManager:   func(*config.ResolvedConfig, hysteria.Options) (RuntimeManager, error) { return manager, nil },
		CreateTUN:    func(string, int) (tun.Device, error) { return tunDevice, nil },
		NewDevice: func(_ tun.Device, _ transport.Manager, _ *device.Logger, _ device.RawDeviceConfig) (RuntimeDevice, error) {
			raw = newFakeRuntimeDevice(PeerCatalog{})
			return raw, nil
		},
		Listen: func(_, _ string) (net.Listener, error) {
			metricsPrepared = true
			return net.Listen("tcp", "127.0.0.1:0")
		},
		ConfigureInterface: func(ctx context.Context, name string, _ []netip.Prefix, _ int) error {
			if name != "hg-actual" || raw == nil || len(raw.peers) != 1 || !metricsPrepared || raw.upCalls != 0 {
				return errors.New("interface configured before peers and metrics were ready")
			}
			configured = true
			signalChannel <- os.Interrupt
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
				return errors.New("terminal signal did not cancel startup context")
			}
		},
		SubscribeSignals: func() (<-chan os.Signal, func()) {
			return signalChannel, func() { signalsStopped = true }
		},
	}
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"-config", "ignored.conf"}, &stdout, &stderr, "test", dependencies); code != 0 {
		t.Fatalf("exit code=%d stderr=%q", code, stderr.String())
	}
	if !configured || raw == nil || raw.upCalls != 0 || !raw.closed || !signalsStopped {
		t.Fatalf("configured=%v up=%d closed=%v signals_stopped=%v", configured, raw.upCalls, raw.closed, signalsStopped)
	}
}

func TestCLIStartupCancellationDoesNotHideCleanupFailure(t *testing.T) {
	resolved := mappingResolvedConfig(t)
	manager := newFakeRuntimeManager(resolved)
	tunDevice := newFakeTUN("hg-cleanup")
	raw := newFakeRuntimeDevice(PeerCatalog{})
	injected := errors.New("injected canceled-start cleanup failure")
	raw.closeErr = injected
	signalChannel := make(chan os.Signal, 1)
	dependencies := Dependencies{
		LoadResolved: func(string, config.ResolveOptions) (*config.ResolvedConfig, error) { return resolved, nil },
		NewManager:   func(*config.ResolvedConfig, hysteria.Options) (RuntimeManager, error) { return manager, nil },
		CreateTUN:    func(string, int) (tun.Device, error) { return tunDevice, nil },
		NewDevice: func(tun.Device, transport.Manager, *device.Logger, device.RawDeviceConfig) (RuntimeDevice, error) {
			return raw, nil
		},
		Listen: func(_, _ string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") },
		ConfigureInterface: func(ctx context.Context, _ string, _ []netip.Prefix, _ int) error {
			signalChannel <- os.Interrupt
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
				return errors.New("terminal signal did not cancel startup context")
			}
		},
		SubscribeSignals: func() (<-chan os.Signal, func()) { return signalChannel, func() {} },
	}
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"-config", "ignored.conf"}, &stdout, &stderr, "test", dependencies); code != 1 {
		t.Fatalf("exit code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "startup failed") || !strings.Contains(stderr.String(), injected.Error()) {
		t.Fatalf("cleanup failure was hidden: %q", stderr.String())
	}
}

func TestFatalReloadFailureTakesPriorityOverTerminalCancellation(t *testing.T) {
	err := errors.Join(context.Canceled, ErrResourceCleanupFailed)
	if !fatalReloadFailure(err) {
		t.Fatal("terminal cancellation hid reload cleanup failure")
	}
	if fatalReloadFailure(context.Canceled) {
		t.Fatal("pure terminal cancellation was classified as fatal")
	}
}

type closeTrackingManager struct {
	*fakeRuntimeManager
	closed *bool
}

func (m *closeTrackingManager) Close() error {
	*m.closed = true
	return nil
}

type fakeTUN struct {
	name       string
	events     chan tun.Event
	closed     bool
	closeCalls int
}

func newFakeTUN(name string) *fakeTUN { return &fakeTUN{name: name, events: make(chan tun.Event)} }

func (*fakeTUN) File() *os.File { return nil }
func (*fakeTUN) Read([][]byte, []int, int) (int, error) {
	return 0, io.EOF
}
func (*fakeTUN) Write(buffers [][]byte, _ int) (int, error) { return len(buffers), nil }
func (*fakeTUN) MTU() (int, error)                          { return 1280, nil }
func (t *fakeTUN) Name() (string, error)                    { return t.name, nil }
func (t *fakeTUN) Events() <-chan tun.Event                 { return t.events }
func (t *fakeTUN) Close() error {
	t.closed = true
	t.closeCalls++
	return nil
}
func (*fakeTUN) BatchSize() int { return 1 }

func TestCLIGenkey(t *testing.T) {
	var previous string
	for _, args := range [][]string{{"genkey"}, {"-verbose", "genkey"}} {
		var stdout, stderr bytes.Buffer
		if code := Main(args, &stdout, &stderr, "test", Dependencies{}); code != 0 || stderr.Len() != 0 {
			t.Fatalf("genkey exit=%d stderr=%s", code, &stderr)
		}
		output := stdout.String()
		key, newline := strings.CutSuffix(output, "\n")
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(key)
		if err != nil || !newline || len(key) != 43 || len(decoded) != 32 || key == previous {
			t.Fatal("genkey produced invalid or repeated output")
		}
		previous = key
	}
}

func TestCLISPKIPinFromFileAndStdin(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certPath := filepath.Join(t.TempDir(), "leaf.pem")
	if err := os.WriteFile(certPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	var stdoutFile, stderrFile bytes.Buffer
	if code := Main([]string{"spkipin", certPath}, &stdoutFile, &stderrFile, "test", Dependencies{}); code != 0 || stderrFile.Len() != 0 {
		t.Fatalf("spkipin file exit=%d stderr=%q", code, stderrFile.String())
	}
	pin := strings.TrimSpace(stdoutFile.String())
	if !strings.HasPrefix(pin, "sha256:") {
		t.Fatalf("unexpected pin format: %q", pin)
	}

	// Verify the pin parses cleanly in a real .conf file.
	confRaw := "[Interface]\nName = hyg0\n[Peer]\nEndpoint = 192.0.2.10:8443\nInsecure = true\nSPKIPin = " + pin + "\nToken = test-token\nAllowedIPs = 10.0.0.0/24\n"
	if _, err := config.Load([]byte(confRaw)); err != nil {
		t.Fatalf("generated SPKIPin rejected by config.Load: %v", err)
	}

	var stdoutStdin, stderrStdin bytes.Buffer
	if code := Main([]string{"spkipin", "-"}, &stdoutStdin, &stderrStdin, "test", Dependencies{Stdin: bytes.NewReader(der)}); code != 0 || strings.TrimSpace(stdoutStdin.String()) != pin {
		t.Fatalf("spkipin DER stdin exit=%d got=%q want=%q stderr=%q", code, stdoutStdin.String(), pin, stderrStdin.String())
	}
}

type ddnsFakeManager struct {
	*fakeRuntimeManager
	calls int
}

func (m *ddnsFakeManager) ReresolvePeers(_ context.Context, peerFilter string, force bool) ([]hysteria.DDNSReresolveResult, error) {
	m.calls++
	return []hysteria.DDNSReresolveResult{{
		PeerID:       "peerA",
		Endpoint:     "ddns.example:8443",
		PreviousAddr: "198.51.100.1:8443",
		ResolvedAddr: "198.51.100.2:8443",
		Switched:     true || force || peerFilter != "",
	}}, nil
}

func TestCLIShowReloadReresolveCheckAndDown(t *testing.T) {
	ctlDir := shortControlTempDir(t)
	cfgDir := t.TempDir()
	t.Setenv("HYG_CONFIG_DIR", cfgDir)

	confPath := filepath.Join(cfgDir, "hyg0.conf")
	rawConf := "[Interface]\nName = hyg0\nAddress = 10.77.0.2/24\n[Peer]\nEndpoint = ddns.example:8443\nToken = cli-test-secret-token\nAllowedIPs = 10.88.0.0/16\n"
	if err := os.WriteFile(confPath, []byte(rawConf), 0o600); err != nil {
		t.Fatal(err)
	}

	// `hyg check hyg0` resolves via HYG_CONFIG_DIR.
	var out, errBuf bytes.Buffer
	checkDeps := Dependencies{
		NewManager: func(res *config.ResolvedConfig, _ hysteria.Options) (RuntimeManager, error) {
			return newFakeRuntimeManager(res), nil
		},
	}
	if code := Main([]string{"check", "hyg0"}, &out, &errBuf, "test", checkDeps); code != 0 || out.String() != "configuration OK\n" {
		t.Fatalf("hyg check hyg0 code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}

	var ddnsMgr *ddnsFakeManager
	builder := Builder{
		ControlDir: ctlDir,
		Dependencies: Dependencies{
			CreateTUN:          func(name string, _ int) (tun.Device, error) { return newFakeTUN(name), nil },
			ConfigureInterface: func(context.Context, string, []netip.Prefix, int) error { return nil },
			RouteManager:       noopRouteManager{},
			NewDevice: func(_ tun.Device, _ transport.Manager, _ *device.Logger, _ device.RawDeviceConfig) (RuntimeDevice, error) {
				return newFakeRuntimeDevice(PeerCatalog{}), nil
			},
			NewManager: func(res *config.ResolvedConfig, _ hysteria.Options) (RuntimeManager, error) {
				ddnsMgr = &ddnsFakeManager{fakeRuntimeManager: newFakeRuntimeManager(res)}
				return ddnsMgr, nil
			},
		},
	}
	rt, err := builder.Start(context.Background(), confPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	runCLI := func(args ...string) (int, string, string) {
		var so, se bytes.Buffer
		full := append([]string{"-run-dir", ctlDir}, args...)
		c := Main(full, &so, &se, "test", Dependencies{})
		return c, so.String(), se.String()
	}

	// Default `hyg` (no subcommand) prints human status without leaking token.
	code, stdout, stderr := runCLI()
	if code != 0 || !strings.Contains(stdout, "interface: hyg0") || !strings.Contains(stdout, "ddns.example:8443") || strings.Contains(stdout, "cli-test-secret-token") {
		t.Fatalf("default hyg code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// `hyg show interfaces`
	if code, stdout, stderr = runCLI("show", "interfaces"); code != 0 || strings.TrimSpace(stdout) != "hyg0" {
		t.Fatalf("show interfaces code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// `hyg show hyg0 --json`
	if code, stdout, stderr = runCLI("show", "hyg0", "--json"); code != 0 {
		t.Fatalf("show --json code=%d stderr=%q", code, stderr)
	}
	var parsed InterfaceStatus
	if err := json.Unmarshal([]byte(stdout), &parsed); err != nil || parsed.Interface != "hyg0" || len(parsed.Peers) != 1 {
		t.Fatalf("invalid show JSON: err=%v parsed=%+v", err, parsed)
	}

	// Field views (`peers`, `endpoints`, `allowed-ips`, `transfer`, `ddns`, `dump`)
	for _, field := range []string{"peers", "endpoints", "allowed-ips", "latest-handshakes", "transfer", "persistent-keepalive", "listen-port", "fwmark", "pmtu", "fec", "ddns", "dump"} {
		if code, stdout, stderr = runCLI("show", "hyg0", field); code != 0 || strings.TrimSpace(stdout) == "" {
			t.Fatalf("show hyg0 %s failed: code=%d stdout=%q stderr=%q", field, code, stdout, stderr)
		}
	}

	// `hyg reload`
	if code, stdout, stderr = runCLI("reload", "hyg0"); code != 0 || !strings.Contains(stdout, "reloaded hyg0") {
		t.Fatalf("reload code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// `hyg reresolve`
	if code, stdout, stderr = runCLI("reresolve", "--force", "hyg0"); code != 0 || ddnsMgr.calls != 1 || !strings.Contains(stdout, "198.51.100.2:8443") {
		t.Fatalf("reresolve code=%d calls=%d stdout=%q stderr=%q", code, ddnsMgr.calls, stdout, stderr)
	}

	// Verify incompatible flag/subcommand combinations and show field + --json are rejected.
	for _, badArgs := range [][]string{
		{"-check", "up", "hyg0"},
		{"-config", confPath, "show"},
		{"-config", "", "reload"},
		{"show", "hyg0", "endpoints", "--json"},
	} {
		if code, _, _ := runCLI(badArgs...); code != 2 {
			t.Fatalf("expected exit 2 for %v, got %d", badArgs, code)
		}
	}

	// Unrelated config path with same Name = hyg0 must NOT shut down the active hyg0 instance.
	unrelatedConf := filepath.Join(t.TempDir(), "hyg0.conf")
	if err := os.WriteFile(unrelatedConf, []byte(rawConf), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI("down", unrelatedConf); code == 0 {
		t.Fatal("expected down on unrelated config path to fail")
	}

	// `hyg reresolve` with `--` supports peer IDs starting with `-`.
	if code, _, stderr = runCLI("reresolve", "hyg0", "--", "-leadingDashPeer"); code != 0 {
		t.Fatalf("reresolve leading-dash peer failed: code=%d stderr=%q", code, stderr)
	}

	// `hyg down` by edited config path resolves live instance via canonical ConfigPath!
	editedConf := strings.Replace(rawConf, "Name = hyg0", "Name = hyg-edited", 1)
	if err := os.WriteFile(confPath, []byte(editedConf), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr = runCLI("down", confPath); code != 0 {
		t.Fatalf("down by edited configPath code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if code, stdout, _ = runCLI("show", "interfaces"); code != 0 || strings.TrimSpace(stdout) != "" {
		t.Fatalf("expected no active interfaces after down, got %q", stdout)
	}
}
