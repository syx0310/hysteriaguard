// SPDX-License-Identifier: MIT

package daemon

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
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
	if code := Main([]string{"-version"}, &stdout, &stderr, "v1.2.3", Dependencies{}); code != 0 || stdout.String() != "hysteriaguard v1.2.3\n" {
		t.Fatalf("version code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := Main(nil, &stdout, &stderr, "test", Dependencies{}); code != 2 || !strings.Contains(stderr.String(), "-config is required") {
		t.Fatalf("missing config code=%d stderr=%q", code, stderr.String())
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
