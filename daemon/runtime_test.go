// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/device"
	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria"
	"github.com/syx0310/hysteriaguard/tun"
)

func TestRuntimeReloadRemovesAndReaddsCompleteCatalog(t *testing.T) {
	oldResolved := new(config.ResolvedConfig)
	nextResolved := new(config.ResolvedConfig)
	first := transport.PeerID{1}
	second := transport.PeerID{2}
	old := deployment{resolved: oldResolved, peers: PeerCatalog{first: rawPeer(1024)}}
	next := deployment{resolved: nextResolved, peers: PeerCatalog{first: rawPeer(2048), second: rawPeer(4096)}}
	manager := newFakeRuntimeManager(oldResolved)
	raw := newFakeRuntimeDevice(old.peers)
	runtime := testRuntime(manager, raw, old)
	if err := runtime.applyDeployment(context.Background(), next, nil, false); err != nil {
		t.Fatal(err)
	}
	wantCalls := []string{"down", "remove:01", "add:01", "add:02", "up"}
	if !reflect.DeepEqual(raw.calls, wantCalls) {
		t.Fatalf("device calls = %v, want %v", raw.calls, wantCalls)
	}
	if manager.current != nextResolved || runtime.current.resolved != nextResolved {
		t.Fatal("new manager deployment was not committed")
	}
	if !reflect.DeepEqual(raw.peers, next.peers) || !reflect.DeepEqual(runtime.actual, next.peers) {
		t.Fatalf("new peer catalog not installed: raw=%v actual=%v", raw.peers, runtime.actual)
	}
}

func TestRuntimeReloadFailureRestoresOldCatalogAndRestarts(t *testing.T) {
	oldResolved := new(config.ResolvedConfig)
	nextResolved := new(config.ResolvedConfig)
	oldID := transport.PeerID{1}
	newID := transport.PeerID{2}
	failingID := transport.PeerID{3}
	old := deployment{resolved: oldResolved, peers: PeerCatalog{oldID: rawPeer(1024)}}
	next := deployment{resolved: nextResolved, peers: PeerCatalog{newID: rawPeer(2048), failingID: rawPeer(4096)}}
	manager := newFakeRuntimeManager(oldResolved)
	raw := newFakeRuntimeDevice(old.peers)
	raw.failAddOnce[failingID] = true
	runtime := testRuntime(manager, raw, old)
	err := runtime.applyDeployment(context.Background(), next, nil, false)
	if err == nil || !strings.Contains(err.Error(), "replace peers") {
		t.Fatalf("reload error = %v", err)
	}
	if manager.current != oldResolved || runtime.current.resolved != oldResolved {
		t.Fatal("manager configuration was not rolled back")
	}
	if !reflect.DeepEqual(raw.peers, old.peers) || !reflect.DeepEqual(runtime.actual, old.peers) {
		t.Fatalf("old peer catalog not restored: raw=%v actual=%v", raw.peers, runtime.actual)
	}
	if raw.upCalls != 1 || raw.downCalls != 1 {
		t.Fatalf("rollback lifecycle down=%d up=%d", raw.downCalls, raw.upCalls)
	}
	wantReloads := []*config.ResolvedConfig{nextResolved, oldResolved}
	if !reflect.DeepEqual(manager.reloads, wantReloads) {
		t.Fatalf("manager reloads = %p %p, want next then old", manager.reloads[0], manager.reloads[1])
	}
}

func TestRuntimeReloadCancellationAfterManagerReloadRestoresOldDeployment(t *testing.T) {
	oldResolved := new(config.ResolvedConfig)
	nextResolved := new(config.ResolvedConfig)
	oldID := transport.PeerID{1}
	nextID := transport.PeerID{2}
	old := deployment{resolved: oldResolved, peers: PeerCatalog{oldID: rawPeer(1024)}}
	next := deployment{resolved: nextResolved, peers: PeerCatalog{nextID: rawPeer(2048)}}
	manager := newFakeRuntimeManager(oldResolved)
	raw := newFakeRuntimeDevice(old.peers)
	runtime := testRuntime(manager, raw, old)
	ctx, cancel := context.WithCancel(context.Background())
	manager.reloadHook = func(resolved *config.ResolvedConfig) {
		if resolved == nextResolved {
			cancel()
		}
	}
	err := runtime.applyDeployment(ctx, next, nil, false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("reload error = %v", err)
	}
	if runtime.current.resolved != oldResolved || manager.current != oldResolved || !reflect.DeepEqual(runtime.actual, old.peers) || !reflect.DeepEqual(raw.peers, old.peers) {
		t.Fatalf("canceled reload was not restored: current=%p manager=%p actual=%v raw=%v", runtime.current.resolved, manager.current, runtime.actual, raw.peers)
	}
	if raw.upCalls != 1 {
		t.Fatalf("old deployment restart count = %d", raw.upCalls)
	}
}

func TestRuntimeCancellationDuringPeerReplacementUsesUncancelledRollback(t *testing.T) {
	oldResolved := new(config.ResolvedConfig)
	nextResolved := new(config.ResolvedConfig)
	first := transport.PeerID{1}
	second := transport.PeerID{2}
	nextID := transport.PeerID{3}
	old := deployment{resolved: oldResolved, peers: PeerCatalog{first: rawPeer(1024), second: rawPeer(2048)}}
	next := deployment{resolved: nextResolved, peers: PeerCatalog{nextID: rawPeer(4096)}}
	manager := newFakeRuntimeManager(oldResolved)
	raw := newFakeRuntimeDevice(old.peers)
	runtime := testRuntime(manager, raw, old)
	ctx, cancel := context.WithCancel(context.Background())
	raw.removeHook = func(id transport.PeerID) {
		if id == first {
			cancel()
		}
	}
	err := runtime.applyDeployment(ctx, next, nil, false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("reload error = %v", err)
	}
	if runtime.current.resolved != oldResolved || manager.current != oldResolved || !reflect.DeepEqual(runtime.actual, old.peers) || !reflect.DeepEqual(raw.peers, old.peers) {
		t.Fatalf("mid-replacement cancellation was not restored: current=%p manager=%p actual=%v raw=%v", runtime.current.resolved, manager.current, runtime.actual, raw.peers)
	}
	if raw.upCalls != 1 {
		t.Fatalf("uncancelled rollback restart count = %d", raw.upCalls)
	}
}

func TestRuntimeMarksRollbackFailureAsTerminal(t *testing.T) {
	oldResolved := new(config.ResolvedConfig)
	nextResolved := new(config.ResolvedConfig)
	oldID := transport.PeerID{1}
	failingID := transport.PeerID{2}
	old := deployment{resolved: oldResolved, peers: PeerCatalog{oldID: rawPeer(1024)}}
	next := deployment{resolved: nextResolved, peers: PeerCatalog{failingID: rawPeer(2048)}}
	manager := newFakeRuntimeManager(oldResolved)
	raw := newFakeRuntimeDevice(old.peers)
	raw.failAddOnce[failingID] = true
	raw.failUp = true
	runtime := testRuntime(manager, raw, old)
	if err := runtime.applyDeployment(context.Background(), next, nil, false); !errors.Is(err, ErrReloadRollbackFailed) {
		t.Fatalf("rollback failure error = %v", err)
	}
}

func TestRuntimeSwitchesMetricsListenerAndJoinsMonitorOnClose(t *testing.T) {
	resolved := new(config.ResolvedConfig)
	current := deployment{resolved: resolved, peers: PeerCatalog{}, metricsAddress: "old"}
	manager := newFakeRuntimeManager(resolved)
	raw := newFakeRuntimeDevice(current.peers)
	runtime := testRuntime(manager, raw, current)
	rawMetrics := &testRawMetricsSource{snapshot: device.RawDeviceMetricsSnapshot{InboundQueueAcceptedPackets: 42}}
	runtime.device = &fakeRuntimeDeviceWithMetrics{fakeRuntimeDevice: raw, metrics: rawMetrics}
	runtime.metrics = hysteria.NewMetrics()
	oldServer, err := prepareRuntimeMetricsServer("127.0.0.1:0", runtime.metrics, runtime.device, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldServer.Start()
	runtime.metricsHTTP = oldServer
	runtime.monitorMetrics(oldServer)
	oldResponse, err := (&http.Client{Timeout: time.Second}).Get("http://" + oldServer.Addr().String() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	oldBody, readErr := io.ReadAll(oldResponse.Body)
	oldResponse.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.Contains(string(oldBody), "hysteriaguard_raw_inbound_queue_accepted_packets_total 42\n") || rawMetrics.calls.Load() != 1 {
		t.Fatalf("initial metrics body=%q raw snapshots=%d", oldBody, rawMetrics.calls.Load())
	}
	nextServer, err := prepareRuntimeMetricsServer("127.0.0.1:0", runtime.metrics, runtime.device, nil)
	if err != nil {
		t.Fatal(err)
	}
	next := deployment{resolved: resolved, peers: PeerCatalog{}, metricsAddress: "new"}
	if err := runtime.applyDeployment(context.Background(), next, nextServer, true); err != nil {
		t.Fatal(err)
	}
	response, err := (&http.Client{Timeout: time.Second}).Get("http://" + nextServer.Addr().String() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("new metrics status = %d", response.StatusCode)
	}
	if !strings.Contains(string(body), "hysteriaguard_raw_inbound_queue_accepted_packets_total 42\n") || rawMetrics.calls.Load() != 2 {
		t.Fatalf("reloaded metrics body=%q raw snapshots=%d", body, rawMetrics.calls.Load())
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	if _, open := <-runtime.Errors(); open {
		t.Fatal("runtime errors channel remained open after monitor join")
	}
}

func TestRuntimeReportsOldMetricsShutdownFailureWithoutRollingBack(t *testing.T) {
	oldResolved := new(config.ResolvedConfig)
	nextResolved := new(config.ResolvedConfig)
	current := deployment{resolved: oldResolved, peers: PeerCatalog{}, metricsAddress: "old"}
	manager := newFakeRuntimeManager(oldResolved)
	raw := newFakeRuntimeDevice(current.peers)
	runtime := testRuntime(manager, raw, current)
	injected := errors.New("injected listener close failure")
	runtime.metricsHTTP = &MetricsServer{listener: errorListener{err: injected}}
	next := deployment{resolved: nextResolved, peers: PeerCatalog{}, metricsAddress: "disabled"}
	if err := runtime.applyDeployment(context.Background(), next, nil, true); err != nil {
		t.Fatalf("effective reload failed: %v", err)
	}
	if runtime.current.resolved != nextResolved || manager.current != nextResolved {
		t.Fatal("metrics cleanup error rolled back effective configuration")
	}
	select {
	case err := <-runtime.Errors():
		if !errors.Is(err, injected) {
			t.Fatalf("runtime error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("metrics cleanup failure was not reported")
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeProvisionalMetricsCleanupFailureIsTerminal(t *testing.T) {
	resolved := new(config.ResolvedConfig)
	current := deployment{resolved: resolved, peers: PeerCatalog{}}
	manager := newFakeRuntimeManager(resolved)
	raw := newFakeRuntimeDevice(current.peers)
	runtime := testRuntime(manager, raw, current)
	injected := errors.New("injected provisional metrics close failure")
	nextMetrics := &MetricsServer{listener: errorListener{err: injected}}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	err := runtime.applyDeployment(canceled, current, nextMetrics, true)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrResourceCleanupFailed) || !errors.Is(err, injected) {
		t.Fatalf("provisional cleanup error = %v", err)
	}
	if raw.downCalls != 0 || runtime.current.resolved != resolved {
		t.Fatalf("canceled provisional reload mutated runtime: down=%d current=%p", raw.downCalls, runtime.current.resolved)
	}
}

func TestBuilderStartReturnsAllOwnedCleanupFailures(t *testing.T) {
	resolved := mappingResolvedConfig(t)
	manager := newFakeRuntimeManager(resolved)
	tunDevice := newFakeTUN("hg-cleanup")
	raw := newFakeRuntimeDevice(PeerCatalog{})
	primary := errors.New("injected interface configuration failure")
	rawClose := errors.New("injected raw close failure")
	metricsClose := errors.New("injected metrics close failure")
	raw.closeErr = rawClose
	raw.closeHook = func() {
		_ = tunDevice.Close()
		_ = manager.Close()
	}
	builder := Builder{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Dependencies: Dependencies{
			LoadResolved: func(string, config.ResolveOptions) (*config.ResolvedConfig, error) { return resolved, nil },
			NewManager:   func(*config.ResolvedConfig, hysteria.Options) (RuntimeManager, error) { return manager, nil },
			CreateTUN:    func(string, int) (tun.Device, error) { return tunDevice, nil },
			NewDevice: func(tun.Device, transport.Manager, *device.Logger, device.RawDeviceConfig) (RuntimeDevice, error) {
				return raw, nil
			},
			Listen: func(string, string) (net.Listener, error) {
				return errorListener{err: metricsClose}, nil
			},
			ConfigureInterface: func(context.Context, string, []netip.Prefix, int) error { return primary },
		},
	}
	_, err := builder.Start(context.Background(), "ignored.conf")
	for _, expected := range []error{primary, rawClose, metricsClose, ErrResourceCleanupFailed} {
		if !errors.Is(err, expected) {
			t.Fatalf("startup error %v does not contain %v", err, expected)
		}
	}
	if !raw.closed {
		t.Fatal("raw device was not closed")
	}
	if raw.closeCalls != 1 || tunDevice.closeCalls != 1 || manager.closeCalls != 1 {
		t.Fatalf("cleanup ownership raw=%d tun=%d manager=%d", raw.closeCalls, tunDevice.closeCalls, manager.closeCalls)
	}
}

func TestBuilderCheckReturnsManagerCleanupFailure(t *testing.T) {
	resolved := mappingResolvedConfig(t)
	manager := newFakeRuntimeManager(resolved)
	injected := errors.New("injected preflight manager close failure")
	manager.closeErr = injected
	builder := Builder{Dependencies: Dependencies{
		LoadResolved: func(string, config.ResolveOptions) (*config.ResolvedConfig, error) { return resolved, nil },
		NewManager:   func(*config.ResolvedConfig, hysteria.Options) (RuntimeManager, error) { return manager, nil },
	}}
	err := builder.Check("ignored.conf")
	if !errors.Is(err, injected) || !errors.Is(err, ErrResourceCleanupFailed) {
		t.Fatalf("check cleanup error = %v", err)
	}
}

// hookFixture runs the public Start, Check and Reload paths against a real
// .conf, substituting only the TUN, manager and shell processes.
type hookFixture struct {
	path    string
	name    string
	builder Builder
	raw     *fakeRuntimeDevice
	fail    map[string]error
}

type hookRunnerFunc func(context.Context, HookStage, int, string, string) error

func (f hookRunnerFunc) RunHook(ctx context.Context, stage HookStage, index int, command, name string) error {
	return f(ctx, stage, index, command, name)
}

func newHookFixture(t *testing.T) *hookFixture {
	t.Helper()
	f := &hookFixture{
		path: filepath.Join(t.TempDir(), "hg0.conf"), name: "hg0",
		raw: newFakeRuntimeDevice(nil), fail: make(map[string]error),
	}
	switch runtime.GOOS {
	case "darwin":
		f.name = "utun"
	case "openbsd":
		f.name = "tun"
	}
	f.builder = Builder{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Dependencies: Dependencies{
		NewManager: func(resolved *config.ResolvedConfig, _ hysteria.Options) (RuntimeManager, error) {
			return newFakeRuntimeManager(resolved), nil
		},
		CreateTUN: func(name string, _ int) (tun.Device, error) {
			f.raw.calls = append(f.raw.calls, "create "+name)
			return newFakeTUN("kernel0"), nil
		},
		NewDevice: func(tun.Device, transport.Manager, *device.Logger, device.RawDeviceConfig) (RuntimeDevice, error) {
			return f.raw, nil
		},
		ConfigureInterface: func(_ context.Context, name string, _ []netip.Prefix, _ int) error {
			f.raw.calls = append(f.raw.calls, "configure "+name)
			return nil
		},
		HookRunner: hookRunnerFunc(func(_ context.Context, stage HookStage, index int, command, name string) error {
			f.raw.calls = append(f.raw.calls, fmt.Sprintf("%s %d %s %s", stage, index, name, command))
			return f.fail[command]
		}),
	}}
	f.raw.closeHook = func() { f.raw.calls = append(f.raw.calls, "close") }
	f.write(t, "initial")
	return f
}

func (f *hookFixture) write(t *testing.T, tag string) {
	t.Helper()
	conf := fmt.Sprintf(`[Interface]
Name = %s
PreUp = prepare
PreUp = prepare2
PostUp = setup
PostUp = setup2
PreDown = undo-%s
PreDown = undo2
PostDown = done-%s
PostDown = done2
[Peer]
Endpoint = 127.0.0.1:4433
Token = dummy#test;token
AllowedIPs = 0.0.0.0/0
`, f.name, tag, tag)
	if err := os.WriteFile(f.path, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
}

func (f *hookFixture) expect(t *testing.T, calls ...string) {
	t.Helper()
	got := slices.DeleteFunc(slices.Clone(f.raw.calls), func(s string) bool { return strings.HasPrefix(s, "add:") || strings.HasPrefix(s, "remove:") })
	if !slices.Equal(got, calls) {
		t.Fatalf("lifecycle calls: %v, want %v", got, calls)
	}
	f.raw.calls = nil
}

func TestRuntimeHookLifecycleAndReload(t *testing.T) {
	f := newHookFixture(t)
	if err := f.builder.Check(f.path); err != nil {
		t.Fatal(err)
	}
	f.expect(t)
	r, err := f.builder.Start(t.Context(), f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	f.expect(t, "PreUp 1 "+f.name+" prepare", "PreUp 2 "+f.name+" prepare2", "create "+f.name, "configure kernel0", "up", "PostUp 1 kernel0 setup", "PostUp 2 kernel0 setup2")

	f.write(t, "new")
	if err := r.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.expect(t, "down", "up")
	f.fail["undo-new"] = errors.New("first teardown error")
	f.fail["done-new"] = errors.New("second teardown error")
	err = r.Close()
	if !errors.Is(err, f.fail["undo-new"]) || !errors.Is(err, f.fail["done-new"]) {
		t.Fatalf("Close = %v", err)
	}
	f.expect(t, "PreDown 1 kernel0 undo-new", "PreDown 2 kernel0 undo2", "close", "PostDown 1 kernel0 done-new", "PostDown 2 kernel0 done2")
	if err2 := r.Close(); err2 != err {
		t.Fatalf("second Close = %v, want %v", err2, err)
	}
	f.expect(t)
}

func TestRuntimeHookFailureRollback(t *testing.T) {
	t.Run("PreUp", func(t *testing.T) {
		f := newHookFixture(t)
		f.fail["prepare"] = errors.New("prepare failed")
		if _, err := f.builder.Start(t.Context(), f.path); !errors.Is(err, f.fail["prepare"]) {
			t.Fatalf("Start = %v", err)
		}
		f.expect(t, "PreUp 1 "+f.name+" prepare")
	})
	t.Run("PostUp", func(t *testing.T) {
		f := newHookFixture(t)
		f.fail["setup"] = errors.New("setup failed")
		f.fail["undo-initial"] = errors.New("undo failed")
		f.raw.closeErr = errors.New("device close failed")
		f.fail["done-initial"] = errors.New("done failed")
		_, err := f.builder.Start(t.Context(), f.path)
		for _, expected := range []error{f.fail["setup"], f.fail["undo-initial"], f.raw.closeErr, f.fail["done-initial"], ErrResourceCleanupFailed} {
			if !errors.Is(err, expected) {
				t.Fatalf("Start = %v, missing %v", err, expected)
			}
		}
		f.expect(t, "PreUp 1 "+f.name+" prepare", "PreUp 2 "+f.name+" prepare2", "create "+f.name, "configure kernel0", "up", "PostUp 1 kernel0 setup", "PreDown 1 kernel0 undo-initial", "PreDown 2 kernel0 undo2", "close", "PostDown 1 kernel0 done-initial", "PostDown 2 kernel0 done2")
	})
}

func testRuntime(manager *fakeRuntimeManager, raw *fakeRuntimeDevice, current deployment) *Runtime {
	return &Runtime{
		builder: Builder{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
		manager: manager,
		device:  raw,
		current: current,
		actual:  cloneCatalog(current.peers),
		errors:  make(chan error, 1),
		closed:  make(chan struct{}),
	}
}

func rawPeer(queue int) device.RawPeerConfig {
	return device.RawPeerConfig{Transport: transport.PeerConfig{TxQueueBytes: queue}}
}

type fakeRuntimeDevice struct {
	peers       PeerCatalog
	calls       []string
	failAddOnce map[transport.PeerID]bool
	downCalls   int
	upCalls     int
	closed      bool
	failUp      bool
	removeHook  func(transport.PeerID)
	closeErr    error
	closeHook   func()
	closeCalls  int
}

type fakeRuntimeDeviceWithMetrics struct {
	*fakeRuntimeDevice
	metrics *testRawMetricsSource
}

func (d *fakeRuntimeDeviceWithMetrics) MetricsSnapshot() device.RawDeviceMetricsSnapshot {
	return d.metrics.MetricsSnapshot()
}

func newFakeRuntimeDevice(peers PeerCatalog) *fakeRuntimeDevice {
	return &fakeRuntimeDevice{peers: cloneCatalog(peers), failAddOnce: make(map[transport.PeerID]bool)}
}

func (d *fakeRuntimeDevice) Up() error {
	d.calls = append(d.calls, "up")
	d.upCalls++
	if d.failUp {
		return errors.New("injected up failure")
	}
	return nil
}

func (d *fakeRuntimeDevice) Down() error {
	d.calls = append(d.calls, "down")
	d.downCalls++
	return nil
}

func (d *fakeRuntimeDevice) AddPeer(id transport.PeerID, peer device.RawPeerConfig) error {
	d.calls = append(d.calls, "add:"+peerLabel(id))
	if d.failAddOnce[id] {
		delete(d.failAddOnce, id)
		return errors.New("injected add failure")
	}
	if _, exists := d.peers[id]; exists {
		return device.ErrRawPeerExists
	}
	d.peers[id] = cloneRawPeerConfig(peer)
	return nil
}

func (d *fakeRuntimeDevice) UpdatePeer(id transport.PeerID, peer device.RawPeerConfig) error {
	d.calls = append(d.calls, "update:"+peerLabel(id))
	if _, exists := d.peers[id]; !exists {
		return device.ErrRawUnknownPeer
	}
	d.peers[id] = cloneRawPeerConfig(peer)
	return nil
}

func (d *fakeRuntimeDevice) RemovePeer(id transport.PeerID) error {
	d.calls = append(d.calls, "remove:"+peerLabel(id))
	if _, exists := d.peers[id]; !exists {
		return device.ErrRawUnknownPeer
	}
	delete(d.peers, id)
	if d.removeHook != nil {
		d.removeHook(id)
	}
	return nil
}

func (d *fakeRuntimeDevice) Close() error {
	d.closed = true
	d.closeCalls++
	if d.closeHook != nil {
		d.closeHook()
	}
	return d.closeErr
}

func peerLabel(id transport.PeerID) string { return fmt.Sprintf("%02x", id[0]) }

type fakeRuntimeManager struct {
	events     chan transport.Event
	metrics    *hysteria.Metrics
	current    *config.ResolvedConfig
	reloads    []*config.ResolvedConfig
	reloadHook func(*config.ResolvedConfig)
	closeErr   error
	closeCalls int
}

func newFakeRuntimeManager(current *config.ResolvedConfig) *fakeRuntimeManager {
	return &fakeRuntimeManager{events: make(chan transport.Event), metrics: hysteria.NewMetrics(), current: current}
}

func (m *fakeRuntimeManager) Start(context.Context, transport.DeviceConfig) error  { return nil }
func (m *fakeRuntimeManager) Stop() error                                          { return nil }
func (m *fakeRuntimeManager) AddPeer(transport.PeerID, transport.PeerConfig) error { return nil }
func (m *fakeRuntimeManager) UpdatePeer(transport.PeerID, transport.PeerConfig) error {
	return nil
}
func (m *fakeRuntimeManager) RemovePeer(transport.PeerID) error { return nil }
func (m *fakeRuntimeManager) Send(_ transport.PeerID, _ transport.SendIdentity, packet *transport.Packet) transport.SendResult {
	if packet != nil {
		packet.Release()
	}
	return transport.SendResult{Status: transport.SendAccepted}
}
func (m *fakeRuntimeManager) Events() <-chan transport.Event { return m.events }
func (m *fakeRuntimeManager) SetMark(uint32) error           { return nil }
func (m *fakeRuntimeManager) Close() error {
	m.closeCalls++
	return m.closeErr
}
func (m *fakeRuntimeManager) ReloadConfig(resolved *config.ResolvedConfig) error {
	m.current = resolved
	m.reloads = append(m.reloads, resolved)
	if m.reloadHook != nil {
		m.reloadHook(resolved)
	}
	return nil
}
func (m *fakeRuntimeManager) Metrics() *hysteria.Metrics { return m.metrics }

type errorListener struct{ err error }

func (errorListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (l errorListener) Close() error            { return l.err }
func (errorListener) Addr() net.Addr            { return &net.TCPAddr{} }
