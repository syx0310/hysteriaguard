// SPDX-License-Identifier: MIT

package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/device"
	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria"
	"github.com/syx0310/hysteriaguard/tun"
	"github.com/syx0310/hysteriaguard/tun/tuntest"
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
AllowedIPs = 10.0.0.0/8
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
		builder: Builder{Dependencies: Dependencies{RouteManager: noopRouteManager{}}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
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
	upErrorOnce    error
	localAddresses []netip.Prefix
	peers          PeerCatalog
	calls          []string
	failAddOnce    map[transport.PeerID]bool
	downCalls      int
	upCalls        int
	closed         bool
	failUp         bool
	removeHook     func(transport.PeerID)
	closeErr       error
	closeHook      func()
	closeCalls     int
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

func (d *fakeRuntimeDevice) SetLocalAddresses(addrs []netip.Prefix) error {
	d.localAddresses = slices.Clone(addrs)
	return nil
}

func (d *fakeRuntimeDevice) Up() error {
	d.calls = append(d.calls, "up")
	d.upCalls++
	if err := d.upErrorOnce; err != nil {
		d.upErrorOnce = nil
		return err
	}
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
	marks      []uint32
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
func (m *fakeRuntimeManager) SetMark(mark uint32) error {
	m.marks = append(m.marks, mark)
	return nil
}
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

func (f *hookFixture) setRoutes(t *testing.T, table, allowed string) {
	t.Helper()
	f.write(t, "initial")
	data, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	conf := strings.Replace(string(data), "[Interface]", "[Interface]\nMTU = 1420\nTable = "+table, 1)
	conf = strings.Replace(conf, "AllowedIPs = 10.0.0.0/8", "AllowedIPs = "+allowed, 1)
	if err := os.WriteFile(f.path, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeReconcilesRoutesAndRollsBackFailedReload(t *testing.T) {
	for _, failAt := range []string{"add default", "restart"} {
		t.Run(failAt, func(t *testing.T) {
			f := newHookFixture(t)
			m, rec := testRoutes("linux")
			f.builder.Dependencies.RouteManager = m
			f.setRoutes(t, "auto", "10.0.0.0/8, 192.0.2.0/24, ::/0")
			r, err := f.builder.Start(t.Context(), f.path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = r.Close() })
			old := r.current
			oldEntries := slices.Clone(m.installed)
			rec.calls = nil
			f.setRoutes(t, "auto", "10.0.0.0/8, 203.0.113.0/24, 0.0.0.0/0")
			failure := errors.New("injected reload failure")
			if failAt == "restart" {
				f.raw.upErrorOnce = failure
			} else {
				rec.fail["ip -4 rule add table main suppress_prefixlength 0"] = failure
			}
			err = r.Reload(t.Context())
			if !errors.Is(err, failure) || fatalReloadFailure(err) {
				t.Fatalf("Reload = %v", err)
			}
			if r.current.resolved != old.resolved || !reflect.DeepEqual(f.raw.peers, old.peers) ||
				len(oldEntries) != len(m.installed) {
				t.Fatal("original deployment was not restored")
			}
			for _, e := range oldEntries {
				if !slices.Contains(m.installed, e) {
					t.Errorf("missing restored entry %v", e)
				}
			}
			for _, call := range rec.calls {
				if strings.Contains(call, "10.0.0.0/8") {
					t.Fatalf("changed retained route: %s", call)
				}
			}
			clear(rec.fail)
			rec.calls = nil
			if err := r.Reload(t.Context()); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{
				"ip -6 rule del table main suppress_prefixlength 0",
				"ip -6 rule del not fwmark 51820 table 51820",
				"ip -6 route del ::/0 dev kernel0 table 51820",
				"ip -4 route del 192.0.2.0/24 dev kernel0",
				"ip -4 route add 203.0.113.0/24 dev kernel0",
				"ip -4 route add 0.0.0.0/0 dev kernel0 table 51820",
				"ip -4 rule add not fwmark 51820 table 51820",
				"ip -4 rule add table main suppress_prefixlength 0",
			} {
				if !slices.Contains(rec.calls, want) {
					t.Errorf("missing %s in %v", want, rec.calls)
				}
			}

			rec.calls = nil
			f.raw.calls = nil
			f.setRoutes(t, "off", "0.0.0.0/0")
			if err := r.Reload(t.Context()); !errors.Is(err, hysteria.ErrIncompatibleReload) {
				t.Fatalf("Table reload = %v", err)
			}
			rec.expect(t)
			f.expect(t)
		})
	}
}

func TestBuilderRoutePreflight(t *testing.T) {
	f := newHookFixture(t)
	m, rec := testRoutes("darwin")
	f.builder.Dependencies.RouteManager = m
	f.setRoutes(t, "auto", "::/0")
	if err := f.builder.Check(f.path); err == nil {
		t.Fatal("check accepted auto default")
	}
	if _, err := f.builder.Start(t.Context(), f.path); err == nil {
		t.Fatal("start accepted auto default")
	}
	rec.expect(t)
	f.expect(t)
	f.setRoutes(t, "auto", "10.0.0.0/8")
	r, err := f.builder.Start(t.Context(), f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	f.setRoutes(t, "auto", "::/0")
	f.raw.calls = nil
	rec.calls = nil
	if err := r.Reload(t.Context()); err == nil {
		t.Fatal("reload accepted auto default")
	}
	rec.expect(t)
	f.expect(t)
}

type lifecycleRoutes struct {
	noopRouteManager
	f *hookFixture
}

func (m lifecycleRoutes) Apply(context.Context, string, *config.ResolvedConfig, func(uint32) error) (func() error, error) {
	m.f.raw.calls = append(m.f.raw.calls, "install routes")
	return nil, m.f.fail["routes"]
}
func (m lifecycleRoutes) Cleanup(ctx context.Context) error {
	m.f.raw.calls = append(m.f.raw.calls, "remove routes")
	return ctx.Err()
}

func TestRuntimeRoutesAndHooksOrdering(t *testing.T) {
	for _, stage := range []string{"routes", "up", "PostUp", "Close"} {
		t.Run(stage, func(t *testing.T) {
			f := newHookFixture(t)
			f.builder.Dependencies.RouteManager = lifecycleRoutes{f: f}
			f.builder.Dependencies.LookupLocalAddresses = func(name string) ([]netip.Prefix, error) {
				f.raw.calls = append(f.raw.calls, "addresses "+name)
				return prefixes("172.16.19.254/32"), nil
			}
			prefix := []string{"PreUp 1 " + f.name + " prepare", "PreUp 2 " + f.name + " prepare2", "create " + f.name, "configure kernel0", "install routes"}
			fullDown := []string{"PreDown 1 kernel0 undo-initial", "PreDown 2 kernel0 undo2", "remove routes", "close", "PostDown 1 kernel0 done-initial", "PostDown 2 kernel0 done2"}
			failure := errors.New("injected failure")
			var want []string
			switch stage {
			case "routes":
				f.fail["routes"] = failure
				want = append(prefix, "remove routes", "close")
			case "up":
				f.raw.upErrorOnce = failure
				want = append(prefix, "up", "remove routes", "close")
			case "PostUp":
				f.fail["setup"] = failure
				want = append(append(prefix, "up", "PostUp 1 kernel0 setup"), fullDown...)
			case "Close":
				want = append(append(prefix, "up", "PostUp 1 kernel0 setup", "PostUp 2 kernel0 setup2", "addresses kernel0"), fullDown...)
			}
			r, err := f.builder.Start(t.Context(), f.path)
			if stage == "Close" {
				if err != nil {
					t.Fatal(err)
				}
				if err = r.Close(); err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(f.raw.localAddresses, prefixes("172.16.19.254/32")) {
					t.Fatalf("local addresses = %v", f.raw.localAddresses)
				}
			} else if !errors.Is(err, failure) {
				t.Fatalf("Start = %v", err)
			}
			f.expect(t, want...)
		})
	}
}

// An in-memory transport publishes normal session events to the real RawDevice.
type packetRuntimeManager struct {
	*fakeRuntimeManager
	session transport.Event
}

func (m *packetRuntimeManager) AddPeer(id transport.PeerID, c transport.PeerConfig) error {
	m.session = transport.Event{PeerID: id, Incarnation: c.Incarnation, Generation: 1, Type: transport.EventSessionUp}
	return nil
}
func (m *packetRuntimeManager) Start(_ context.Context, c transport.DeviceConfig) error {
	if !slices.Equal(m.marks, []uint32{51820}) {
		return fmt.Errorf("transport started with marks %v", m.marks)
	}
	m.session.RunGeneration = c.RunGeneration
	m.events <- m.session
	return nil
}
func (m *packetRuntimeManager) Close() error {
	close(m.events)
	return nil
}

func TestRuntimePostUpPTBAndL3Passthrough(t *testing.T) {
	f := newHookFixture(t)
	f.setRoutes(t, "auto", "169.254.0.0/16, ::/0")
	channel := tuntest.NewChannelTUN()
	m := &packetRuntimeManager{fakeRuntimeManager: newFakeRuntimeManager(nil)}
	m.events = make(chan transport.Event, 16)
	d := &f.builder.Dependencies
	d.NewManager = func(*config.ResolvedConfig, hysteria.Options) (RuntimeManager, error) { return m, nil }
	d.NewDevice = nil
	d.CreateTUN = func(string, int) (tun.Device, error) { return channel.TUN(), nil }
	d.RouteManager, _ = testRoutes("linux")
	d.LookupLocalAddresses = func(name string) ([]netip.Prefix, error) {
		if name != "loopbackTun1" || !slices.Contains(f.raw.calls, "PostUp 2 loopbackTun1 setup2") {
			return nil, errors.New("lookup before PostUp or on wrong interface")
		}
		return prefixes("172.16.19.254/32", "2001:db8::9/128"), nil
	}
	r, err := f.builder.Start(t.Context(), f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	send := func(kind transport.EventType, packet []byte) {
		e := m.session
		e.Type, e.Packet, e.InnerMTU = kind, transport.NewPacketCopy(packet), 1280
		m.events <- e
	}
	receive := func() []byte {
		t.Helper()
		select {
		case b := <-channel.Inbound:
			return b
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for TUN")
			return nil
		}
	}
	ipv4 := func(src, dst string, size int) []byte {
		p := make([]byte, size)
		p[0], p[6], p[8], p[9] = 0x45, 0x40, 64, 17
		binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
		copy(p[12:16], netip.MustParseAddr(src).AsSlice())
		copy(p[16:20], netip.MustParseAddr(dst).AsSlice())
		return p
	}
	ipv6 := func(src, dst string, proto byte, size int) []byte {
		p := make([]byte, size)
		p[0], p[6], p[7] = 0x60, proto, 64
		binary.BigEndian.PutUint16(p[4:6], uint16(len(p)-40))
		copy(p[8:24], netip.MustParseAddr(src).AsSlice())
		copy(p[24:40], netip.MustParseAddr(dst).AsSlice())
		return p
	}
	send(transport.EventOutboundPacketTooLarge, ipv4("192.0.2.7", "169.254.1.2", 1400))
	v4 := receive()
	if len(v4) < 28 || v4[20] != 3 || v4[21] != 4 || netip.AddrFrom4([4]byte(v4[12:16])).String() != "172.16.19.254" {
		t.Fatalf("IPv4 PTB: %x", v4)
	}
	send(transport.EventOutboundPacketTooLarge, ipv6("2001:db8::7", "2001:db8::a", 17, 1400))
	v6 := receive()
	if len(v6) < 48 || v6[40] != 2 || netip.AddrFrom16([16]byte(v6[8:24])).String() != "2001:db8::9" {
		t.Fatalf("IPv6 PTB: %x", v6)
	}

	// Denied packets precede an accepted packet on the same ordered stream.
	send(transport.EventPacket, ipv4("192.0.2.88", "169.254.9.8", 28))
	send(transport.EventPacket, ipv6("ff02::1", "fe80::2", 89, 48))
	fragment := ipv6("fe80::2", "ff02::5", 44, 56)
	fragment[40] = 60 // destination options in a non-initial fragment
	binary.BigEndian.PutUint16(fragment[42:44], 8)
	for _, p := range [][]byte{ipv4("169.254.1.2", "169.254.9.8", 28), ipv6("fe80::2", "ff02::5", 89, 48), fragment, ipv6("fe80::2", "fe80::1", 50, 56)} {
		send(transport.EventPacket, p)
		if got := receive(); !bytes.Equal(got, p) {
			t.Fatalf("passthrough packet %x, want %x", got, p)
		}
	}
}

func TestRuntimeReloadRollbackHandlesPeerPrefixSwapOnRealRawDevice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hg0.conf")
	name := "hg0"
	switch runtime.GOOS {
	case "darwin":
		name = "utun"
	case "openbsd":
		name = "tun"
	}
	writeConf := func(peerAAllowed, peerBAllowed string) {
		t.Helper()
		conf := fmt.Sprintf(`[Interface]
Name = %s
Address = 10.70.0.1/24
MTU = 1420
Table = off

[Peer]
Endpoint = 127.0.0.1:4433
Token = peer-alpha-token
AllowedIPs = %s

[Peer]
Endpoint = 127.0.0.1:4434
Token = peer-bravo-token
AllowedIPs = %s
`, name, peerAAllowed, peerBAllowed)
		if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
			t.Fatal(err)
		}
	}

	writeConf("10.70.0.2/32", "10.70.0.3/32")
	var startFails atomic.Bool
	channel := tuntest.NewChannelTUN()
	var managers []*failingStartRuntimeManager
	builder := Builder{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Dependencies: Dependencies{
			NewManager: func(resolved *config.ResolvedConfig, _ hysteria.Options) (RuntimeManager, error) {
				m := &failingStartRuntimeManager{
					fakeRuntimeManager: newFakeRuntimeManager(resolved),
					failStart:          &startFails,
				}
				managers = append(managers, m)
				return m, nil
			},
			CreateTUN:          func(string, int) (tun.Device, error) { return channel.TUN(), nil },
			ConfigureInterface: func(context.Context, string, []netip.Prefix, int) error { return nil },
			RouteManager:       noopRouteManager{},
		},
	}

	rt, err := builder.Start(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close() })

	// Swap AllowedIPs between the two surviving peers and inject a failure in Up().
	writeConf("10.70.0.3/32", "10.70.0.2/32")
	startFails.Store(true)
	err = rt.Reload(t.Context())
	if err == nil || fatalReloadFailure(err) {
		t.Fatalf("Reload after prefix swap failed fatally: %v", err)
	}

	// Verify old routing was cleanly restored without ErrRawRouteConflict.
	writeConf("10.70.0.3/32", "10.70.0.2/32")
	if err := rt.Reload(t.Context()); err != nil {
		t.Fatalf("subsequent clean Reload failed: %v", err)
	}
}

type failingStartRuntimeManager struct {
	*fakeRuntimeManager
	failStart *atomic.Bool
	closeOnce sync.Once
}

func (m *failingStartRuntimeManager) Start(context.Context, transport.DeviceConfig) error {
	if m.failStart != nil && m.failStart.CompareAndSwap(true, false) {
		return errors.New("simulated transport listener bind failure")
	}
	return nil
}

func (m *failingStartRuntimeManager) Close() error {
	m.closeOnce.Do(func() { close(m.events) })
	return m.fakeRuntimeManager.Close()
}

func TestRuntimeReloadPrechecksImmutableInterfaceFieldsBeforeDown(t *testing.T) {
	for _, field := range []string{"MTU", "Address", "Name"} {
		t.Run(field, func(t *testing.T) {
			f := newHookFixture(t)
			f.setRoutes(t, "off", "10.0.0.0/8")
			r, err := f.builder.Start(t.Context(), f.path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = r.Close() })
			f.raw.calls = nil

			rawBytes, err := os.ReadFile(f.path)
			if err != nil {
				t.Fatal(err)
			}
			text := string(rawBytes)
			switch field {
			case "MTU":
				text = strings.Replace(text, "MTU = 1420", "MTU = 1380", 1)
			case "Address":
				text = strings.Replace(text, "[Interface]", "[Interface]\nAddress = 10.99.0.1/24", 1)
			case "Name":
				nextName := f.name + "1"
				text = strings.Replace(text, "Name = "+f.name, "Name = "+nextName, 1)
			}
			if err := os.WriteFile(f.path, []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
			if err := r.Reload(t.Context()); !errors.Is(err, hysteria.ErrIncompatibleReload) {
				t.Fatalf("Reload(%s) = %v, want ErrIncompatibleReload", field, err)
			}
			if f.raw.downCalls != 0 {
				t.Fatalf("Reload(%s) tore down active device (%d down calls) before rejecting", field, f.raw.downCalls)
			}
		})
	}
}

func TestExecRunnerCapturesStderrForIPTablesNotFoundHelper(t *testing.T) {
	if os.Getenv("HG_TEST_STDERR_HELPER") == "1" {
		_, _ = os.Stderr.WriteString("iptables: Bad rule (does a matching rule exist in that chain?).\n")
		os.Exit(1)
	}
	t.Setenv("HG_TEST_STDERR_HELPER", "1")
	err := (ExecRunner{}).Run(t.Context(), os.Args[0], "-test.run=^TestExecRunnerCapturesStderrForIPTablesNotFoundHelper$")
	if err == nil {
		t.Fatal("expected helper exit error")
	}
	if !isIPTablesNotFound(err) {
		t.Fatalf("isIPTablesNotFound(%v) = false; stderr was lost by ExecRunner.Run", err)
	}
}
