// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/syx0310/hysteriaguard/device"
	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/tun"
)

func shortControlTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "hygctl-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestControlServerLifecycleRedactionAndDuplicateProtection(t *testing.T) {
	ctlDir := shortControlTempDir(t)
	const secretToken = "super-secret-token-must-never-appear-in-status"
	const secretSalamander = "super-secret-salamander-psk"
	rawConf := "[Interface]\nName = hyg0\nSalamander = " + secretSalamander + "\n[Peer]\nEndpoint = ddns.example:8443\nToken = " + secretToken + "\nAllowedIPs = 10.20.0.0/24\n"

	confPath := filepath.Join(t.TempDir(), "hyg0.conf")
	if err := os.WriteFile(confPath, []byte(rawConf), 0o600); err != nil {
		t.Fatal(err)
	}

	preUpCalls := 0
	var fakeDev *fakeRuntimeDevice
	builder := Builder{
		ControlDir: ctlDir,
		Dependencies: Dependencies{
			HookRunner: HookRunnerFunc(func(_ context.Context, stage HookStage, _ int, _, _ string) error {
				if stage == PreUp {
					preUpCalls++
				}
				return nil
			}),
			CreateTUN:          func(name string, _ int) (tun.Device, error) { return newFakeTUN(name), nil },
			ConfigureInterface: func(context.Context, string, []netip.Prefix, int) error { return nil },
			RouteManager:       noopRouteManager{},
			NewDevice: func(_ tun.Device, mgr transport.Manager, _ *device.Logger, _ device.RawDeviceConfig) (RuntimeDevice, error) {
				fakeDev = newFakeRuntimeDevice(PeerCatalog{})
				return &forwardingFakeDevice{fakeRuntimeDevice: fakeDev, mgr: mgr}, nil
			},
			// Use the real hysteria.Manager (nil NewManager) so /v1/status tests
			// the real Manager.StatusSnapshot() wire JSON rather than a mock fallback.
		},
	}

	rawConfWithHooks := "[Interface]\nName = hyg0\nSalamander = " + secretSalamander + "\nPreUp = echo pre\nPostUp = echo post\n[Peer]\nEndpoint = ddns.example:8443\nToken = " + secretToken + "\nAllowedIPs = 10.20.0.0/24\n"
	if err := os.WriteFile(confPath, []byte(rawConfWithHooks), 0o600); err != nil {
		t.Fatal(err)
	}

	rt, err := builder.Start(context.Background(), confPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if preUpCalls != 1 {
		t.Fatalf("preUpCalls = %d, want 1", preUpCalls)
	}

	sockPath, err := ControlSocketPath(ctlDir, "hyg0")
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(sockPath)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("socket mode = %o, want 0600", perm)
		}
	}

	// Duplicate active interface must be rejected before executing PreUp.
	if _, dupErr := builder.Start(context.Background(), confPath); !errors.Is(dupErr, ErrInterfaceAlreadyActive) {
		t.Fatalf("duplicate Start err = %v, want ErrInterfaceAlreadyActive", dupErr)
	}
	if preUpCalls != 1 {
		t.Fatalf("duplicate Start executed PreUp (%d calls)", preUpCalls)
	}

	// Unauthenticated raw socket client must be rejected with HTTP 401.
	unauthClient := newUnixHTTPClient(sockPath, time.Second)
	unauthResp, err := unauthClient.Get("http://hyg-control/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != 401 {
		t.Fatalf("unauthenticated status HTTP code = %d, want 401", unauthResp.StatusCode)
	}

	client := ControlClient{ControlDir: ctlDir}
	ifaces, err := client.ListInterfaces()
	if err != nil || len(ifaces) != 1 || ifaces[0] != "hyg0" {
		t.Fatalf("ListInterfaces = %v, %v", ifaces, err)
	}

	// Inspect raw wire JSON directly to verify no unexpected sensitive field exists.
	cookie, err := readControlAuthCookie(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	wireReq, _ := http.NewRequest(http.MethodGet, "http://hyg-control/v1/status", nil)
	wireReq.Header.Set(controlAuthHeader, cookie)
	wireResp, err := unauthClient.Do(wireReq)
	if err != nil {
		t.Fatal(err)
	}
	rawWire, err := io.ReadAll(wireResp.Body)
	_ = wireResp.Body.Close()
	if err != nil || wireResp.StatusCode != 200 {
		t.Fatalf("wire status = %d, err=%v", wireResp.StatusCode, err)
	}
	if strings.Contains(string(rawWire), secretToken) || strings.Contains(string(rawWire), secretSalamander) {
		t.Fatalf("wire status JSON leaked secret material: %s", rawWire)
	}

	status, err := client.Status(context.Background(), "hyg0")
	if err != nil {
		t.Fatal(err)
	}
	if status.Interface != "hyg0" || !status.Salamander || len(status.Peers) != 1 || !status.Peers[0].Salamander || !status.Peers[0].DDNSEnabled {
		t.Fatalf("unexpected status snapshot: %+v", status)
	}

	// Live keepalive/DDNSInterval reload must NOT stop rawDevice (downCalls stays 0).
	downBefore := fakeDev.downCalls
	updatedConf := rawConfWithHooks + "PersistentKeepalive = 25\nDDNSInterval = 15s\n"
	if err := os.WriteFile(confPath, []byte(updatedConf), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := client.Reload(context.Background(), "hyg0"); err != nil {
		t.Fatalf("Reload valid config failed: %v", err)
	}
	if fakeDev.downCalls != downBefore {
		t.Fatalf("live DDNS/keepalive reload stopped rawDevice: downCalls %d -> %d", downBefore, fakeDev.downCalls)
	}
	statusAfter, err := client.Status(context.Background(), "hyg0")
	if err != nil {
		t.Fatal(err)
	}
	if statusAfter.Peers[0].PersistentKeepaliveNS != (25 * time.Second).Nanoseconds() {
		t.Fatalf("keepalive not updated after reload: %+v", statusAfter.Peers[0])
	}

	// Reload invalid config must return error synchronously without tearing down runtime.
	if err := os.WriteFile(confPath, []byte("[Interface]\nMTU = 999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := client.Reload(context.Background(), "hyg0"); err == nil {
		t.Fatal("expected error reloading invalid config")
	}

	// Synchronous shutdown via control socket must close core device, signal ShutdownRequested,
	// and unlink socket without self-deadlock.
	if err := client.Shutdown(context.Background(), "hyg0"); err != nil {
		t.Fatalf("Shutdown over control socket failed: %v", err)
	}
	select {
	case <-rt.ShutdownRequested():
	case <-time.After(time.Second):
		t.Fatal("ShutdownRequested was not signaled")
	}
	if !fakeDev.closed {
		t.Fatal("expected core device to be closed before Shutdown returned")
	}
	if ifacesAfter, err := client.ListInterfaces(); err != nil || len(ifacesAfter) != 0 {
		t.Fatalf("interfaces still visible after Shutdown: %v, %v", ifacesAfter, err)
	}
	if err := rt.Close(); err != nil {
		t.Fatalf("subsequent Runtime.Close failed: %v", err)
	}
}

func TestControlServerRefusesNonSocketAndCleansStaleSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX socket file semantics test")
	}
	ctlDir := shortControlTempDir(t)
	regPath := filepath.Join(ctlDir, "hyg0.sock")
	if err := os.WriteFile(regPath, []byte("not-a-socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareControlServer(ctlDir, "hyg0", ControlHandler{Interface: "hyg0"}); err == nil {
		t.Fatal("expected PrepareControlServer to refuse overwriting a regular file")
	}
	_ = os.Remove(regPath)

	// Create and abandon a raw unix socket listener + release its kernel lock
	// without unlinking to simulate SIGKILL crash residue.
	staleSrv, err := PrepareControlServer(ctlDir, "hyg0", ControlHandler{Interface: "hyg0"})
	if err != nil {
		t.Fatal(err)
	}
	_ = staleSrv.listener.Close()
	staleSrv.ReleaseLock()
	if _, err := os.Lstat(regPath); err != nil {
		t.Fatalf("expected stale socket file to remain on disk: %v", err)
	}

	recovered, err := PrepareControlServer(ctlDir, "hyg0", ControlHandler{Interface: "hyg0"})
	if err != nil {
		t.Fatalf("expected stale socket to be replaced cleanly, got: %v", err)
	}
	defer recovered.Close(context.Background())
}

type HookRunnerFunc func(ctx context.Context, stage HookStage, index int, command, ifaceName string) error

func (f HookRunnerFunc) RunHook(ctx context.Context, stage HookStage, index int, command, ifaceName string) error {
	return f(ctx, stage, index, command, ifaceName)
}

type forwardingFakeDevice struct {
	*fakeRuntimeDevice
	mgr transport.Manager
	gen uint64
}

func (d *forwardingFakeDevice) Up() error {
	if err := d.fakeRuntimeDevice.Up(); err != nil {
		return err
	}
	d.gen++
	return d.mgr.Start(context.Background(), transport.DeviceConfig{
		MaxInnerPacketSize: 1280,
		TUNBatchSize:       32,
		RunGeneration:      d.gen,
	})
}

func (d *forwardingFakeDevice) Down() error {
	_ = d.mgr.Stop()
	return d.fakeRuntimeDevice.Down()
}

func (d *forwardingFakeDevice) AddPeer(id transport.PeerID, cfg device.RawPeerConfig) error {
	if err := d.fakeRuntimeDevice.AddPeer(id, cfg); err != nil {
		return err
	}
	return d.mgr.AddPeer(id, transport.PeerConfig{TxQueueBytes: cfg.Transport.TxQueueBytes, Incarnation: 1})
}

func (d *forwardingFakeDevice) RemovePeer(id transport.PeerID) error {
	_ = d.mgr.RemovePeer(id)
	return d.fakeRuntimeDevice.RemovePeer(id)
}

func (d *forwardingFakeDevice) Close() error {
	mgrErr := d.mgr.Close()
	devErr := d.fakeRuntimeDevice.Close()
	return errors.Join(devErr, mgrErr)
}
