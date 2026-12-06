// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/device"
	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria"
	"github.com/syx0310/hysteriaguard/tun"
)

const metricsShutdownTimeout = 5 * time.Second

var (
	ErrReloadRollbackFailed  = errors.New("configuration reload rollback failed")
	ErrResourceCleanupFailed = errors.New("resource cleanup failed")
)

type RuntimeManager interface {
	transport.Manager
	ReloadConfig(*config.ResolvedConfig) error
	Metrics() *hysteria.Metrics
}

type RuntimeDevice interface {
	Up() error
	SetLocalAddresses([]netip.Prefix) error
	Down() error
	AddPeer(transport.PeerID, device.RawPeerConfig) error
	UpdatePeer(transport.PeerID, device.RawPeerConfig) error
	RemovePeer(transport.PeerID) error
	Close() error
}

func prepareRuntimeMetricsServer(address string, metrics *hysteria.Metrics, rawDevice RuntimeDevice, listen ListenFunc) (*MetricsServer, error) {
	rawMetrics, _ := rawDevice.(RawDeviceMetricsSource)
	return prepareMetricsServer(address, metricsExporter{transport: metrics, raw: rawMetrics}, listen)
}

type Dependencies struct {
	HookRunner           HookRunner
	LoadResolved         func(string, config.ResolveOptions) (*config.ResolvedConfig, error)
	NewManager           func(*config.ResolvedConfig, hysteria.Options) (RuntimeManager, error)
	CreateTUN            func(string, int) (tun.Device, error)
	NewDevice            func(tun.Device, transport.Manager, *device.Logger, device.RawDeviceConfig) (RuntimeDevice, error)
	ConfigureInterface   func(context.Context, string, []netip.Prefix, int) error
	LookupLocalAddresses func(string) ([]netip.Prefix, error)
	RouteManager         RouteManager
	Listen               ListenFunc
	SubscribeSignals     func() (<-chan os.Signal, func())
	Stdin                io.Reader
	Executable           func() (string, error)
}

type Builder struct {
	Dependencies          Dependencies
	ResolveOptions        config.ResolveOptions
	ManagerOptions        hysteria.Options
	Logger                *slog.Logger
	Verbose               bool
	ControlDir            string
	DisableControlSocket  bool
	defaultManagerFactory bool
	osConfigureInterface  bool
}

type deployment struct {
	resolved       *config.ResolvedConfig
	peers          PeerCatalog
	metricsAddress string
}

type Runtime struct {
	opMu sync.Mutex

	builder       Builder
	configPath    string
	interfaceName string
	startedAt     time.Time
	runCtx        context.Context
	runCancel     context.CancelFunc
	manager       RuntimeManager
	device        RuntimeDevice
	metrics       *hysteria.Metrics
	metricsHTTP   *MetricsServer
	controlHTTP   *ControlServer
	current       deployment
	deployed      atomic.Pointer[deployment]
	actual        PeerCatalog
	errors        chan error

	shutdownOnce  sync.Once
	shutdownCh    chan struct{}
	coreCloseOnce sync.Once
	coreCloseErr  error
	coreClosed    bool
	closeOnce     sync.Once
	closeErr      error
	closed        chan struct{}
	serviceWG     sync.WaitGroup
}

func (b Builder) withDefaults() Builder {
	if b.Logger == nil {
		b.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	if b.Dependencies.HookRunner == nil {
		b.Dependencies.HookRunner = ShellHookRunner{}
	}
	if b.Dependencies.LoadResolved == nil {
		b.Dependencies.LoadResolved = config.LoadFileAndResolve
	}
	if b.Dependencies.NewManager == nil {
		b.defaultManagerFactory = true
		b.Dependencies.NewManager = func(resolved *config.ResolvedConfig, options hysteria.Options) (RuntimeManager, error) {
			return hysteria.NewManager(resolved, options)
		}
	}
	if b.Dependencies.CreateTUN == nil {
		b.Dependencies.CreateTUN = tun.CreateTUN
	}
	if b.Dependencies.NewDevice == nil {
		b.Dependencies.NewDevice = func(tunDevice tun.Device, manager transport.Manager, logger *device.Logger, rawConfig device.RawDeviceConfig) (RuntimeDevice, error) {
			return device.NewRawDevice(tunDevice, manager, logger, rawConfig)
		}
	}
	if b.Dependencies.RouteManager == nil {
		if b.Dependencies.ConfigureInterface == nil {
			b.Dependencies.RouteManager = &OSRouteManager{Logger: b.Logger}
		} else {
			b.Dependencies.RouteManager = noopRouteManager{}
		}
	}
	if b.Dependencies.LookupLocalAddresses == nil {
		b.Dependencies.LookupLocalAddresses = interfaceAddresses
	}
	if b.Dependencies.ConfigureInterface == nil {
		b.osConfigureInterface = true
		configurator := OSInterfaceConfigurator{}
		b.Dependencies.ConfigureInterface = configurator.Configure
	}
	if b.Dependencies.Listen == nil {
		b.Dependencies.Listen = net.Listen
	}
	return b
}

func (b Builder) prepare(path string) (deployment, error) {
	resolved, err := b.Dependencies.LoadResolved(path, b.ResolveOptions)
	if err != nil {
		return deployment{}, err
	}
	peers, err := MapPeers(resolved)
	if err != nil {
		return deployment{}, err
	}
	return deployment{
		resolved:       resolved,
		peers:          peers,
		metricsAddress: resolved.Transport().MetricsListenAddress(),
	}, nil
}

func (b Builder) validateInterface(next deployment) error {
	interfaceConfig := next.resolved.Interface()
	if _, err := InterfaceCommands(runtime.GOOS, interfaceConfig.Name(), interfaceConfig.Addresses(), interfaceConfig.MTU()); err != nil {
		return err
	}
	return b.Dependencies.RouteManager.Validate(next.resolved)
}

func (b Builder) reloadPreflight(next deployment) error {
	if !b.defaultManagerFactory {
		return b.preflight(next)
	}
	if err := b.validateInterface(next); err != nil {
		return err
	}
	options := b.ManagerOptions
	if options.Logger == nil {
		options.Logger = b.Logger
	}
	return hysteria.ValidateConfig(next.resolved, options)
}

func (b Builder) preflight(next deployment) error {
	if err := b.validateInterface(next); err != nil {
		return err
	}
	options := b.ManagerOptions
	options.Metrics = hysteria.NewMetrics()
	if options.Logger == nil {
		options.Logger = b.Logger
	}
	manager, err := b.Dependencies.NewManager(next.resolved, options)
	if err != nil {
		return failWithCleanup(err, closeManager(manager))
	}
	if manager == nil {
		return errors.New("manager factory returned nil")
	}
	if err := manager.Close(); err != nil {
		return fmt.Errorf("close preflight manager: %w", wrapCleanupError(err))
	}
	return nil
}

// Check resolves credentials and exercises all pure policy and manager
// validation without creating a TUN, opening UDP, or binding metrics.
func (b Builder) Check(path string) error {
	b = b.withDefaults()
	next, err := b.prepare(path)
	if err != nil {
		return err
	}
	return b.preflight(next)
}

func (b Builder) Start(ctx context.Context, path string) (*Runtime, error) {
	b = b.withDefaults()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	next, err := b.prepare(path)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	interfaceConfig := next.resolved.Interface()
	if err := b.validateInterface(next); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	metrics := hysteria.NewMetrics()
	managerOptions := b.ManagerOptions
	managerOptions.Metrics = metrics
	if managerOptions.Logger == nil {
		managerOptions.Logger = b.Logger
	}
	manager, err := b.Dependencies.NewManager(next.resolved, managerOptions)
	if err != nil {
		return nil, failWithCleanup(fmt.Errorf("create QUIC manager: %w", err), closeManager(manager))
	}
	if manager == nil {
		return nil, errors.New("manager factory returned nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, failWithCleanup(err, closeManager(manager))
	}
	canonicalPath := path
	if abs, absErr := filepath.Abs(path); absErr == nil {
		canonicalPath = filepath.Clean(abs)
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	stopCtxForward := context.AfterFunc(ctx, runCancel)
	defer stopCtxForward()

	rt := &Runtime{
		builder:    b,
		configPath: canonicalPath,
		startedAt:  time.Now(),
		runCtx:     runCtx,
		runCancel:  runCancel,
		manager:    manager,
		metrics:    metrics,
		current:    next,
		errors:     make(chan error, 1),
		shutdownCh: make(chan struct{}),
		closed:     make(chan struct{}),
	}
	rt.publishDeployment(next)

	var controlServer *ControlServer
	if !isDynamicInterfaceName(runtime.GOOS, interfaceConfig.Name()) {
		var ctlErr error
		controlServer, ctlErr = b.prepareControl(interfaceConfig.Name(), rt)
		if ctlErr != nil {
			runCancel()
			return nil, failWithCleanup(ctlErr, closeManager(manager))
		}
	}

	if err := runHooks(ctx, b.Dependencies.HookRunner, PreUp, interfaceConfig.PreUp(), interfaceConfig.Name()); err != nil {
		runCancel()
		mgrErr := closeManager(manager)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(err, errors.Join(mgrErr, ctlErr))
	}
	if err := ctx.Err(); err != nil {
		runCancel()
		mgrErr := closeManager(manager)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(err, errors.Join(mgrErr, ctlErr))
	}
	tunDevice, err := b.Dependencies.CreateTUN(interfaceConfig.Name(), interfaceConfig.MTU())
	if err != nil {
		runCancel()
		devErr := closeTUNAndManager(tunDevice, manager)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(fmt.Errorf("create TUN: %w", err), errors.Join(devErr, ctlErr))
	}
	if tunDevice == nil {
		runCancel()
		mgrErr := closeManager(manager)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(errors.New("TUN factory returned nil"), errors.Join(mgrErr, ctlErr))
	}
	if err := ctx.Err(); err != nil {
		runCancel()
		devErr := closeTUNAndManager(tunDevice, manager)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(err, errors.Join(devErr, ctlErr))
	}
	actualName, err := tunDevice.Name()
	if err != nil {
		runCancel()
		devErr := closeTUNAndManager(tunDevice, manager)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(errors.New("query TUN name failed"), errors.Join(devErr, ctlErr))
	}
	rt.interfaceName = actualName
	if controlServer != nil && actualName != interfaceConfig.Name() {
		_ = closeControlServer(controlServer)
		controlServer = nil
	}
	if controlServer == nil {
		controlServer, err = b.prepareControl(actualName, rt)
		if err != nil {
			runCancel()
			return nil, failWithCleanup(err, closeTUNAndManager(tunDevice, manager))
		}
	}
	rt.controlHTTP = controlServer
	if err := ctx.Err(); err != nil {
		runCancel()
		devErr := closeTUNAndManager(tunDevice, manager)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(err, errors.Join(devErr, ctlErr))
	}
	rawDevice, err := b.Dependencies.NewDevice(tunDevice, manager, newRawLogger(b.Logger, actualName, b.Verbose), device.RawDeviceConfig{
		MaxInnerPacketSize: interfaceConfig.MTU(),
		InboundQueueBytes:  next.resolved.Transport().InboundQueueBytes(),
		InterfaceAddresses: interfaceConfig.Addresses(),
		ManagedStart:       true,
	})
	if err != nil {
		runCancel()
		if rawDevice != nil {
			// A returned RawDevice has taken ownership of both TUN and Manager.
			rawErr := rawDevice.Close()
			ctlErr := closeControlServer(controlServer)
			return nil, failWithCleanup(fmt.Errorf("create raw device: %w", err), errors.Join(rawErr, ctlErr))
		}
		devErr := closeTUNAndManager(tunDevice, manager)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(fmt.Errorf("create raw device: %w", err), errors.Join(devErr, ctlErr))
	}
	if rawDevice == nil {
		runCancel()
		devErr := closeTUNAndManager(tunDevice, manager)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(errors.New("raw device factory returned nil"), errors.Join(devErr, ctlErr))
	}
	rt.device = rawDevice
	if err := ctx.Err(); err != nil {
		runCancel()
		rawErr := rawDevice.Close()
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(err, errors.Join(rawErr, ctlErr))
	}
	actual := make(PeerCatalog, len(next.peers))
	for _, id := range sortedPeerIDs(next.peers) {
		if err := ctx.Err(); err != nil {
			runCancel()
			rawErr := rawDevice.Close()
			ctlErr := closeControlServer(controlServer)
			return nil, failWithCleanup(err, errors.Join(rawErr, ctlErr))
		}
		peer := next.peers[id]
		if err := rawDevice.AddPeer(id, peer); err != nil {
			runCancel()
			rawErr := rawDevice.Close()
			ctlErr := closeControlServer(controlServer)
			return nil, failWithCleanup(fmt.Errorf("add peer: %w", err), errors.Join(rawErr, ctlErr))
		}
		actual[id] = cloneRawPeerConfig(peer)
	}
	rt.actual = actual
	if err := ctx.Err(); err != nil {
		runCancel()
		rawErr := rawDevice.Close()
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(err, errors.Join(rawErr, ctlErr))
	}
	metricsServer, err := prepareRuntimeMetricsServer(next.metricsAddress, metrics, rawDevice, b.Dependencies.Listen)
	if err != nil {
		runCancel()
		rawErr := rawDevice.Close()
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(err, errors.Join(rawErr, ctlErr))
	}
	rt.metricsHTTP = metricsServer
	if err := ctx.Err(); err != nil {
		runCancel()
		devErr := closeRawAndMetrics(rawDevice, metricsServer)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(err, errors.Join(devErr, ctlErr))
	}
	if err := b.Dependencies.ConfigureInterface(ctx, actualName, interfaceConfig.Addresses(), interfaceConfig.MTU()); err != nil {
		runCancel()
		devErr := closeRawAndMetrics(rawDevice, metricsServer)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(err, errors.Join(devErr, ctlErr))
	}
	if err := ctx.Err(); err != nil {
		runCancel()
		devErr := closeRawAndMetrics(rawDevice, metricsServer)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(err, errors.Join(devErr, ctlErr))
	}
	routes := b.Dependencies.RouteManager
	if _, err := routes.Apply(ctx, actualName, next.resolved, manager.SetMark); err != nil {
		runCancel()
		devErr := closeRoutesAndDevice(routes, rawDevice, metricsServer)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(fmt.Errorf("apply routes: %w", err), errors.Join(devErr, ctlErr))
	}
	if err := ctx.Err(); err != nil {
		runCancel()
		devErr := closeRoutesAndDevice(routes, rawDevice, metricsServer)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(err, errors.Join(devErr, ctlErr))
	}
	if err := rawDevice.Up(); err != nil {
		runCancel()
		devErr := closeRoutesAndDevice(routes, rawDevice, metricsServer)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(fmt.Errorf("start raw device: %w", err), errors.Join(devErr, ctlErr))
	}
	err = runHooks(ctx, b.Dependencies.HookRunner, PostUp, interfaceConfig.PostUp(), actualName)
	if err == nil && ctx.Err() == nil {
		addresses, lookupErr := b.Dependencies.LookupLocalAddresses(actualName)
		if lookupErr == nil && len(addresses) > 0 {
			lookupErr = rawDevice.SetLocalAddresses(addresses)
		}
		if lookupErr != nil {
			b.Logger.Warn("could not refresh local ICMP source addresses", "interface", actualName, "error", lookupErr)
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		runCancel()
		hookStopErr := stopWithHooks(b.Dependencies.HookRunner, interfaceConfig, actualName, routes, rawDevice, metricsServer)
		ctlErr := closeControlServer(controlServer)
		return nil, failWithCleanup(err, errors.Join(hookStopErr, ctlErr))
	}
	if metricsServer != nil {
		metricsServer.Start()
		rt.monitorMetrics(metricsServer)
	}
	if controlServer != nil {
		controlServer.Start()
		rt.monitorControl(controlServer)
	}
	b.Logger.Info("hyg started", "interface", actualName, "peers", len(actual))
	return rt, nil
}

func newRawLogger(logger *slog.Logger, interfaceName string, verbose bool) *device.Logger {
	rawLogger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	if logger == nil {
		return rawLogger
	}
	rawLogger.Errorf = func(format string, arguments ...any) {
		logger.Error(fmt.Sprintf(format, arguments...), "interface", interfaceName)
	}
	if verbose {
		rawLogger.Verbosef = func(format string, arguments ...any) {
			logger.Debug(fmt.Sprintf(format, arguments...), "interface", interfaceName)
		}
	}
	return rawLogger
}

func cloneRawPeerConfig(peer device.RawPeerConfig) device.RawPeerConfig {
	peer.OutboundRoutes = append([]netip.Prefix(nil), peer.OutboundRoutes...)
	peer.InboundSources = append([]netip.Prefix(nil), peer.InboundSources...)
	peer.InboundRoutes = append([]device.RawInboundRoute(nil), peer.InboundRoutes...)
	return peer
}

func isDynamicInterfaceName(goos, name string) bool {
	return (goos == "darwin" && name == "utun") || (goos == "openbsd" && name == "tun")
}

func (r *Runtime) publishDeployment(d deployment) {
	if r == nil {
		return
	}
	snap := d
	r.deployed.Store(&snap)
}

func (b Builder) prepareControl(actualName string, rt *Runtime) (*ControlServer, error) {
	if b.DisableControlSocket {
		return nil, nil
	}
	controlDir := strings.TrimSpace(b.ControlDir)
	if controlDir == "" {
		controlDir = strings.TrimSpace(os.Getenv("HYG_RUN_DIR"))
	}
	if controlDir == "" {
		// Synthetic unit tests inject a mock ConfigureInterface without root;
		// bind the default system /run/hyg directory automatically in OS mode.
		if !b.osConfigureInterface {
			return nil, nil
		}
		controlDir = DefaultControlDir()
	}
	return PrepareControlServer(controlDir, actualName, ControlHandler{
		Interface: actualName,
		Status:    rt.Status,
		Reload:    rt.reloadFromControl,
		Reresolve: rt.ReresolvePeers,
		Shutdown:  rt.shutdownFromControl,
	})
}

func (r *Runtime) monitorControl(server *ControlServer) {
	r.serviceWG.Add(1)
	go func() {
		defer r.serviceWG.Done()
		for err := range server.Errors() {
			if err == nil {
				continue
			}
			r.reportRuntimeError(fmt.Errorf("control server failed: %w", err))
		}
	}()
}

func (r *Runtime) InterfaceName() string {
	if r == nil {
		return ""
	}
	return r.interfaceName
}

func (r *Runtime) ShutdownRequested() <-chan struct{} {
	if r == nil {
		return nil
	}
	return r.shutdownCh
}

func (r *Runtime) monitorMetrics(server *MetricsServer) {
	r.serviceWG.Add(1)
	go func() {
		defer r.serviceWG.Done()
		for err := range server.Errors() {
			if err == nil {
				continue
			}
			r.reportRuntimeError(fmt.Errorf("metrics server failed: %w", err))
		}
	}()
}

func (r *Runtime) reportRuntimeError(err error) {
	if r == nil || err == nil {
		return
	}
	if r.builder.Logger != nil {
		r.builder.Logger.Warn("runtime service error", "error", err)
	}
	select {
	case r.errors <- err:
	default:
	}
}

func (r *Runtime) Errors() <-chan error {
	if r == nil {
		return nil
	}
	return r.errors
}

func (r *Runtime) Reload(ctx context.Context) error {
	if r == nil {
		return errors.New("nil runtime")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r.opMu.Lock()
	defer r.opMu.Unlock()
	if r.coreClosed {
		return transport.ErrClosed
	}
	select {
	case <-r.closed:
		return transport.ErrClosed
	default:
	}
	next, err := r.builder.prepare(r.configPath)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateReloadRuntimeCompatibility(r.current.resolved, next.resolved); err != nil {
		return err
	}
	if next.resolved.Fingerprint() == r.current.resolved.Fingerprint() {
		return nil
	}
	if err := r.builder.reloadPreflight(next); err != nil {
		return fmt.Errorf("reload preflight: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	metricsChanged := next.metricsAddress != r.current.metricsAddress
	if !metricsChanged && r.current.resolved != nil && r.current.resolved.EqualExceptKeepAlive(next.resolved) {
		if err := r.manager.ReloadConfig(next.resolved); err != nil {
			return fmt.Errorf("reload manager configuration: %w", err)
		}
		r.current = next
		r.publishDeployment(next)
		r.builder.Logger.Info("configuration reloaded", "peers", len(next.peers))
		return nil
	}
	var nextMetrics *MetricsServer
	if metricsChanged {
		nextMetrics, err = prepareRuntimeMetricsServer(next.metricsAddress, r.metrics, r.device, r.builder.Dependencies.Listen)
		if err != nil {
			return err
		}
	}
	return r.applyDeployment(ctx, next, nextMetrics, metricsChanged)
}

func (r *Runtime) applyDeployment(ctx context.Context, next deployment, nextMetrics *MetricsServer, metricsChanged bool) error {
	old := r.current
	if err := ctx.Err(); err != nil {
		return failReload(err, closeMetricsServer(nextMetrics), nil)
	}
	if err := r.device.Down(); err != nil {
		return failReload(fmt.Errorf("stop raw device for reload: %w", err), closeMetricsServer(nextMetrics), r.device.Up())
	}
	if err := ctx.Err(); err != nil {
		return failReload(err, closeMetricsServer(nextMetrics), r.device.Up())
	}
	if err := r.manager.ReloadConfig(next.resolved); err != nil {
		return failReload(fmt.Errorf("reload manager configuration: %w", err), closeMetricsServer(nextMetrics), r.device.Up())
	}
	if err := ctx.Err(); err != nil {
		return failReload(err, closeMetricsServer(nextMetrics), r.restore(old, nil))
	}
	if err := r.replaceAllPeers(ctx, next.peers); err != nil {
		return failReload(fmt.Errorf("replace peers: %w", err), closeMetricsServer(nextMetrics), r.restore(old, nil))
	}
	if err := ctx.Err(); err != nil {
		return failReload(err, closeMetricsServer(nextMetrics), r.restore(old, nil))
	}
	undoRoutes, err := r.builder.Dependencies.RouteManager.Apply(ctx, r.interfaceName, next.resolved, r.manager.SetMark)
	if err != nil {
		return failReload(fmt.Errorf("reload routes: %w", err), closeMetricsServer(nextMetrics), r.restore(old, nil))
	}
	if err := ctx.Err(); err != nil {
		return failReload(err, closeMetricsServer(nextMetrics), r.restore(old, undoRoutes))
	}
	if err := r.device.Up(); err != nil {
		return failReload(fmt.Errorf("restart raw device: %w", err), closeMetricsServer(nextMetrics), r.restore(old, undoRoutes))
	}
	r.current = next
	r.publishDeployment(next)
	if metricsChanged {
		oldMetrics := r.metricsHTTP
		r.metricsHTTP = nextMetrics
		if nextMetrics != nil {
			nextMetrics.Start()
			r.monitorMetrics(nextMetrics)
		}
		if err := closeMetricsServer(oldMetrics); err != nil {
			r.reportRuntimeError(fmt.Errorf("close previous metrics server: %w", wrapCleanupError(err)))
		}
	}
	r.builder.Logger.Info("configuration reloaded", "peers", len(next.peers))
	return nil
}

func (r *Runtime) replaceAllPeers(ctx context.Context, target PeerCatalog) error {
	for _, id := range sortedPeerIDs(r.actual) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := r.device.RemovePeer(id); err != nil {
			return err
		}
		delete(r.actual, id)
	}
	for _, id := range sortedPeerIDs(target) {
		if err := ctx.Err(); err != nil {
			return err
		}
		peer := target[id]
		if err := r.device.AddPeer(id, peer); err != nil {
			return err
		}
		r.actual[id] = cloneRawPeerConfig(peer)
	}
	return ctx.Err()
}

func validateReloadRuntimeCompatibility(current, next *config.ResolvedConfig) error {
	if current == nil || next == nil {
		return nil
	}
	if current.Interface().Name() != next.Interface().Name() {
		return fmt.Errorf("%w: Interface.Name changed", hysteria.ErrIncompatibleReload)
	}
	if current.Interface().Table() != next.Interface().Table() {
		return fmt.Errorf("%w: Interface.Table changed", hysteria.ErrIncompatibleReload)
	}
	if current.Interface().MTU() != next.Interface().MTU() {
		return fmt.Errorf("%w: Interface.MTU changed", hysteria.ErrIncompatibleReload)
	}
	if !sameAddressPrefixSet(current.Interface().Addresses(), next.Interface().Addresses()) {
		return fmt.Errorf("%w: Interface.Address changed", hysteria.ErrIncompatibleReload)
	}
	if current.Transport().InboundQueueBytes() != next.Transport().InboundQueueBytes() {
		return fmt.Errorf("%w: Transport.InboundQueueBytes changed", hysteria.ErrIncompatibleReload)
	}
	return nil
}

func sameAddressPrefixSet(first, second []netip.Prefix) bool {
	if len(first) != len(second) {
		return false
	}
	remaining := make(map[netip.Prefix]int, len(first))
	for _, prefix := range first {
		remaining[prefix]++
	}
	for _, prefix := range second {
		count := remaining[prefix]
		if count == 0 {
			return false
		}
		if count == 1 {
			delete(remaining, prefix)
		} else {
			remaining[prefix] = count - 1
		}
	}
	return len(remaining) == 0
}

func (r *Runtime) restore(old deployment, undoRoutes func() error) error {
	// Rollback is intentionally not context-bound: once the forward mutation
	// starts, restoring a coherent stopped catalog takes priority over timeout.
	var rollbackErr error
	// Remove all currently installed peers before restoring old peers so
	// prefix swaps or moves between surviving peers never trigger route conflicts.
	for _, id := range sortedPeerIDs(r.actual) {
		if err := r.device.RemovePeer(id); err != nil {
			rollbackErr = errors.Join(rollbackErr, fmt.Errorf("remove peer during rollback: %w", err))
			continue
		}
		delete(r.actual, id)
	}
	if err := r.manager.ReloadConfig(old.resolved); err != nil {
		rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restore manager configuration: %w", err))
	}
	for _, id := range sortedPeerIDs(old.peers) {
		if _, exists := r.actual[id]; exists {
			continue
		}
		peer := old.peers[id]
		if err := r.device.AddPeer(id, peer); err != nil {
			rollbackErr = errors.Join(rollbackErr, fmt.Errorf("re-add old peer: %w", err))
			continue
		}
		r.actual[id] = cloneRawPeerConfig(peer)
	}
	if undoRoutes != nil {
		if err := undoRoutes(); err != nil {
			rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restore routes: %w", err))
		}
	}
	if rollbackErr == nil {
		if err := r.device.Up(); err != nil {
			rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restart old configuration: %w", err))
		}
	}
	if rollbackErr == nil {
		r.current = old
		r.publishDeployment(old)
	}
	return rollbackErr
}

func wrapRollbackError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrReloadRollbackFailed, err)
}

func wrapCleanupError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrResourceCleanupFailed, err)
}

func failWithCleanup(primary, cleanup error) error {
	return errors.Join(primary, wrapCleanupError(cleanup))
}

func failReload(primary, cleanup, rollback error) error {
	return errors.Join(primary, wrapCleanupError(cleanup), wrapRollbackError(rollback))
}

func closeManager(manager RuntimeManager) error {
	if manager == nil {
		return nil
	}
	return manager.Close()
}

func closeTUNAndManager(tunDevice tun.Device, manager RuntimeManager) error {
	var tunErr error
	if tunDevice != nil {
		tunErr = tunDevice.Close()
	}
	return errors.Join(tunErr, closeManager(manager))
}

func closeRawAndMetrics(rawDevice RuntimeDevice, metrics *MetricsServer) error {
	metricsErr := closeMetricsServer(metrics)
	var rawErr error
	if rawDevice != nil {
		rawErr = rawDevice.Close()
	}
	return errors.Join(metricsErr, rawErr)
}

func closeRoutesAndDevice(routes RouteManager, raw RuntimeDevice, metrics *MetricsServer) error {
	routeErr := routes.Cleanup(context.Background())
	return errors.Join(routeErr, closeRawAndMetrics(raw, metrics))
}

// Rollback and shutdown get a fresh context so canceled startup or reload
// work cannot suppress teardown. Each shell command has its own deadline.
func stopWithHooks(runner HookRunner, iface config.ResolvedInterface, name string, routes RouteManager, raw RuntimeDevice, metrics *MetricsServer) error {
	ctx := context.Background()
	before := runHooks(ctx, runner, PreDown, iface.PreDown(), name)
	closed := closeRoutesAndDevice(routes, raw, metrics)
	after := runHooks(ctx, runner, PostDown, iface.PostDown(), name)
	return errors.Join(before, closed, after)
}

func closeMetricsServer(server *MetricsServer) error {
	if server == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), metricsShutdownTimeout)
	defer cancel()
	return server.Close(ctx)
}

func closeControlServer(server *ControlServer) error {
	if server == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), controlCloseTimeout)
	defer cancel()
	return server.Close(ctx)
}

func (r *Runtime) closeCore() error {
	r.coreCloseOnce.Do(func() {
		if r.runCancel != nil {
			r.runCancel()
		}
		r.opMu.Lock()
		defer r.opMu.Unlock()
		r.coreClosed = true
		r.coreCloseErr = stopWithHooks(
			r.builder.Dependencies.HookRunner,
			r.current.resolved.Interface(),
			r.interfaceName,
			r.builder.Dependencies.RouteManager,
			r.device,
			r.metricsHTTP,
		)
	})
	return r.coreCloseErr
}

func (r *Runtime) shutdownFromControl(_ context.Context) error {
	err := r.closeCore()
	r.signalShutdown()
	return err
}

func (r *Runtime) signalShutdown() {
	r.shutdownOnce.Do(func() {
		if r.shutdownCh != nil {
			close(r.shutdownCh)
		}
	})
}

func (r *Runtime) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		coreErr := r.closeCore()
		ctrlErr := closeControlServer(r.controlHTTP)
		r.serviceWG.Wait()
		r.closeErr = errors.Join(coreErr, wrapCleanupError(ctrlErr))
		r.signalShutdown()
		close(r.closed)
		close(r.errors)
	})
	<-r.closed
	return r.closeErr
}
