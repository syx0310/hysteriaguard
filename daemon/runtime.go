// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/config"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/transport"
	"golang.zx2c4.com/wireguard/transport/hysteria"
	"golang.zx2c4.com/wireguard/tun"
)

const metricsShutdownTimeout = 5 * time.Second

var ErrReloadRollbackFailed = errors.New("configuration reload rollback failed")

type RuntimeManager interface {
	transport.Manager
	ReloadConfig(*config.ResolvedConfig) error
	Metrics() *hysteria.Metrics
}

type RuntimeDevice interface {
	Up() error
	Down() error
	AddPeer(transport.PeerID, device.RawPeerConfig) error
	UpdatePeer(transport.PeerID, device.RawPeerConfig) error
	RemovePeer(transport.PeerID) error
	Close() error
}

type Dependencies struct {
	LoadResolved       func(string, config.ResolveOptions) (*config.ResolvedConfig, error)
	NewManager         func(*config.ResolvedConfig, hysteria.Options) (RuntimeManager, error)
	CreateTUN          func(string, int) (tun.Device, error)
	NewDevice          func(tun.Device, transport.Manager, *device.Logger, device.RawDeviceConfig) (RuntimeDevice, error)
	ConfigureInterface func(context.Context, string, []netip.Prefix, int) error
	Listen             ListenFunc
	SubscribeSignals   func() (<-chan os.Signal, func())
}

type Builder struct {
	Dependencies   Dependencies
	ResolveOptions config.ResolveOptions
	ManagerOptions hysteria.Options
	Logger         *slog.Logger
	Verbose        bool
}

type deployment struct {
	resolved       *config.ResolvedConfig
	peers          PeerCatalog
	metricsAddress string
}

type Runtime struct {
	opMu sync.Mutex

	builder     Builder
	configPath  string
	manager     RuntimeManager
	device      RuntimeDevice
	metrics     *hysteria.Metrics
	metricsHTTP *MetricsServer
	current     deployment
	actual      PeerCatalog
	errors      chan error

	closeOnce sync.Once
	closeErr  error
	closed    chan struct{}
	serviceWG sync.WaitGroup
}

func (b Builder) withDefaults() Builder {
	if b.Logger == nil {
		b.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	if b.Dependencies.LoadResolved == nil {
		b.Dependencies.LoadResolved = config.LoadFileAndResolve
	}
	if b.Dependencies.NewManager == nil {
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
	if b.Dependencies.ConfigureInterface == nil {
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

func (b Builder) preflight(next deployment) error {
	interfaceConfig := next.resolved.Interface()
	if _, err := InterfaceCommands(runtime.GOOS, interfaceConfig.Name(), interfaceConfig.Addresses(), interfaceConfig.MTU()); err != nil {
		return err
	}
	options := b.ManagerOptions
	options.Metrics = hysteria.NewMetrics()
	if options.Logger == nil {
		options.Logger = b.Logger
	}
	manager, err := b.Dependencies.NewManager(next.resolved, options)
	if err != nil {
		if manager != nil {
			_ = manager.Close()
		}
		return err
	}
	if manager == nil {
		return errors.New("manager factory returned nil")
	}
	if err := manager.Close(); err != nil {
		return fmt.Errorf("close preflight manager: %w", err)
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
	if _, err := InterfaceCommands(runtime.GOOS, interfaceConfig.Name(), interfaceConfig.Addresses(), interfaceConfig.MTU()); err != nil {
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
		if manager != nil {
			_ = manager.Close()
		}
		return nil, fmt.Errorf("create QUIC manager: %w", err)
	}
	if manager == nil {
		return nil, errors.New("manager factory returned nil")
	}
	tunDevice, err := b.Dependencies.CreateTUN(interfaceConfig.Name(), interfaceConfig.MTU())
	if err != nil {
		if tunDevice != nil {
			_ = tunDevice.Close()
		}
		_ = manager.Close()
		return nil, fmt.Errorf("create TUN: %w", err)
	}
	if tunDevice == nil {
		_ = manager.Close()
		return nil, errors.New("TUN factory returned nil")
	}
	actualName, err := tunDevice.Name()
	if err != nil {
		_ = tunDevice.Close()
		_ = manager.Close()
		return nil, errors.New("query TUN name failed")
	}
	rawDevice, err := b.Dependencies.NewDevice(tunDevice, manager, newRawLogger(b.Logger, actualName, b.Verbose), device.RawDeviceConfig{
		MaxInnerPacketSize: interfaceConfig.MTU(),
		InboundQueueBytes:  next.resolved.Transport().InboundQueueBytes(),
		InterfaceAddresses: interfaceConfig.Addresses(),
	})
	if err != nil {
		if rawDevice != nil {
			_ = rawDevice.Close()
		} else {
			_ = tunDevice.Close()
			_ = manager.Close()
		}
		return nil, fmt.Errorf("create raw device: %w", err)
	}
	if rawDevice == nil {
		_ = tunDevice.Close()
		_ = manager.Close()
		return nil, errors.New("raw device factory returned nil")
	}
	actual := make(PeerCatalog, len(next.peers))
	for _, id := range sortedPeerIDs(next.peers) {
		peer := next.peers[id]
		if err := rawDevice.AddPeer(id, peer); err != nil {
			_ = rawDevice.Close()
			return nil, fmt.Errorf("add peer: %w", err)
		}
		actual[id] = cloneRawPeerConfig(peer)
	}
	metricsServer, err := PrepareMetricsServer(next.metricsAddress, metrics, b.Dependencies.Listen)
	if err != nil {
		_ = rawDevice.Close()
		return nil, err
	}
	if err := b.Dependencies.ConfigureInterface(ctx, actualName, interfaceConfig.Addresses(), interfaceConfig.MTU()); err != nil {
		closeMetricsServer(metricsServer)
		_ = rawDevice.Close()
		return nil, err
	}
	if err := rawDevice.Up(); err != nil {
		closeMetricsServer(metricsServer)
		_ = rawDevice.Close()
		return nil, fmt.Errorf("start raw device: %w", err)
	}
	runtime := &Runtime{
		builder:     b,
		configPath:  path,
		manager:     manager,
		device:      rawDevice,
		metrics:     metrics,
		metricsHTTP: metricsServer,
		current:     next,
		actual:      actual,
		errors:      make(chan error, 1),
		closed:      make(chan struct{}),
	}
	if metricsServer != nil {
		metricsServer.Start()
		runtime.monitorMetrics(metricsServer)
	}
	b.Logger.Info("HysteriaGuard started", "interface", actualName, "peers", len(actual))
	return runtime, nil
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
	if next.resolved.Fingerprint() == r.current.resolved.Fingerprint() {
		return nil
	}
	if err := r.builder.preflight(next); err != nil {
		return fmt.Errorf("reload preflight: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	metricsChanged := next.metricsAddress != r.current.metricsAddress
	var nextMetrics *MetricsServer
	if metricsChanged {
		nextMetrics, err = PrepareMetricsServer(next.metricsAddress, r.metrics, r.builder.Dependencies.Listen)
		if err != nil {
			return err
		}
	}
	return r.applyDeployment(ctx, next, nextMetrics, metricsChanged)
}

func (r *Runtime) applyDeployment(ctx context.Context, next deployment, nextMetrics *MetricsServer, metricsChanged bool) error {
	old := r.current
	if err := ctx.Err(); err != nil {
		closeMetricsServer(nextMetrics)
		return err
	}
	if err := r.device.Down(); err != nil {
		closeMetricsServer(nextMetrics)
		upErr := r.device.Up()
		return errors.Join(fmt.Errorf("stop raw device for reload: %w", err), wrapRollbackError(upErr))
	}
	if err := ctx.Err(); err != nil {
		closeMetricsServer(nextMetrics)
		upErr := r.device.Up()
		return errors.Join(err, wrapRollbackError(upErr))
	}
	if err := r.manager.ReloadConfig(next.resolved); err != nil {
		closeMetricsServer(nextMetrics)
		upErr := r.device.Up()
		return errors.Join(fmt.Errorf("reload manager configuration: %w", err), wrapRollbackError(upErr))
	}
	if err := ctx.Err(); err != nil {
		closeMetricsServer(nextMetrics)
		return errors.Join(err, wrapRollbackError(r.restore(context.Background(), old)))
	}
	if err := r.replaceAllPeers(next.peers); err != nil {
		closeMetricsServer(nextMetrics)
		rollbackErr := r.restore(ctx, old)
		return errors.Join(fmt.Errorf("replace peers: %w", err), wrapRollbackError(rollbackErr))
	}
	if err := ctx.Err(); err != nil {
		closeMetricsServer(nextMetrics)
		return errors.Join(err, wrapRollbackError(r.restore(context.Background(), old)))
	}
	if err := r.device.Up(); err != nil {
		closeMetricsServer(nextMetrics)
		rollbackErr := r.restore(ctx, old)
		return errors.Join(fmt.Errorf("restart raw device: %w", err), wrapRollbackError(rollbackErr))
	}
	r.current = next
	if metricsChanged {
		oldMetrics := r.metricsHTTP
		r.metricsHTTP = nextMetrics
		if nextMetrics != nil {
			nextMetrics.Start()
			r.monitorMetrics(nextMetrics)
		}
		if err := closeMetricsServer(oldMetrics); err != nil {
			r.reportRuntimeError(fmt.Errorf("close previous metrics server: %w", err))
		}
	}
	r.builder.Logger.Info("configuration reloaded", "peers", len(next.peers))
	return nil
}

func (r *Runtime) replaceAllPeers(target PeerCatalog) error {
	for _, id := range sortedPeerIDs(r.actual) {
		if err := r.device.RemovePeer(id); err != nil {
			return err
		}
		delete(r.actual, id)
	}
	for _, id := range sortedPeerIDs(target) {
		peer := target[id]
		if err := r.device.AddPeer(id, peer); err != nil {
			return err
		}
		r.actual[id] = cloneRawPeerConfig(peer)
	}
	return nil
}

func (r *Runtime) restore(_ context.Context, old deployment) error {
	var rollbackErr error
	// First remove identities that cannot exist in the old manager catalog.
	for _, id := range sortedPeerIDs(r.actual) {
		if _, wanted := old.peers[id]; wanted {
			continue
		}
		if err := r.device.RemovePeer(id); err != nil {
			rollbackErr = errors.Join(rollbackErr, fmt.Errorf("remove new peer: %w", err))
			continue
		}
		delete(r.actual, id)
	}
	if err := r.manager.ReloadConfig(old.resolved); err != nil {
		rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restore manager configuration: %w", err))
	}
	for _, id := range sortedPeerIDs(r.actual) {
		peer, wanted := old.peers[id]
		if !wanted {
			if err := r.device.RemovePeer(id); err != nil {
				rollbackErr = errors.Join(rollbackErr, fmt.Errorf("remove residual peer: %w", err))
				continue
			}
			delete(r.actual, id)
			continue
		}
		if err := r.device.UpdatePeer(id, peer); err != nil {
			rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restore peer: %w", err))
			continue
		}
		r.actual[id] = cloneRawPeerConfig(peer)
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
	if err := r.device.Up(); err != nil {
		rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restart old configuration: %w", err))
	}
	if rollbackErr == nil {
		r.current = old
	}
	return rollbackErr
}

func wrapRollbackError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrReloadRollbackFailed, err)
}

func closeMetricsServer(server *MetricsServer) error {
	if server == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), metricsShutdownTimeout)
	defer cancel()
	return server.Close(ctx)
}

func (r *Runtime) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		r.opMu.Lock()
		defer r.opMu.Unlock()
		r.closeErr = errors.Join(closeMetricsServer(r.metricsHTTP), r.device.Close())
		r.serviceWG.Wait()
		close(r.closed)
		close(r.errors)
	})
	<-r.closed
	return r.closeErr
}
