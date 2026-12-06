// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria"
)

const (
	controlMaxConnections = 32
	controlMaxConcurrent  = 8
	controlMaxHeaderBytes = 8 << 10
	controlMaxBodyBytes   = 64 << 10
	controlPingTimeout    = 500 * time.Millisecond
	controlCloseTimeout   = 5 * time.Second
	controlAuthHeader     = "X-Hyg-Auth"
)

var ErrInterfaceAlreadyActive = errors.New("interface is already active")

// RuntimeStatusSource is an optional RuntimeManager capability providing rich
// live QUIC, congestion, FEC, and DDNS peer snapshots.
type RuntimeStatusSource interface {
	StatusSnapshot() hysteria.ManagerStatusSnapshot
}

// RuntimeDDNSController is an optional RuntimeManager capability supporting
// on-demand hostname endpoint re-resolution.
type RuntimeDDNSController interface {
	ReresolvePeers(ctx context.Context, peerFilter string, force bool) ([]hysteria.DDNSReresolveResult, error)
}

// InterfaceStatus is the redacted JSON payload returned by GET /v1/status.
type InterfaceStatus struct {
	Interface     string                        `json:"interface"`
	ConfigPath    string                        `json:"config_path,omitempty"`
	Addresses     []string                      `json:"addresses,omitempty"`
	MTU           int                           `json:"mtu"`
	Table         string                        `json:"table"`
	ListenAddress string                        `json:"listen_address,omitempty"`
	ListenPort    uint16                        `json:"listen_port,omitempty"`
	FwMark        uint32                        `json:"fwmark"`
	Salamander    bool                          `json:"salamander"`
	DatagramGSO   bool                          `json:"datagram_gso"`
	DisablePMTUD  bool                          `json:"disable_pmtud"`
	IdleTimeoutNS int64                         `json:"idle_timeout_ns"`
	StartedAtNano int64                         `json:"started_at_unix_nano,omitempty"`
	AuthFailures  uint64                        `json:"auth_failures"`
	AuthLimited   uint64                        `json:"auth_limited"`
	Peers         []hysteria.PeerStatusSnapshot `json:"peers"`
}

type ReresolveRequest struct {
	Peer  string `json:"peer,omitempty"`
	Force bool   `json:"force,omitempty"`
}

type ReresolveResponse struct {
	Interface string                         `json:"interface"`
	Results   []hysteria.DDNSReresolveResult `json:"results"`
}

type controlActionResponse struct {
	OK        bool   `json:"ok"`
	Interface string `json:"interface,omitempty"`
	Error     string `json:"error,omitempty"`
}

type ControlHandler struct {
	Interface string
	Status    func() InterfaceStatus
	Reload    func(context.Context) error
	Reresolve func(context.Context, string, bool) ([]hysteria.DDNSReresolveResult, error)
	Shutdown  func(context.Context) error
}

type ControlServer struct {
	iface      string
	socketPath string
	cookiePath string
	authToken  string
	lock       *controlLock
	boundInfo  os.FileInfo
	cookieInfo os.FileInfo
	listener   net.Listener
	server     *http.Server
	errors     chan error

	start       sync.Once
	closeOnce   sync.Once
	unlinkOnce  sync.Once
	releaseOnce sync.Once
	closeErr    error
	started     bool
	mu          sync.Mutex
}

// DefaultControlDir returns the platform runtime directory used for local
// per-interface control sockets when HYG_RUN_DIR is unset.
func DefaultControlDir() string {
	if override := strings.TrimSpace(os.Getenv("HYG_RUN_DIR")); override != "" {
		return override
	}
	return defaultPlatformControlDir(runtime.GOOS)
}

func defaultPlatformControlDir(goos string) string {
	switch goos {
	case "linux":
		if info, err := os.Stat("/run"); err == nil && info.IsDir() {
			return "/run/hyg"
		}
		return "/var/run/hyg"
	case "windows":
		if pd := strings.TrimSpace(os.Getenv("ProgramData")); pd != "" {
			return filepath.Join(pd, "hyg", "run")
		}
		return filepath.Join(os.TempDir(), "hyg", "run")
	default:
		return "/var/run/hyg"
	}
}

func ControlSocketPath(controlDir, iface string) (string, error) {
	if err := config.ValidateInterfaceName(iface); err != nil {
		return "", err
	}
	dir := strings.TrimSpace(controlDir)
	if dir == "" {
		dir = DefaultControlDir()
	}
	return filepath.Join(dir, iface+".sock"), nil
}

func controlLockPath(sockPath string) string {
	return strings.TrimSuffix(sockPath, ".sock") + ".lock"
}

func controlCookiePath(sockPath string) string {
	return strings.TrimSuffix(sockPath, ".sock") + ".cookie"
}

func writeAuthCookieFile(path, token string) (os.FileInfo, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
			return nil, fmt.Errorf("refusing to overwrite non-regular cookie path %s", path)
		}
		_ = os.Remove(path)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create control auth cookie %s: %w", path, err)
	}
	if _, wErr := io.WriteString(f, token); wErr != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("write control auth cookie %s: %w", path, wErr)
	}
	info, statErr := f.Stat()
	if closeErr := f.Close(); closeErr != nil {
		_ = os.Remove(path)
		return nil, closeErr
	}
	if statErr != nil {
		_ = os.Remove(path)
		return nil, statErr
	}
	return info, nil
}

func PrepareControlServer(controlDir, iface string, handler ControlHandler) (*ControlServer, error) {
	sockPath, err := ControlSocketPath(controlDir, iface)
	if err != nil {
		return nil, fmt.Errorf("control socket path: %w", err)
	}
	parentDir := filepath.Dir(sockPath)
	if err := ensureTrustedControlDir(parentDir); err != nil {
		return nil, err
	}

	lock, err := acquireControlLock(controlLockPath(sockPath))
	if err != nil {
		if errors.Is(err, ErrInterfaceAlreadyActive) {
			return nil, fmt.Errorf("%w: %s (%s)", ErrInterfaceAlreadyActive, iface, sockPath)
		}
		return nil, err
	}
	cleanupLock := true
	defer func() {
		if cleanupLock {
			_ = lock.Release()
		}
	}()

	// Because we hold the exclusive per-interface kernel lock, any existing
	// socket at sockPath belongs to a dead instance; still refuse non-sockets.
	if info, statErr := os.Lstat(sockPath); statErr == nil {
		if info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().IsRegular() {
			return nil, fmt.Errorf("refusing to overwrite non-socket control path %s", sockPath)
		}
		if runtime.GOOS != "windows" && info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to overwrite non-socket control path %s", sockPath)
		}
		if rmErr := os.Remove(sockPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return nil, fmt.Errorf("remove stale control socket %s: %w", sockPath, rmErr)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect control socket %s: %w", sockPath, statErr)
	}

	authToken, err := config.GenerateToken(nil)
	if err != nil {
		return nil, fmt.Errorf("generate control token: %w", err)
	}
	cookiePath := controlCookiePath(sockPath)
	cookieInfo, err := writeAuthCookieFile(cookiePath, authToken)
	if err != nil {
		return nil, err
	}

	rawListener, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = os.Remove(cookiePath)
		return nil, fmt.Errorf("open control socket %s: %w", sockPath, err)
	}
	if ul, ok := rawListener.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	if runtime.GOOS != "windows" {
		if chmodErr := os.Chmod(sockPath, 0o600); chmodErr != nil {
			_ = rawListener.Close()
			_ = os.Remove(sockPath)
			_ = os.Remove(cookiePath)
			return nil, fmt.Errorf("chmod control socket %s: %w", sockPath, chmodErr)
		}
	}
	boundInfo, err := os.Lstat(sockPath)
	if err != nil {
		_ = rawListener.Close()
		_ = os.Remove(sockPath)
		_ = os.Remove(cookiePath)
		return nil, fmt.Errorf("stat bound control socket %s: %w", sockPath, err)
	}

	limited := newLimitedListener(rawListener, controlMaxConnections)
	semaphore := make(chan struct{}, controlMaxConcurrent)
	cs := &ControlServer{
		iface:      iface,
		socketPath: sockPath,
		cookiePath: cookiePath,
		authToken:  authToken,
		lock:       lock,
		boundInfo:  boundInfo,
		cookieInfo: cookieInfo,
		listener:   limited,
		errors:     make(chan error, 1),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/ping", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeControlError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeControlJSON(w, http.StatusOK, controlActionResponse{OK: true, Interface: iface})
	})
	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeControlError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if handler.Status == nil {
			writeControlError(w, http.StatusNotImplemented, "status is unavailable")
			return
		}
		writeControlJSON(w, http.StatusOK, handler.Status())
	})
	mux.HandleFunc("/v1/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeControlError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !rejectNonEmptyBody(w, r) {
			return
		}
		if handler.Reload == nil {
			writeControlError(w, http.StatusNotImplemented, "reload is unavailable")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), reloadTimeout)
		err := handler.Reload(ctx)
		cancel()
		if err != nil {
			status := http.StatusBadRequest
			if fatalReloadFailure(err) {
				status = http.StatusInternalServerError
			}
			writeControlError(w, status, err.Error())
			return
		}
		writeControlJSON(w, http.StatusOK, controlActionResponse{OK: true, Interface: iface})
	})
	mux.HandleFunc("/v1/reresolve", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeControlError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if handler.Reresolve == nil {
			writeControlError(w, http.StatusNotImplemented, "DDNS re-resolution is unavailable")
			return
		}
		var req ReresolveRequest
		if r.Body != nil {
			limitedBody := http.MaxBytesReader(w, r.Body, controlMaxBodyBytes)
			data, readErr := io.ReadAll(limitedBody)
			if readErr != nil {
				writeControlError(w, http.StatusBadRequest, "invalid or oversized request body")
				return
			}
			if len(strings.TrimSpace(string(data))) > 0 {
				if decErr := json.Unmarshal(data, &req); decErr != nil {
					writeControlError(w, http.StatusBadRequest, "invalid JSON payload")
					return
				}
			}
		}
		results, err := handler.Reresolve(r.Context(), req.Peer, req.Force)
		if err != nil {
			status := http.StatusBadRequest
			if !errors.Is(err, transport.ErrUnknownPeer) {
				status = http.StatusUnprocessableEntity
			}
			writeControlError(w, status, err.Error())
			return
		}
		writeControlJSON(w, http.StatusOK, ReresolveResponse{Interface: iface, Results: results})
	})
	mux.HandleFunc("/v1/shutdown", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeControlError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !rejectNonEmptyBody(w, r) {
			return
		}
		if handler.Shutdown == nil {
			writeControlError(w, http.StatusNotImplemented, "shutdown is unavailable")
			return
		}
		err := handler.Shutdown(r.Context())
		// Close listener, unlink our own socket/cookie, and release the lock
		// before writing the response so `hyg down && hyg up` never races on
		// either Unix or Windows.
		_ = cs.listener.Close()
		cs.UnlinkSocket()
		cs.ReleaseLock()
		if err != nil {
			writeControlError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeControlJSON(w, http.StatusOK, controlActionResponse{OK: true, Interface: iface})
	})

	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case semaphore <- struct{}{}:
			defer func() { <-semaphore }()
		default:
			writeControlError(w, http.StatusServiceUnavailable, "control server busy")
			return
		}
		supplied := r.Header.Get(controlAuthHeader)
		if len(supplied) != len(cs.authToken) || subtle.ConstantTimeCompare([]byte(supplied), []byte(cs.authToken)) != 1 {
			writeControlError(w, http.StatusUnauthorized, "unauthorized control client")
			return
		}
		mux.ServeHTTP(w, r)
	})

	cs.server = &http.Server{
		Handler:           wrapped,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    controlMaxHeaderBytes,
	}
	cleanupLock = false
	return cs, nil
}

func rejectNonEmptyBody(w http.ResponseWriter, r *http.Request) bool {
	if r.Body == nil {
		return true
	}
	limited := http.MaxBytesReader(w, r.Body, controlMaxBodyBytes)
	data, err := io.ReadAll(limited)
	if err != nil || len(strings.TrimSpace(string(data))) > 0 {
		writeControlError(w, http.StatusBadRequest, "unexpected request body")
		return false
	}
	return true
}

func writeControlJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(payload)
}

func writeControlError(w http.ResponseWriter, status int, msg string) {
	writeControlJSON(w, status, controlActionResponse{OK: false, Error: msg})
}

func (s *ControlServer) SocketPath() string {
	if s == nil {
		return ""
	}
	return s.socketPath
}

func (s *ControlServer) UnlinkSocket() {
	if s == nil {
		return
	}
	s.unlinkOnce.Do(func() {
		if s.cookiePath != "" {
			if curCookie, err := os.Lstat(s.cookiePath); err == nil {
				if s.cookieInfo == nil || os.SameFile(s.cookieInfo, curCookie) {
					_ = os.Remove(s.cookiePath)
				}
			}
		}
		if s.socketPath != "" {
			if curSock, err := os.Lstat(s.socketPath); err == nil {
				if s.boundInfo == nil || os.SameFile(s.boundInfo, curSock) {
					_ = os.Remove(s.socketPath)
				}
			}
		}
	})
}

func (s *ControlServer) ReleaseLock() {
	if s == nil {
		return
	}
	s.releaseOnce.Do(func() {
		if s.lock != nil {
			_ = s.lock.Release()
		}
	})
}

func (s *ControlServer) Start() {
	if s == nil {
		return
	}
	s.start.Do(func() {
		s.mu.Lock()
		s.started = true
		s.mu.Unlock()
		go func() {
			err := s.server.Serve(s.listener)
			if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				s.errors <- err
			}
			close(s.errors)
		}()
	})
}

func (s *ControlServer) Errors() <-chan error {
	if s == nil {
		return nil
	}
	return s.errors
}

func (s *ControlServer) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		defer s.ReleaseLock()
		s.UnlinkSocket()
		s.mu.Lock()
		started := s.started
		s.mu.Unlock()
		if started {
			shutdownErr := s.server.Shutdown(ctx)
			if shutdownErr != nil {
				closeErr := s.server.Close()
				if errors.Is(closeErr, http.ErrServerClosed) || errors.Is(closeErr, net.ErrClosed) {
					closeErr = nil
				}
				if closeErr != nil {
					s.closeErr = errors.Join(shutdownErr, closeErr)
				} else if !errors.Is(shutdownErr, context.DeadlineExceeded) && !errors.Is(shutdownErr, context.Canceled) {
					s.closeErr = shutdownErr
				}
			}
			return
		}
		closeErr := s.listener.Close()
		if errors.Is(closeErr, net.ErrClosed) {
			closeErr = nil
		}
		s.closeErr = closeErr
	})
	return s.closeErr
}

// Status returns a lock-free snapshot of the currently deployed configuration
// and live peer metrics so hooks (PostUp/PreDown/PostDown) and concurrent
// reloads never block status queries or combine mismatched deployments.
func (r *Runtime) Status() InterfaceStatus {
	if r == nil {
		return InterfaceStatus{}
	}
	dep := r.deployed.Load()
	var resolved *config.ResolvedConfig
	if dep != nil {
		resolved = dep.resolved
	}
	ifaceName := r.interfaceName
	cfgPath := r.configPath
	startedAt := r.startedAt
	manager := r.manager
	metrics := r.metrics

	var status InterfaceStatus
	status.Interface = ifaceName
	status.ConfigPath = cfgPath
	if !startedAt.IsZero() {
		status.StartedAtNano = startedAt.UnixNano()
	}
	if resolved != nil {
		ic := resolved.Interface()
		tr := resolved.Transport()
		addrs := ic.Addresses()
		status.Addresses = make([]string, len(addrs))
		for i, p := range addrs {
			status.Addresses[i] = p.String()
		}
		status.MTU = ic.MTU()
		status.Table = ic.Table()
		if la := ic.ListenAddress(); la.Port() != 0 {
			status.ListenAddress = la.String()
			status.ListenPort = la.Port()
		}
		status.FwMark = ic.FwMark()
		status.Salamander = ic.HasSalamander()
		status.DatagramGSO = tr.DatagramGSO()
		status.DisablePMTUD = tr.DisablePMTUD()
		status.IdleTimeoutNS = tr.IdleTimeout().Nanoseconds()
	}

	if source, ok := manager.(RuntimeStatusSource); ok {
		ms := source.StatusSnapshot()
		if ms.ListenAddress != "" {
			status.ListenAddress = ms.ListenAddress
			status.ListenPort = ms.ListenPort
		}
		status.FwMark = ms.FwMark
		status.DatagramGSO = ms.DatagramGSO
		status.DisablePMTUD = ms.DisablePMTUD
		status.IdleTimeoutNS = ms.IdleTimeoutNS
		status.AuthFailures = ms.AuthFailures
		status.AuthLimited = ms.AuthLimited
		status.Peers = ms.Peers
		return status
	}

	// Fallback for minimal mock RuntimeManagers in unit tests.
	if resolved != nil {
		ifaceSalamander := resolved.Interface().HasSalamander()
		var metricByPeer map[transport.PeerID]hysteria.PeerMetricsSnapshot
		if metrics != nil {
			ms := metrics.Snapshot()
			status.AuthFailures = ms.AuthFailures
			status.AuthLimited = ms.AuthLimited
			metricByPeer = make(map[transport.PeerID]hysteria.PeerMetricsSnapshot, len(ms.Peers))
			for _, p := range ms.Peers {
				metricByPeer[p.PeerID] = p
			}
		}
		peers := resolved.Peers()
		status.Peers = make([]hysteria.PeerStatusSnapshot, 0, len(peers))
		for _, spec := range peers {
			id := transport.PeerID(spec.PeerID())
			pm := metricByPeer[id]
			authMode := "mtls"
			if spec.AuthProfile() == config.ProfileMasqueradeToken {
				authMode = "token"
			}
			var pinStr string
			if pin, ok := spec.SPKIPin(); ok {
				pinStr = "sha256:" + base64.RawStdEncoding.EncodeToString(pin[:])
			}
			allowed := make([]string, len(spec.AllowedIPs()))
			for i, pfx := range spec.AllowedIPs() {
				allowed[i] = pfx.String()
			}
			state := "idle"
			if pm.Active {
				state = "active"
			} else if spec.Role() == config.RoleDial {
				state = "connecting"
			}
			salamander := spec.HasSalamander()
			if spec.Role() == config.RoleAccept {
				salamander = ifaceSalamander
			}
			ep := spec.Endpoint()
			status.Peers = append(status.Peers, hysteria.PeerStatusSnapshot{
				PeerID:                base64.RawURLEncoding.EncodeToString(id[:]),
				Role:                  string(spec.Role()),
				AuthMode:              authMode,
				Salamander:            salamander,
				ConfiguredEndpoint:    ep.String(),
				ServerName:            spec.ServerName(),
				SPKIPin:               pinStr,
				AllowedIPs:            allowed,
				PersistentKeepaliveNS: spec.PersistentKeepalive().Nanoseconds(),
				ConfiguredMaxTxBps:    spec.MaxTx(),
				ConfiguredMaxRxBps:    spec.MaxRx(),
				BBRProfile:            spec.BBRProfile(),
				FECWarmup:             spec.FECWarmup(),
				State:                 state,
				RTTNanos:              pm.RTTNanos,
				InnerMTU:              pm.InnerMTU,
				CWNDBytes:             pm.CWNDBytes,
				GSOActive:             pm.GSOEnabled,
				DDNSEnabled:           spec.Role() == config.RoleDial && ep.IsDomain() && spec.DDNSInterval() > 0,
				DDNSIntervalNS:        spec.DDNSInterval().Nanoseconds(),
				DDNSResolutions:       pm.DDNSResolutions,
				DDNSFailures:          pm.DDNSFailures,
				DDNSSwitches:          pm.DDNSSwitches,
				FECShardsSent:         pm.FECShardsSent,
				FECPacketsRecovered:   pm.FECPacketsRecovered,
				RxBytes:               pm.RxBytes,
				TxBytes:               pm.TxBytes,
				RxPackets:             pm.RxPackets,
				TxPackets:             pm.TxPackets,
			})
		}
		slices.SortFunc(status.Peers, func(a, b hysteria.PeerStatusSnapshot) int {
			return strings.Compare(a.PeerID, b.PeerID)
		})
	}
	return status
}

func (r *Runtime) reloadFromControl(reqCtx context.Context) error {
	if r == nil {
		return errors.New("nil runtime")
	}
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	// Cancel an in-flight HTTP reload if the daemon itself begins shutting down.
	ctx, cancel := context.WithCancel(reqCtx)
	defer cancel()
	if r.runCtx != nil {
		stop := context.AfterFunc(r.runCtx, cancel)
		defer stop()
	}
	err := r.Reload(ctx)
	if fatalReloadFailure(err) {
		r.reportRuntimeError(fmt.Errorf("fatal configuration reload failure: %w", err))
	}
	return err
}

func (r *Runtime) ReresolvePeers(ctx context.Context, peerFilter string, force bool) ([]hysteria.DDNSReresolveResult, error) {
	if r == nil {
		return nil, errors.New("nil runtime")
	}
	r.opMu.Lock()
	closed := r.coreClosed
	manager := r.manager
	r.opMu.Unlock()
	if closed {
		return nil, transport.ErrClosed
	}
	ctrl, ok := manager.(RuntimeDDNSController)
	if !ok {
		return nil, errors.New("transport manager does not support DDNS re-resolution")
	}
	return ctrl.ReresolvePeers(ctx, peerFilter, force)
}
