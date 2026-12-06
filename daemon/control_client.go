// SPDX-License-Identifier: MIT

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/syx0310/hysteriaguard/config"
)

var ErrInterfaceNotRunning = errors.New("interface is not running")

type ControlClient struct {
	ControlDir string
}

func newUnixHTTPClient(sockPath string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
		DisableKeepAlives: true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}

func readControlAuthCookie(sockPath string) (string, error) {
	cookiePath := controlCookiePath(sockPath)
	raw, err := os.ReadFile(cookiePath)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func probeControlPing(sockPath string, timeout time.Duration) error {
	token, err := readControlAuthCookie(sockPath)
	if err != nil {
		return err
	}
	client := newUnixHTTPClient(sockPath, timeout)
	req, err := http.NewRequest(http.MethodGet, "http://hyg-control/v1/ping", nil)
	if err != nil {
		return err
	}
	req.Header.Set(controlAuthHeader, token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected control ping status %d", resp.StatusCode)
	}
	return nil
}

func (c ControlClient) controlDir() string {
	if strings.TrimSpace(c.ControlDir) != "" {
		return strings.TrimSpace(c.ControlDir)
	}
	return DefaultControlDir()
}

// ListInterfaces discovers active running interfaces in the control directory.
// Missing control directories report an empty list without error.
func (c ControlClient) ListInterfaces() ([]string, error) {
	dir := c.controlDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".sock") {
			continue
		}
		iface := strings.TrimSuffix(name, ".sock")
		if config.ValidateInterfaceName(iface) != nil {
			continue
		}
		sockPath := filepath.Join(dir, name)
		if err := probeControlPing(sockPath, controlPingTimeout); err != nil {
			if errors.Is(err, os.ErrPermission) {
				return nil, fmt.Errorf("access %s: %w", sockPath, err)
			}
			continue
		}
		names = append(names, iface)
	}
	slices.Sort(names)
	return names, nil
}

func (c ControlClient) Status(ctx context.Context, iface string) (InterfaceStatus, error) {
	sockPath, err := ControlSocketPath(c.controlDir(), iface)
	if err != nil {
		return InterfaceStatus{}, err
	}
	var status InterfaceStatus
	if err := c.doJSON(ctx, sockPath, http.MethodGet, "/v1/status", nil, &status, 5*time.Second); err != nil {
		return InterfaceStatus{}, err
	}
	return status, nil
}

func (c ControlClient) Reload(ctx context.Context, iface string) error {
	sockPath, err := ControlSocketPath(c.controlDir(), iface)
	if err != nil {
		return err
	}
	var out controlActionResponse
	return c.doJSON(ctx, sockPath, http.MethodPost, "/v1/reload", nil, &out, reloadTimeout+5*time.Second)
}

func (c ControlClient) Reresolve(ctx context.Context, iface, peerFilter string, force bool) (ReresolveResponse, error) {
	sockPath, err := ControlSocketPath(c.controlDir(), iface)
	if err != nil {
		return ReresolveResponse{}, err
	}
	reqBody, err := json.Marshal(ReresolveRequest{Peer: peerFilter, Force: force})
	if err != nil {
		return ReresolveResponse{}, err
	}
	var out ReresolveResponse
	// Allow generous timeout for multi-peer sequential DNS lookups.
	if err := c.doJSON(ctx, sockPath, http.MethodPost, "/v1/reresolve", reqBody, &out, 5*time.Minute); err != nil {
		return ReresolveResponse{}, err
	}
	return out, nil
}

func (c ControlClient) Shutdown(ctx context.Context, iface string) error {
	sockPath, err := ControlSocketPath(c.controlDir(), iface)
	if err != nil {
		return err
	}
	var out controlActionResponse
	// Repeatable PreDown and PostDown hooks each receive up to 30s.
	return c.doJSON(ctx, sockPath, http.MethodPost, "/v1/shutdown", nil, &out, 10*time.Minute)
}

func (c ControlClient) doJSON(ctx context.Context, sockPath, method, path string, body []byte, dst any, timeout time.Duration) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ifaceName := strings.TrimSuffix(filepath.Base(sockPath), ".sock")
	if _, statErr := os.Lstat(sockPath); errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("%w: %s", ErrInterfaceNotRunning, ifaceName)
	}
	token, cookieErr := readControlAuthCookie(sockPath)
	if cookieErr != nil {
		if errors.Is(cookieErr, os.ErrPermission) {
			return fmt.Errorf("access %s: %w", controlCookiePath(sockPath), cookieErr)
		}
		if errors.Is(cookieErr, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrInterfaceNotRunning, ifaceName)
		}
		return cookieErr
	}

	client := newUnixHTTPClient(sockPath, timeout)
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://hyg-control"+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set(controlAuthHeader, token)
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("access %s: %w", sockPath, err)
		}
		var opErr *net.OpError
		if errors.As(err, &opErr) && (errors.Is(opErr.Err, os.ErrNotExist) || strings.Contains(strings.ToLower(opErr.Err.Error()), "connection refused")) {
			return fmt.Errorf("%w: %s", ErrInterfaceNotRunning, ifaceName)
		}
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errResp controlActionResponse
		if json.Unmarshal(raw, &errResp) == nil && errResp.Error != "" {
			return errors.New(errResp.Error)
		}
		return fmt.Errorf("control %s %s failed: HTTP %d", method, path, resp.StatusCode)
	}
	if dst != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("decode control response: %w", err)
		}
	}
	return nil
}
