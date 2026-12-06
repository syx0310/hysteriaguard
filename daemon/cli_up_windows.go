// SPDX-License-Identifier: MIT
//go:build windows

package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	daemonReadySockEnv       = "HYG_DAEMON_READY_SOCK"
	createDetachedProcess    = 0x00000008
	createNewProcessGroupWin = 0x00000200
)

type daemonReadyMessage struct {
	OK        bool   `json:"ok"`
	Interface string `json:"interface,omitempty"`
	Error     string `json:"error,omitempty"`
}

type daemonReadyReporter struct {
	sockPath string
}

func acquireDaemonReadyReporter() *daemonReadyReporter {
	raw := strings.TrimSpace(os.Getenv(daemonReadySockEnv))
	if raw == "" {
		return nil
	}
	_ = os.Unsetenv(daemonReadySockEnv)
	return &daemonReadyReporter{sockPath: raw}
}

func (r *daemonReadyReporter) Report(iface string, startErr error) {
	if r == nil || r.sockPath == "" {
		return
	}
	conn, err := net.DialTimeout("unix", r.sockPath, 5*time.Second)
	if err != nil {
		return
	}
	defer conn.Close()
	msg := daemonReadyMessage{
		OK:        startErr == nil,
		Interface: iface,
	}
	if startErr != nil {
		msg.Error = startErr.Error()
	}
	_ = json.NewEncoder(conn).Encode(msg)
}

func spawnDetachedDaemon(executable string, childArgs []string, controlDir string) (string, error) {
	tmpDir, err := os.MkdirTemp("", "hyg-ready-*")
	if err != nil {
		return "", fmt.Errorf("create readiness dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	sockPath := filepath.Join(tmpDir, "ready.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return "", fmt.Errorf("listen readiness socket: %w", err)
	}
	defer ln.Close()

	cmd := exec.Command(executable, childArgs...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createDetachedProcess | createNewProcessGroupWin,
	}
	env := append([]string(nil), os.Environ()...)
	env = append(env, daemonReadySockEnv+"="+sockPath)
	if strings.TrimSpace(controlDir) != "" {
		env = append(env, "HYG_RUN_DIR="+strings.TrimSpace(controlDir))
	}
	cmd.Env = env

	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start daemon process: %w", err)
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	type acceptRes struct {
		raw []byte
		err error
	}
	ch := make(chan acceptRes, 1)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			ch <- acceptRes{err: aErr}
			return
		}
		defer conn.Close()
		data, rErr := io.ReadAll(io.LimitReader(conn, 64<<10))
		ch <- acceptRes{raw: data, err: rErr}
	}()

	select {
	case res := <-ch:
		if res.err != nil {
			return "", fmt.Errorf("read daemon startup status: %w", res.err)
		}
		var msg daemonReadyMessage
		if err := json.Unmarshal(res.raw, &msg); err != nil {
			return "", fmt.Errorf("decode daemon startup status: %w", err)
		}
		if !msg.OK {
			<-waitCh
			if msg.Error != "" {
				return "", errors.New(msg.Error)
			}
			return "", errors.New("daemon startup failed")
		}
		return msg.Interface, nil
	case waitErr := <-waitCh:
		_ = ln.Close()
		select {
		case res := <-ch:
			var msg daemonReadyMessage
			if res.err == nil && json.Unmarshal(res.raw, &msg) == nil && msg.Error != "" {
				return "", errors.New(msg.Error)
			}
		default:
		}
		if waitErr != nil {
			return "", fmt.Errorf("daemon exited during startup: %w", waitErr)
		}
		return "", errors.New("daemon exited before reporting readiness")
	}
}
