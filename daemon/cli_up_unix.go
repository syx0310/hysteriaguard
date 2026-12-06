// SPDX-License-Identifier: MIT
//go:build !windows

package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

const daemonReadyFDEnv = "HYG_DAEMON_READY_FD"

type daemonReadyMessage struct {
	OK        bool   `json:"ok"`
	Interface string `json:"interface,omitempty"`
	Error     string `json:"error,omitempty"`
}

type daemonReadyReporter struct {
	file *os.File
}

func acquireDaemonReadyReporter() *daemonReadyReporter {
	raw := strings.TrimSpace(os.Getenv(daemonReadyFDEnv))
	if raw == "" {
		return nil
	}
	_ = os.Unsetenv(daemonReadyFDEnv)
	fd, err := strconv.Atoi(raw)
	if err != nil || fd < 3 {
		return nil
	}
	// Prevent PreUp/PostUp hook subprocesses from inheriting the readiness pipe.
	syscall.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), "hyg-ready")
	if f == nil {
		return nil
	}
	return &daemonReadyReporter{file: f}
}

func (r *daemonReadyReporter) Report(iface string, startErr error) {
	if r == nil || r.file == nil {
		return
	}
	defer func() {
		_ = r.file.Close()
		r.file = nil
	}()
	msg := daemonReadyMessage{
		OK:        startErr == nil,
		Interface: iface,
	}
	if startErr != nil {
		msg.Error = startErr.Error()
	}
	_ = json.NewEncoder(r.file).Encode(msg)
}

func spawnDetachedDaemon(executable string, childArgs []string, controlDir string) (string, error) {
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		return "", fmt.Errorf("create readiness pipe: %w", err)
	}
	defer rPipe.Close()

	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		_ = wPipe.Close()
		return "", fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	defer devNull.Close()

	cmd := exec.Command(executable, childArgs...)
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.ExtraFiles = []*os.File{wPipe} // becomes FD 3 in child
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	env := append([]string(nil), os.Environ()...)
	env = append(env, daemonReadyFDEnv+"=3")
	if strings.TrimSpace(controlDir) != "" {
		env = append(env, "HYG_RUN_DIR="+strings.TrimSpace(controlDir))
	}
	cmd.Env = env

	if err := cmd.Start(); err != nil {
		_ = wPipe.Close()
		return "", fmt.Errorf("start daemon process: %w", err)
	}
	_ = wPipe.Close()

	raw, readErr := io.ReadAll(io.LimitReader(rPipe, 64<<10))
	if readErr != nil {
		_ = cmd.Process.Release()
		return "", fmt.Errorf("read daemon startup status: %w", readErr)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		waitErr := cmd.Wait()
		if waitErr != nil {
			return "", fmt.Errorf("daemon exited during startup: %w", waitErr)
		}
		return "", errors.New("daemon exited before reporting readiness")
	}
	var msg daemonReadyMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		_ = cmd.Process.Release()
		return "", fmt.Errorf("decode daemon startup status: %w", err)
	}
	if !msg.OK {
		_ = cmd.Wait()
		if msg.Error != "" {
			return "", errors.New(msg.Error)
		}
		return "", errors.New("daemon startup failed")
	}
	_ = cmd.Process.Release()
	return msg.Interface, nil
}
