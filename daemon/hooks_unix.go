// SPDX-License-Identifier: MIT
//go:build unix

package daemon

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func hookShell(ctx context.Context, command string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	// Kill the shell's pipeline together on cancellation. A child that keeps
	// running could otherwise change the interface after rollback.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	return cmd
}
