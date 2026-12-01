// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"os/exec"
	"syscall"
)

func hookShell(ctx context.Context, command string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "cmd.exe")
	// cmd parses the remainder of its command line using its own quoting,
	// which differs from the argv escaping normally used by os/exec.
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /D /S /C "` + command + `"`}
	return cmd
}
