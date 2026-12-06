// SPDX-License-Identifier: MIT

package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/syx0310/hysteriaguard/config"
)

type HookStage string

const (
	PreUp              HookStage = "PreUp"
	PostUp             HookStage = "PostUp"
	PreDown            HookStage = "PreDown"
	PostDown           HookStage = "PostDown"
	defaultHookTimeout           = 30 * time.Second
)

// HookRunner receives commands in config order, with a one-based index.
type HookRunner interface {
	RunHook(ctx context.Context, stage HookStage, index int, command, ifaceName string) error
}

type ShellHookRunner struct {
	Timeout time.Duration
}

func (r ShellHookRunner) RunHook(ctx context.Context, stage HookStage, index int, command, ifaceName string) error {
	if err := config.ValidateInterfaceName(ifaceName); err != nil {
		return fmt.Errorf("%s hook %d: invalid interface name", stage, index)
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = defaultHookTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := hookShell(ctx, strings.ReplaceAll(command, "%i", ifaceName))
	cmd.Env = append(os.Environ(), "HYG_INTERFACE="+ifaceName, "HG_INTERFACE="+ifaceName)
	cmd.WaitDelay = time.Second
	var stderr hookStderr
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%s hook %d: %w%s", stage, index, ctx.Err(), stderr.diagnostic())
		}
		// A successful hook can leave a background child with its stderr open.
		// WaitDelay closes that pipe after the shell has finished.
		if errors.Is(err, exec.ErrWaitDelay) {
			return nil
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return fmt.Errorf("%s hook %d: exit code %d%s", stage, index, exit.ExitCode(), stderr.diagnostic())
		}
		return fmt.Errorf("%s hook %d: could not execute shell: %w", stage, index, err)
	}
	return nil
}

// Hooks may print credentials from files, environment variables or the command
// itself. Only fixed, recognized diagnostic phrases may enter a daemon error.
type hookStderr struct {
	prefix []byte
}

func (s *hookStderr) Write(p []byte) (int, error) {
	const limit = 512
	s.prefix = append(s.prefix, p[:min(len(p), limit-len(s.prefix))]...)
	return len(p), nil
}

func (s *hookStderr) diagnostic() string {
	if len(s.prefix) == 0 {
		return ""
	}
	message := bytes.ToLower(s.prefix)
	for _, phrase := range []string{
		"permission denied",
		"operation not permitted",
		"operation not supported",
		"no such file or directory",
		"no such device",
		"no such process",
		"command not found",
		"not found",
		"file exists",
		"invalid argument",
		"syntax error",
		"access is denied",
		"network is unreachable",
		"address already in use",
		"cannot assign requested address",
		"device or resource busy",
		"connection refused",
		"timed out",
		"read-only file system",
		"table does not exist",
	} {
		if bytes.Contains(message, []byte(phrase)) {
			return " (stderr: " + phrase + ")"
		}
	}
	return " (stderr: <redacted>)"
}

func runHooks(ctx context.Context, runner HookRunner, stage HookStage, commands []string, ifaceName string) error {
	var errs []error
	for i, command := range commands {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(errs, err)...)
		}
		if err := runner.RunHook(ctx, stage, i+1, command, ifaceName); err != nil {
			if stage == PreUp || stage == PostUp {
				return err
			}
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
