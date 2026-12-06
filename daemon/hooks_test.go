// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestShellHookSubstitutionAndEnvironment(t *testing.T) {
	output := filepath.Join(t.TempDir(), "output")
	t.Setenv("HG_HOOK_TEST_OUTPUT", output)
	t.Setenv("HG_INTERFACE", "old-name")
	t.Setenv("HYG_INTERFACE", "old-hyg")
	command := `printf '%s' "%i|$HYG_INTERFACE|$HG_INTERFACE|%i" > "$HG_HOOK_TEST_OUTPUT"`
	if runtime.GOOS == "windows" {
		command = `>"%HG_HOOK_TEST_OUTPUT%" echo %i/%HYG_INTERFACE%/%HG_INTERFACE%/%i`
	}
	if err := (ShellHookRunner{}).RunHook(t.Context(), PostUp, 2, command, "hg.0-1"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.ReplaceAll(strings.TrimSpace(string(data)), "/", "|")
	if got != "hg.0-1|hg.0-1|hg.0-1|hg.0-1" {
		t.Fatalf("hook output = %q", got)
	}
}

func TestShellHookInvalidInterface(t *testing.T) {
	for _, name := range []string{"", "a b", "a;", "a$var", "a%var%", "a\nb", "a&b", "a/b", "a`b"} {
		err := (ShellHookRunner{}).RunHook(t.Context(), PreUp, 1, "exit 0", name)
		if err == nil || !strings.Contains(err.Error(), "invalid interface name") {
			t.Errorf("interface %q error = %v", name, err)
		}
	}
}

func TestShellHookFailureAndBoundedStderr(t *testing.T) {
	const secret = "hg-test-secret"
	t.Setenv("HG_TEST_SECRET", secret)
	command := `printf 'permission denied: %s' "$HG_TEST_SECRET" >&2; exit 7`
	if runtime.GOOS == "windows" {
		command = `echo permission denied: %HG_TEST_SECRET% 1>&2 & exit /b 7`
	}
	err := (ShellHookRunner{}).RunHook(t.Context(), PreDown, 3, command, "hg0")
	if err == nil || !strings.Contains(err.Error(), "PreDown hook 3") || !strings.Contains(err.Error(), "exit code 7") ||
		!strings.Contains(err.Error(), "permission denied") || strings.Contains(err.Error(), secret) {
		t.Fatalf("hook failure = %v", err)
	}
	var stderr hookStderr
	long := strings.Repeat(secret, 10000)
	if n, err := stderr.Write([]byte(long)); n != len(long) || err != nil || len(stderr.prefix) > 512 {
		t.Fatalf("stderr write consumed %d bytes, retained %d, error %v", n, len(stderr.prefix), err)
	}
	if got := stderr.diagnostic(); got != " (stderr: <redacted>)" {
		t.Fatalf("unrecognized stderr = %q", got)
	}
}

func TestShellHookCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	runner := ShellHookRunner{Timeout: 50 * time.Millisecond}
	if err := runner.RunHook(ctx, PostUp, 1, "exit 0", "hg0"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled hook = %v", err)
	}
	command := "sleep 20"
	if runtime.GOOS == "windows" {
		command = "ping -n 20 127.0.0.1 >nul"
	}
	start := time.Now()
	err := runner.RunHook(t.Context(), PostUp, 1, command, "hg0")
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 3*time.Second {
		t.Fatalf("timed hook took %v: %v", time.Since(start), err)
	}
}
