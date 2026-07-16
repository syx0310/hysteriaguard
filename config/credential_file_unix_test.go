// SPDX-License-Identifier: MIT

//go:build aix || android || darwin || dragonfly || freebsd || hurd || illumos || ios || linux || netbsd || openbsd || solaris

package config

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCredentialResolverRejectsNonRegularFilesWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credential-fifo")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := newCredentialResolver().readFile(path, MaxTLSMaterialSize)
	if err == nil {
		t.Fatal("FIFO credential was accepted")
	}
	if strings.Contains(err.Error(), path) {
		t.Fatalf("credential error leaked path: %v", err)
	}
}
