// SPDX-License-Identifier: MIT
//go:build windows

package daemon

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const errorSharingViolation syscall.Errno = 32

type controlLock struct {
	handle syscall.Handle
}

func ensureTrustedControlDir(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return fmt.Errorf("create control directory %s: %w", dir, mkErr)
		}
		info, err = os.Lstat(dir)
	}
	if err != nil {
		return fmt.Errorf("inspect control directory %s: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("control path %s must be a real directory", dir)
	}
	return nil
}

func acquireControlLock(lockPath string) (*controlLock, error) {
	pathPtr, err := syscall.UTF16PtrFromString(lockPath)
	if err != nil {
		return nil, err
	}
	// ShareMode 0 enforces exclusive single-instance ownership in the Windows kernel.
	handle, err := syscall.CreateFile(
		pathPtr,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		0,
		nil,
		syscall.OPEN_ALWAYS,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		if errors.Is(err, errorSharingViolation) {
			return nil, ErrInterfaceAlreadyActive
		}
		return nil, fmt.Errorf("lock %s: %w", lockPath, err)
	}
	return &controlLock{handle: handle}, nil
}

func (l *controlLock) Release() error {
	if l == nil || l.handle == 0 || l.handle == syscall.InvalidHandle {
		return nil
	}
	h := l.handle
	l.handle = syscall.InvalidHandle
	return syscall.CloseHandle(h)
}
