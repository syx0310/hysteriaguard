// SPDX-License-Identifier: MIT
//go:build !windows

package daemon

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

type controlLock struct {
	file *os.File
}

func ensureTrustedControlDir(dir string) error {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return fmt.Errorf("create control directory %s: %w", dir, mkErr)
		}
	}
	dirFD, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open control directory %s: %w", dir, err)
	}
	defer syscall.Close(dirFD)

	var st syscall.Stat_t
	if err := syscall.Fstat(dirFD, &st); err != nil {
		return fmt.Errorf("stat control directory %s: %w", dir, err)
	}
	euid := uint32(os.Geteuid())
	if st.Uid != euid {
		return fmt.Errorf("control directory %s is owned by uid %d, expected %d", dir, st.Uid, euid)
	}
	if st.Mode&0o777 != 0o700 {
		if chmodErr := syscall.Fchmod(dirFD, 0o700); chmodErr != nil {
			return fmt.Errorf("chmod control directory %s: %w", dir, chmodErr)
		}
	}
	return nil
}

func acquireControlLock(lockPath string) (*controlLock, error) {
	fd, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open control lock %s: %w", lockPath, err)
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = syscall.Close(fd)
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrInterfaceAlreadyActive
		}
		return nil, fmt.Errorf("lock %s: %w", lockPath, err)
	}
	f := os.NewFile(uintptr(fd), lockPath)
	if f == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("wrap lock descriptor %s", lockPath)
	}
	return &controlLock{file: f}, nil
}

func (l *controlLock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	f := l.file
	l.file = nil
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return f.Close()
}
