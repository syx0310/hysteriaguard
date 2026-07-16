// SPDX-License-Identifier: MIT

//go:build !(aix || android || darwin || dragonfly || freebsd || hurd || illumos || ios || linux || netbsd || openbsd || solaris || windows)

package config

import (
	"errors"
	"os"
)

func openRegularCredentialFile(path string) (*os.File, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("credential file cannot be opened")
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("credential file is not a regular file")
	}
	return file, nil
}
