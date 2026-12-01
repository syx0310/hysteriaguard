// SPDX-License-Identifier: MIT

package main

import (
	"os"

	"github.com/syx0310/hysteriaguard/daemon"
)

func main() {
	os.Exit(daemon.Main(os.Args[1:], os.Stdout, os.Stderr, Version, daemon.Dependencies{}))
}
