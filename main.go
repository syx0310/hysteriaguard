// SPDX-License-Identifier: MIT

package main

import (
	"os"

	"golang.zx2c4.com/wireguard/daemon"
)

func main() {
	os.Exit(daemon.Main(os.Args[1:], os.Stdout, os.Stderr, Version, daemon.Dependencies{}))
}
