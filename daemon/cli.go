// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"time"
)

const reloadTimeout = 30 * time.Second

func Main(args []string, stdout, stderr io.Writer, version string, dependencies Dependencies) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	flags := flag.NewFlagSet("hysteriaguard", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to WireGuard-style TOML configuration")
	check := flags.Bool("check", false, "validate configuration without starting")
	showVersion := flags.Bool("version", false, "print version and exit")
	verbose := flags.Bool("verbose", false, "enable verbose logging")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "hysteriaguard: positional arguments are not supported")
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "hysteriaguard %s\n", version)
		return 0
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "hysteriaguard: -config is required")
		return 2
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	builder := Builder{Dependencies: dependencies, Logger: logger, Verbose: *verbose}
	if *check {
		if err := builder.Check(*configPath); err != nil {
			fmt.Fprintf(stderr, "hysteriaguard: configuration is invalid: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "configuration OK")
		return 0
	}
	runtime, err := builder.Start(context.Background(), *configPath)
	if err != nil {
		fmt.Fprintf(stderr, "hysteriaguard: startup failed: %v\n", err)
		return 1
	}
	subscribe := dependencies.SubscribeSignals
	if subscribe == nil {
		subscribe = subscribeSignals
	}
	signals, stopSignals := subscribe()
	if stopSignals == nil {
		stopSignals = func() {}
	}
	defer stopSignals()
	exitCode := 0
	running := true
	for running {
		select {
		case signal := <-signals:
			if isReloadSignal(signal) {
				ctx, cancel := context.WithTimeout(context.Background(), reloadTimeout)
				err := runtime.Reload(ctx)
				cancel()
				if err != nil {
					logger.Error("configuration reload failed", "error", err)
					if errors.Is(err, ErrReloadRollbackFailed) {
						exitCode = 1
						running = false
					}
				}
				continue
			}
			running = false
		case err := <-runtime.Errors():
			if err != nil {
				logger.Error("runtime service failed", "error", err)
				exitCode = 1
				running = false
			}
		}
	}
	if err := runtime.Close(); err != nil {
		logger.Error("shutdown failed", "error", err)
		exitCode = 1
	}
	return exitCode
}
