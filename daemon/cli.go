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

	"github.com/syx0310/hysteriaguard/config"
)

// reloadTimeout bounds only the forward reload path. Once mutation begins,
// Runtime deliberately completes rollback without the canceled process context.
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
	configPath := flags.String("config", "", "path to WireGuard-style .conf file")
	check := flags.Bool("check", false, "validate configuration without starting")
	showVersion := flags.Bool("version", false, "print version and exit")
	verbose := flags.Bool("verbose", false, "enable verbose logging")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() == 1 && flags.Arg(0) == "genkey" {
		token, err := config.GenerateToken(nil)
		if err == nil {
			_, err = fmt.Fprintln(stdout, token)
		}
		if err != nil {
			fmt.Fprintln(stderr, "hysteriaguard: unable to generate or write key")
			return 1
		}
		return 0
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "hysteriaguard: expected genkey or daemon flags")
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
	broker, err := newSignalBroker(context.Background(), dependencies.SubscribeSignals)
	if err != nil {
		fmt.Fprintf(stderr, "hysteriaguard: signal setup failed: %v\n", err)
		return 1
	}
	defer broker.Close()
	runtime, err := builder.Start(broker.Context(), *configPath)
	if err != nil {
		if errors.Is(err, context.Canceled) && broker.Context().Err() != nil && !errors.Is(err, ErrResourceCleanupFailed) {
			return 0
		}
		fmt.Fprintf(stderr, "hysteriaguard: startup failed: %v\n", err)
		return 1
	}
	exitCode := 0
	running := true
	runtimeErrors := runtime.Errors()
	for running {
		select {
		case <-broker.Context().Done():
			running = false
		case <-broker.Terminal():
			running = false
		case <-broker.Reloads():
			ctx, cancel := context.WithTimeout(broker.Context(), reloadTimeout)
			err := runtime.Reload(ctx)
			cancel()
			fatal := fatalReloadFailure(err)
			if err != nil {
				if fatal || broker.Context().Err() == nil {
					logger.Error("configuration reload failed", "error", err)
				}
				if fatal {
					exitCode = 1
					running = false
				}
			}
			if broker.Context().Err() != nil {
				running = false
			}
		case err, ok := <-runtimeErrors:
			if !ok {
				runtimeErrors = nil
				continue
			}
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

func fatalReloadFailure(err error) bool {
	return errors.Is(err, ErrReloadRollbackFailed) || errors.Is(err, ErrResourceCleanupFailed)
}
