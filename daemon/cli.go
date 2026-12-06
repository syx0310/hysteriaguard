// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/syx0310/hysteriaguard/config"
)

// reloadTimeout bounds only the forward reload path. Once mutation begins,
// Runtime deliberately completes rollback without the canceled process context.
const reloadTimeout = 30 * time.Second

func Main(args []string, stdout, stderr io.Writer, version string, dependencies Dependencies) int {
	readyReporter := acquireDaemonReadyReporter()
	defer func() {
		if readyReporter != nil {
			readyReporter.Report("", errors.New("daemon exited before initialization completed"))
		}
	}()

	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}

	flags := flag.NewFlagSet("hyg", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to .conf file")
	shortConfig := flags.String("c", "", "shorthand for -config")
	check := flags.Bool("check", false, "validate configuration without starting")
	showVersion := flags.Bool("version", false, "print version and exit")
	verbose := flags.Bool("verbose", false, "enable verbose logging")
	shortVerbose := flags.Bool("v", false, "shorthand for -verbose")
	runDir := flags.String("run-dir", "", "override runtime control socket directory")
	showHelp := flags.Bool("help", false, "show usage")
	shortHelp := flags.Bool("h", false, "shorthand for -help")

	if err := flags.Parse(args); err != nil {
		return 2
	}
	configFlagSet := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "config" || f.Name == "c" {
			configFlagSet = true
		}
	})
	if *showHelp || *shortHelp {
		writeUsage(stdout)
		return 0
	}
	if *showVersion {
		if flags.NArg() != 0 {
			fmt.Fprintln(stderr, "hyg: -version does not accept subcommands")
			return 2
		}
		fmt.Fprintf(stdout, "hyg %s\n", version)
		return 0
	}
	explicitCfg := firstNonEmpty(*configPath, *shortConfig)
	if configFlagSet && explicitCfg == "" {
		fmt.Fprintln(stderr, "hyg: -config must not be empty")
		return 2
	}
	isVerbose := *verbose || *shortVerbose
	controlDir := strings.TrimSpace(*runDir)

	if flags.NArg() == 0 {
		if explicitCfg != "" {
			if *check {
				return runCheckTarget(explicitCfg, true, stdout, stderr, isVerbose, dependencies)
			}
			code := runForegroundDaemon(explicitCfg, true, stderr, isVerbose, controlDir, dependencies, readyReporter)
			readyReporter = nil
			return code
		}
		if *check {
			fmt.Fprintln(stderr, "hyg check: configuration path or interface name is required")
			return 2
		}
		return runShowCommand(nil, stdout, stderr, controlDir)
	}

	subcmd := flags.Arg(0)
	rest := flags.Args()[1:]

	if *check && subcmd != "check" {
		fmt.Fprintf(stderr, "hyg: -check cannot be combined with %q\n", subcmd)
		return 2
	}
	if explicitCfg != "" && subcmd != "run" && subcmd != "up" && subcmd != "down" && subcmd != "reload" && subcmd != "reresolve" && subcmd != "check" {
		fmt.Fprintf(stderr, "hyg: -config cannot be combined with %q\n", subcmd)
		return 2
	}

	switch subcmd {
	case "show":
		return runShowCommand(rest, stdout, stderr, controlDir)
	case "run":
		target, explicit, subVerbose, subRunDir, ok := parseRunOrUpFlags("hyg run", rest, stderr, explicitCfg, isVerbose, controlDir)
		if !ok {
			return 2
		}
		code := runForegroundDaemon(target, explicit, stderr, subVerbose, subRunDir, dependencies, readyReporter)
		readyReporter = nil
		return code
	case "up":
		target, explicit, subVerbose, subRunDir, ok := parseRunOrUpFlags("hyg up", rest, stderr, explicitCfg, isVerbose, controlDir)
		if !ok {
			return 2
		}
		return runUpCommand(target, explicit, stderr, subVerbose, subRunDir, dependencies)
	case "down":
		return runDownCommand(rest, explicitCfg, stderr, controlDir)
	case "reload":
		return runReloadCommand(rest, explicitCfg, stdout, stderr, controlDir)
	case "reresolve":
		return runReresolveCommand(rest, explicitCfg, stdout, stderr, controlDir)
	case "check":
		target := explicitCfg
		explicit := explicitCfg != ""
		if len(rest) == 1 && target == "" {
			target = rest[0]
		} else if len(rest) != 0 {
			fmt.Fprintln(stderr, "hyg check: usage: hyg check <interface | config-path>")
			return 2
		}
		if target == "" {
			fmt.Fprintln(stderr, "hyg check: configuration path or interface name is required")
			return 2
		}
		return runCheckTarget(target, explicit, stdout, stderr, isVerbose, dependencies)
	case "genkey":
		if len(rest) != 0 {
			fmt.Fprintln(stderr, "hyg genkey: unexpected arguments")
			return 2
		}
		token, err := config.GenerateToken(nil)
		if err == nil {
			_, err = fmt.Fprintln(stdout, token)
		}
		if err != nil {
			fmt.Fprintln(stderr, "hyg: unable to generate or write key")
			return 1
		}
		return 0
	case "spkipin":
		stdin := dependencies.Stdin
		if stdin == nil {
			stdin = os.Stdin
		}
		return runSPKIPin(rest, stdin, stdout, stderr)
	case "version":
		if len(rest) != 0 {
			fmt.Fprintln(stderr, "hyg version: unexpected arguments")
			return 2
		}
		fmt.Fprintf(stdout, "hyg %s\n", version)
		return 0
	case "help":
		writeUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "hyg: unknown command %q (run 'hyg help' for usage)\n", subcmd)
		return 2
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func parseRunOrUpFlags(name string, args []string, stderr io.Writer, defaultExplicitCfg string, defaultVerbose bool, defaultRunDir string) (target string, explicitPath bool, verbose bool, runDir string, ok bool) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfg := fs.String("config", "", "path to .conf file")
	shortCfg := fs.String("c", "", "shorthand for -config")
	verb := fs.Bool("verbose", false, "enable verbose logging")
	shortVerb := fs.Bool("v", false, "shorthand for -verbose")
	rDir := fs.String("run-dir", "", "override runtime control socket directory")

	var flagArgs, posArgs []string
	endOfFlags := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if endOfFlags {
			posArgs = append(posArgs, arg)
			continue
		}
		if arg == "--" {
			endOfFlags = true
			continue
		}
		switch {
		case arg == "-v" || arg == "--v" || arg == "-verbose" || arg == "--verbose":
			flagArgs = append(flagArgs, arg)
		case arg == "-c" || arg == "--c" || arg == "-config" || arg == "--config" || arg == "-run-dir" || arg == "--run-dir":
			flagArgs = append(flagArgs, arg)
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		case strings.HasPrefix(arg, "-"):
			flagArgs = append(flagArgs, arg)
		default:
			posArgs = append(posArgs, arg)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return "", false, false, "", false
	}
	subCfgSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" || f.Name == "c" {
			subCfgSet = true
		}
	})
	posArgs = append(posArgs, fs.Args()...)
	explicit := firstNonEmpty(*cfg, *shortCfg, defaultExplicitCfg)
	if subCfgSet && strings.TrimSpace(firstNonEmpty(*cfg, *shortCfg)) == "" {
		fmt.Fprintf(stderr, "%s: -config must not be empty\n", name)
		return "", false, false, "", false
	}
	if explicit != "" {
		if len(posArgs) > 0 {
			fmt.Fprintf(stderr, "%s: specify either -config or a positional target, not both\n", name)
			return "", false, false, "", false
		}
		target = explicit
		explicitPath = true
	} else if len(posArgs) == 1 {
		target = posArgs[0]
	} else if len(posArgs) > 1 {
		fmt.Fprintf(stderr, "%s: usage: %s [-v] <interface | config-path>\n", name, name)
		return "", false, false, "", false
	}
	if target == "" {
		fmt.Fprintf(stderr, "%s: configuration path or interface name is required\n", name)
		return "", false, false, "", false
	}
	verbose = defaultVerbose || *verb || *shortVerb
	runDir = firstNonEmpty(*rDir, defaultRunDir)
	return target, explicitPath, verbose, runDir, true
}

func isPathTarget(target string) bool {
	return strings.ContainsAny(target, "/\\") || strings.HasSuffix(strings.ToLower(target), ".conf")
}

// ResolveConfigPath maps either an explicit file path (-config / path with
// separators / .conf suffix) or a bare interface name (e.g. "hyg0") to a .conf
// file path.
func ResolveConfigPath(target string, explicitFileFlag bool) (string, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return "", errors.New("configuration path or interface name is required")
	}
	if explicitFileFlag || isPathTarget(trimmed) {
		return trimmed, nil
	}
	if err := config.ValidateInterfaceName(trimmed); err != nil {
		return "", err
	}
	var dirs []string
	if envDir := strings.TrimSpace(os.Getenv("HYG_CONFIG_DIR")); envDir != "" {
		dirs = append(dirs, envDir)
	}
	switch runtime.GOOS {
	case "windows":
		if pd := strings.TrimSpace(os.Getenv("ProgramData")); pd != "" {
			dirs = append(dirs, filepath.Join(pd, "hyg"), filepath.Join(pd, "hysteriaguard"))
		}
	case "darwin", "freebsd", "openbsd":
		dirs = append(dirs, "/etc/hyg", "/usr/local/etc/hyg", "/opt/homebrew/etc/hyg", "/etc/hysteriaguard")
	default:
		dirs = append(dirs, "/etc/hyg", "/etc/hysteriaguard")
	}
	for _, dir := range dirs {
		candidate := filepath.Join(dir, trimmed+".conf")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	primary := "/etc/hyg/" + trimmed + ".conf"
	if len(dirs) > 0 {
		primary = filepath.Join(dirs[0], trimmed+".conf")
	}
	return "", fmt.Errorf("configuration for interface %q not found (expected %s)", trimmed, primary)
}

// ResolveActiveInterfaceTarget resolves a bare interface name directly, or
// matches a configuration path strictly against the canonical ConfigPath of a
// currently running daemon so edited files, dynamic utunN names, and unrelated
// inactive files never target the wrong running instance.
func ResolveActiveInterfaceTarget(ctx context.Context, client ControlClient, target string, explicitFileFlag bool) (string, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return "", errors.New("interface name or configuration path is required")
	}
	if !explicitFileFlag && !isPathTarget(trimmed) {
		if err := config.ValidateInterfaceName(trimmed); err != nil {
			return "", err
		}
		return trimmed, nil
	}
	absTarget, err := filepath.Abs(trimmed)
	if err != nil {
		return "", err
	}
	cleanTarget := filepath.Clean(absTarget)
	ifaces, listErr := client.ListInterfaces()
	if listErr != nil {
		return "", listErr
	}
	var matched []string
	for _, iface := range ifaces {
		st, stErr := client.Status(ctx, iface)
		if stErr != nil || st.ConfigPath == "" {
			continue
		}
		if filepath.Clean(st.ConfigPath) == cleanTarget {
			matched = append(matched, st.Interface)
		}
	}
	if len(matched) == 1 {
		return matched[0], nil
	}
	if len(matched) > 1 {
		return "", fmt.Errorf("multiple active interfaces match configuration %s", cleanTarget)
	}
	return "", fmt.Errorf("%w (from %s)", ErrInterfaceNotRunning, cleanTarget)
}

func runCheckTarget(target string, explicitFileFlag bool, stdout, stderr io.Writer, verbose bool, dependencies Dependencies) int {
	path, err := ResolveConfigPath(target, explicitFileFlag)
	if err != nil {
		fmt.Fprintf(stderr, "hyg: %v\n", err)
		return 1
	}
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	builder := Builder{Dependencies: dependencies, Logger: logger, Verbose: verbose}
	if err := builder.Check(path); err != nil {
		fmt.Fprintf(stderr, "hyg: configuration is invalid: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "configuration OK")
	return 0
}

func runForegroundDaemon(target string, explicitFileFlag bool, stderr io.Writer, verbose bool, controlDir string, dependencies Dependencies, readyReporter *daemonReadyReporter) int {
	path, err := ResolveConfigPath(target, explicitFileFlag)
	if err != nil {
		readyReporter.Report("", err)
		fmt.Fprintf(stderr, "hyg: %v\n", err)
		return 1
	}
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	builder := Builder{
		Dependencies: dependencies,
		Logger:       logger,
		Verbose:      verbose,
		ControlDir:   controlDir,
	}
	broker, err := newSignalBroker(context.Background(), dependencies.SubscribeSignals)
	if err != nil {
		readyReporter.Report("", err)
		fmt.Fprintf(stderr, "hyg: signal setup failed: %v\n", err)
		return 1
	}
	defer broker.Close()
	rt, err := builder.Start(broker.Context(), path)
	if err != nil {
		if errors.Is(err, context.Canceled) && broker.Context().Err() != nil && !errors.Is(err, ErrResourceCleanupFailed) {
			readyReporter.Report("", context.Canceled)
			return 0
		}
		readyReporter.Report("", err)
		fmt.Fprintf(stderr, "hyg: startup failed: %v\n", err)
		return 1
	}
	readyReporter.Report(rt.InterfaceName(), nil)

	exitCode := 0
	running := true
	runtimeErrors := rt.Errors()
	shutdownReq := rt.ShutdownRequested()
	for running {
		select {
		case <-broker.Context().Done():
			running = false
		case <-broker.Terminal():
			running = false
		case <-shutdownReq:
			running = false
		case <-broker.Reloads():
			ctx, cancel := context.WithTimeout(broker.Context(), reloadTimeout)
			reloadErr := rt.Reload(ctx)
			cancel()
			fatal := fatalReloadFailure(reloadErr)
			if reloadErr != nil {
				if fatal || broker.Context().Err() == nil {
					logger.Error("configuration reload failed", "error", reloadErr)
				}
				if fatal {
					exitCode = 1
					running = false
				}
			}
			if broker.Context().Err() != nil {
				running = false
			}
		case svcErr, ok := <-runtimeErrors:
			if !ok {
				runtimeErrors = nil
				continue
			}
			if svcErr != nil {
				logger.Error("runtime service failed", "error", svcErr)
				exitCode = 1
				running = false
			}
		}
	}
	if err := rt.Close(); err != nil {
		logger.Error("shutdown failed", "error", err)
		exitCode = 1
	}
	return exitCode
}

func runUpCommand(target string, explicitFileFlag bool, stderr io.Writer, verbose bool, controlDir string, dependencies Dependencies) int {
	path, err := ResolveConfigPath(target, explicitFileFlag)
	if err != nil {
		fmt.Fprintf(stderr, "hyg up: %v\n", err)
		return 1
	}
	absPath, err := filepath.Abs(path)
	if err == nil {
		path = absPath
	}
	exeFn := dependencies.Executable
	if exeFn == nil {
		exeFn = os.Executable
	}
	executable, err := exeFn()
	if err != nil {
		fmt.Fprintf(stderr, "hyg up: locate executable: %v\n", err)
		return 1
	}
	childArgs := []string{"run"}
	if verbose {
		childArgs = append(childArgs, "-verbose")
	}
	if strings.TrimSpace(controlDir) != "" {
		if absDir, dirErr := filepath.Abs(controlDir); dirErr == nil {
			controlDir = absDir
		}
		childArgs = append(childArgs, "-run-dir", controlDir)
	}
	childArgs = append(childArgs, "-config", path)

	if _, err := spawnDetachedDaemon(executable, childArgs, controlDir); err != nil {
		fmt.Fprintf(stderr, "hyg up: %v\n", err)
		return 1
	}
	return 0
}

func runDownCommand(args []string, explicitCfg string, stderr io.Writer, controlDir string) int {
	fs := flag.NewFlagSet("hyg down", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rDir := fs.String("run-dir", "", "override runtime control socket directory")
	var flagArgs, posArgs []string
	endOfFlags := false
	for i := 0; i < len(args); i++ {
		if endOfFlags {
			posArgs = append(posArgs, args[i])
			continue
		}
		if args[i] == "--" {
			endOfFlags = true
			continue
		}
		if args[i] == "-run-dir" || args[i] == "--run-dir" {
			flagArgs = append(flagArgs, args[i])
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else if strings.HasPrefix(args[i], "-") {
			flagArgs = append(flagArgs, args[i])
		} else {
			posArgs = append(posArgs, args[i])
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	posArgs = append(posArgs, fs.Args()...)
	target := explicitCfg
	explicit := explicitCfg != ""
	if explicit {
		if len(posArgs) != 0 {
			fmt.Fprintln(stderr, "hyg down: specify either -config or a positional target, not both")
			return 2
		}
	} else if len(posArgs) == 1 {
		target = posArgs[0]
	} else {
		fmt.Fprintln(stderr, "hyg down: usage: hyg down <interface | config-path>")
		return 2
	}
	ctx := context.Background()
	client := ControlClient{ControlDir: firstNonEmpty(*rDir, controlDir)}
	iface, err := ResolveActiveInterfaceTarget(ctx, client, target, explicit)
	if err != nil {
		fmt.Fprintf(stderr, "hyg down: %v\n", err)
		return 1
	}
	if err := client.Shutdown(ctx, iface); err != nil {
		fmt.Fprintf(stderr, "hyg down %s: %v\n", iface, err)
		return 1
	}
	return 0
}

func runReloadCommand(args []string, explicitCfg string, stdout, stderr io.Writer, controlDir string) int {
	fs := flag.NewFlagSet("hyg reload", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rDir := fs.String("run-dir", "", "override runtime control socket directory")
	var flagArgs, posArgs []string
	endOfFlags := false
	for i := 0; i < len(args); i++ {
		if endOfFlags {
			posArgs = append(posArgs, args[i])
			continue
		}
		if args[i] == "--" {
			endOfFlags = true
			continue
		}
		if args[i] == "-run-dir" || args[i] == "--run-dir" {
			flagArgs = append(flagArgs, args[i])
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else if strings.HasPrefix(args[i], "-") {
			flagArgs = append(flagArgs, args[i])
		} else {
			posArgs = append(posArgs, args[i])
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	posArgs = append(posArgs, fs.Args()...)
	if explicitCfg != "" && len(posArgs) != 0 {
		fmt.Fprintln(stderr, "hyg reload: specify either -config or a positional target, not both")
		return 2
	}
	if len(posArgs) > 1 {
		fmt.Fprintln(stderr, "hyg reload: usage: hyg reload [all | <interface | config-path>]")
		return 2
	}

	client := ControlClient{ControlDir: firstNonEmpty(*rDir, controlDir)}
	ctx := context.Background()
	if explicitCfg == "" && (len(posArgs) == 0 || posArgs[0] == "all") {
		ifaces, err := client.ListInterfaces()
		if err != nil {
			fmt.Fprintf(stderr, "hyg reload: %v\n", err)
			return 1
		}
		if len(ifaces) == 0 {
			fmt.Fprintln(stderr, "hyg reload: no active interfaces")
			return 1
		}
		code := 0
		for _, iface := range ifaces {
			if err := client.Reload(ctx, iface); err != nil {
				fmt.Fprintf(stderr, "hyg reload %s: %v\n", iface, err)
				code = 1
				continue
			}
			fmt.Fprintf(stdout, "reloaded %s\n", iface)
		}
		return code
	}

	target := explicitCfg
	explicit := explicitCfg != ""
	if !explicit {
		target = posArgs[0]
	}
	iface, err := ResolveActiveInterfaceTarget(ctx, client, target, explicit)
	if err != nil {
		fmt.Fprintf(stderr, "hyg reload: %v\n", err)
		return 1
	}
	if err := client.Reload(ctx, iface); err != nil {
		fmt.Fprintf(stderr, "hyg reload %s: %v\n", iface, err)
		return 1
	}
	fmt.Fprintf(stdout, "reloaded %s\n", iface)
	return 0
}

func runReresolveCommand(args []string, explicitCfg string, stdout, stderr io.Writer, controlDir string) int {
	var force, asJSON bool
	var runDirOverride, peerFlag string
	var posArgs []string
	endOfFlags := false
	for i := 0; i < len(args); i++ {
		if endOfFlags {
			posArgs = append(posArgs, args[i])
			continue
		}
		if args[i] == "--" {
			endOfFlags = true
			continue
		}
		switch args[i] {
		case "-f", "--f", "-force", "--force":
			force = true
		case "-json", "--json":
			asJSON = true
		case "-peer", "--peer":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "hyg reresolve: -peer requires a value")
				return 2
			}
			i++
			peerFlag = args[i]
		case "-run-dir", "--run-dir":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "hyg reresolve: -run-dir requires a value")
				return 2
			}
			i++
			runDirOverride = args[i]
		default:
			if strings.HasPrefix(args[i], "-") {
				fmt.Fprintf(stderr, "hyg reresolve: unknown flag %q (use '--' before peer IDs starting with '-')\n", args[i])
				return 2
			}
			posArgs = append(posArgs, args[i])
		}
	}

	var target string
	explicit := explicitCfg != ""
	var peerPrefix string
	if explicit {
		target = explicitCfg
		if peerFlag != "" && len(posArgs) > 0 {
			fmt.Fprintln(stderr, "hyg reresolve: specify peer either via -peer or positionally, not both")
			return 2
		}
		if len(posArgs) > 1 {
			fmt.Fprintln(stderr, "hyg reresolve: usage: hyg reresolve [--force] [--json] <interface | config-path> [--] [peer-prefix]")
			return 2
		}
		if len(posArgs) == 1 {
			peerPrefix = posArgs[0]
		}
	} else {
		if len(posArgs) < 1 || len(posArgs) > 2 || (peerFlag != "" && len(posArgs) > 1) {
			fmt.Fprintln(stderr, "hyg reresolve: usage: hyg reresolve [--force] [--json] <interface | config-path> [--] [peer-prefix]")
			return 2
		}
		target = posArgs[0]
		if len(posArgs) == 2 {
			peerPrefix = posArgs[1]
		}
	}
	if peerFlag != "" {
		peerPrefix = peerFlag
	}

	ctx := context.Background()
	client := ControlClient{ControlDir: firstNonEmpty(runDirOverride, controlDir)}
	iface, err := ResolveActiveInterfaceTarget(ctx, client, target, explicit)
	if err != nil {
		fmt.Fprintf(stderr, "hyg reresolve: %v\n", err)
		return 1
	}
	resp, err := client.Reresolve(ctx, iface, peerPrefix, force)
	if err != nil {
		fmt.Fprintf(stderr, "hyg reresolve %s: %v\n", iface, err)
		return 1
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(resp)
	} else {
		if len(resp.Results) == 0 {
			fmt.Fprintf(stdout, "%s: no hostname-backed dial peers\n", iface)
			return 0
		}
		for _, r := range resp.Results {
			if r.Error != "" {
				fmt.Fprintf(stderr, "peer %s (%s): error: %s\n", r.PeerID, r.Endpoint, r.Error)
				continue
			}
			state := "unchanged"
			if r.Switched {
				state = "reconnecting"
			}
			if r.PreviousAddr != "" && r.PreviousAddr != r.ResolvedAddr {
				fmt.Fprintf(stdout, "peer %s (%s): %s -> %s (%s)\n", r.PeerID, r.Endpoint, r.PreviousAddr, r.ResolvedAddr, state)
			} else {
				fmt.Fprintf(stdout, "peer %s (%s): %s (%s)\n", r.PeerID, r.Endpoint, r.ResolvedAddr, state)
			}
		}
	}
	for _, r := range resp.Results {
		if r.Error != "" {
			return 1
		}
	}
	return 0
}

func writeUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: hyg [subcommand] [options]

Subcommands:
  show [all | interfaces | <iface> [field]] [--json]
      Display live interface, peer, congestion, FEC, and DDNS status (default when no arguments are given)
  up [-v] <iface | config-path>
      Start an interface in the background and wait for setup completion
  down <iface | config-path>
      Gracefully stop a running interface and run PreDown/PostDown hooks
  run [-v] <iface | config-path>
      Run an interface daemon in the foreground (for systemd / containers)
  reload [all | <iface | config-path>]
      Atomically reload configuration without recreating the TUN interface
  reresolve [--force] [--json] <iface | config-path> [--] [peer-prefix]
      Immediately re-resolve DDNS hostname endpoints for dialing peers
  check <iface | config-path>
      Validate configuration and credentials without starting
  genkey
      Generate a random 43-character base64url authentication token
  spkipin [cert-file | -]
      Compute the sha256:<base64> SPKIPin for a PEM/DER X.509 certificate
  version
      Print version and exit
`)
}

func fatalReloadFailure(err error) bool {
	return errors.Is(err, ErrReloadRollbackFailed) || errors.Is(err, ErrResourceCleanupFailed)
}
