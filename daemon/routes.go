// SPDX-License-Identifier: MIT

package daemon

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/syx0310/hysteriaguard/config"
)

// RouteManager belongs to one runtime. Apply reconciles its owned routes
// while the transport is stopped. On success it returns an optional rollback
// for a subsequent device startup failure. On error it rolls back immediately.
// Validate has no OS side effects.
type RouteManager interface {
	Validate(*config.ResolvedConfig) error
	Apply(context.Context, string, *config.ResolvedConfig, func(uint32) error) (undo func() error, err error)
	Cleanup(context.Context) error
}

type noopRouteManager struct{}

func (noopRouteManager) Validate(c *config.ResolvedConfig) error {
	return (&OSRouteManager{}).Validate(c)
}
func (noopRouteManager) Apply(context.Context, string, *config.ResolvedConfig, func(uint32) error) (func() error, error) {
	return nil, nil
}
func (noopRouteManager) Cleanup(context.Context) error { return nil }

type CommandOutputRunner interface {
	Output(context.Context, string, ...string) ([]byte, error)
}

type OSRouteManager struct {
	GOOS     string
	Runner   CommandRunner
	Output   CommandOutputRunner
	LookPath func(string) (string, error)
	Logger   *slog.Logger

	// Entries are in installation order. A route discovered by a query is
	// never owned and must survive both rollback and shutdown.
	installed []routeEntry
	autoMark  uint32
	// After SetMark the transport gives that override precedence over future
	// config reloads. Keep it in sync even when the last default is removed.
	markOverridden bool
	socketMark     uint32
}

func (m *OSRouteManager) lookPath(file string) (string, error) {
	if m.LookPath != nil {
		return m.LookPath(file)
	}
	return exec.LookPath(file)
}

func (m *OSRouteManager) firewallBackend() string {
	if _, err := m.lookPath("nft"); err == nil {
		return "nft"
	}
	if _, err := m.lookPath("iptables"); err == nil {
		return "iptables"
	}
	return ""
}

func (m *OSRouteManager) platform() string {
	if m.GOOS != "" {
		return m.GOOS
	}
	return runtime.GOOS
}

func (m *OSRouteManager) Validate(c *config.ResolvedConfig) error {
	if c == nil {
		return ErrNilResolvedConfig
	}
	table := c.Interface().Table()
	if table == "off" || m.platform() == "linux" {
		return nil
	}
	if table != "auto" {
		return errors.New("custom routing tables require Linux")
	}
	for _, peer := range c.Peers() {
		for _, prefix := range peer.AllowedIPs() {
			if prefix.Bits() == 0 {
				return errors.New("automatic default routes require Linux policy routing; use Table = off with explicit PostUp/PostDown routes")
			}
		}
	}
	return nil
}

func allowedRoutes(c *config.ResolvedConfig) []netip.Prefix {
	seen := make(map[netip.Prefix]bool)
	var routes []netip.Prefix
	for _, peer := range c.Peers() {
		for _, p := range peer.AllowedIPs() {
			if !seen[p] {
				seen[p] = true
				routes = append(routes, p)
			}
		}
	}
	slices.SortFunc(routes, func(a, b netip.Prefix) int {
		return cmp.Or(cmp.Compare(b.Bits(), a.Bits()), a.Addr().Compare(b.Addr()))
	})
	return routes
}

type entryKind uint8

const (
	prefixRoute entryKind = iota
	markRule
	suppressRule
	connmarkFirewall
)

type routeEntry struct {
	kind        entryKind
	prefix      netip.Prefix
	name, table string
	backend     string // "nft" or "iptables" for connmarkFirewall
	localV4     string // sorted unique local IPv4 addresses separated by ","
}

func (e routeEntry) family() string {
	if e.prefix.Addr().Is4() {
		return "-4"
	}
	return "-6"
}

func localIPv4CSV(addrs []netip.Prefix) string {
	var v4 []netip.Addr
	for _, a := range addrs {
		if a.IsValid() && a.Addr().Is4() {
			v4 = append(v4, a.Addr())
		}
	}
	if len(v4) == 0 {
		return ""
	}
	slices.SortFunc(v4, netip.Addr.Compare)
	v4 = slices.Compact(v4)
	parts := make([]string, len(v4))
	for i, addr := range v4 {
		parts[i] = addr.String()
	}
	return strings.Join(parts, ",")
}

func connmarkTableName(name string) string {
	var b strings.Builder
	b.WriteString("hg-route-")
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func (e routeEntry) commands(goos string, add bool) []InterfaceCommand {
	if e.kind == connmarkFirewall {
		tableName := connmarkTableName(e.name)
		if e.backend == "nft" {
			if !add {
				return []InterfaceCommand{{"nft", []string{"delete", "table", "ip", tableName}}}
			}
			rules := []string{
				fmt.Sprintf("add table ip %s", tableName),
				fmt.Sprintf("flush table ip %s", tableName),
			}
			if e.localV4 != "" {
				rules = append(rules, fmt.Sprintf("add chain ip %s preraw { type filter hook prerouting priority raw; policy accept; }", tableName))
				for addr := range strings.SplitSeq(e.localV4, ",") {
					rules = append(rules, fmt.Sprintf("add rule ip %s preraw iifname != %q ip daddr %s fib saddr type != local drop", tableName, e.name, addr))
				}
			}
			rules = append(rules,
				fmt.Sprintf("add chain ip %s premangle { type filter hook prerouting priority mangle; policy accept; }", tableName),
				fmt.Sprintf("add chain ip %s postmangle { type filter hook postrouting priority mangle; policy accept; }", tableName),
				fmt.Sprintf("add rule ip %s postmangle meta l4proto udp meta mark %s ct mark set mark", tableName, e.table),
				fmt.Sprintf("add rule ip %s premangle meta l4proto udp ct mark %s meta mark set ct mark", tableName, e.table),
			)
			return []InterfaceCommand{{"nft", []string{strings.Join(rules, "; ")}}}
		}
		op := "-A"
		if !add {
			op = "-D"
		}
		var cmds []InterfaceCommand
		if e.localV4 != "" {
			for addr := range strings.SplitSeq(e.localV4, ",") {
				cmds = append(cmds, InterfaceCommand{"iptables", []string{
					"-w", "-t", "raw", op, "PREROUTING",
					"!", "-i", e.name, "-d", addr,
					"-m", "addrtype", "!", "--src-type", "LOCAL",
					"-j", "DROP",
					"-m", "comment", "--comment", tableName,
				}})
			}
		}
		cmds = append(cmds,
			InterfaceCommand{"iptables", []string{
				"-w", "-t", "mangle", op, "POSTROUTING",
				"-p", "udp", "-m", "mark", "--mark", e.table,
				"-j", "CONNMARK", "--save-mark",
				"-m", "comment", "--comment", tableName,
			}},
			InterfaceCommand{"iptables", []string{
				"-w", "-t", "mangle", op, "PREROUTING",
				"-p", "udp", "-m", "connmark", "--mark", e.table,
				"-j", "CONNMARK", "--restore-mark",
				"-m", "comment", "--comment", tableName,
			}},
		)
		if !add {
			slices.Reverse(cmds)
		}
		return cmds
	}
	return []InterfaceCommand{e.command(goos, add)}
}

func (e routeEntry) command(goos string, add bool) InterfaceCommand {
	action := "add"
	if !add {
		action = "delete"
	}
	cidr := e.prefix.String()
	switch goos {
	case "linux":
		if !add {
			action = "del"
		}
		args := []string{e.family()}
		switch e.kind {
		case prefixRoute:
			args = append(args, "route", action, cidr, "dev", e.name)
			if e.table != "" {
				args = append(args, "table", e.table)
			}
		case markRule:
			args = append(args, "rule", action, "not", "fwmark", e.table, "table", e.table)
		case suppressRule:
			args = append(args, "rule", action, "table", "main", "suppress_prefixlength", "0")
		}
		return InterfaceCommand{"ip", args}
	case "windows":
		family := "ipv4"
		if e.prefix.Addr().Is6() {
			family = "ipv6"
		}
		return InterfaceCommand{"netsh", []string{"interface", family, action, "route", cidr, "interface=" + e.name, "store=active"}}
	default:
		family := "-inet"
		if e.prefix.Addr().Is6() {
			family = "-inet6"
		}
		return InterfaceCommand{"route", []string{"-q", "-n", action, family, cidr, "-interface", e.name}}
	}
}

func (m *OSRouteManager) run(ctx context.Context, binary string, args ...string) error {
	runner := m.Runner
	if runner == nil {
		runner = ExecRunner{}
	}
	return runner.Run(ctx, binary, args...)
}

func (m *OSRouteManager) query(ctx context.Context, binary string, args ...string) ([]byte, error) {
	runner := m.Output
	if runner == nil {
		runner = ExecRunner{}
	}
	return runner.Output(ctx, binary, args...)
}

func (m *OSRouteManager) change(ctx context.Context, entry routeEntry, add bool) error {
	cmds := entry.commands(m.platform(), add)
	if !add {
		var result error
		for _, cmd := range cmds {
			if err := m.run(ctx, cmd.Binary, cmd.Args...); err != nil {
				result = errors.Join(result, fmt.Errorf("%s %s: %w", cmd.Binary, strings.Join(cmd.Args, " "), err))
			}
		}
		return result
	}
	for i, cmd := range cmds {
		if err := m.run(ctx, cmd.Binary, cmd.Args...); err != nil {
			result := fmt.Errorf("%s %s: %w", cmd.Binary, strings.Join(cmd.Args, " "), err)
			if i > 0 {
				delCmds := entry.commands(m.platform(), false)
				for j := len(delCmds) - i; j < len(delCmds); j++ {
					if undoErr := m.run(context.Background(), delCmds[j].Binary, delCmds[j].Args...); undoErr != nil {
						result = errors.Join(result, wrapRollbackError(fmt.Errorf("%s %s: %w", delCmds[j].Binary, strings.Join(delCmds[j].Args, " "), undoErr)))
					}
				}
			}
			return result
		}
	}
	return nil
}

func (m *OSRouteManager) unusedMark(ctx context.Context) (uint32, error) {
	// Numeric output also identifies rules referring to a named table.
	used := make(map[uint32]bool)
	for _, family := range []string{"-4", "-6"} {
		out, err := m.query(ctx, "ip", family, "-N", "rule", "show")
		if err != nil {
			return 0, fmt.Errorf("list %s policy rules: %w", family, err)
		}
		for line := range strings.Lines(string(out)) {
			fields := strings.Fields(line)
			for i := 1; i < len(fields); i++ {
				switch fields[i-1] {
				case "lookup", "table", "fwmark":
					value, _, _ := strings.Cut(fields[i], "/")
					if n, err := strconv.ParseUint(value, 0, 32); err == nil {
						used[uint32(n)] = true
					}
				}
			}
		}
	}
	for mark := uint32(51820); mark != 0; mark++ {
		if used[mark] {
			continue
		}
		occupied := false
		for _, family := range []string{"-4", "-6"} {
			out, err := m.query(ctx, "ip", family, "route", "show", "table", strconv.FormatUint(uint64(mark), 10))
			if err != nil {
				// iproute2 reports an absent FIB as an error on modern kernels.
				var exit *exec.ExitError
				if errors.As(err, &exit) && bytes.Contains(exit.Stderr, []byte("FIB table does not exist")) {
					continue
				}
				return 0, fmt.Errorf("probe %s routing table %d: %w", family, mark, err)
			}
			if len(bytes.TrimSpace(out)) != 0 {
				occupied = true
				break
			}
		}
		if !occupied {
			return mark, nil
		}
	}
	return 0, errors.New("no unused routing table and socket mark")
}

func (m *OSRouteManager) Apply(ctx context.Context, name string, c *config.ResolvedConfig, setMark func(uint32) error) (func() error, error) {
	if err := m.Validate(c); err != nil {
		return nil, err
	}
	iface := c.Interface()
	table := iface.Table()
	if table == "off" {
		return nil, nil
	}
	prefixes := allowedRoutes(c)
	// Default routes sort last.
	autoDefault := table == "auto" && len(prefixes) > 0 && prefixes[len(prefixes)-1].Bits() == 0
	mark := iface.FwMark()
	var autoMark uint32
	if autoDefault && mark == 0 {
		autoMark = m.autoMark
		if autoMark == 0 {
			var err error
			autoMark, err = m.unusedMark(ctx)
			if err != nil {
				return nil, err
			}
		}
		mark = autoMark
	}
	needsMark := (autoMark != 0 && !m.markOverridden) || (m.markOverridden && mark != m.socketMark)
	if needsMark && setMark == nil {
		return nil, errors.New("automatic policy routing requires a socket mark setter")
	}
	var entries []routeEntry
	addrs := iface.Addresses()
	for _, p := range prefixes {
		e := routeEntry{prefix: p, name: name}
		switch {
		case table != "auto":
			e.table = table
		case p.Bits() == 0:
			e.table = strconv.FormatUint(uint64(mark), 10)
			entries = append(entries, e)
			e.kind = markRule
			entries = append(entries, e)
			e.kind = suppressRule
			entries = append(entries, e)
			if m.platform() == "linux" && p.Addr().Is4() {
				if backend := m.firewallBackend(); backend != "" {
					entries = append(entries, routeEntry{
						kind:    connmarkFirewall,
						prefix:  p,
						name:    name,
						table:   e.table,
						backend: backend,
						localV4: localIPv4CSV(addrs),
					})
				} else {
					logger := m.Logger
					if logger == nil {
						logger = slog.Default()
					}
					logger.Warn("neither nft nor iptables found; skipping IPv4 CONNMARK rules for strict rp_filter")
				}
			}
			continue
		case m.platform() != "linux" && slices.ContainsFunc(addrs, func(a netip.Prefix) bool {
			return a.Bits() <= p.Bits() && a.Contains(p.Addr())
		}):
			continue
		}
		entries = append(entries, e)
	}

	old := slices.Clone(m.installed)
	oldAutoMark, oldSocketMark := m.autoMark, m.socketMark
	err := m.reconcile(ctx, entries, true)
	if err == nil && needsMark {
		if err = setMark(mark); err == nil {
			m.markOverridden = true
		}
	}
	if err != nil {
		return nil, errors.Join(err, wrapRollbackError(m.reconcile(context.Background(), old, false)))
	}
	m.autoMark, m.socketMark = autoMark, mark
	return func() error {
		// Restore the actual previous table ID, including when another mark
		// would be selected by probing the new routing environment.
		err := m.reconcile(context.Background(), old, false)
		if m.markOverridden && m.socketMark != oldSocketMark {
			err = errors.Join(err, setMark(oldSocketMark))
		}
		if err == nil {
			m.autoMark, m.socketMark = oldAutoMark, oldSocketMark
		}
		return err
	}, nil
}

func (m *OSRouteManager) reconcile(ctx context.Context, wanted []routeEntry, probe bool) error {
	keep := make(map[routeEntry]bool, len(wanted))
	for _, e := range wanted {
		keep[e] = true
	}
	if err := m.removeObsolete(ctx, keep); err != nil {
		return err
	}
	owned := make(map[routeEntry]bool, len(m.installed))
	for _, e := range m.installed {
		owned[e] = true
	}
	for _, e := range wanted {
		if owned[e] {
			continue
		}
		if probe && m.platform() == "linux" && e.kind == prefixRoute && e.table == "" {
			out, err := m.query(ctx, "ip", e.family(), "route", "show", "dev", e.name, "match", e.prefix.String())
			if err != nil {
				return fmt.Errorf("query matching route for %s: %w", e.prefix, err)
			}
			if len(bytes.TrimSpace(out)) > 0 {
				continue
			}
		}
		if err := m.change(ctx, e, true); err != nil {
			return err
		}
		m.installed = append(m.installed, e)
		if probe && e.kind == suppressRule && e.prefix.Addr().Is4() {
			m.ensureSourceValidMark(ctx)
		}
	}
	return ctx.Err()
}

func (m *OSRouteManager) ensureSourceValidMark(ctx context.Context) {
	const key = "net.ipv4.conf.all.src_valid_mark"
	value, err := m.query(ctx, "sysctl", "-n", key)
	if err == nil && strings.TrimSpace(string(value)) == "0" {
		err = m.run(ctx, "sysctl", "-q", "-w", key+"=1")
	}
	if err != nil {
		logger := m.Logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.Warn("could not ensure IPv4 source validation uses socket marks", "error", err)
	}
}

func (m *OSRouteManager) removeObsolete(ctx context.Context, keep map[routeEntry]bool) error {
	var result error
	for i := len(m.installed) - 1; i >= 0; i-- {
		e := m.installed[i]
		if keep[e] {
			continue
		}
		if err := m.change(ctx, e, false); err != nil {
			result = errors.Join(result, err)
			// During reconciliation preserve the dependency order of entries
			// still installed. Shutdown attempts every remaining deletion.
			if keep != nil {
				break
			}
			continue
		}
		m.installed[i] = routeEntry{}
	}
	m.installed = slices.DeleteFunc(m.installed, func(e routeEntry) bool { return !e.prefix.IsValid() })
	return result
}

func (m *OSRouteManager) Cleanup(ctx context.Context) error {
	if err := m.removeObsolete(ctx, nil); err != nil {
		return err
	}
	m.autoMark, m.socketMark, m.markOverridden = 0, 0, false
	return nil
}
