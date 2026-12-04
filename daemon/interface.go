// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
)

const defaultCommandTimeout = 10 * time.Second

var ErrUnsupportedPlatform = errors.New("interface configuration is unsupported on this platform")

// CommandRunner runs a binary directly. Arguments are never passed through a
// shell, so interface names and addresses cannot become shell syntax.
type CommandRunner interface {
	Run(context.Context, string, ...string) error
}

type ExecRunner struct {
	Timeout time.Duration
}

func (r ExecRunner) Run(parent context.Context, binary string, args ...string) error {
	_, err := r.execute(parent, false, binary, args...)
	return err
}

func (r ExecRunner) Output(parent context.Context, binary string, args ...string) ([]byte, error) {
	return r.execute(parent, true, binary, args...)
}

func (r ExecRunner) execute(parent context.Context, capture bool, binary string, args ...string) ([]byte, error) {
	if parent == nil {
		parent = context.Background()
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = defaultCommandTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	var output []byte
	var err error
	if capture {
		// Output keeps stderr on ExitError, separate from route query results.
		output, err = cmd.Output()
	} else {
		var stderr boundedStderr
		cmd.Stderr = &stderr
		err = cmd.Run()
		var exit *exec.ExitError
		if errors.As(err, &exit) && len(exit.Stderr) == 0 && len(stderr.buf) > 0 {
			exit.Stderr = stderr.buf
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%s interrupted: %w", binary, ctx.Err())
		}
		// Keep subprocess stderr attached to ExitError for idempotency checks
		// while preserving concise safe error formatting.
		return nil, fmt.Errorf("%s failed: %w", binary, err)
	}
	return output, nil
}

type boundedStderr struct {
	buf []byte
}

func (b *boundedStderr) Write(p []byte) (int, error) {
	const limit = 4096
	if rem := limit - len(b.buf); rem > 0 {
		b.buf = append(b.buf, p[:min(len(p), rem)]...)
	}
	return len(p), nil
}

type InterfaceCommand struct {
	Binary string
	Args   []string
}

type OSInterfaceConfigurator struct {
	GOOS   string
	Runner CommandRunner
}

func (c OSInterfaceConfigurator) Configure(ctx context.Context, name string, addresses []netip.Prefix, mtu int) error {
	goos := c.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	commands, err := InterfaceCommands(goos, name, addresses, mtu)
	if err != nil {
		return err
	}
	runner := c.Runner
	if runner == nil {
		runner = ExecRunner{}
	}
	for index, command := range commands {
		if err := runner.Run(ctx, command.Binary, command.Args...); err != nil {
			return fmt.Errorf("configure interface step %d: %w", index+1, err)
		}
	}
	return nil
}

func InterfaceCommands(goos, name string, addresses []netip.Prefix, mtu int) ([]InterfaceCommand, error) {
	if name == "" || strings.HasPrefix(name, "-") || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return nil, errors.New("invalid interface name")
	}
	if goos == "darwin" && !matchesNumberedInterface(name, "utun") {
		return nil, errors.New("Darwin interface name must be utun or utun followed by digits")
	}
	if goos == "openbsd" && !matchesNumberedInterface(name, "tun") {
		return nil, errors.New("OpenBSD interface name must be tun or tun followed by digits")
	}
	if mtu <= 0 {
		return nil, errors.New("invalid interface MTU")
	}
	for _, prefix := range addresses {
		if !prefix.IsValid() || prefix.Addr().Zone() != "" || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("invalid interface address %s", prefix)
		}
	}
	switch goos {
	case "linux":
		return linuxInterfaceCommands(name, addresses, mtu), nil
	case "darwin", "freebsd", "openbsd":
		return bsdInterfaceCommands(goos, name, addresses, mtu), nil
	case "windows":
		return windowsInterfaceCommands(name, addresses, mtu), nil
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedPlatform, goos)
	}
}

func matchesNumberedInterface(name, prefix string) bool {
	if name == prefix {
		return true
	}
	suffix, ok := strings.CutPrefix(name, prefix)
	if !ok || suffix == "" {
		return false
	}
	for _, character := range suffix {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func linuxInterfaceCommands(name string, addresses []netip.Prefix, mtu int) []InterfaceCommand {
	commands := []InterfaceCommand{{Binary: "ip", Args: []string{"link", "set", "dev", name, "mtu", strconv.Itoa(mtu)}}}
	for _, prefix := range addresses {
		family := "-4"
		if prefix.Addr().Is6() {
			family = "-6"
		}
		commands = append(commands, InterfaceCommand{Binary: "ip", Args: []string{family, "address", "replace", prefix.String(), "dev", name}})
	}
	return append(commands, InterfaceCommand{Binary: "ip", Args: []string{"link", "set", "dev", name, "up"}})
}

func bsdInterfaceCommands(goos, name string, addresses []netip.Prefix, mtu int) []InterfaceCommand {
	commands := []InterfaceCommand{{Binary: "ifconfig", Args: []string{name, "mtu", strconv.Itoa(mtu)}}}
	for _, prefix := range addresses {
		if goos == "darwin" && prefix.Addr().Is4() {
			commands = append(commands, InterfaceCommand{Binary: "ifconfig", Args: []string{name, "inet", prefix.String(), prefix.Addr().String(), "alias"}})
			continue
		}
		if prefix.Addr().Is4() {
			mask := net.IP(net.CIDRMask(prefix.Bits(), 32)).String()
			commands = append(commands, InterfaceCommand{Binary: "ifconfig", Args: []string{name, "inet", prefix.Addr().String(), "netmask", mask, "alias"}})
			continue
		}
		commands = append(commands, InterfaceCommand{Binary: "ifconfig", Args: []string{name, "inet6", prefix.String(), "alias"}})
	}
	return append(commands, InterfaceCommand{Binary: "ifconfig", Args: []string{name, "up"}})
}

func windowsInterfaceCommands(name string, addresses []netip.Prefix, mtu int) []InterfaceCommand {
	mtuText := "mtu=" + strconv.Itoa(mtu)
	commands := []InterfaceCommand{
		{Binary: "netsh", Args: []string{"interface", "ipv4", "set", "subinterface", name, mtuText, "store=active"}},
		{Binary: "netsh", Args: []string{"interface", "ipv6", "set", "subinterface", name, mtuText, "store=active"}},
	}
	for _, prefix := range addresses {
		if prefix.Addr().Is4() {
			mask := net.IP(net.CIDRMask(prefix.Bits(), 32)).String()
			commands = append(commands, InterfaceCommand{Binary: "netsh", Args: []string{"interface", "ipv4", "add", "address", "name=" + name, "address=" + prefix.Addr().String(), "mask=" + mask, "store=active"}})
			continue
		}
		commands = append(commands, InterfaceCommand{Binary: "netsh", Args: []string{"interface", "ipv6", "add", "address", "interface=" + name, "address=" + prefix.String(), "store=active"}})
	}
	return append(commands, InterfaceCommand{Binary: "netsh", Args: []string{"interface", "set", "interface", "name=" + name, "admin=enabled"}})
}

func interfaceAddresses(name string) ([]netip.Prefix, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	var global, linkLocal []netip.Prefix
	for _, addr := range addrs {
		var prefix netip.Prefix
		switch v := addr.(type) {
		case *net.IPNet:
			ip, ok := netip.AddrFromSlice(v.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			ones, bits := v.Mask.Size()
			if bits != ip.BitLen() {
				ones = ip.BitLen()
			}
			prefix = netip.PrefixFrom(ip, ones)
		default:
			parsed, err := netip.ParsePrefix(addr.String())
			if err != nil {
				continue
			}
			prefix = parsed
		}
		if !connectip.IsValidUnicastSource(prefix.Addr()) {
			continue
		}
		if prefix.Addr().IsLinkLocalUnicast() {
			linkLocal = append(linkLocal, prefix)
		} else {
			global = append(global, prefix)
		}
	}
	return append(global, linkLocal...), nil
}
