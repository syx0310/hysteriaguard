// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
)

func TestInterfaceCommands(t *testing.T) {
	addresses := prefixes("10.0.0.1/24", "2001:db8::1/64")
	tests := []struct {
		goos string
		want []InterfaceCommand
	}{
		{goos: "linux", want: []InterfaceCommand{
			{Binary: "ip", Args: []string{"link", "set", "dev", "hg0", "mtu", "1380"}},
			{Binary: "ip", Args: []string{"-4", "address", "replace", "10.0.0.1/24", "dev", "hg0"}},
			{Binary: "ip", Args: []string{"-6", "address", "replace", "2001:db8::1/64", "dev", "hg0"}},
			{Binary: "ip", Args: []string{"link", "set", "dev", "hg0", "up"}},
		}},
		{goos: "darwin", want: []InterfaceCommand{
			{Binary: "ifconfig", Args: []string{"hg0", "mtu", "1380"}},
			{Binary: "ifconfig", Args: []string{"hg0", "inet", "10.0.0.1", "netmask", "255.255.255.0", "alias"}},
			{Binary: "ifconfig", Args: []string{"hg0", "inet6", "2001:db8::1/64", "alias"}},
			{Binary: "ifconfig", Args: []string{"hg0", "up"}},
		}},
		{goos: "windows", want: []InterfaceCommand{
			{Binary: "netsh", Args: []string{"interface", "ipv4", "set", "subinterface", "hg0", "mtu=1380", "store=active"}},
			{Binary: "netsh", Args: []string{"interface", "ipv6", "set", "subinterface", "hg0", "mtu=1380", "store=active"}},
			{Binary: "netsh", Args: []string{"interface", "ipv4", "add", "address", "name=hg0", "address=10.0.0.1", "mask=255.255.255.0", "store=active"}},
			{Binary: "netsh", Args: []string{"interface", "ipv6", "add", "address", "interface=hg0", "address=2001:db8::1/64", "store=active"}},
			{Binary: "netsh", Args: []string{"interface", "set", "interface", "name=hg0", "admin=enabled"}},
		}},
	}
	for _, test := range tests {
		t.Run(test.goos, func(t *testing.T) {
			got, err := InterfaceCommands(test.goos, "hg0", addresses, 1380)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("commands = %#v, want %#v", got, test.want)
			}
		})
	}
	if _, err := InterfaceCommands("plan9", "hg0", addresses, 1380); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("unsupported platform error = %v", err)
	}
	for _, name := range []string{"-hg0", "hg0\nup", "hg0\x00"} {
		if _, err := InterfaceCommands("linux", name, addresses, 1380); err == nil {
			t.Fatalf("unsafe interface name %q accepted", name)
		}
	}
}

func TestInterfaceConfiguratorStopsAtFirstFailure(t *testing.T) {
	runner := &recordingRunner{failAt: 2}
	configurator := OSInterfaceConfigurator{GOOS: "linux", Runner: runner}
	err := configurator.Configure(context.Background(), "hg0", []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, 1280)
	if err == nil {
		t.Fatal("configuration failure was ignored")
	}
	if len(runner.commands) != 2 {
		t.Fatalf("executed %d commands after failure", len(runner.commands))
	}
}

type recordingRunner struct {
	commands []InterfaceCommand
	failAt   int
}

func (r *recordingRunner) Run(_ context.Context, binary string, args ...string) error {
	r.commands = append(r.commands, InterfaceCommand{Binary: binary, Args: append([]string(nil), args...)})
	if len(r.commands) == r.failAt {
		return errors.New("injected failure")
	}
	return nil
}
