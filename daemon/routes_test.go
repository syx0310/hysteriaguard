// SPDX-License-Identifier: MIT

package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/syx0310/hysteriaguard/config"
)

type routeRecorder struct {
	calls  []string
	output map[string]string
	fail   map[string]error
}

func testRoutes(goos string) (*OSRouteManager, *routeRecorder) {
	rec := &routeRecorder{output: map[string]string{}, fail: map[string]error{}}
	lookPath := func(name string) (string, error) {
		if name == "nft" {
			return "/usr/sbin/nft", nil
		}
		return "", exec.ErrNotFound
	}
	return &OSRouteManager{GOOS: goos, Runner: rec, Output: rec, LookPath: lookPath}, rec
}

func (rec *routeRecorder) Output(ctx context.Context, binary string, args ...string) ([]byte, error) {
	call := binary + " " + strings.Join(args, " ")
	rec.calls = append(rec.calls, call)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return []byte(rec.output[call]), rec.fail[call]
}

func (rec *routeRecorder) Run(ctx context.Context, binary string, args ...string) error {
	_, err := rec.Output(ctx, binary, args...)
	return err
}

func (rec *routeRecorder) expect(t *testing.T, want ...string) {
	t.Helper()
	if !slices.Equal(rec.calls, want) {
		t.Fatalf("commands\n  %s\nwant\n  %s", strings.Join(rec.calls, "\n  "), strings.Join(want, "\n  "))
	}
	rec.calls = nil
}

func routeConfig(t *testing.T, table string, mark uint32, peers ...string) *config.ResolvedConfig {
	t.Helper()
	input := fmt.Sprintf("[Interface]\nAddress = 172.16.0.0/31, 2001:db8::1/64\nTable = %s\nFwMark = %d\n", table, mark)
	for i, allowed := range peers {
		input += fmt.Sprintf("[Peer]\nEndpoint = localhost:80\nToken = peer-%d\nAllowedIPs = %s\n", i, allowed)
	}
	c, err := config.LoadAndResolve([]byte(input), config.ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRoutePreflightAndTableOff(t *testing.T) {
	for _, goos := range []string{"darwin", "freebsd", "openbsd", "windows", "linux"} {
		t.Run(goos, func(t *testing.T) {
			m, rec := testRoutes(goos)
			for _, table := range []string{"auto", "off", "123", "vpn_test"} {
				for _, allowed := range []string{"0.0.0.0/0", "::/0", "10.0.0.0/8"} {
					c := routeConfig(t, table, 0, allowed)
					err := m.Validate(c)
					wantErr := goos != "linux" && (table != "off" && table != "auto" || table == "auto" && strings.HasSuffix(allowed, "/0"))
					if (err != nil) != wantErr {
						t.Fatalf("validate table=%s, allowed=%s: %v", table, allowed, err)
					}
					if err != nil && table == "auto" && !(strings.Contains(err.Error(), "Table = off") && strings.Contains(err.Error(), "PostUp/PostDown")) {
						t.Fatal(err)
					}
					if table == "off" || wantErr {
						if _, err := m.Apply(t.Context(), "tun0", c, nil); (err != nil) != wantErr {
							t.Fatal(err)
						}
					}
				}
			}
			if err := m.Cleanup(t.Context()); err != nil {
				t.Fatal(err)
			}
			rec.expect(t)
		})
	}
}

func TestAutoConnectedAndCustomTableRoutes(t *testing.T) {
	for _, tc := range []struct {
		table string
		want  []string
	}{
		{"auto", []string{
			"ip -6 route show dev tun0 match 2001:db8::2/128",
			"ip -4 route show dev tun0 match 10.0.0.1/32",
			"ip -4 route add 10.0.0.1/32 dev tun0",
			"ip -4 route show dev tun0 match 172.16.0.1/32",
			"ip -4 route show dev tun0 match 172.16.0.0/31",
			"ip -4 route del 10.0.0.1/32 dev tun0",
		}},
		{"DN42", []string{
			"ip -6 route add 2001:db8::2/128 dev tun0 table DN42",
			"ip -4 route add 10.0.0.1/32 dev tun0 table DN42",
			"ip -4 route add 172.16.0.1/32 dev tun0 table DN42",
			"ip -4 route add 172.16.0.0/31 dev tun0 table DN42",
			"ip -4 route add 0.0.0.0/0 dev tun0 table DN42",
			"ip -6 route add ::/0 dev tun0 table DN42",
			"ip -6 route del ::/0 dev tun0 table DN42",
			"ip -4 route del 0.0.0.0/0 dev tun0 table DN42",
			"ip -4 route del 172.16.0.0/31 dev tun0 table DN42",
			"ip -4 route del 172.16.0.1/32 dev tun0 table DN42",
			"ip -4 route del 10.0.0.1/32 dev tun0 table DN42",
			"ip -6 route del 2001:db8::2/128 dev tun0 table DN42",
		}},
	} {
		t.Run(tc.table, func(t *testing.T) {
			m, rec := testRoutes("linux")
			rec.output["ip -4 route show dev tun0 match 172.16.0.1/32"] = "172.16.0.0/31 proto kernel scope link"
			rec.output["ip -4 route show dev tun0 match 172.16.0.0/31"] = "172.16.0.0/31 proto kernel scope link"
			rec.output["ip -6 route show dev tun0 match 2001:db8::2/128"] = "2001:db8::/64 proto kernel"
			allowed := "2001:db8::2/128, 172.16.0.0/31"
			if tc.table != "auto" {
				allowed += ", ::/0, 0.0.0.0/0"
			}
			c := routeConfig(t, tc.table, 0, allowed, "172.16.0.1/32, 10.0.0.1/32")
			if _, err := m.Apply(t.Context(), "tun0", c, nil); err != nil {
				t.Fatal(err)
			}
			if err := m.Cleanup(t.Context()); err != nil {
				t.Fatal(err)
			}
			rec.expect(t, tc.want...)
		})
	}
}

func TestLinuxDualStackDefaultRoutes(t *testing.T) {
	m, rec := testRoutes("linux")
	rec.output["ip -4 -N rule show"] = "32765: from all not fwmark 0xca6c/0xffffffff lookup 100\n"
	rec.output["ip -6 -N rule show"] = "32760: from all lookup 51821\n"
	rec.output["ip -4 route show table 51822"] = "default via 192.0.2.1"
	rec.output["ip -6 route show table 51823"] = "::/0 dev other"
	rec.fail["ip -4 route show table 51824"] = &exec.ExitError{Stderr: []byte("Error: ipv4: FIB table does not exist.\nDump terminated")}
	rec.output["sysctl -n net.ipv4.conf.all.src_valid_mark"] = "0\n"
	c := routeConfig(t, "auto", 0, "::/0, 0.0.0.0/0")
	var marks []uint32
	setMark := func(mark uint32) error { marks = append(marks, mark); return nil }
	if _, err := m.Apply(t.Context(), "tun0", c, setMark); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(marks, []uint32{51824}) {
		t.Fatalf("socket marks = %v", marks)
	}
	nftList := "nft list table ip hg-route-tun0"
	nftAdd := `nft add table ip hg-route-tun0; flush table ip hg-route-tun0; add chain ip hg-route-tun0 preraw { type filter hook prerouting priority raw; policy accept; }; add rule ip hg-route-tun0 preraw iifname != "tun0" ip daddr 172.16.0.0 fib saddr type != local drop comment "hg-route:tun0"; add chain ip hg-route-tun0 premangle { type filter hook prerouting priority mangle; policy accept; }; add chain ip hg-route-tun0 postmangle { type filter hook postrouting priority mangle; policy accept; }; add rule ip hg-route-tun0 postmangle meta l4proto udp meta mark 51824 ct mark set mark comment "hg-route:tun0"; add rule ip hg-route-tun0 premangle meta l4proto udp ct mark 51824 meta mark set ct mark comment "hg-route:tun0"`
	rec.expect(t, "ip -4 -N rule show", "ip -6 -N rule show",
		"ip -4 route show table 51822", "ip -4 route show table 51823", "ip -6 route show table 51823",
		"ip -4 route show table 51824", "ip -6 route show table 51824",
		"ip -4 route add 0.0.0.0/0 dev tun0 table 51824",
		"ip -4 rule add not fwmark 51824 table 51824", "ip -4 rule add table main suppress_prefixlength 0",
		"sysctl -n net.ipv4.conf.all.src_valid_mark", "sysctl -q -w net.ipv4.conf.all.src_valid_mark=1",
		nftList, nftAdd,
		"ip -6 route add ::/0 dev tun0 table 51824", "ip -6 rule add not fwmark 51824 table 51824", "ip -6 rule add table main suppress_prefixlength 0")
	if _, err := m.Apply(t.Context(), "tun0", c, setMark); err != nil {
		t.Fatal(err)
	}
	rec.expect(t)
	if err := m.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	rec.expect(t, "ip -6 rule del table main suppress_prefixlength 0", "ip -6 rule del not fwmark 51824 table 51824", "ip -6 route del ::/0 dev tun0 table 51824",
		nftList, "nft delete table ip hg-route-tun0",
		"ip -4 rule del table main suppress_prefixlength 0", "ip -4 rule del not fwmark 51824 table 51824", "ip -4 route del 0.0.0.0/0 dev tun0 table 51824")
}

func TestExplicitMarkAndBestEffortSysctl(t *testing.T) {
	nftList := "nft list table ip hg-route-tun0"
	nftAdd := `nft add table ip hg-route-tun0; flush table ip hg-route-tun0; add chain ip hg-route-tun0 preraw { type filter hook prerouting priority raw; policy accept; }; add rule ip hg-route-tun0 preraw iifname != "tun0" ip daddr 172.16.0.0 fib saddr type != local drop comment "hg-route:tun0"; add chain ip hg-route-tun0 premangle { type filter hook prerouting priority mangle; policy accept; }; add chain ip hg-route-tun0 postmangle { type filter hook postrouting priority mangle; policy accept; }; add rule ip hg-route-tun0 postmangle meta l4proto udp meta mark 126 ct mark set mark comment "hg-route:tun0"; add rule ip hg-route-tun0 premangle meta l4proto udp ct mark 126 meta mark set ct mark comment "hg-route:tun0"`
	for _, tc := range []struct{ value, fail string }{
		{"1", ""}, {"", "sysctl -n net.ipv4.conf.all.src_valid_mark"}, {"0", "sysctl -q -w net.ipv4.conf.all.src_valid_mark=1"},
	} {
		m, rec := testRoutes("linux")
		var log bytes.Buffer
		m.Logger = slog.New(slog.NewTextHandler(&log, nil))
		rec.output["sysctl -n net.ipv4.conf.all.src_valid_mark"] = tc.value
		rec.fail[tc.fail] = errors.New("read-only")
		c := routeConfig(t, "auto", 126, "0.0.0.0/0")
		if _, err := m.Apply(t.Context(), "tun0", c, nil); err != nil {
			t.Fatal(err)
		}
		want := []string{"ip -4 route add 0.0.0.0/0 dev tun0 table 126", "ip -4 rule add not fwmark 126 table 126", "ip -4 rule add table main suppress_prefixlength 0", "sysctl -n net.ipv4.conf.all.src_valid_mark"}
		if tc.value == "0" {
			want = append(want, tc.fail)
		}
		want = append(want, nftList, nftAdd)
		rec.expect(t, want...)
		if strings.Contains(log.String(), "WARN") != (tc.fail != "") {
			t.Fatalf("warnings: %q", log.String())
		}
	}
}

func TestRouteFailureRollback(t *testing.T) {
	c := routeConfig(t, "auto", 123, "10.0.0.0/24, ::/0")
	for i, failure := range []string{"ip -4 route show dev tun0 match 10.0.0.0/24", "ip -4 route add 10.0.0.0/24 dev tun0", "ip -6 route add ::/0 dev tun0 table 123", "ip -6 rule add not fwmark 123 table 123", "ip -6 rule add table main suppress_prefixlength 0"} {
		t.Run(failure, func(t *testing.T) {
			m, rec := testRoutes("linux")
			rec.fail[failure] = errors.New("injected failure")
			if _, err := m.Apply(t.Context(), "tun0", c, nil); !errors.Is(err, rec.fail[failure]) {
				t.Fatalf("Apply = %v", err)
			}
			want := []string{"ip -4 route del 10.0.0.0/24 dev tun0", "ip -6 route del ::/0 dev tun0 table 123", "ip -6 rule del not fwmark 123 table 123"}[:max(0, i-1)]
			slices.Reverse(want)
			if got := rec.calls[i+1:]; !slices.Equal(got, want) {
				t.Fatalf("rollback = %v, want %v", got, want)
			}
			rec.calls = nil
			if err := m.Cleanup(t.Context()); err != nil {
				t.Fatal(err)
			}
			rec.expect(t)
		})
	}
}

func TestRouteMarkAndProbeFailure(t *testing.T) {
	c := routeConfig(t, "auto", 0, "::/0")
	failure := errors.New("not permitted")
	for _, where := range []string{"ip -4 -N rule show", "ip -6 route show table 51820", "SetMark"} {
		m, rec := testRoutes("linux")
		rec.fail[where] = failure
		marked := false
		_, err := m.Apply(t.Context(), "tun0", c, func(uint32) error { marked = true; return failure })
		if !errors.Is(err, failure) || marked != (where == "SetMark") {
			t.Fatalf("%s: Apply = %v, set mark = %v", where, err, marked)
		}
		if where == "SetMark" {
			got := rec.calls[len(rec.calls)-3:]
			want := []string{"ip -6 rule del table main suppress_prefixlength 0", "ip -6 rule del not fwmark 51820 table 51820", "ip -6 route del ::/0 dev tun0 table 51820"}
			if !slices.Equal(got, want) {
				t.Fatalf("rollback = %v", got)
			}
		}
		if len(m.installed) != 0 {
			t.Fatalf("leftover routes: %v", m.installed)
		}
	}
}

func TestBSDAndWindowsRouteCommands(t *testing.T) {
	for _, goos := range []string{"darwin", "freebsd", "openbsd", "windows"} {
		t.Run(goos, func(t *testing.T) {
			m, rec := testRoutes(goos)
			c := routeConfig(t, "auto", 0, "172.16.0.1/32, 2001:db8::2/128, 2001:db8:1::/64, 172.16.0.0/30")
			if _, err := m.Apply(t.Context(), "tun0", c, nil); err != nil {
				t.Fatal(err)
			}
			if err := m.Cleanup(t.Context()); err != nil {
				t.Fatal(err)
			}
			switch goos {
			case "windows":
				rec.expect(t, "netsh interface ipv6 add route 2001:db8:1::/64 interface=tun0 store=active", "netsh interface ipv4 add route 172.16.0.0/30 interface=tun0 store=active",
					"netsh interface ipv4 delete route 172.16.0.0/30 interface=tun0 store=active", "netsh interface ipv6 delete route 2001:db8:1::/64 interface=tun0 store=active")
			case "darwin", "openbsd":
				rec.expect(t,
					"route -q -n add -inet6 2001:db8:1::/64 -interface tun0",
					"route -q -n add -inet 172.16.0.1/32 -interface tun0",
					"route -q -n add -inet 172.16.0.0/30 -interface tun0",
					"route -q -n delete -inet 172.16.0.0/30 -interface tun0",
					"route -q -n delete -inet 172.16.0.1/32 -interface tun0",
					"route -q -n delete -inet6 2001:db8:1::/64 -interface tun0",
				)
			default:
				rec.expect(t, "route -q -n add -inet6 2001:db8:1::/64 -interface tun0", "route -q -n add -inet 172.16.0.0/30 -interface tun0",
					"route -q -n delete -inet 172.16.0.0/30 -interface tun0", "route -q -n delete -inet6 2001:db8:1::/64 -interface tun0")
			}
		})
	}
}

func TestUndoRestoresSelectedTableAndSocketMark(t *testing.T) {
	m, rec := testRoutes("linux")
	rec.output["ip -4 route show table 51820"] = "default dev occupied"
	var marks []uint32
	setMark := func(mark uint32) error { marks = append(marks, mark); return nil }
	old := routeConfig(t, "auto", 0, "::/0")
	if _, err := m.Apply(t.Context(), "tun0", old, setMark); err != nil {
		t.Fatal(err)
	}
	rec.calls = nil
	delete(rec.output, "ip -4 route show table 51820")
	undo, err := m.Apply(t.Context(), "tun0", routeConfig(t, "auto", 7, "192.0.2.0/24"), setMark)
	if err != nil {
		t.Fatal(err)
	}
	rec.calls = nil
	if err := undo(); err != nil {
		t.Fatal(err)
	}
	rec.expect(t, "ip -4 route del 192.0.2.0/24 dev tun0", "ip -6 route add ::/0 dev tun0 table 51821", "ip -6 rule add not fwmark 51821 table 51821", "ip -6 rule add table main suppress_prefixlength 0")
	if !slices.Equal(marks, []uint32{51821, 7, 51821}) {
		t.Fatalf("socket marks = %v", marks)
	}
	if _, err := m.Apply(t.Context(), "tun0", old, setMark); err != nil {
		t.Fatal(err)
	}
	rec.expect(t)
}

func TestRouteDeletionFailurePreservesOwnership(t *testing.T) {
	m, rec := testRoutes("linux")
	old := routeConfig(t, "auto", 7, "::/0")
	if _, err := m.Apply(t.Context(), "tun0", old, nil); err != nil {
		t.Fatal(err)
	}
	rec.calls = nil
	del := "ip -6 rule del not fwmark 7 table 7"
	rec.fail[del] = errors.New("delete failed")
	if _, err := m.Apply(t.Context(), "tun0", routeConfig(t, "auto", 7, "192.0.2.0/24"), nil); !errors.Is(err, rec.fail[del]) {
		t.Fatal(err)
	}
	rec.expect(t, "ip -6 rule del table main suppress_prefixlength 0", del, "ip -6 rule add table main suppress_prefixlength 0")
	if err := m.Cleanup(t.Context()); !errors.Is(err, rec.fail[del]) {
		t.Fatal(err)
	}
	rec.expect(t, "ip -6 rule del table main suppress_prefixlength 0", del, "ip -6 route del ::/0 dev tun0 table 7")
	delete(rec.fail, del)
	if err := m.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	rec.expect(t, del)
}

func TestFreshSocketMarkAfterCleanup(t *testing.T) {
	m, rec := testRoutes("linux")
	c := routeConfig(t, "auto", 0, "::/0")
	var mark uint32
	set := func(n uint32) error { mark = n; return nil }
	if _, err := m.Apply(t.Context(), "tun0", c, set); err != nil || mark != 51820 {
		t.Fatalf("initial mark=%d, err=%v", mark, err)
	}
	if err := m.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	rec.output["ip -6 route show table 51820"] = "default dev other"
	if _, err := m.Apply(t.Context(), "tun1", c, set); err != nil || mark != 51821 {
		t.Fatalf("fresh mark=%d, err=%v", mark, err)
	}
}

func TestRouteReloadAfterCoveringPrefixRemoved(t *testing.T) {
	m, rec := testRoutes("linux")
	parent := "10.0.0.0/8"
	child := "10.1.0.0/16"
	apply := func(allowed string) {
		t.Helper()
		if _, err := m.Apply(t.Context(), "tun0", routeConfig(t, "auto", 0, allowed), nil); err != nil {
			t.Fatal(err)
		}
	}
	apply(parent)
	rec.calls = nil
	query := "ip -4 route show dev tun0 match " + child
	rec.output[query] = parent + " dev tun0"
	apply(parent + ", " + child)
	rec.expect(t, query, "ip -4 route add 10.1.0.0/16 dev tun0")
	delete(rec.output, query)
	apply(child)
	rec.expect(t, "ip -4 route del 10.0.0.0/8 dev tun0")
}

func TestLinuxIPv4ConnmarkIPTablesFallbackAndRollback(t *testing.T) {
	m, rec := testRoutes("linux")
	m.LookPath = func(name string) (string, error) {
		if name == "iptables" {
			return "/usr/sbin/iptables", nil
		}
		return "", exec.ErrNotFound
	}
	rec.output["sysctl -n net.ipv4.conf.all.src_valid_mark"] = "1"
	c := routeConfig(t, "auto", 51820, "0.0.0.0/0")
	if _, err := m.Apply(t.Context(), "tun0", c, nil); err != nil {
		t.Fatal(err)
	}
	rawAdd := "iptables -w -t raw -A PREROUTING ! -i tun0 -d 172.16.0.0 -m addrtype ! --src-type LOCAL -j DROP -m comment --comment hg-route-tun0"
	postAdd := "iptables -w -t mangle -A POSTROUTING -p udp -m mark --mark 51820 -j CONNMARK --save-mark -m comment --comment hg-route-tun0"
	preAdd := "iptables -w -t mangle -A PREROUTING -p udp -m connmark --mark 51820 -j CONNMARK --restore-mark -m comment --comment hg-route-tun0"
	rec.expect(t,
		"ip -4 route add 0.0.0.0/0 dev tun0 table 51820",
		"ip -4 rule add not fwmark 51820 table 51820",
		"ip -4 rule add table main suppress_prefixlength 0",
		"sysctl -n net.ipv4.conf.all.src_valid_mark",
		rawAdd, postAdd, preAdd,
	)

	rawDel := strings.Replace(rawAdd, " -A ", " -D ", 1)
	postDel := strings.Replace(postAdd, " -A ", " -D ", 1)
	preDel := strings.Replace(preAdd, " -A ", " -D ", 1)
	if err := m.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	rec.expect(t,
		preDel, postDel, rawDel,
		"ip -4 rule del table main suppress_prefixlength 0",
		"ip -4 rule del not fwmark 51820 table 51820",
		"ip -4 route del 0.0.0.0/0 dev tun0 table 51820",
	)

	// Partial failure on 3rd iptables rule rolls back the first two rules AND ip rules/routes.
	rec.fail[preAdd] = errors.New("xt_connmark missing")
	if _, err := m.Apply(t.Context(), "tun0", c, nil); !errors.Is(err, rec.fail[preAdd]) {
		t.Fatalf("Apply = %v, want injected error", err)
	}
	rec.expect(t,
		"ip -4 route add 0.0.0.0/0 dev tun0 table 51820",
		"ip -4 rule add not fwmark 51820 table 51820",
		"ip -4 rule add table main suppress_prefixlength 0",
		"sysctl -n net.ipv4.conf.all.src_valid_mark",
		rawAdd, postAdd, preAdd,
		postDel, rawDel,
		"ip -4 rule del table main suppress_prefixlength 0",
		"ip -4 rule del not fwmark 51820 table 51820",
		"ip -4 route del 0.0.0.0/0 dev tun0 table 51820",
	)
}

func TestLinuxIPv4ConnmarkMissingToolsWarns(t *testing.T) {
	m, rec := testRoutes("linux")
	m.LookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	var log bytes.Buffer
	m.Logger = slog.New(slog.NewTextHandler(&log, nil))
	rec.output["sysctl -n net.ipv4.conf.all.src_valid_mark"] = "1"
	if _, err := m.Apply(t.Context(), "tun0", routeConfig(t, "auto", 51820, "0.0.0.0/0"), nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "WARN") || !strings.Contains(log.String(), "CONNMARK") {
		t.Fatalf("expected CONNMARK missing-tools warning, got %q", log.String())
	}
	rec.expect(t,
		"ip -4 route add 0.0.0.0/0 dev tun0 table 51820",
		"ip -4 rule add not fwmark 51820 table 51820",
		"ip -4 rule add table main suppress_prefixlength 0",
		"sysctl -n net.ipv4.conf.all.src_valid_mark",
	)
}

func TestLinuxConnmarkTableNameBijection(t *testing.T) {
	cases := map[string]string{
		"tun0":   "hg-route-tun0",
		"hg-0":   "hg-route-hg-0",
		"hg.0":   "hg-route-hg_2e0",
		"hg_0":   "hg-route-hg_5f0",
		"hg_2e0": "hg-route-hg_5f2e0",
	}
	seen := make(map[string]string, len(cases))
	for iface, want := range cases {
		got := connmarkTableName(iface)
		if got != want {
			t.Fatalf("connmarkTableName(%q) = %q, want %q", iface, got, want)
		}
		if prev, dup := seen[got]; dup {
			t.Fatalf("collision: %q and %q both mapped to %q", prev, iface, got)
		}
		seen[got] = iface
	}
}

func TestLinuxNFTTableOwnershipProtection(t *testing.T) {
	c := routeConfig(t, "auto", 51820, "0.0.0.0/0")
	listCall := "nft list table ip hg-route-hg_2e0"

	t.Run("refuses to overwrite unowned table on Apply", func(t *testing.T) {
		m, rec := testRoutes("linux")
		rec.output["sysctl -n net.ipv4.conf.all.src_valid_mark"] = "1"
		rec.output[listCall] = "table ip hg-route-hg_2e0 {\n\tchain custom {}\n}\n"
		_, err := m.Apply(t.Context(), "hg.0", c, nil)
		if err == nil || !strings.Contains(err.Error(), "without owner marker") {
			t.Fatalf("Apply = %v, want owner marker error", err)
		}
		for _, call := range rec.calls {
			if strings.HasPrefix(call, "nft add ") || strings.HasPrefix(call, "nft delete ") {
				t.Fatalf("unexpected nft mutation on unowned table: %s", call)
			}
		}
	})

	t.Run("refuses to delete unowned table and tolerates absent table on Cleanup", func(t *testing.T) {
		m, rec := testRoutes("linux")
		rec.output["sysctl -n net.ipv4.conf.all.src_valid_mark"] = "1"
		rec.fail[listCall] = &exec.ExitError{Stderr: []byte("Error: No such file or directory\n")}
		if _, err := m.Apply(t.Context(), "hg.0", c, nil); err != nil {
			t.Fatal(err)
		}
		rec.calls = nil

		// Unowned table replaces ours -> Cleanup must not delete it.
		delete(rec.fail, listCall)
		rec.output[listCall] = "table ip hg-route-hg_2e0 {\n\tchain admin {}\n}\n"
		if err := m.Cleanup(t.Context()); err == nil || !strings.Contains(err.Error(), "without owner marker") {
			t.Fatalf("Cleanup = %v, want owner marker error", err)
		}
		for _, call := range rec.calls {
			if strings.HasPrefix(call, "nft delete ") {
				t.Fatalf("unexpected nft delete on unowned table: %s", call)
			}
		}
		rec.calls = nil

		// Once table disappears, retry Cleanup treats it as already cleaned.
		delete(rec.output, listCall)
		rec.fail[listCall] = &exec.ExitError{Stderr: []byte("Error: No such file or directory\n")}
		if err := m.Cleanup(t.Context()); err != nil {
			t.Fatalf("Cleanup retry with absent table = %v", err)
		}
		rec.expect(t, listCall)
	})
}

func TestLinuxIPTablesPartialCleanupRetry(t *testing.T) {
	m, rec := testRoutes("linux")
	m.LookPath = func(name string) (string, error) {
		if name == "iptables" {
			return "/usr/sbin/iptables", nil
		}
		return "", exec.ErrNotFound
	}
	rec.output["sysctl -n net.ipv4.conf.all.src_valid_mark"] = "1"
	c := routeConfig(t, "auto", 51820, "0.0.0.0/0")
	if _, err := m.Apply(t.Context(), "tun0", c, nil); err != nil {
		t.Fatal(err)
	}
	rec.calls = nil

	rawDel := "iptables -w -t raw -D PREROUTING ! -i tun0 -d 172.16.0.0 -m addrtype ! --src-type LOCAL -j DROP -m comment --comment hg-route-tun0"
	postDel := "iptables -w -t mangle -D POSTROUTING -p udp -m mark --mark 51820 -j CONNMARK --save-mark -m comment --comment hg-route-tun0"
	preDel := "iptables -w -t mangle -D PREROUTING -p udp -m connmark --mark 51820 -j CONNMARK --restore-mark -m comment --comment hg-route-tun0"

	// Transient failure on 2nd rule during first Cleanup: #1, #3, and ip rules succeed and are removed from m.installed.
	transient := errors.New("xtables lock busy")
	rec.fail[postDel] = transient
	if err := m.Cleanup(t.Context()); !errors.Is(err, transient) {
		t.Fatalf("first Cleanup = %v, want transient error", err)
	}
	rec.expect(t,
		preDel, postDel, rawDel,
		"ip -4 rule del table main suppress_prefixlength 0",
		"ip -4 rule del not fwmark 51820 table 51820",
		"ip -4 route del 0.0.0.0/0 dev tun0 table 51820",
	)

	// Second Cleanup retries ONLY the failed rule and clears m.installed cleanly.
	delete(rec.fail, postDel)
	if err := m.Cleanup(t.Context()); err != nil {
		t.Fatalf("second Cleanup = %v", err)
	}
	rec.expect(t, postDel)

	// Third Cleanup is a pure no-op.
	if err := m.Cleanup(t.Context()); err != nil {
		t.Fatalf("third Cleanup = %v", err)
	}
	rec.expect(t)

	// Already-absent iptables rule ("Bad rule") is treated as cleaned.
	if _, err := m.Apply(t.Context(), "tun0", c, nil); err != nil {
		t.Fatal(err)
	}
	rec.calls = nil
	rec.fail[postDel] = &exec.ExitError{Stderr: []byte("iptables: Bad rule (does a matching rule exist in that chain?).\n")}
	if err := m.Cleanup(t.Context()); err != nil {
		t.Fatalf("Cleanup with already-absent rule = %v", err)
	}
}

func TestUnusedMarkToleratesSingleStackIPv4WhenIPv6Disabled(t *testing.T) {
	m, rec := testRoutes("linux")
	rec.fail["ip -6 -N rule show"] = errors.New("Address family not supported by protocol")
	rec.output["sysctl -n net.ipv4.conf.all.src_valid_mark"] = "1"
	var gotMark uint32
	c := routeConfig(t, "auto", 0, "0.0.0.0/0")
	if _, err := m.Apply(t.Context(), "tun0", c, func(mark uint32) error {
		gotMark = mark
		return nil
	}); err != nil {
		t.Fatalf("Apply on IPv4-only host with disabled IPv6 failed: %v", err)
	}
	if gotMark != 51820 {
		t.Fatalf("selected auto mark = %d, want 51820", gotMark)
	}
}
