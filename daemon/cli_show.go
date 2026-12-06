// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/syx0310/hysteriaguard/transport/hysteria"
)

func runShowCommand(args []string, stdout, stderr io.Writer, controlDir string) int {
	fs := flag.NewFlagSet("hyg show", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "emit JSON output")
	// Allow --json after positional arguments as well (e.g. `hyg show hyg0 --json`).
	var filtered []string
	for _, arg := range args {
		switch arg {
		case "-json", "--json":
			*asJSON = true
		default:
			filtered = append(filtered, arg)
		}
	}
	if err := fs.Parse(filtered); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) > 2 {
		fmt.Fprintln(stderr, "hyg show: usage: hyg show [all | interfaces | <interface> [field]] [--json]")
		return 2
	}

	client := ControlClient{ControlDir: controlDir}
	ctx := context.Background()

	if len(rest) == 1 && rest[0] == "interfaces" {
		ifaces, err := client.ListInterfaces()
		if err != nil {
			fmt.Fprintf(stderr, "hyg show: %v\n", err)
			return 1
		}
		if *asJSON {
			if ifaces == nil {
				ifaces = []string{}
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(ifaces)
			return 0
		}
		if len(ifaces) > 0 {
			fmt.Fprintln(stdout, strings.Join(ifaces, " "))
		}
		return 0
	}

	if len(rest) == 0 || (len(rest) == 1 && rest[0] == "all") {
		ifaces, err := client.ListInterfaces()
		if err != nil {
			fmt.Fprintf(stderr, "hyg show: %v\n", err)
			return 1
		}
		statuses := make([]InterfaceStatus, 0, len(ifaces))
		for _, iface := range ifaces {
			st, stErr := client.Status(ctx, iface)
			if stErr != nil {
				if errors.Is(stErr, ErrInterfaceNotRunning) {
					continue
				}
				fmt.Fprintf(stderr, "hyg show %s: %v\n", iface, stErr)
				return 1
			}
			statuses = append(statuses, st)
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(statuses)
			return 0
		}
		now := time.Now()
		for i, st := range statuses {
			if i > 0 {
				fmt.Fprintln(stdout)
			}
			writeHumanInterfaceStatus(stdout, st, now)
		}
		return 0
	}

	iface := rest[0]
	st, err := client.Status(ctx, iface)
	if err != nil {
		fmt.Fprintf(stderr, "hyg show %s: %v\n", iface, err)
		return 1
	}
	if len(rest) == 1 {
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(st)
			return 0
		}
		writeHumanInterfaceStatus(stdout, st, time.Now())
		return 0
	}

	if *asJSON && len(rest) == 2 {
		fmt.Fprintln(stderr, "hyg show: --json cannot be combined with a single-field filter")
		return 2
	}
	field := strings.ToLower(rest[1])
	if err := writeInterfaceField(stdout, st, field); err != nil {
		fmt.Fprintf(stderr, "hyg show %s: %v\n", iface, err)
		return 2
	}
	return 0
}

func writeHumanInterfaceStatus(w io.Writer, st InterfaceStatus, now time.Time) {
	fmt.Fprintf(w, "interface: %s\n", st.Interface)
	if len(st.Addresses) > 0 {
		fmt.Fprintf(w, "  addresses: %s\n", strings.Join(st.Addresses, ", "))
	}
	if st.ListenPort != 0 {
		fmt.Fprintf(w, "  listening port: %d\n", st.ListenPort)
	}
	if st.FwMark != 0 {
		fmt.Fprintf(w, "  fwmark: 0x%x\n", st.FwMark)
	}
	gsoLabel := "off"
	if st.DatagramGSO {
		gsoLabel = "on"
	}
	fmt.Fprintf(w, "  mtu: %d (datagram gso: %s)\n", st.MTU, gsoLabel)

	for _, p := range st.Peers {
		fmt.Fprintln(w)
		writeHumanPeerStatus(w, p, now)
	}
}

func writeHumanPeerStatus(w io.Writer, p hysteria.PeerStatusSnapshot, now time.Time) {
	fmt.Fprintf(w, "peer: %s\n", p.PeerID)
	obfs := "none"
	if p.Salamander {
		obfs = "salamander"
	}
	fmt.Fprintf(w, "  role: %s (auth: %s, obfs: %s)\n", p.Role, p.AuthMode, obfs)

	if epLine := formatPeerEndpointLine(p, now); epLine != "" {
		fmt.Fprintf(w, "  endpoint: %s\n", epLine)
	}
	if len(p.AllowedIPs) > 0 {
		fmt.Fprintf(w, "  allowed ips: %s\n", strings.Join(p.AllowedIPs, ", "))
	} else {
		fmt.Fprintln(w, "  allowed ips: (none)")
	}

	switch p.State {
	case "active":
		var parts []string
		if p.SessionReadyUnixNano > 0 {
			up := now.Sub(time.Unix(0, p.SessionReadyUnixNano))
			if up < 0 {
				up = 0
			}
			parts = append(parts, "uptime: "+formatCompactDuration(up))
		}
		if p.RTTNanos > 0 {
			rttMS := float64(p.RTTNanos) / float64(time.Millisecond)
			parts = append(parts, fmt.Sprintf("rtt: %.1f ms", rttMS))
		}
		if p.InnerMTU > 0 {
			parts = append(parts, fmt.Sprintf("inner mtu: %d B", p.InnerMTU))
		}
		if len(parts) > 0 {
			fmt.Fprintf(w, "  session: active (%s)\n", strings.Join(parts, ", "))
		} else {
			fmt.Fprintln(w, "  session: active")
		}
		if cc := formatCongestionLine(p); cc != "" {
			fmt.Fprintf(w, "  congestion: %s\n", cc)
		}
		if fecLine := formatFECLine(p); fecLine != "" {
			fmt.Fprintf(w, "  fec: %s\n", fecLine)
		}
	default:
		fmt.Fprintf(w, "  session: %s\n", p.State)
	}

	if p.LastReceiveUnixNano > 0 {
		ago := now.Sub(time.Unix(0, p.LastReceiveUnixNano))
		if ago < 0 {
			ago = 0
		}
		fmt.Fprintf(w, "  latest receive: %s ago\n", formatCompactDuration(ago))
	}
	if p.RxBytes > 0 || p.TxBytes > 0 || p.State == "active" {
		fmt.Fprintf(w, "  transfer: %s received, %s sent\n", formatHumanBytes(p.RxBytes), formatHumanBytes(p.TxBytes))
	}
	if p.PersistentKeepaliveNS > 0 {
		fmt.Fprintf(w, "  persistent keepalive: every %s\n", formatCompactDuration(time.Duration(p.PersistentKeepaliveNS)))
	}
}

func formatPeerEndpointLine(p hysteria.PeerStatusSnapshot, now time.Time) string {
	switch {
	case p.ConfiguredEndpoint != "" && p.RemoteAddr != "" && p.ConfiguredEndpoint != p.RemoteAddr:
		base := fmt.Sprintf("%s -> %s", p.ConfiguredEndpoint, p.RemoteAddr)
		if p.DDNSEnabled {
			ddnsMeta := fmt.Sprintf("ddns: %s", formatCompactDuration(time.Duration(p.DDNSIntervalNS)))
			if p.DDNSLastResolvedNano > 0 {
				ago := max(time.Duration(0), now.Sub(time.Unix(0, p.DDNSLastResolvedNano)))
				ddnsMeta += ", checked " + formatCompactDuration(ago) + " ago"
			}
			if p.DDNSSwitches > 0 {
				ddnsMeta += fmt.Sprintf(", switches: %d", p.DDNSSwitches)
			}
			base += " (" + ddnsMeta + ")"
		}
		return base
	case p.ConfiguredEndpoint != "":
		if p.DDNSLastResolvedAddr != "" && p.DDNSLastResolvedAddr != p.ConfiguredEndpoint {
			return fmt.Sprintf("%s -> %s", p.ConfiguredEndpoint, p.DDNSLastResolvedAddr)
		}
		return p.ConfiguredEndpoint
	case p.RemoteAddr != "":
		return p.RemoteAddr
	default:
		return ""
	}
}

func formatCongestionLine(p hysteria.PeerStatusSnapshot) string {
	switch p.CongestionAlgorithm {
	case "brutal":
		if p.NegotiatedTxBps > 0 {
			mbps := float64(p.NegotiatedTxBps*8) / 1_000_000.0
			return fmt.Sprintf("brutal (tx target: %.1f Mbps)", mbps)
		}
		return "brutal"
	case "bbr":
		if p.BBRProfile != "" {
			return fmt.Sprintf("bbr (%s)", p.BBRProfile)
		}
		return "bbr"
	default:
		return p.CongestionAlgorithm
	}
}

func formatFECLine(p hysteria.PeerStatusSnapshot) string {
	if !p.FECNegotiated {
		return ""
	}
	warmup := "off"
	if p.FECWarmupActive {
		warmup = "active"
	} else if p.FECWarmup {
		warmup = "ready"
	}
	return fmt.Sprintf("rs-v1 (parity: %d/%d, interleave: %d, warmup: %s, sent: %d shards, recovered: %d pkts)",
		p.FECParityShards, p.FECDataShards, max(1, p.FECInterleave), warmup, p.FECShardsSent, p.FECPacketsRecovered)
}

func writeInterfaceField(w io.Writer, st InterfaceStatus, field string) error {
	switch field {
	case "peers":
		for _, p := range st.Peers {
			fmt.Fprintln(w, p.PeerID)
		}
	case "endpoints":
		for _, p := range st.Peers {
			ep := p.RemoteAddr
			if ep == "" {
				ep = p.DDNSLastResolvedAddr
			}
			if ep == "" {
				ep = p.ConfiguredEndpoint
			}
			if ep == "" {
				ep = "(none)"
			}
			fmt.Fprintf(w, "%s\t%s\n", p.PeerID, ep)
		}
	case "allowed-ips":
		for _, p := range st.Peers {
			ips := "(none)"
			if len(p.AllowedIPs) > 0 {
				ips = strings.Join(p.AllowedIPs, " ")
			}
			fmt.Fprintf(w, "%s\t%s\n", p.PeerID, ips)
		}
	case "latest-handshakes":
		for _, p := range st.Peers {
			var sec int64
			if p.LastHandshakeUnixNano > 0 {
				sec = p.LastHandshakeUnixNano / int64(time.Second)
			} else if p.SessionReadyUnixNano > 0 {
				sec = p.SessionReadyUnixNano / int64(time.Second)
			}
			fmt.Fprintf(w, "%s\t%d\n", p.PeerID, sec)
		}
	case "latest-receives":
		for _, p := range st.Peers {
			var sec int64
			if p.LastReceiveUnixNano > 0 {
				sec = p.LastReceiveUnixNano / int64(time.Second)
			}
			fmt.Fprintf(w, "%s\t%d\n", p.PeerID, sec)
		}
	case "transfer":
		for _, p := range st.Peers {
			fmt.Fprintf(w, "%s\t%d\t%d\n", p.PeerID, p.RxBytes, p.TxBytes)
		}
	case "persistent-keepalive":
		for _, p := range st.Peers {
			if p.PersistentKeepaliveNS <= 0 {
				fmt.Fprintf(w, "%s\toff\n", p.PeerID)
			} else {
				fmt.Fprintf(w, "%s\t%d\n", p.PeerID, p.PersistentKeepaliveNS/int64(time.Second))
			}
		}
	case "listen-port":
		fmt.Fprintf(w, "%d\n", st.ListenPort)
	case "fwmark":
		if st.FwMark == 0 {
			fmt.Fprintln(w, "off")
		} else {
			fmt.Fprintf(w, "0x%x\n", st.FwMark)
		}
	case "pmtu":
		for _, p := range st.Peers {
			fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\n", p.PeerID, p.State, p.InnerMTU, p.MaxInnerMTU, p.ICMPPacketTooBig)
		}
	case "fec":
		for _, p := range st.Peers {
			fmt.Fprintf(w, "%s\t%t\t%d/%d\t%d\t%d\t%d\n",
				p.PeerID, p.FECNegotiated, p.FECParityShards, p.FECDataShards, max(1, p.FECInterleave), p.FECShardsSent, p.FECPacketsRecovered)
		}
	case "ddns":
		for _, p := range st.Peers {
			cfgEP := p.ConfiguredEndpoint
			if cfgEP == "" {
				cfgEP = "(none)"
			}
			activeEP := p.RemoteAddr
			if activeEP == "" {
				activeEP = p.DDNSLastResolvedAddr
			}
			if activeEP == "" {
				activeEP = "(none)"
			}
			intervalStr := "off"
			if p.DDNSEnabled && p.DDNSIntervalNS > 0 {
				intervalStr = time.Duration(p.DDNSIntervalNS).String()
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\n",
				p.PeerID, cfgEP, activeEP, intervalStr, p.DDNSSwitches, p.DDNSFailures)
		}
	case "dump":
		fwmark := "off"
		if st.FwMark != 0 {
			fwmark = fmt.Sprintf("0x%x", st.FwMark)
		}
		fmt.Fprintf(w, "%s\t%d\t%s\t%d\n", st.Interface, st.ListenPort, fwmark, st.MTU)
		for _, p := range st.Peers {
			ep := p.RemoteAddr
			if ep == "" {
				ep = p.ConfiguredEndpoint
			}
			if ep == "" {
				ep = "(none)"
			}
			allowed := "(none)"
			if len(p.AllowedIPs) > 0 {
				allowed = strings.Join(p.AllowedIPs, ",")
			}
			var lastSec int64
			if p.LastReceiveUnixNano > 0 {
				lastSec = p.LastReceiveUnixNano / int64(time.Second)
			}
			keepalive := "off"
			if p.PersistentKeepaliveNS > 0 {
				keepalive = fmt.Sprintf("%d", p.PersistentKeepaliveNS/int64(time.Second))
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\t%d\t%s\t%s\t%d\n",
				p.PeerID, p.Role, ep, allowed, lastSec, p.RxBytes, p.TxBytes, keepalive, p.State, p.InnerMTU)
		}
	default:
		return fmt.Errorf("unknown show field %q (expected peers, endpoints, allowed-ips, latest-handshakes, transfer, persistent-keepalive, listen-port, fwmark, pmtu, fec, ddns, or dump)", field)
	}
	return nil
}

func formatHumanBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	suffixes := [...]string{"KiB", "MiB", "GiB", "TiB", "PiB"}
	return fmt.Sprintf("%.2f %s", float64(b)/float64(div), suffixes[exp])
}

func formatCompactDuration(d time.Duration) string {
	if d < time.Second {
		if d <= 0 {
			return "0s"
		}
		return fmt.Sprintf("%dms", max(int64(1), d.Milliseconds()))
	}
	totalSec := int64(d.Round(time.Second) / time.Second)
	days := totalSec / 86400
	hours := (totalSec % 86400) / 3600
	minutes := (totalSec % 3600) / 60
	seconds := totalSec % 60
	var parts []string
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%dd", days))
	}
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%dh", hours))
	}
	if minutes > 0 {
		parts = append(parts, fmt.Sprintf("%dm", minutes))
	}
	if seconds > 0 || len(parts) == 0 {
		parts = append(parts, fmt.Sprintf("%ds", seconds))
	}
	return strings.Join(parts, " ")
}
