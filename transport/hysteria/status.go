// SPDX-License-Identifier: MIT

package hysteria

import (
	"encoding/base64"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/syx0310/hysteriaguard/config"
	"github.com/syx0310/hysteriaguard/transport"
)

// ManagerStatusSnapshot is a credential-free live view of the transport manager
// and its installed peers, suitable for local CLI inspection.
type ManagerStatusSnapshot struct {
	Running       bool                 `json:"running"`
	ListenAddress string               `json:"listen_address,omitempty"`
	ListenPort    uint16               `json:"listen_port,omitempty"`
	FwMark        uint32               `json:"fwmark"`
	DatagramGSO   bool                 `json:"datagram_gso"`
	DisablePMTUD  bool                 `json:"disable_pmtud"`
	IdleTimeoutNS int64                `json:"idle_timeout_ns"`
	AuthFailures  uint64               `json:"auth_failures"`
	AuthLimited   uint64               `json:"auth_limited"`
	Peers         []PeerStatusSnapshot `json:"peers"`
}

// PeerStatusSnapshot describes one peer's redacted configuration, live session
// properties, adaptive FEC/congestion parameters, DDNS state, and traffic totals.
type PeerStatusSnapshot struct {
	PeerID                string   `json:"peer_id"`
	Role                  string   `json:"role"`
	AuthMode              string   `json:"auth_mode"`
	Salamander            bool     `json:"salamander"`
	ConfiguredEndpoint    string   `json:"configured_endpoint,omitempty"`
	ServerName            string   `json:"server_name,omitempty"`
	SPKIPin               string   `json:"spki_pin,omitempty"`
	AllowedIPs            []string `json:"allowed_ips"`
	PersistentKeepaliveNS int64    `json:"persistent_keepalive_ns,omitempty"`
	ConfiguredMaxTxBps    uint64   `json:"configured_max_tx_bps,omitempty"`
	ConfiguredMaxRxBps    uint64   `json:"configured_max_rx_bps,omitempty"`
	BBRProfile            string   `json:"bbr_profile"`
	FECWarmup             bool     `json:"fec_warmup"`

	State                 string `json:"state"`
	LocalAddr             string `json:"local_addr,omitempty"`
	RemoteAddr            string `json:"remote_addr,omitempty"`
	SessionReadyUnixNano  int64  `json:"session_ready_unix_nano,omitempty"`
	LastHandshakeUnixNano int64  `json:"last_handshake_unix_nano,omitempty"`
	LastReceiveUnixNano   int64  `json:"last_receive_unix_nano,omitempty"`
	RTTNanos              int64  `json:"rtt_nanos,omitempty"`
	InnerMTU              int64  `json:"inner_mtu,omitempty"`
	MaxInnerMTU           int    `json:"max_inner_mtu,omitempty"`
	CWNDBytes             int64  `json:"cwnd_bytes,omitempty"`
	GSOActive             bool   `json:"gso_active"`
	CongestionAlgorithm   string `json:"congestion_algorithm,omitempty"`
	NegotiatedTxBps       uint64 `json:"negotiated_tx_bps,omitempty"`

	FECNegotiated       bool   `json:"fec_negotiated"`
	FECDataShards       int    `json:"fec_data_shards,omitempty"`
	FECParityShards     int    `json:"fec_parity_shards,omitempty"`
	FECInterleave       int    `json:"fec_interleave,omitempty"`
	FECWarmupActive     bool   `json:"fec_warmup_active"`
	FECLossPPM          uint64 `json:"fec_loss_ppm,omitempty"`
	FECShardsSent       uint64 `json:"fec_shards_sent"`
	FECPacketsRecovered uint64 `json:"fec_packets_recovered"`

	DDNSEnabled          bool   `json:"ddns_enabled"`
	DDNSIntervalNS       int64  `json:"ddns_interval_ns,omitempty"`
	DDNSLastResolvedAddr string `json:"ddns_last_resolved_addr,omitempty"`
	DDNSLastResolvedNano int64  `json:"ddns_last_resolved_unix_nano,omitempty"`
	DDNSLastError        string `json:"ddns_last_error,omitempty"`
	DDNSResolutions      uint64 `json:"ddns_resolutions"`
	DDNSFailures         uint64 `json:"ddns_failures"`
	DDNSSwitches         uint64 `json:"ddns_switches"`

	RxBytes          uint64 `json:"rx_bytes"`
	TxBytes          uint64 `json:"tx_bytes"`
	RxPackets        uint64 `json:"rx_packets"`
	TxPackets        uint64 `json:"tx_packets"`
	OuterRxBytes     uint64 `json:"outer_rx_bytes"`
	OuterTxBytes     uint64 `json:"outer_tx_bytes"`
	PacketsLost      uint64 `json:"packets_lost"`
	Reconnects       uint64 `json:"reconnects"`
	SessionStarts    uint64 `json:"session_starts"`
	SessionFailures  uint64 `json:"session_failures"`
	ICMPPacketTooBig uint64 `json:"icmp_packet_too_big"`
}

func (m *Manager) StatusSnapshot() ManagerStatusSnapshot {
	if m == nil {
		return ManagerStatusSnapshot{}
	}
	m.mu.Lock()
	running := m.running && !m.closing && !m.terminal
	spec := m.spec
	peers := make([]*managedPeer, 0, len(m.peers))
	for _, peer := range m.peers {
		peers = append(peers, peer)
	}
	m.mu.Unlock()

	var out ManagerStatusSnapshot
	out.Running = running
	out.FwMark = m.currentSocketMark()
	ifaceHasSalamander := false
	if spec != nil {
		ifaceHasSalamander = spec.interface_.HasSalamander()
		out.DatagramGSO = spec.transport.DatagramGSO() || m.options.ExperimentalEnableDatagramGSO
		out.DisablePMTUD = spec.transport.DisablePMTUD()
		out.IdleTimeoutNS = spec.transport.IdleTimeout().Nanoseconds()
		if cfgListen := spec.interface_.ListenAddress(); cfgListen.Port() != 0 {
			out.ListenAddress = cfgListen.String()
			out.ListenPort = cfgListen.Port()
		}
	}
	if actualListen := m.ListenerAddr(); actualListen != nil {
		addrStr := actualListen.String()
		out.ListenAddress = addrStr
		if _, portStr, err := net.SplitHostPort(addrStr); err == nil {
			if p, pErr := strconv.ParseUint(portStr, 10, 16); pErr == nil {
				out.ListenPort = uint16(p)
			}
		}
	}

	metricSnap := m.metrics.Snapshot()
	out.AuthFailures = metricSnap.AuthFailures
	out.AuthLimited = metricSnap.AuthLimited
	metricsByPeer := make(map[transport.PeerID]PeerMetricsSnapshot, len(metricSnap.Peers))
	for _, pm := range metricSnap.Peers {
		metricsByPeer[pm.PeerID] = pm
	}

	peerSnaps := make([]PeerStatusSnapshot, 0, len(peers))
	for _, peer := range peers {
		ps, ok := buildPeerStatusSnapshot(peer, metricsByPeer[peer.id], ifaceHasSalamander, m.options.ExperimentalEnableFECWarmup)
		if ok {
			peerSnaps = append(peerSnaps, ps)
		}
	}
	slices.SortFunc(peerSnaps, func(a, b PeerStatusSnapshot) int {
		return strings.Compare(a.PeerID, b.PeerID)
	})
	out.Peers = peerSnaps
	return out
}

func buildPeerStatusSnapshot(peer *managedPeer, pm PeerMetricsSnapshot, ifaceHasSalamander bool, experimentalFECWarmup bool) (PeerStatusSnapshot, bool) {
	if peer == nil {
		return PeerStatusSnapshot{}, false
	}
	peer.mu.Lock()
	if peer.removed {
		peer.mu.Unlock()
		return PeerStatusSnapshot{}, false
	}
	spec := peer.spec
	active := peer.active
	ddns := peer.ddns
	peer.mu.Unlock()

	authMode := "mtls"
	if spec.AuthProfile() == config.ProfileMasqueradeToken {
		authMode = "token"
	}
	var spkiPin string
	if pin, ok := spec.SPKIPin(); ok {
		spkiPin = "sha256:" + base64.RawStdEncoding.EncodeToString(pin[:])
	}
	allowedPrefixes := spec.AllowedIPs()
	allowed := make([]string, len(allowedPrefixes))
	for i, prefix := range allowedPrefixes {
		allowed[i] = prefix.String()
	}

	salamanderEnabled := spec.HasSalamander()
	if spec.Role() == config.RoleAccept {
		salamanderEnabled = ifaceHasSalamander
	}
	endpoint := spec.Endpoint()
	snap := PeerStatusSnapshot{
		PeerID:                encodeTransportPeerID(peer.id),
		Role:                  string(spec.Role()),
		AuthMode:              authMode,
		Salamander:            salamanderEnabled,
		ConfiguredEndpoint:    endpoint.String(),
		ServerName:            spec.ServerName(),
		SPKIPin:               spkiPin,
		AllowedIPs:            allowed,
		PersistentKeepaliveNS: spec.PersistentKeepalive().Nanoseconds(),
		ConfiguredMaxTxBps:    spec.MaxTx(),
		ConfiguredMaxRxBps:    spec.MaxRx(),
		BBRProfile:            spec.BBRProfile(),
		FECWarmup:             spec.FECWarmup() || experimentalFECWarmup,
		LastHandshakeUnixNano: peer.lastHandshakeNano.Load(),

		DDNSEnabled:     spec.Role() == config.RoleDial && endpoint.IsDomain() && spec.DDNSInterval() > 0,
		DDNSIntervalNS:  spec.DDNSInterval().Nanoseconds(),
		DDNSLastError:   ddns.lastError,
		DDNSResolutions: pm.DDNSResolutions,
		DDNSFailures:    pm.DDNSFailures,
		DDNSSwitches:    pm.DDNSSwitches,

		FECShardsSent:       pm.FECShardsSent,
		FECPacketsRecovered: pm.FECPacketsRecovered,
		RxBytes:             pm.RxBytes,
		TxBytes:             pm.TxBytes,
		RxPackets:           pm.RxPackets,
		TxPackets:           pm.TxPackets,
		OuterRxBytes:        pm.OuterRXBytes,
		OuterTxBytes:        pm.OuterTXBytes,
		PacketsLost:         pm.PacketsLost,
		Reconnects:          pm.Reconnects,
		SessionStarts:       pm.SessionStarts,
		SessionFailures:     pm.SessionFailures,
		ICMPPacketTooBig:    pm.ICMPPacketTooBig,
	}
	if ddns.lastResolvedAddr.IsValid() {
		snap.DDNSLastResolvedAddr = ddns.lastResolvedAddr.String()
	}
	if !ddns.lastResolvedAt.IsZero() {
		snap.DDNSLastResolvedNano = ddns.lastResolvedAt.UnixNano()
	}

	if active != nil {
		snap.State = "active"
		snap.LocalAddr = active.localAddrString()
		snap.RemoteAddr = active.remoteAddrString()
		snap.SessionReadyUnixNano = active.readyAtNano.Load()
		snap.LastReceiveUnixNano = active.lastOuterRXNano.Load()
		snap.RTTNanos = pm.RTTNanos
		snap.InnerMTU = active.innerMTU.Load()
		snap.MaxInnerMTU = active.maxInnerMTU
		snap.CWNDBytes = pm.CWNDBytes
		snap.GSOActive = pm.GSOEnabled
		snap.CongestionAlgorithm = string(active.congestionSelection.Algorithm)
		snap.NegotiatedTxBps = active.congestionSelection.BytesPerSecond
		if active.fecController != nil {
			snap.FECNegotiated = true
			snap.FECDataShards = active.fecController.DataShards()
			snap.FECParityShards = active.fecController.CurrentParity()
			snap.FECInterleave = active.fecController.CurrentInterleave()
			snap.FECWarmupActive = active.fecController.WarmupActive()
			snap.FECLossPPM = active.fecController.LossEstimatePPM()
		}
	} else {
		switch {
		case spec.Role() == config.RoleAccept:
			snap.State = "idle"
		case peer.dormant.Load():
			snap.State = "dormant"
		default:
			snap.State = "connecting"
		}
	}
	return snap, true
}
