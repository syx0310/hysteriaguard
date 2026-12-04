package congestion

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	quiccongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"

	"github.com/syx0310/hysteriaguard/transport/hysteria/congestion/bbr"
	"github.com/syx0310/hysteriaguard/transport/hysteria/congestion/brutal"
)

// Algorithm identifies the congestion controller used for a sending
// direction. Reno means that quic-go's connection-local default is retained.
type Algorithm string

const (
	AlgorithmBrutal Algorithm = "brutal"
	AlgorithmBBR    Algorithm = "bbr"
	AlgorithmReno   Algorithm = "reno"
)

// Direction names the QUIC sending direction to which a decision applies.
type Direction string

const (
	DirectionClientToServer Direction = "client-to-server"
	DirectionServerToClient Direction = "server-to-client"
)

// Selection is the result of bandwidth negotiation for one sending direction.
// BytesPerSecond is non-zero exactly when Algorithm is Brutal.
type Selection struct {
	Direction      Direction
	Algorithm      Algorithm
	BytesPerSecond uint64
}

// ReceiveAdvertisement is the server's receive limit sent to the client.
// Auto requests automatic congestion control and takes precedence over Limit.
type ReceiveAdvertisement struct {
	Auto  bool
	Limit uint64
}

// ServerDecision contains both the server's controller choice and the receive
// value it must advertise to the client.
type ServerDecision struct {
	TX       Selection
	Response ReceiveAdvertisement
}

// ParseFallback validates a controller that can be used when no explicit
// sending rate was negotiated.
func ParseFallback(value string) (Algorithm, error) {
	switch Algorithm(strings.ToLower(value)) {
	case "", AlgorithmBBR:
		return AlgorithmBBR, nil
	case AlgorithmReno:
		return AlgorithmReno, nil
	default:
		return "", fmt.Errorf("unsupported fallback congestion algorithm %q", value)
	}
}

// SelectServer chooses the server-to-client controller. A zero clientMaxRX is
// unknown, not an invitation to apply serverMaxTX as a guessed target.
func SelectServer(clientMaxRX, serverMaxTX, serverMaxRX uint64, ignoreClientBandwidth bool, fallback Algorithm) (ServerDecision, error) {
	if err := validateFallback(fallback); err != nil {
		return ServerDecision{}, err
	}
	if ignoreClientBandwidth {
		return ServerDecision{
			TX:       fallbackSelection(DirectionServerToClient, fallback),
			Response: ReceiveAdvertisement{Auto: true},
		}, nil
	}

	actualTX := clientMaxRX
	if serverMaxTX > 0 && actualTX > serverMaxTX {
		actualTX = serverMaxTX
	}
	return ServerDecision{
		TX:       selectionForRate(DirectionServerToClient, actualTX, fallback),
		Response: ReceiveAdvertisement{Limit: serverMaxRX},
	}, nil
}

// SelectClient chooses the client-to-server controller from the server's
// advertised receive limit. A zero limit means unlimited; Auto forces fallback
// regardless of the client's local configuration.
func SelectClient(clientMaxTX uint64, server ReceiveAdvertisement, fallback Algorithm) (Selection, error) {
	if err := validateFallback(fallback); err != nil {
		return Selection{}, err
	}
	if server.Auto {
		return fallbackSelection(DirectionClientToServer, fallback), nil
	}

	actualTX := server.Limit
	if actualTX == 0 || actualTX > clientMaxTX {
		actualTX = clientMaxTX
	}
	return selectionForRate(DirectionClientToServer, actualTX, fallback), nil
}

func selectionForRate(direction Direction, bytesPerSecond uint64, fallback Algorithm) Selection {
	if bytesPerSecond == 0 {
		return fallbackSelection(direction, fallback)
	}
	return Selection{
		Direction:      direction,
		Algorithm:      AlgorithmBrutal,
		BytesPerSecond: bytesPerSecond,
	}
}

func fallbackSelection(direction Direction, fallback Algorithm) Selection {
	return Selection{Direction: direction, Algorithm: fallback}
}

func validateFallback(fallback Algorithm) error {
	if fallback != AlgorithmBBR && fallback != AlgorithmReno {
		return fmt.Errorf("fallback must be %q or %q, got %q", AlgorithmBBR, AlgorithmReno, fallback)
	}
	return nil
}

// Setter is implemented by *quic.Conn. It is intentionally minimal so that
// controller installation can be tested without constructing a QUIC session.
type Setter interface {
	SetCongestionControl(quiccongestion.CongestionControl)
}

// synchronizedController serializes quic-go callbacks with observability
// reads. Some custom controllers are otherwise intentionally single-threaded.
type synchronizedController struct {
	mu          sync.Mutex
	controller  quiccongestion.CongestionControl
	rttStats    quiccongestion.RTTStatsProvider
	packetsSent uint64
	packetsLost uint64
	bytesLost   uint64
}

type synchronizedExtendedController struct {
	*synchronizedController
	extended quiccongestion.CongestionControlEx
}

// ControllerStats is a cumulative, connection-local observation of a custom
// controller. Loss counters start at zero when the controller is installed.
type ControllerStats struct {
	CongestionWindow quiccongestion.ByteCount
	PacketsSent      uint64
	PacketsLost      uint64
	BytesLost        uint64
}

type controllerSnapshotter interface {
	Snapshot() ControllerStats
}

// Snapshot returns synchronized metrics for controllers built by Install.
func Snapshot(controller quiccongestion.CongestionControl) (ControllerStats, bool) {
	snapshotter, ok := controller.(controllerSnapshotter)
	if !ok {
		return ControllerStats{}, false
	}
	return snapshotter.Snapshot(), true
}

func synchronizeController(controller quiccongestion.CongestionControl) quiccongestion.CongestionControl {
	base := &synchronizedController{controller: controller}
	if extended, ok := controller.(quiccongestion.CongestionControlEx); ok {
		return &synchronizedExtendedController{synchronizedController: base, extended: extended}
	}
	return base
}

func (c *synchronizedController) SetRTTStatsProvider(provider quiccongestion.RTTStatsProvider) {
	c.mu.Lock()
	c.rttStats = provider
	c.controller.SetRTTStatsProvider(provider)
	c.mu.Unlock()
}

func (c *synchronizedController) TimeUntilSend(bytesInFlight quiccongestion.ByteCount) monotime.Time {
	c.mu.Lock()
	result := c.controller.TimeUntilSend(bytesInFlight)
	c.mu.Unlock()
	return result
}

func (c *synchronizedController) HasPacingBudget(now monotime.Time) bool {
	c.mu.Lock()
	result := c.controller.HasPacingBudget(now)
	c.mu.Unlock()
	return result
}

func (c *synchronizedController) OnPacketSent(sentTime monotime.Time, bytesInFlight quiccongestion.ByteCount, packetNumber quiccongestion.PacketNumber, bytes quiccongestion.ByteCount, isRetransmittable bool) {
	c.mu.Lock()
	c.packetsSent = saturatingAdd(c.packetsSent, 1)
	c.controller.OnPacketSent(sentTime, bytesInFlight, packetNumber, bytes, isRetransmittable)
	c.mu.Unlock()
}

func (c *synchronizedController) CanSend(bytesInFlight quiccongestion.ByteCount) bool {
	c.mu.Lock()
	result := c.controller.CanSend(bytesInFlight)
	c.mu.Unlock()
	return result
}

func (c *synchronizedController) MaybeExitSlowStart() {
	c.mu.Lock()
	c.controller.MaybeExitSlowStart()
	c.mu.Unlock()
}

func (c *synchronizedController) OnPacketAcked(number quiccongestion.PacketNumber, ackedBytes, priorInFlight quiccongestion.ByteCount, eventTime monotime.Time) {
	c.mu.Lock()
	c.controller.OnPacketAcked(number, ackedBytes, priorInFlight, eventTime)
	c.mu.Unlock()
}

func (c *synchronizedController) OnCongestionEvent(number quiccongestion.PacketNumber, lostBytes, priorInFlight quiccongestion.ByteCount) {
	c.mu.Lock()
	if lostBytes > 0 {
		c.addLossLocked(1, uint64(lostBytes))
	}
	c.controller.OnCongestionEvent(number, lostBytes, priorInFlight)
	c.mu.Unlock()
}

func (c *synchronizedController) OnRetransmissionTimeout(packetsRetransmitted bool) {
	c.mu.Lock()
	c.controller.OnRetransmissionTimeout(packetsRetransmitted)
	c.mu.Unlock()
}

func (c *synchronizedController) SetMaxDatagramSize(size quiccongestion.ByteCount) {
	c.mu.Lock()
	c.controller.SetMaxDatagramSize(size)
	c.mu.Unlock()
}

func (c *synchronizedController) InSlowStart() bool {
	c.mu.Lock()
	result := c.controller.InSlowStart()
	c.mu.Unlock()
	return result
}

func (c *synchronizedController) InRecovery() bool {
	c.mu.Lock()
	result := c.controller.InRecovery()
	c.mu.Unlock()
	return result
}

func (c *synchronizedController) GetCongestionWindow() quiccongestion.ByteCount {
	c.mu.Lock()
	result := c.controller.GetCongestionWindow()
	c.mu.Unlock()
	return result
}

func (c *synchronizedController) Snapshot() ControllerStats {
	c.mu.Lock()
	snapshot := ControllerStats{
		CongestionWindow: c.controller.GetCongestionWindow(),
		PacketsSent:      c.packetsSent,
		PacketsLost:      c.packetsLost,
		BytesLost:        c.bytesLost,
	}
	c.mu.Unlock()
	return snapshot
}

func (c *synchronizedController) addLossLocked(packets, bytes uint64) {
	c.packetsLost = saturatingAdd(c.packetsLost, packets)
	c.bytesLost = saturatingAdd(c.bytesLost, bytes)
}

func saturatingAdd(value, delta uint64) uint64 {
	if ^uint64(0)-value < delta {
		return ^uint64(0)
	}
	return value + delta
}

// The fork invokes the controller captured by detectLostPackets once per lost
// packet, then looks up the current controller again for this aggregate hook.
// Loss accounting therefore belongs exclusively to the embedded base method.
func (c *synchronizedExtendedController) OnCongestionEventEx(priorInFlight quiccongestion.ByteCount, eventTime monotime.Time, ackedPackets []quiccongestion.AckedPacketInfo, lostPackets []quiccongestion.LostPacketInfo) {
	c.mu.Lock()
	c.extended.OnCongestionEventEx(priorInFlight, eventTime, ackedPackets, lostPackets)
	c.mu.Unlock()
}

// InstallState describes the controller currently installed on a connection.
// The fork doesn't expose a Reno constructor, so a custom controller can only
// return to Reno by replacing the QUIC connection.
type InstallState uint8

const (
	InstallStateUnknown InstallState = iota
	InstallStateFreshDefaultReno
	InstallStateCustom
)

// ErrRenoRequiresFreshConnection tells the session supervisor to reconnect
// instead of silently leaving an existing custom controller installed.
var ErrRenoRequiresFreshConnection = errors.New("reno requires a fresh connection with quic-go's default controller")

// ControllerConfig configures a controller after authentication succeeds.
type ControllerConfig struct {
	Selection
	BBRProfile   bbr.Profile
	InstallState InstallState
	// CurrentMaxDatagramSize is the QUIC packet size currently installed in the
	// session's sent-packet handler, not the inner IP MTU. It is required because
	// SetCongestionControl doesn't replay PMTU state into a replacement controller.
	CurrentMaxDatagramSize  quiccongestion.ByteCount
	DisableLossCompensation bool
}

// NewController builds the negotiated controller. keepDefault is true for
// Reno, because the apernet/quic-go fork doesn't expose a Reno constructor.
// Selecting Reno after a custom controller returns
// ErrRenoRequiresFreshConnection so the supervisor can reconnect.
func NewController(config ControllerConfig) (controller quiccongestion.CongestionControl, keepDefault bool, err error) {
	if config.InstallState != InstallStateFreshDefaultReno && config.InstallState != InstallStateCustom {
		return nil, false, errors.New("congestion controller install state must be explicit")
	}
	maxDatagramSize, sizeErr := currentMaxDatagramSize(config.CurrentMaxDatagramSize)
	if sizeErr != nil {
		return nil, false, sizeErr
	}
	switch config.Algorithm {
	case AlgorithmReno:
		if config.BytesPerSecond != 0 {
			return nil, false, errors.New("reno selection must not carry a bandwidth")
		}
		if config.InstallState != InstallStateFreshDefaultReno {
			return nil, false, ErrRenoRequiresFreshConnection
		}
		return nil, true, nil
	case AlgorithmBBR:
		if config.BytesPerSecond != 0 {
			return nil, false, errors.New("bbr selection must not carry a bandwidth")
		}
		profile, parseErr := bbr.ParseProfile(string(config.BBRProfile))
		if parseErr != nil {
			return nil, false, parseErr
		}
		return bbr.NewBbrSender(bbr.DefaultClock{}, maxDatagramSize, profile), false, nil
	case AlgorithmBrutal:
		controller, newErr := brutal.NewBrutalSender(config.BytesPerSecond, config.DisableLossCompensation)
		if newErr != nil {
			return nil, false, newErr
		}
		controller.SetMaxDatagramSize(maxDatagramSize)
		return controller, false, nil
	default:
		return nil, false, fmt.Errorf("unsupported congestion algorithm %q", config.Algorithm)
	}
}

func currentMaxDatagramSize(size quiccongestion.ByteCount) (quiccongestion.ByteCount, error) {
	if size == 0 {
		return 0, errors.New("current max datagram size must be provided by the QUIC session")
	}
	if size < quiccongestion.MinInitialPacketSize || size > quiccongestion.MaxPacketBufferSize {
		return 0, fmt.Errorf("current max datagram size %d is outside [%d, %d]", size, quiccongestion.MinInitialPacketSize, quiccongestion.MaxPacketBufferSize)
	}
	return size, nil
}

// Install builds and atomically hands a replacement controller to quic-go.
// Config must describe the current controller and QUIC packet size. It returns
// nil for Reno on a fresh connection, intentionally retaining the default.
// Install must only be called after authentication.
func Install(setter Setter, config ControllerConfig) (quiccongestion.CongestionControl, error) {
	if setter == nil {
		return nil, errors.New("nil congestion-control setter")
	}
	controller, keepDefault, err := NewController(config)
	if err != nil {
		return nil, err
	}
	if keepDefault {
		return nil, nil
	}
	controller = synchronizeController(controller)
	setter.SetCongestionControl(controller)
	return controller, nil
}

// Reinstall restores a negotiated custom controller onto setter after QUIC path
// migration (MigratedPath) replaced quic-go's active controller with default
// Reno, preserving cumulative loss counters on existing.
func Reinstall(setter Setter, existing quiccongestion.CongestionControl, config ControllerConfig) error {
	if setter == nil || existing == nil {
		return nil
	}
	inner, keepDefault, err := NewController(config)
	if err != nil {
		return err
	}
	if keepDefault {
		return nil
	}
	switch wrapper := existing.(type) {
	case *synchronizedExtendedController:
		ext, ok := inner.(quiccongestion.CongestionControlEx)
		if !ok {
			return errors.New("replacement controller missing CongestionControlEx")
		}
		wrapper.mu.Lock()
		if wrapper.rttStats != nil {
			inner.SetRTTStatsProvider(wrapper.rttStats)
		}
		wrapper.controller = inner
		wrapper.extended = ext
		wrapper.mu.Unlock()
	case *synchronizedController:
		wrapper.mu.Lock()
		if wrapper.rttStats != nil {
			inner.SetRTTStatsProvider(wrapper.rttStats)
		}
		wrapper.controller = inner
		wrapper.mu.Unlock()
	default:
		return errors.New("unsupported congestion wrapper type")
	}
	setter.SetCongestionControl(existing)
	return nil
}
