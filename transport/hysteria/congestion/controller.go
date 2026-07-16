package congestion

import (
	"errors"
	"fmt"
	"strings"

	quiccongestion "github.com/apernet/quic-go/congestion"

	"golang.zx2c4.com/wireguard/transport/hysteria/congestion/bbr"
	"golang.zx2c4.com/wireguard/transport/hysteria/congestion/brutal"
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
// false for Reno on a fresh connection, intentionally retaining the default.
// Install must only be called after authentication.
func Install(setter Setter, config ControllerConfig) (bool, error) {
	if setter == nil {
		return false, errors.New("nil congestion-control setter")
	}
	controller, keepDefault, err := NewController(config)
	if err != nil {
		return false, err
	}
	if keepDefault {
		return false, nil
	}
	setter.SetCongestionControl(controller)
	return true, nil
}
