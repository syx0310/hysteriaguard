package connectip

import (
	"fmt"
	"strconv"
)

const bandwidthAuto = "auto"

type BandwidthResponse struct {
	Auto           bool
	BytesPerSecond uint64
}

type CongestionMode uint8

const (
	CongestionAutomatic CongestionMode = iota
	CongestionBrutal
)

type TxDecision struct {
	Mode           CongestionMode
	BytesPerSecond uint64
}

type ServerBandwidthConfig struct {
	MaxTx                 uint64
	MaxRx                 uint64
	IgnoreClientBandwidth bool
}

type ServerBandwidthResult struct {
	Tx       TxDecision
	Response BandwidthResponse
}

func ParseRequestBandwidth(v string) (uint64, error) {
	return parseCanonicalUint(v, "request bandwidth")
}

func FormatRequestBandwidth(v uint64) string { return strconv.FormatUint(v, 10) }

func ParseResponseBandwidth(v string) (BandwidthResponse, error) {
	if v == bandwidthAuto {
		return BandwidthResponse{Auto: true}, nil
	}
	n, err := parseCanonicalUint(v, "response bandwidth")
	if err != nil {
		return BandwidthResponse{}, err
	}
	return BandwidthResponse{BytesPerSecond: n}, nil
}

func FormatResponseBandwidth(v BandwidthResponse) (string, error) {
	if v.Auto {
		if v.BytesPerSecond != 0 {
			return "", fmt.Errorf("%w: auto bandwidth cannot carry a numeric rate", ErrMalformed)
		}
		return bandwidthAuto, nil
	}
	return strconv.FormatUint(v.BytesPerSecond, 10), nil
}

func NegotiateServerBandwidth(clientMaxRx uint64, cfg ServerBandwidthConfig) ServerBandwidthResult {
	if cfg.IgnoreClientBandwidth {
		return ServerBandwidthResult{
			Tx:       TxDecision{Mode: CongestionAutomatic},
			Response: BandwidthResponse{Auto: true},
		}
	}
	actualTx := clientMaxRx
	if cfg.MaxTx > 0 && actualTx > cfg.MaxTx {
		actualTx = cfg.MaxTx
	}
	return ServerBandwidthResult{
		Tx:       makeTxDecision(actualTx),
		Response: BandwidthResponse{BytesPerSecond: cfg.MaxRx},
	}
}

func NegotiateClientBandwidth(clientMaxTx uint64, response BandwidthResponse) (TxDecision, error) {
	if response.Auto {
		if response.BytesPerSecond != 0 {
			return TxDecision{}, fmt.Errorf("%w: auto bandwidth cannot carry a numeric rate", ErrMalformed)
		}
		return TxDecision{Mode: CongestionAutomatic}, nil
	}
	if clientMaxTx == 0 {
		return TxDecision{Mode: CongestionAutomatic}, nil
	}
	actualTx := clientMaxTx
	if response.BytesPerSecond > 0 && response.BytesPerSecond < actualTx {
		actualTx = response.BytesPerSecond
	}
	return makeTxDecision(actualTx), nil
}

func makeTxDecision(rate uint64) TxDecision {
	if rate == 0 {
		return TxDecision{Mode: CongestionAutomatic}
	}
	return TxDecision{Mode: CongestionBrutal, BytesPerSecond: rate}
}

func parseCanonicalUint(v, field string) (uint64, error) {
	if v == "" || (len(v) > 1 && v[0] == '0') {
		return 0, fmt.Errorf("%w: invalid %s %q", ErrMalformed, field, v)
	}
	for i := range len(v) {
		if v[i] < '0' || v[i] > '9' {
			return 0, fmt.Errorf("%w: invalid %s %q", ErrMalformed, field, v)
		}
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid %s %q: %v", ErrMalformed, field, v, err)
	}
	return n, nil
}
