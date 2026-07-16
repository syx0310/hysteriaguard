// SPDX-License-Identifier: MIT

package hysteria

import (
	"errors"
	"time"

	quic "github.com/apernet/quic-go"
)

const advertisedMaxDatagramFrameSize = 65535

var ErrDatagramsNotNegotiated = errors.New("hysteriaguard: QUIC DATAGRAM support was not negotiated")

// QUICConfig contains the transport settings shared by dial and accept roles.
// HTTP/3 DATAGRAM and Extended CONNECT settings are validated separately.
type QUICConfig struct {
	HandshakeIdleTimeout time.Duration
	MaxIdleTimeout       time.Duration
	KeepAlivePeriod      time.Duration
	DisablePMTUD         bool
}

func (c QUICConfig) Build() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:           c.HandshakeIdleTimeout,
		MaxIdleTimeout:                 c.MaxIdleTimeout,
		KeepAlivePeriod:                c.KeepAlivePeriod,
		DisablePathMTUDiscovery:        c.DisablePMTUD,
		Allow0RTT:                      false,
		EnableDatagrams:                true,
		MaxDatagramFrameSize:           advertisedMaxDatagramFrameSize,
		OmitMaxDatagramFrameSize:       false,
		AssumePeerMaxDatagramFrameSize: 0,
	}
}

func ValidateDatagramState(state quic.ConnectionState) error {
	if !state.SupportsDatagrams.Local || !state.SupportsDatagrams.Remote {
		return ErrDatagramsNotNegotiated
	}
	return nil
}
