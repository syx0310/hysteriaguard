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
	HandshakeIdleTimeout         time.Duration
	MaxIdleTimeout               time.Duration
	KeepAlivePeriod              time.Duration
	DisablePMTUD                 bool
	EnableFastPMTUD              bool
	MaxDatagramFrameSize         int64
	MaxDatagramSendQueueLen      int
	MaxDatagramSendQueueBytes    int
	MaxDatagramReceiveQueueLen   int
	MaxDatagramReceiveQueueBytes int
	EnableDatagramGSOBatching    bool
	MaxDatagramGSOSegments       int
}

func (c QUICConfig) Build() *quic.Config {
	maxFrameSize := c.MaxDatagramFrameSize
	if maxFrameSize <= 0 {
		maxFrameSize = advertisedMaxDatagramFrameSize
	}
	return &quic.Config{
		HandshakeIdleTimeout:           c.HandshakeIdleTimeout,
		MaxIdleTimeout:                 c.MaxIdleTimeout,
		KeepAlivePeriod:                c.KeepAlivePeriod,
		DisablePathMTUDiscovery:        c.DisablePMTUD,
		EnableFastPMTUD:                c.EnableFastPMTUD,
		Allow0RTT:                      false,
		EnableDatagrams:                true,
		MaxDatagramFrameSize:           maxFrameSize,
		OmitMaxDatagramFrameSize:       false,
		AssumePeerMaxDatagramFrameSize: 0,
		MaxDatagramSendQueueLen:        c.MaxDatagramSendQueueLen,
		MaxDatagramSendQueueBytes:      c.MaxDatagramSendQueueBytes,
		MaxDatagramReceiveQueueLen:     c.MaxDatagramReceiveQueueLen,
		MaxDatagramReceiveQueueBytes:   c.MaxDatagramReceiveQueueBytes,
		EnableDatagramGSOBatching:      c.EnableDatagramGSOBatching,
		MaxDatagramGSOSegments:         c.MaxDatagramGSOSegments,
	}
}

func ValidateDatagramState(state quic.ConnectionState) error {
	if !state.SupportsDatagrams.Local || !state.SupportsDatagrams.Remote {
		return ErrDatagramsNotNegotiated
	}
	return nil
}
