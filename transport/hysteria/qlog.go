// SPDX-License-Identifier: MIT

package hysteria

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	quic "github.com/apernet/quic-go"
	h3qlog "github.com/apernet/quic-go/http3/qlog"
	"github.com/apernet/quic-go/qlogwriter"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
)

const (
	controlStreamInitialWindow     = 256 << 10
	controlStreamMaximumWindow     = 1 << 20
	controlConnectionInitialWindow = 512 << 10
	controlConnectionMaximumWindow = 2 << 20

	defaultQUICDatagramSendQueueLen          = 64
	defaultQUICDatagramSendQueueBytes        = 128 << 10
	defaultQUICDatagramReceiveQueueLen       = 1024
	defaultQUICDatagramReceiveQueueBytes     = 1536 << 10
	defaultH3StreamDatagramQueueLen          = 512
	defaultH3StreamDatagramQueueBytes        = 768 << 10
	maximumAggregateQUICDatagramReceiveBytes = 256 << 20
	maximumAggregateH3StreamDatagramBytes    = 128 << 20
)

type datagramQueueLimits struct {
	quicSendLen   int
	quicSendBytes int
	quicRcvLen    int
	quicRcvBytes  int
	h3StreamLen   int
	h3StreamBytes int
}

func computeDatagramQueueLimits(catalogPeers, _ int) datagramQueueLimits {
	if catalogPeers <= 0 {
		catalogPeers = 1
	}
	// Both QUIC and HTTP/3 datagram queues always admit one frame into an empty
	// queue even when its payload exceeds the byte cap, so per-peer byte caps can
	// strictly honor the process-wide aggregate ceiling across 4,096 peers.
	quicRcvBytes := min(defaultQUICDatagramReceiveQueueBytes, max(1024, maximumAggregateQUICDatagramReceiveBytes/catalogPeers))
	quicRcvLen := defaultQUICDatagramReceiveQueueLen
	if quicRcvBytes < defaultQUICDatagramReceiveQueueBytes {
		quicRcvLen = max(32, min(defaultQUICDatagramReceiveQueueLen, quicRcvBytes/1024))
	}
	h3StreamBytes := min(defaultH3StreamDatagramQueueBytes, max(1024, maximumAggregateH3StreamDatagramBytes/catalogPeers))
	h3StreamLen := defaultH3StreamDatagramQueueLen
	if h3StreamBytes < defaultH3StreamDatagramQueueBytes {
		h3StreamLen = max(32, min(defaultH3StreamDatagramQueueLen, h3StreamBytes/1024))
	}
	return datagramQueueLimits{
		quicSendLen:   defaultQUICDatagramSendQueueLen,
		quicSendBytes: defaultQUICDatagramSendQueueBytes,
		quicRcvLen:    quicRcvLen,
		quicRcvBytes:  quicRcvBytes,
		h3StreamLen:   h3StreamLen,
		h3StreamBytes: h3StreamBytes,
	}
}

func (m *Manager) runDatagramQueueLimits(run *managerRun) datagramQueueLimits {
	peers := 1
	minFrame := 1500
	if run != nil {
		if run.spec != nil && len(run.spec.peers) > 0 {
			peers = len(run.spec.peers)
		}
		if run.limits.MaxDatagramBytes > minFrame {
			minFrame = run.limits.MaxDatagramBytes
		}
	}
	return computeDatagramQueueLimits(peers, minFrame)
}

var qlogSequence atomic.Uint64

type bufferedWriteCloser struct {
	writer *bufio.Writer
	closer io.Closer
}

func (w *bufferedWriteCloser) Write(data []byte) (int, error) { return w.writer.Write(data) }

func (w *bufferedWriteCloser) Close() error {
	flushErr := w.writer.Flush()
	closeErr := w.closer.Close()
	if flushErr != nil {
		return flushErr
	}
	return closeErr
}

func (m *Manager) prepareRunObservability(run *managerRun) error {
	directory := run.spec.transport.QLogDirectory()
	if directory == "" || m.options.QUICTracer != nil {
		return nil
	}
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return fmt.Errorf("prepare qlog directory: %w", err)
	}
	if err := os.MkdirAll(absolute, 0o700); err != nil {
		return fmt.Errorf("prepare qlog directory: %w", err)
	}
	info, err := os.Stat(absolute)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("prepare qlog directory: path is not a directory")
	}
	run.qlogDirectory = absolute
	return nil
}

func (m *Manager) quicConfig(run *managerRun, keepAlive time.Duration) *quic.Config {
	qLimits := m.runDatagramQueueLimits(run)
	enableGSO := run.spec.transport.DatagramGSO() || m.options.ExperimentalEnableDatagramGSO
	maxGSOSegs := m.options.ExperimentalDatagramGSOMaxSegments
	quicConfig := (QUICConfig{
		HandshakeIdleTimeout:         run.spec.transport.HandshakeTimeout(),
		MaxIdleTimeout:               run.spec.transport.IdleTimeout(),
		KeepAlivePeriod:              keepAlive,
		DisablePMTUD:                 run.spec.transport.DisablePMTUD(),
		EnableFastPMTUD:              !run.spec.transport.DisablePMTUD(),
		MaxDatagramSendQueueLen:      qLimits.quicSendLen,
		MaxDatagramSendQueueBytes:    qLimits.quicSendBytes,
		MaxDatagramReceiveQueueLen:   qLimits.quicRcvLen,
		MaxDatagramReceiveQueueBytes: qLimits.quicRcvBytes,
		EnableDatagramGSOBatching:    enableGSO,
		MaxDatagramGSOSegments:       maxGSOSegs,
	}).Build()
	quicConfig.InitialStreamReceiveWindow = controlStreamInitialWindow
	quicConfig.MaxStreamReceiveWindow = controlStreamMaximumWindow
	quicConfig.InitialConnectionReceiveWindow = controlConnectionInitialWindow
	quicConfig.MaxConnectionReceiveWindow = controlConnectionMaximumWindow
	quicConfig.MaxIncomingStreams = 8
	quicConfig.MaxIncomingUniStreams = 16
	tracer := m.options.QUICTracer
	if tracer == nil && run.qlogDirectory != "" {
		tracer = m.qlogTracer(run.qlogDirectory)
	}
	quicConfig.Tracer = h3qlog.RedactHeaders(tracer, func(name, value string) string {
		if strings.EqualFold(name, connectip.HeaderAuth) {
			return "<redacted>"
		}
		return value
	})
	return quicConfig
}

func (m *Manager) qlogTracer(directory string) func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
	return func(_ context.Context, client bool, connectionID quic.ConnectionID) qlogwriter.Trace {
		role := "server"
		if client {
			role = "client"
		}
		identifier := sanitizeQLogIdentifier(connectionID.String())
		sequence := qlogSequence.Add(1)
		filename := fmt.Sprintf("%s-%s-%d.sqlog", role, identifier, sequence)
		path := filepath.Join(directory, filename)
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			m.logger.Error("create QUIC qlog", "role", role, "error", err)
			return nil
		}
		trace := qlogwriter.NewConnectionFileSeq(
			&bufferedWriteCloser{writer: bufio.NewWriterSize(file, 64<<10), closer: file},
			client,
			connectionID,
		)
		go trace.Run()
		return trace
	}
}

func sanitizeQLogIdentifier(value string) string {
	value = strings.Map(func(character rune) rune {
		switch {
		case character >= '0' && character <= '9':
			return character
		case character >= 'a' && character <= 'f':
			return character
		case character >= 'A' && character <= 'F':
			return character
		default:
			return -1
		}
	}, value)
	if value == "" {
		return "unknown"
	}
	return value
}
