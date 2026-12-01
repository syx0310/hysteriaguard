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
)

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
	quicConfig := (QUICConfig{
		HandshakeIdleTimeout: run.spec.transport.HandshakeTimeout(),
		MaxIdleTimeout:       run.spec.transport.IdleTimeout(),
		KeepAlivePeriod:      keepAlive,
		DisablePMTUD:         run.spec.transport.DisablePMTUD(),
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
