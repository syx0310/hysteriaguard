// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/syx0310/hysteriaguard/device"
	"github.com/syx0310/hysteriaguard/transport/hysteria"
)

const (
	metricsMaxConnections = 64
	metricsMaxConcurrent  = 16
	metricsMaxHeaderBytes = 8 << 10
)

type ListenFunc func(string, string) (net.Listener, error)

// RawDeviceMetricsSource is an optional RuntimeDevice capability. Keeping it
// separate avoids coupling the device package to the transport exporter.
type RawDeviceMetricsSource interface {
	MetricsSnapshot() device.RawDeviceMetricsSnapshot
}

type metricsExporter struct {
	transport *hysteria.Metrics
	raw       RawDeviceMetricsSource
}

type strictMetricsWriter struct {
	io.Writer
}

func (w strictMetricsWriter) Write(data []byte) (int, error) {
	written, err := w.Writer.Write(data)
	if err == nil && written != len(data) {
		err = io.ErrShortWrite
	}
	return written, err
}

func (e metricsExporter) WritePrometheus(writer io.Writer) error {
	if e.transport == nil {
		return errors.New("nil transport metrics")
	}
	if writer == nil {
		return errors.New("write metrics: nil writer")
	}
	var rawSnapshot device.RawDeviceMetricsSnapshot
	if e.raw != nil {
		rawSnapshot = e.raw.MetricsSnapshot()
	}
	strictWriter := strictMetricsWriter{Writer: writer}
	if err := e.transport.WritePrometheus(strictWriter); err != nil {
		return err
	}
	if e.raw == nil {
		return nil
	}
	return writeRawDevicePrometheus(strictWriter, rawSnapshot)
}

func writeRawDevicePrometheus(writer io.Writer, snapshot device.RawDeviceMetricsSnapshot) error {
	if writer == nil {
		return errors.New("write raw device metrics: nil writer")
	}
	values := [...]struct {
		name  string
		value uint64
	}{
		{"raw_inbound_queue_accepted_packets_total", snapshot.InboundQueueAcceptedPackets},
		{"raw_inbound_queue_accepted_bytes_total", snapshot.InboundQueueAcceptedBytes},
		{"raw_inbound_queue_dropped_packets_total", snapshot.InboundQueueDroppedPackets},
		{"raw_inbound_queue_dropped_bytes_total", snapshot.InboundQueueDroppedBytes},
		// Compatibility series stay present but never disguise tail drops as
		// resident eviction.
		{"raw_inbound_queue_evicted_packets_total", 0},
		{"raw_inbound_queue_evicted_bytes_total", 0},
		{"raw_inbound_queue_tail_dropped_packets_total", snapshot.InboundQueueTailDroppedPackets},
		{"raw_inbound_queue_tail_dropped_bytes_total", snapshot.InboundQueueTailDroppedBytes},
		{"raw_inbound_queue_oversize_packets_total", snapshot.InboundQueueOversizePackets},
		{"raw_inbound_queue_oversize_bytes_total", snapshot.InboundQueueOversizeBytes},
		{"raw_inbound_queue_closed_packets_total", snapshot.InboundQueueClosedPackets},
		{"raw_inbound_queue_closed_bytes_total", snapshot.InboundQueueClosedBytes},
		{"raw_inbound_queue_not_running_packets_total", snapshot.InboundQueueNotRunningPackets},
		{"raw_inbound_queue_not_running_bytes_total", snapshot.InboundQueueNotRunningBytes},
		{"raw_inbound_queue_lifecycle_packets_total", snapshot.InboundQueueLifecyclePackets},
		{"raw_inbound_queue_lifecycle_bytes_total", snapshot.InboundQueueLifecycleBytes},
		{"raw_inbound_queue_rejected_packets_total", snapshot.InboundQueueRejectedPackets},
		{"raw_inbound_queue_rejected_bytes_total", snapshot.InboundQueueRejectedBytes},
		{"raw_inbound_queue_packets", snapshot.InboundQueuePackets},
		{"raw_inbound_queue_bytes", snapshot.InboundQueueBytes},
		{"raw_inbound_queue_high_water_packets", snapshot.InboundQueueHighWaterPackets},
		{"raw_inbound_queue_high_water_bytes", snapshot.InboundQueueHighWaterBytes},
		{"raw_tun_rejected_packets_total", snapshot.TUNRejectedPackets},
		{"raw_tun_rejected_bytes_total", snapshot.TUNRejectedBytes},
		{"raw_tun_stale_packets_total", snapshot.TUNStalePackets},
		{"raw_tun_stale_bytes_total", snapshot.TUNStaleBytes},
		{"raw_tun_not_running_packets_total", snapshot.TUNNotRunningPackets},
		{"raw_tun_not_running_bytes_total", snapshot.TUNNotRunningBytes},
		{"raw_tun_write_dropped_packets_total", snapshot.TUNWriteDroppedPackets},
		{"raw_tun_write_dropped_bytes_total", snapshot.TUNWriteDroppedBytes},
		{"raw_tun_write_ambiguous_packets_total", snapshot.TUNWriteAmbiguousPackets},
		{"raw_tun_write_ambiguous_bytes_total", snapshot.TUNWriteAmbiguousBytes},
		{"raw_tun_consumed_packets_total", snapshot.TUNConsumedPackets},
		{"raw_tun_consumed_bytes_total", snapshot.TUNConsumedBytes},
	}
	for _, metric := range values {
		line := fmt.Sprintf("hysteriaguard_%s %d\n", metric.name, metric.value)
		written, err := io.WriteString(writer, line)
		if err != nil {
			return err
		}
		if written != len(line) {
			return io.ErrShortWrite
		}
	}
	return nil
}

type MetricsServer struct {
	listener net.Listener
	server   *http.Server
	errors   chan error
	start    sync.Once
	close    sync.Once
	closeErr error
	started  bool
	mu       sync.Mutex
}

func PrepareMetricsServer(address string, metrics *hysteria.Metrics, listen ListenFunc) (*MetricsServer, error) {
	return prepareMetricsServer(address, metricsExporter{transport: metrics}, listen)
}

func prepareMetricsServer(address string, exporter metricsExporter, listen ListenFunc) (*MetricsServer, error) {
	if address == "" {
		return nil, nil
	}
	if exporter.transport == nil {
		return nil, errors.New("nil transport metrics")
	}
	if listen == nil {
		listen = net.Listen
	}
	listener, err := listen("tcp", address)
	if err != nil {
		var closeErr error
		if listener != nil {
			closeErr = listener.Close()
		}
		return nil, failWithCleanup(fmt.Errorf("open metrics listener: %w", err), closeErr)
	}
	if listener == nil {
		return nil, errors.New("metrics listener factory returned nil")
	}
	limited := newLimitedListener(listener, metricsMaxConnections)
	semaphore := make(chan struct{}, metricsMaxConcurrent)
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/metrics" {
			http.NotFound(writer, request)
			return
		}
		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			writer.Header().Set("Allow", "GET, HEAD")
			http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		select {
		case semaphore <- struct{}{}:
			defer func() { <-semaphore }()
		default:
			http.Error(writer, "metrics server busy", http.StatusServiceUnavailable)
			return
		}
		writer.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		if request.Method == http.MethodHead {
			writer.WriteHeader(http.StatusOK)
			return
		}
		if err := exporter.WritePrometheus(writer); err != nil {
			return
		}
	})
	return &MetricsServer{
		listener: limited,
		server: &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    metricsMaxHeaderBytes,
		},
		errors: make(chan error, 1),
	}, nil
}

func (s *MetricsServer) Start() {
	if s == nil {
		return
	}
	s.start.Do(func() {
		s.mu.Lock()
		s.started = true
		s.mu.Unlock()
		go func() {
			err := s.server.Serve(s.listener)
			if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				s.errors <- err
			}
			close(s.errors)
		}()
	})
}

func (s *MetricsServer) Errors() <-chan error {
	if s == nil {
		return nil
	}
	return s.errors
}

func (s *MetricsServer) Addr() net.Addr {
	if s == nil || s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

func (s *MetricsServer) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.close.Do(func() {
		s.mu.Lock()
		started := s.started
		s.mu.Unlock()
		if started {
			shutdownErr := s.server.Shutdown(ctx)
			if shutdownErr != nil {
				closeErr := s.server.Close()
				if errors.Is(closeErr, http.ErrServerClosed) || errors.Is(closeErr, net.ErrClosed) {
					closeErr = nil
				}
				if closeErr != nil {
					s.closeErr = errors.Join(shutdownErr, closeErr)
				} else if !errors.Is(shutdownErr, context.DeadlineExceeded) && !errors.Is(shutdownErr, context.Canceled) {
					s.closeErr = shutdownErr
				}
			}
			return
		}
		s.closeErr = s.listener.Close()
		if errors.Is(s.closeErr, net.ErrClosed) {
			s.closeErr = nil
		}
	})
	return s.closeErr
}

type limitedListener struct {
	net.Listener
	permits   chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
	closeErr  error
}

func newLimitedListener(listener net.Listener, maximum int) net.Listener {
	return &limitedListener{Listener: listener, permits: make(chan struct{}, maximum), closed: make(chan struct{})}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	select {
	case l.permits <- struct{}{}:
	case <-l.closed:
		return nil, net.ErrClosed
	}
	connection, err := l.Listener.Accept()
	if err != nil {
		<-l.permits
		return nil, err
	}
	return &limitedConnection{Conn: connection, release: func() { <-l.permits }}, nil
}

func (l *limitedListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.closed)
		l.closeErr = l.Listener.Close()
	})
	return l.closeErr
}

type limitedConnection struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *limitedConnection) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
