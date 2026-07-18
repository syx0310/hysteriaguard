package session

import (
	"context"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

// DatagramStats is a concurrent-safe snapshot of both queueing layers used by
// a CONNECT-IP session. QUIC byte counters include the complete QUIC DATAGRAM
// payload; HTTP/3 byte counters exclude the Quarter Stream ID.
type DatagramStats struct {
	QUIC      quic.DatagramStats
	HTTP3     http3.DatagramStats
	CONNECTIP CONNECTIPDatagramStats
}

type datagramStatsStream interface {
	DatagramStats() http3.DatagramStats
}

// Keep the pinned fork's native batch and statistics contract explicit. The
// Session data path can adopt the batch calls without another unverified type
// assertion, while DatagramStats remains usable by lightweight test streams.
type datagramBatchStatsStream interface {
	sessionStream
	SendDatagramsBatch(context.Context, [][]byte) (int, error)
	ReceiveDatagramsBatch(context.Context, [][]byte) (int, error)
	DatagramStats() http3.DatagramStats
}

var (
	_ datagramBatchStatsStream = (*http3.Stream)(nil)
	_ datagramBatchStatsStream = (*http3.RequestStream)(nil)
)

// DatagramStats combines the connection-wide QUIC DATAGRAM queues with this
// request stream's HTTP Datagram receive queue. A stream without the optional
// statistics API contributes a zero HTTP/3 snapshot.
func (s *Session) DatagramStats() DatagramStats {
	if s == nil {
		return DatagramStats{}
	}
	var stats DatagramStats
	stats.CONNECTIP = s.connectIPDatagramStats()
	if s.conn != nil {
		stats.QUIC = s.conn.DatagramStats()
	}
	if stream, ok := s.stream.(datagramStatsStream); ok {
		stats.HTTP3 = stream.DatagramStats()
	}
	return stats
}
