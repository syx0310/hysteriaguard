// SPDX-License-Identifier: MIT

package session

import (
	"fmt"
	"io"
	"sync"

	"github.com/apernet/quic-go/http3"
)

type datagramBatchSinkStream interface {
	RegisterDatagramBatchSink(int, http3.DatagramBatchSink) (io.Closer, error)
}

const MaxDirectReceiveBatch = http3.MaxDatagramBatchSinkSize

type packetBatchSinkRegistration struct {
	once         sync.Once
	registration io.Closer
	release      func()
	err          error
}

func (r *packetBatchSinkRegistration) Close() error {
	if r == nil {
		return nil
	}
	r.once.Do(func() {
		if r.registration != nil {
			r.err = r.registration.Close()
		}
		r.release()
	})
	return r.err
}

// RegisterPacketBatchSink selects direct receive mode for this Session. The
// callback receives complete borrowed IPv4 or IPv6 packets and must not retain
// or modify them after returning. The returned registration waits for an
// in-flight callback when closed and therefore must not be closed by the
// callback itself.
func (s *Session) RegisterPacketBatchSink(maxBatch int, sink func([][]byte)) (io.Closer, error) {
	if sink == nil {
		return nil, fmt.Errorf("register packet batch sink: nil sink")
	}
	stream, ok := s.stream.(datagramBatchSinkStream)
	if !ok {
		return nil, ErrDirectReceiveUnsupported
	}
	if err := s.acquire(s.stream.Context(), s.recvDatagram); err != nil {
		return nil, err
	}
	if err := s.checkOpen(); err != nil {
		s.release(s.recvDatagram)
		return nil, err
	}

	var packets [nativeDatagramBatchSize][]byte
	registration, err := stream.RegisterDatagramBatchSink(maxBatch, func(datagrams [][]byte) {
		accepted := 0
		for index, datagram := range datagrams {
			packet, disposition, parseErr := s.classifyReceivedDatagram(datagram)
			switch disposition {
			case receiveDatagramFatal:
				if accepted != 0 {
					sink(packets[:accepted])
				}
				clear(packets[:accepted])
				s.finish(fmt.Errorf("receive packet %d: %w", index, parseErr))
				return
			case receiveDatagramUnknown, receiveDatagramMalformed:
				continue
			case receiveDatagramValid:
				packets[accepted] = packet
				accepted++
			}
		}
		if accepted != 0 {
			sink(packets[:accepted])
		}
		clear(packets[:accepted])
	})
	if err != nil {
		s.release(s.recvDatagram)
		if err == http3.ErrDatagramBatchSinkUnsupported {
			return nil, ErrDirectReceiveUnsupported
		}
		return nil, fmt.Errorf("register packet batch sink: %w", err)
	}
	if registration == nil {
		s.release(s.recvDatagram)
		return nil, fmt.Errorf("register packet batch sink: nil registration")
	}
	if err := s.checkOpen(); err != nil {
		_ = registration.Close()
		s.release(s.recvDatagram)
		return nil, err
	}
	return &packetBatchSinkRegistration{
		registration: registration,
		release:      func() { s.release(s.recvDatagram) },
	}, nil
}
