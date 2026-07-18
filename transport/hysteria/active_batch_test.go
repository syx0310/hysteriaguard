// SPDX-License-Identifier: MIT

package hysteria

import (
	"context"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"

	"golang.zx2c4.com/wireguard/transport"
	"golang.zx2c4.com/wireguard/transport/hysteria/connectip"
	"golang.zx2c4.com/wireguard/transport/hysteria/pmtu"
	"golang.zx2c4.com/wireguard/transport/hysteria/session"
)

type activeBatchCall struct {
	identities []byte
	sizes      []int
}

type activeBatchSender struct {
	mu         sync.Mutex
	calls      []activeBatchCall
	send       func(context.Context, int, [][]byte) (int, error)
	ceiling    int
	closeCalls atomic.Int32
}

func (s *activeBatchSender) SendPackets(ctx context.Context, packets [][]byte) (int, error) {
	call := activeBatchCall{
		identities: make([]byte, len(packets)),
		sizes:      make([]int, len(packets)),
	}
	for index, packet := range packets {
		if len(packet) != 0 {
			call.identities[index] = packet[0]
		}
		call.sizes[index] = len(packet)
	}
	s.mu.Lock()
	callIndex := len(s.calls)
	s.calls = append(s.calls, call)
	hook := s.send
	s.mu.Unlock()
	if hook != nil {
		return hook(ctx, callIndex, packets)
	}
	return len(packets), nil
}

func (s *activeBatchSender) ProbeInnerPacketCeiling(*quic.DatagramTooLargeError) int {
	return s.ceiling
}

func (s *activeBatchSender) Close() error {
	s.closeCalls.Add(1)
	return nil
}

func (s *activeBatchSender) snapshotCalls() []activeBatchCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := make([]activeBatchCall, len(s.calls))
	copy(result, s.calls)
	return result
}

func newActiveBatchFixture(t testing.TB, sender packetBatchSession, mtu, queueBytes int) (*activeSession, context.CancelFunc) {
	t.Helper()
	queue, err := transport.NewPacketQueue(queueBytes)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	manager := &Manager{
		events:       make(chan transport.Event, 32),
		callbackStop: true,
	}
	peer := &managedPeer{queue: queue, metrics: new(PeerMetrics)}
	active := &activeSession{
		receiveLeases: new(receiveLeaseMetricTracker),
		manager:       manager,
		run:           &managerRun{device: transport.DeviceConfig{TUNBatchSize: transport.MaxTUNBatchSize, RunGeneration: 1}},
		peer:          peer,
		outbound:      sender,
		ctx:           ctx,
		cancel:        cancel,
	}
	active.innerMTU.Store(int64(mtu))
	peer.active = active
	return active, cancel
}

func activeBatchPacket(t testing.TB, identity byte, size int, releases *atomic.Int32) *transport.Packet {
	t.Helper()
	data := make([]byte, size)
	data[0] = identity
	packet, err := transport.NewPacket(data, 0, len(data), func() { releases.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func activeBatchPackets(t testing.TB, count, size int, releases []atomic.Int32) []*transport.Packet {
	t.Helper()
	packets := make([]*transport.Packet, count)
	for index := range packets {
		packets[index] = activeBatchPacket(t, byte(index+1), size, &releases[index])
	}
	return packets
}

func requireActiveBatchReleaseCounts(t testing.TB, releases []atomic.Int32) {
	t.Helper()
	for index := range releases {
		if got := releases[index].Load(); got != 1 {
			t.Fatalf("packet %d released %d times, want 1", index, got)
		}
	}
}

func TestActiveSessionSendPacketsUsesOneBatchAndReleasesOnce(t *testing.T) {
	sender := new(activeBatchSender)
	active, cancel := newActiveBatchFixture(t, sender, 1280, 64<<10)
	defer cancel()
	var releases [16]atomic.Int32
	packets := activeBatchPackets(t, len(releases), 1200, releases[:])
	if result, deferred := active.peer.queue.EnqueueBatchDeferred(packets); result.AcceptedPackets != len(packets) || deferred.Len() != 0 {
		t.Fatalf("enqueue = %+v, releases=%d", result, deferred.Len())
	}

	done := make(chan struct{})
	go func() {
		active.sendPackets()
		close(done)
	}()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if active.peer.metrics.txPackets.Load() == uint64(len(packets)) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("send worker did not stop")
	}

	calls := sender.snapshotCalls()
	if len(calls) != 1 || len(calls[0].identities) != len(packets) {
		t.Fatalf("batch calls = %+v", calls)
	}
	for index, identity := range calls[0].identities {
		if identity != byte(index+1) {
			t.Fatalf("sent identity %d = %d", index, identity)
		}
	}
	if got := active.peer.metrics.txBytes.Load(); got != uint64(len(packets)*1200) {
		t.Fatalf("tx bytes = %d", got)
	}
	requireActiveBatchReleaseCounts(t, releases[:])
	active.peer.queue.Close()
}

func TestActiveSessionPartialErrorRestoresTailAheadOfConcurrentEnqueue(t *testing.T) {
	sender := new(activeBatchSender)
	active, cancel := newActiveBatchFixture(t, sender, 1280, 64<<10)
	defer cancel()
	var releases [5]atomic.Int32
	packets := activeBatchPackets(t, 4, 1200, releases[:4])
	newer := activeBatchPacket(t, 5, 1200, &releases[4])
	sender.send = func(_ context.Context, call int, _ [][]byte) (int, error) {
		if call != 0 {
			t.Fatalf("unexpected send call %d", call)
		}
		if result := active.peer.queue.Enqueue(newer); !result.Accepted {
			t.Fatalf("concurrent enqueue = %+v", result)
		}
		return 2, io.ErrUnexpectedEOF
	}
	var payloads [transport.MaxTUNBatchSize][]byte
	if active.sendOutboundBatch(packets, payloads[:len(packets)]) {
		t.Fatal("terminal partial error kept the session active")
	}
	if got := sender.closeCalls.Load(); got != 1 {
		t.Fatalf("close calls = %d", got)
	}
	if !packets[0].Released() || !packets[1].Released() || packets[2].Released() || packets[3].Released() || newer.Released() {
		t.Fatal("partial error produced an invalid ownership split")
	}
	dequeued := make([]*transport.Packet, 3)
	if count := active.peer.queue.TryDequeueBatch(dequeued); count != len(dequeued) {
		t.Fatalf("restored dequeue = %d, want %d", count, len(dequeued))
	}
	want := []*transport.Packet{packets[2], packets[3], newer}
	for index, packet := range dequeued {
		if packet != want[index] {
			t.Fatalf("restored packet %d changed FIFO order", index)
		}
		packet.Release()
	}
	if got := active.peer.metrics.txPackets.Load(); got != 2 {
		t.Fatalf("tx packets = %d", got)
	}
	requireActiveBatchReleaseCounts(t, releases[:])
	active.peer.queue.Close()
}

func TestActiveSessionPermanentPacketErrorDropsOnlyPoison(t *testing.T) {
	tests := []struct {
		name       string
		prefixSent int
		err        error
		wantSecond []byte
	}{
		{
			name:       "batch head malformed",
			prefixSent: 0,
			err:        fmt.Errorf("%w: local validation: %w", session.ErrPacketValidation, connectip.ErrMalformed),
			wantSecond: []byte{2, 3, 4},
		},
		{
			name:       "batch middle limit",
			prefixSent: 2,
			err:        fmt.Errorf("%w: local validation: %w", session.ErrPacketValidation, connectip.ErrLimitExceeded),
			wantSecond: []byte{4},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sender := new(activeBatchSender)
			active, cancel := newActiveBatchFixture(t, sender, 1280, 64<<10)
			defer cancel()
			var releases [4]atomic.Int32
			packets := activeBatchPackets(t, len(releases), 1200, releases[:])
			sender.send = func(_ context.Context, call int, payloads [][]byte) (int, error) {
				if call == 0 {
					return test.prefixSent, test.err
				}
				if call != 1 {
					t.Fatalf("unexpected send call %d", call)
				}
				return len(payloads), nil
			}

			var payloads [transport.MaxTUNBatchSize][]byte
			if !active.sendOutboundBatch(packets, payloads[:len(packets)]) {
				t.Fatal("permanent packet error ended the session")
			}
			if got := sender.closeCalls.Load(); got != 0 {
				t.Fatalf("close calls = %d, want 0", got)
			}
			calls := sender.snapshotCalls()
			if len(calls) != 2 {
				t.Fatalf("send calls = %d, want 2", len(calls))
			}
			if got := calls[1].identities; !reflect.DeepEqual(got, test.wantSecond) {
				t.Fatalf("second send identities = %v, want %v", got, test.wantSecond)
			}
			if got := active.peer.metrics.txPackets.Load(); got != uint64(len(packets)-1) {
				t.Fatalf("tx packets = %d, want %d", got, len(packets)-1)
			}
			if got := active.peer.metrics.txBytes.Load(); got != uint64((len(packets)-1)*1200) {
				t.Fatalf("tx bytes = %d, want %d", got, (len(packets)-1)*1200)
			}
			if got := active.peer.metrics.quicDrops.Load(); got != 1 {
				t.Fatalf("QUIC drops = %d, want 1", got)
			}
			for index, packet := range packets {
				if !packet.Released() {
					t.Fatalf("packet %d retained after send", index)
				}
			}
			requireActiveBatchReleaseCounts(t, releases[:])
			if count, _, _, _ := active.peer.queue.Stats(); count != 0 {
				t.Fatalf("queue retained %d packets", count)
			}
			active.peer.queue.Close()
		})
	}
}

func TestActiveSessionClosedValidationCauseRequeuesPackets(t *testing.T) {
	tests := []struct {
		name  string
		cause error
	}{
		{name: "malformed capsule", cause: connectip.ErrMalformed},
		{name: "capsule limit", cause: connectip.ErrLimitExceeded},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sender := new(activeBatchSender)
			active, cancel := newActiveBatchFixture(t, sender, 1280, 64<<10)
			defer cancel()
			var releases [3]atomic.Int32
			packets := activeBatchPackets(t, len(releases), 1200, releases[:])
			sender.send = func(context.Context, int, [][]byte) (int, error) {
				terminal := fmt.Errorf("capsule failure: %w", test.cause)
				return 0, fmt.Errorf("%w: %w", session.ErrClosed, terminal)
			}

			var payloads [transport.MaxTUNBatchSize][]byte
			if active.sendOutboundBatch(packets, payloads[:len(packets)]) {
				t.Fatal("closed session remained active")
			}
			if got := sender.closeCalls.Load(); got != 1 {
				t.Fatalf("close calls = %d, want 1", got)
			}
			if got := active.peer.metrics.quicDrops.Load(); got != 0 {
				t.Fatalf("QUIC drops = %d, want 0", got)
			}
			if got := active.peer.metrics.txPackets.Load(); got != 0 {
				t.Fatalf("tx packets = %d, want 0", got)
			}
			dequeued := make([]*transport.Packet, len(packets))
			if count := active.peer.queue.TryDequeueBatch(dequeued); count != len(dequeued) {
				t.Fatalf("requeued packets = %d, want %d", count, len(dequeued))
			}
			for index, packet := range dequeued {
				if packet != packets[index] {
					t.Fatalf("requeued packet %d changed order", index)
				}
				if packet.Released() || releases[index].Load() != 0 {
					t.Fatalf("requeued packet %d was released", index)
				}
				packet.Release()
			}
			requireActiveBatchReleaseCounts(t, releases[:])
			active.peer.queue.Close()
		})
	}
}

func TestActiveSessionPMTUErrorConsumesOnlyFailingPacket(t *testing.T) {
	sender := &activeBatchSender{ceiling: 1400}
	sender.send = func(_ context.Context, call int, packets [][]byte) (int, error) {
		if call == 0 {
			return 1, &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1437}
		}
		return len(packets), nil
	}
	active, cancel := newActiveBatchFixture(t, sender, 1500, 64<<10)
	defer cancel()
	var releases [4]atomic.Int32
	packets := []*transport.Packet{
		activeBatchPacket(t, 1, 1300, &releases[0]),
		activeBatchPacket(t, 2, 1450, &releases[1]),
		activeBatchPacket(t, 3, 1420, &releases[2]),
		activeBatchPacket(t, 4, 1300, &releases[3]),
	}
	var payloads [transport.MaxTUNBatchSize][]byte
	if !active.sendOutboundBatch(packets, payloads[:len(packets)]) {
		t.Fatal("recoverable PMTU error ended the session")
	}
	if got := active.innerMTU.Load(); got != 1400 {
		t.Fatalf("inner MTU = %d", got)
	}
	if got := active.peer.metrics.quicDrops.Load(); got != 1 {
		t.Fatalf("QUIC drops = %d", got)
	}
	if got := active.peer.metrics.txPackets.Load(); got != 2 {
		t.Fatalf("tx packets = %d", got)
	}
	calls := sender.snapshotCalls()
	if len(calls) != 2 || len(calls[0].identities) != 4 || len(calls[1].identities) != 1 || calls[1].identities[0] != 4 {
		t.Fatalf("PMTU send calls = %+v", calls)
	}

	path := <-active.manager.events
	failed := <-active.manager.events
	local := <-active.manager.events
	if path.Type != transport.EventPathMTUChanged || path.InnerMTU != 1400 || path.Packet != nil {
		t.Fatalf("path event = %+v", path)
	}
	if failed.Type != transport.EventOutboundPacketTooLarge || failed.Packet != packets[1] || failed.InnerMTU != 1400 {
		t.Fatalf("failed packet event = %+v", failed)
	}
	if local.Type != transport.EventOutboundPacketTooLarge || local.Packet != packets[2] || local.InnerMTU != 1400 {
		t.Fatalf("local oversized event = %+v", local)
	}
	failed.Packet.Release()
	local.Packet.Release()
	requireActiveBatchReleaseCounts(t, releases[:])
	active.peer.queue.Close()
}

func TestActiveSessionPMTUBelowMinimumRestoresUnattemptedTail(t *testing.T) {
	sender := &activeBatchSender{ceiling: pmtu.MinimumIPv6InnerMTU - 1}
	sender.send = func(context.Context, int, [][]byte) (int, error) {
		return 0, &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1200}
	}
	active, cancel := newActiveBatchFixture(t, sender, 1500, 64<<10)
	defer cancel()
	var releases [3]atomic.Int32
	packets := activeBatchPackets(t, len(releases), 1300, releases[:])
	var payloads [transport.MaxTUNBatchSize][]byte
	if active.sendOutboundBatch(packets, payloads[:len(packets)]) {
		t.Fatal("sub-minimum PMTU kept the session active")
	}
	if got := sender.closeCalls.Load(); got != 1 {
		t.Fatalf("close calls = %d", got)
	}
	path := <-active.manager.events
	failed := <-active.manager.events
	if path.Type != transport.EventPathMTUChanged || failed.Packet != packets[0] {
		t.Fatalf("PMTU events = path %+v, failed %+v", path, failed)
	}
	dequeued := make([]*transport.Packet, 2)
	if count := active.peer.queue.TryDequeueBatch(dequeued); count != len(dequeued) || dequeued[0] != packets[1] || dequeued[1] != packets[2] {
		t.Fatalf("restored tail = %v", dequeued)
	}
	failed.Packet.Release()
	for _, packet := range dequeued {
		packet.Release()
	}
	requireActiveBatchReleaseCounts(t, releases[:])
	active.peer.queue.Close()
}

func TestActiveSessionCancellationRestoresBatchBeforeNewTraffic(t *testing.T) {
	started := make(chan struct{})
	sender := new(activeBatchSender)
	sender.send = func(ctx context.Context, _ int, _ [][]byte) (int, error) {
		close(started)
		<-ctx.Done()
		return 0, ctx.Err()
	}
	active, cancel := newActiveBatchFixture(t, sender, 1280, 64<<10)
	var releases [3]atomic.Int32
	packets := activeBatchPackets(t, 2, 1200, releases[:2])
	newer := activeBatchPacket(t, 3, 1200, &releases[2])
	var payloads [transport.MaxTUNBatchSize][]byte
	done := make(chan bool, 1)
	go func() { done <- active.sendOutboundBatch(packets, payloads[:len(packets)]) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("batch sender did not start")
	}
	active.peer.queue.Enqueue(newer)
	cancel()
	select {
	case keepActive := <-done:
		if keepActive {
			t.Fatal("canceled batch kept the session active")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled batch remained blocked")
	}
	dequeued := make([]*transport.Packet, 3)
	if count := active.peer.queue.TryDequeueBatch(dequeued); count != len(dequeued) {
		t.Fatalf("restored dequeue = %d", count)
	}
	want := []*transport.Packet{packets[0], packets[1], newer}
	for index, packet := range dequeued {
		if packet != want[index] {
			t.Fatalf("canceled packet %d changed FIFO order", index)
		}
		packet.Release()
	}
	requireActiveBatchReleaseCounts(t, releases[:])
	active.peer.queue.Close()
}

func TestActiveSessionNotCurrentRestoresWithoutSending(t *testing.T) {
	sender := new(activeBatchSender)
	active, cancel := newActiveBatchFixture(t, sender, 1280, 64<<10)
	defer cancel()
	var releases [2]atomic.Int32
	packets := activeBatchPackets(t, len(releases), 1200, releases[:])
	active.peer.active = nil
	var payloads [transport.MaxTUNBatchSize][]byte
	if active.sendOutboundBatch(packets, payloads[:len(packets)]) {
		t.Fatal("non-current session remained active")
	}
	if calls := sender.snapshotCalls(); len(calls) != 0 {
		t.Fatalf("non-current sender calls = %d", len(calls))
	}
	dequeued := make([]*transport.Packet, len(packets))
	if count := active.peer.queue.TryDequeueBatch(dequeued); count != len(dequeued) || dequeued[0] != packets[0] || dequeued[1] != packets[1] {
		t.Fatalf("restored packets = %v", dequeued)
	}
	for _, packet := range dequeued {
		packet.Release()
	}
	requireActiveBatchReleaseCounts(t, releases[:])
	active.peer.queue.Close()
}

type benchmarkActiveBatchSender struct {
	calls atomic.Uint64
}

func (s *benchmarkActiveBatchSender) SendPackets(_ context.Context, packets [][]byte) (int, error) {
	s.calls.Add(1)
	return len(packets), nil
}

func (*benchmarkActiveBatchSender) ProbeInnerPacketCeiling(*quic.DatagramTooLargeError) int {
	return 1280
}

func (*benchmarkActiveBatchSender) Close() error { return nil }

func BenchmarkActiveSessionSendBatch(b *testing.B) {
	for _, size := range []int{1, 16, transport.MaxTUNBatchSize} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			sender := new(benchmarkActiveBatchSender)
			active, cancel := newActiveBatchFixture(b, sender, 1280, transport.MaxTUNBatchSize*1280)
			b.Cleanup(func() {
				cancel()
				active.peer.queue.Close()
			})
			pool, err := transport.NewPacketPool(1280)
			if err != nil {
				b.Fatal(err)
			}
			packets := make([]*transport.Packet, size)
			payloads := make([][]byte, size)
			b.ReportAllocs()
			b.SetBytes(int64(size * 1200))
			b.ReportMetric(float64(size), "packets/op")
			b.ResetTimer()
			for range b.N {
				for index := range packets {
					packets[index], err = pool.Acquire(1200)
					if err != nil {
						b.Fatal(err)
					}
				}
				if !active.sendOutboundBatch(packets, payloads) {
					b.Fatal("batch ended the active session")
				}
			}
			if got := sender.calls.Load(); got != uint64(b.N) {
				b.Fatalf("SendPackets calls = %d, want %d", got, b.N)
			}
		})
	}
}

var _ packetBatchSession = (*activeBatchSender)(nil)
var _ packetBatchSession = (*benchmarkActiveBatchSender)(nil)
