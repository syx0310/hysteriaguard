// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"

	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/fec"
	"github.com/syx0310/hysteriaguard/transport/hysteria/session"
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
	wakeCalls  int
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

func (s *activeBatchSender) WakePathMTUDiscovery(context.Context) error {
	s.wakeCalls++
	return nil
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
		options:      Options{Clock: time.Now},
		events:       make(chan transport.Event, 32),
		callbackStop: true,
	}
	peer := &managedPeer{queue: queue, metrics: new(PeerMetrics)}
	active := &activeSession{
		manager:  manager,
		run:      &managerRun{device: transport.DeviceConfig{TUNBatchSize: transport.MaxTUNBatchSize, RunGeneration: 1}},
		peer:     peer,
		outbound: sender,
		ctx:      ctx,
		cancel:   cancel,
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

func TestActiveSessionWarmupPassesSmallerPacketsAndLimitsWake(t *testing.T) {
	sender := &activeBatchSender{ceiling: 1150}
	sender.send = func(_ context.Context, _ int, packets [][]byte) (int, error) {
		for i, p := range packets {
			if len(p) > sender.ceiling {
				return i, &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1160}
			}
		}
		return len(packets), nil
	}
	active, cancel := newActiveBatchFixture(t, sender, 1280, 64<<10)
	defer cancel()
	now := time.Unix(100, 0)
	active.manager.options.Clock = func() time.Time { return now }
	for i, elapsed := range []time.Duration{0, 199 * time.Millisecond, time.Millisecond} {
		now = now.Add(elapsed)
		var releases [3]atomic.Int32
		packets := []*transport.Packet{
			activeBatchPacket(t, 1, 1280, &releases[0]),
			activeBatchPacket(t, 2, 1280, &releases[1]),
			activeBatchPacket(t, 3, 64, &releases[2]),
		}
		if !active.sendOutboundBatch(packets, make([][]byte, len(packets))) {
			t.Fatal("sub-minimum rejection ended session")
		}
		requireActiveBatchReleaseCounts(t, releases[:])
		if want := []int{1, 1, 2}[i]; sender.wakeCalls != want {
			t.Fatalf("after %s, wake calls = %d, want %d", elapsed, sender.wakeCalls, want)
		}
	}
	if sender.closeCalls.Load() != 0 || active.innerMTU.Load() != 1280 || len(active.manager.events) != 0 {
		t.Fatal("warm-up changed the session, MTU or event stream")
	}
	if active.peer.metrics.txPackets.Load() != 3 || active.peer.metrics.quicDrops.Load() != 6 {
		t.Fatalf("tx packets = %d, drops = %d", active.peer.metrics.txPackets.Load(), active.peer.metrics.quicDrops.Load())
	}
}

func TestWarmupWarningRequiresSustainedRejections(t *testing.T) {
	sender := &activeBatchSender{ceiling: 1200}
	active, cancel := newActiveBatchFixture(t, sender, 1280, 64<<10)
	defer cancel()
	var log bytes.Buffer
	active.manager.logger = slog.New(slog.NewTextHandler(&log, nil))
	now := time.Unix(100, 0)
	active.manager.options.Clock = func() time.Time { return now }
	active.wakeAfterWarmupRejection(sender, 1200)
	now = now.Add(time.Minute)
	for range 11 {
		active.wakeAfterWarmupRejection(sender, 1200)
		now = now.Add(time.Second)
	}
	if log.Len() != 0 {
		t.Fatalf("premature warning: %s", log.Bytes())
	}
	for range 3 {
		active.wakeAfterWarmupRejection(sender, 1200)
		now = now.Add(time.Second)
	}
	if got := bytes.Count(log.Bytes(), []byte("level=WARN")); got != 1 {
		t.Fatalf("warnings = %d, want 1: %s", got, log.Bytes())
	}
}

type fecBatchTestSender struct {
	activeBatchSender
	sendExtension func([][]byte) (int, error)
}

func (s *fecBatchTestSender) SendExtensionDatagrams(_ context.Context, frames [][]byte) (int, error) {
	return s.sendExtension(frames)
}

func TestFECOversizePreservesPacketOwnershipAndSendsTail(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ceiling  int
		wantMTU  int
		wantWake int
	}{
		{"warmup", 1150, 1400, 1},
		{"shrink", 1300, 1300, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fecBatchTestSender{}
			sender.ceiling = tc.ceiling
			active, cancel := newActiveBatchFixture(t, sender, 1400, 64<<10)
			defer cancel()
			active.fecController = fec.NewController(16)
			active.fecController.ObserveTransport(0, 0)
			active.fecController.ObserveTransport(100, 10)
			active.fecEncoder = fec.NewEncoder(16, active.fecController)
			active.fecMaxInner.Store(1400)
			sender.sendExtension = func(frames [][]byte) (int, error) {
				for i, frame := range frames {
					if len(frame) > tc.ceiling {
						return i, &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(tc.ceiling + 9)}
					}
				}
				return len(frames), nil
			}
			var releases [3]atomic.Int32
			packets := []*transport.Packet{
				activeBatchPacket(t, 1, 1024, &releases[0]),
				activeBatchPacket(t, 2, 1360, &releases[1]),
				activeBatchPacket(t, 3, 64, &releases[2]),
			}
			if !active.sendOutboundLane(packets, make([][]byte, len(packets)), true) {
				t.Fatal("FEC size error ended session")
			}
			if sender.wakeCalls != tc.wantWake || sender.closeCalls.Load() != 0 || active.innerMTU.Load() != int64(tc.wantMTU) || active.fecMaxInner.Load() != int64(tc.ceiling-fec.MaxDatagramOverhead) {
				t.Fatalf("wake=%d close=%d MTU=%d FEC=%d", sender.wakeCalls, sender.closeCalls.Load(), active.innerMTU.Load(), active.fecMaxInner.Load())
			}
			if tc.wantWake == 0 {
				if len(active.manager.events) != 2 {
					t.Fatalf("expected path and packet events, got %d", len(active.manager.events))
				}
				path := <-active.manager.events
				failed := <-active.manager.events
				if path.Type != transport.EventPathMTUChanged || failed.Type != transport.EventOutboundPacketTooLarge || failed.Packet != packets[1] || failed.InnerMTU != tc.wantMTU || failed.Packet.Released() {
					t.Fatalf("path=%+v packet=%+v", path, failed)
				}
				failed.Release()
			} else if len(active.manager.events) != 0 {
				t.Fatal("warmup sent ICMP feedback")
			}
			if tx := active.peer.metrics.txPackets.Load(); tx != 2 || active.peer.metrics.txBytes.Load() != 1088 || active.peer.metrics.priorityPacketsSent.Load() != 2 || active.peer.metrics.quicDrops.Load() != 1 {
				t.Fatalf("tx=%d bytes=%d priority=%d drops=%d", tx, active.peer.metrics.txBytes.Load(), active.peer.metrics.priorityPacketsSent.Load(), active.peer.metrics.quicDrops.Load())
			}
			requireActiveBatchReleaseCounts(t, releases[:])
			// The timer flush contains parity for the rejected large data shard.
			if !active.flushFECParity() || sender.closeCalls.Load() != 0 || len(active.manager.events) != 0 || sender.wakeCalls != tc.wantWake {
				t.Fatalf("oversized parity ended session or emitted extra feedback")
			}
		})
	}
}

func TestFECRawFallbackRequeuesInOrderOnTerminalError(t *testing.T) {
	sender := &fecBatchTestSender{}
	sender.send = func(context.Context, int, [][]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
	active, cancel := newActiveBatchFixture(t, sender, 1400, 64<<10)
	defer cancel()
	active.fecController = fec.NewController(16)
	active.fecController.ObserveTransport(0, 0)
	active.fecController.ObserveTransport(100, 10)
	active.fecEncoder = fec.NewEncoder(16, active.fecController)
	active.fecMaxInner.Store(1200)
	var releases [2]atomic.Int32
	packets := []*transport.Packet{
		activeBatchPacket(t, 1, 1300, &releases[0]),
		activeBatchPacket(t, 2, 64, &releases[1]),
	}
	if active.sendOutboundLane(packets, make([][]byte, len(packets)), false) {
		t.Fatal("terminal raw send failure left session active")
	}
	var queued [2]*transport.Packet
	if n := active.peer.queue.TryDequeueBatch(queued[:]); n != 2 || queued[0] != packets[0] || queued[1] != packets[1] {
		t.Fatalf("requeued packets out of order: %v", queued)
	}
	for _, pkt := range queued {
		pkt.Release()
	}
	requireActiveBatchReleaseCounts(t, releases[:])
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

func TestDormantWakeupShieldsFirstBulkPacketFromStaleDrop(t *testing.T) {
	sender := &activeBatchSender{ceiling: 1400}
	active, cancel := newActiveBatchFixture(t, sender, 1400, 64<<10)
	defer cancel()

	// Enable the priority+CoDel path in sendPackets by wiring priorityQueue/sendWake
	// and a non-nil session placeholder (only a.session != nil is checked before CoDel).
	prio, err := transport.NewPacketQueue(16 << 10)
	if err != nil {
		t.Fatal(err)
	}
	defer prio.Close()
	active.peer.priorityQueue = prio
	active.peer.sendWake = make(chan struct{}, 1)
	active.session = new(session.Session)

	t0 := time.Unix(1000, 0)
	ready := t0.Add(650 * time.Millisecond)
	now := ready.Add(5 * time.Millisecond)
	active.readyAt = ready
	active.manager.options.Clock = func() time.Time { return now }

	// Packet 1: queued 650ms before readyAt (within connect-wait window) -> must PASS.
	// Packet 2: queued 6s before readyAt (exceeds 5s connect-wait window) -> must DROP.
	var rel [2]atomic.Int32
	p1 := activeBatchPacket(t, 1, 100, &rel[0])
	p1.SetEnqueuedAt(t0)
	p2 := activeBatchPacket(t, 2, 100, &rel[1])
	p2.SetEnqueuedAt(ready.Add(-6 * time.Second))
	active.peer.queue.Enqueue(p1)
	active.peer.queue.Enqueue(p2)

	done := make(chan struct{})
	go func() {
		defer close(done)
		active.sendPackets()
	}()
	deadline := time.Now().Add(2 * time.Second)
	for active.peer.queue.Snapshot().Packets != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	active.peer.queue.Close()

	calls := sender.snapshotCalls()
	if len(calls) != 1 || len(calls[0].identities) != 1 || calls[0].identities[0] != 1 {
		t.Fatalf("sent calls = %+v, want only packet 1", calls)
	}
	if got := active.peer.metrics.staleDrops.Load(); got != 1 {
		t.Fatalf("staleDrops = %d, want 1 (only ancient 4s packet)", got)
	}
	requireActiveBatchReleaseCounts(t, rel[:])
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

func (*benchmarkActiveBatchSender) WakePathMTUDiscovery(context.Context) error { return nil }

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
