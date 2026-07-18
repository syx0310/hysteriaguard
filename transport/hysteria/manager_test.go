// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"

	"golang.zx2c4.com/wireguard/config"
	"golang.zx2c4.com/wireguard/transport"
	"golang.zx2c4.com/wireguard/transport/hysteria/congestion"
	"golang.zx2c4.com/wireguard/transport/hysteria/connectip"
	"golang.zx2c4.com/wireguard/transport/hysteria/session"
)

type managerTestResolver struct {
	addresses []netip.Addr
	err       error
}

func (r managerTestResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return append([]netip.Addr(nil), r.addresses...), r.err
}

func managerCurrentSendIdentity(manager *Manager, id transport.PeerID) transport.SendIdentity {
	manager.mu.Lock()
	var identity transport.SendIdentity
	if manager.run != nil {
		identity.RunGeneration = manager.run.device.RunGeneration
	}
	if peer := manager.peers[id]; peer != nil {
		peer.mu.Lock()
		identity.Incarnation = peer.config.Incarnation
		peer.mu.Unlock()
	}
	manager.mu.Unlock()
	return identity
}

func managerSendCurrent(manager *Manager, id transport.PeerID, packet *transport.Packet) transport.SendResult {
	return manager.Send(id, managerCurrentSendIdentity(manager, id), packet)
}

func managerAwaitAtomicCount(t *testing.T, count *atomic.Int32, want int32, description string) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if count.Load() == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("%s = %d, want %d", description, count.Load(), want)
}

func managerBatchFixture(t *testing.T, start bool) (*Manager, transport.PeerID, transport.SendIdentity) {
	t.Helper()
	resolved, peerID := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{Resolver: managerTestResolver{err: errors.New("offline")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	if err := manager.AddPeer(peerID, transport.PeerConfig{TxQueueBytes: resolved.Peers()[0].QueueBytes(), Incarnation: 1}); err != nil {
		t.Fatal(err)
	}
	if start {
		if err := manager.Start(context.Background(), transport.DeviceConfig{MaxInnerPacketSize: 1280, TUNBatchSize: 16, RunGeneration: 1}); err != nil {
			t.Fatal(err)
		}
	}
	return manager, peerID, managerCurrentSendIdentity(manager, peerID)
}

func TestManagerSendBatchAdmissionAndOwnership(t *testing.T) {
	t.Run("accepted", func(t *testing.T) {
		manager, peerID, identity := managerBatchFixture(t, true)
		var released atomic.Int32
		packets := make([]*transport.Packet, 16)
		for index := range packets {
			packets[index] = managerTrackedPacket(t, 64, func() { released.Add(1) })
		}
		result := manager.SendBatch(peerID, identity, packets)
		if result.Status != transport.SendAccepted || result.AcceptedPackets != len(packets) || result.DroppedPackets != 0 {
			t.Fatalf("accepted batch result = %+v", result)
		}
		peer := manager.peers[peerID]
		if queued, _, _, _ := peer.queue.Stats(); queued != len(packets) {
			t.Fatalf("queued packets = %d, want %d", queued, len(packets))
		}
		if snapshot := managerPeerSnapshot(t, manager.metrics, peerID); snapshot.TxQueuePackets != int64(len(packets)) || snapshot.TxQueueBytes != int64(len(packets)*64) {
			t.Fatalf("bound TX queue gauge = %+v", snapshot)
		}
		if err := manager.Stop(); err != nil {
			t.Fatal(err)
		}
		if snapshot := managerPeerSnapshot(t, manager.metrics, peerID); snapshot.TxQueuePackets != 0 || snapshot.TxQueueBytes != 0 {
			t.Fatalf("drained TX queue gauge = %+v", snapshot)
		}
		managerAwaitAtomicCount(t, &released, int32(len(packets)), "accepted batch releases")
	})

	t.Run("queue full retains admitted prefix", func(t *testing.T) {
		manager, peerID, identity := managerBatchFixture(t, true)
		peer := manager.peers[peerID]
		if _, err := peer.queue.SetMaxBytes(128); err != nil {
			t.Fatal(err)
		}
		var released atomic.Int32
		packets := make([]*transport.Packet, 3)
		for index := range packets {
			packets[index] = managerTrackedPacket(t, 64, func() { released.Add(1) })
		}
		result := manager.SendBatch(peerID, identity, packets)
		if result.Status != transport.SendAccepted || result.AcceptedPackets != 2 || result.DroppedPackets != 1 || result.DroppedBytes != 64 {
			t.Fatalf("bounded batch result = %+v", result)
		}
		managerAwaitAtomicCount(t, &released, 1, "tail-dropped batch release")
		queued := make([]*transport.Packet, 2)
		if count := peer.queue.TryDequeueBatch(queued); count != len(queued) || queued[0] != packets[0] || queued[1] != packets[1] {
			t.Fatalf("retained prefix count=%d packets=%p/%p", count, queued[0], queued[1])
		}
		for _, packet := range queued {
			packet.Release()
		}
		managerAwaitAtomicCount(t, &released, 3, "retained prefix releases")
		snapshot := peer.metrics.snapshot(peerID)
		if snapshot.TxQueueDrops != 1 || snapshot.TxQueueDropBytes != 64 {
			t.Fatalf("bounded batch metrics = drops %d bytes %d", snapshot.TxQueueDrops, snapshot.TxQueueDropBytes)
		}
	})

	t.Run("mixed nil released and live", func(t *testing.T) {
		manager, peerID, identity := managerBatchFixture(t, true)
		alreadyReleased := managerTrackedPacket(t, 32, nil)
		alreadyReleased.Release()
		liveReleased := make(chan struct{})
		live := managerTrackedPacket(t, 64, func() { close(liveReleased) })
		result := manager.SendBatch(peerID, identity, []*transport.Packet{nil, alreadyReleased, live})
		if result.Status != transport.SendAccepted || result.AcceptedPackets != 1 || result.DroppedPackets != 1 || result.DroppedBytes != 32 {
			t.Fatalf("mixed batch result = %+v", result)
		}
		if err := manager.Stop(); err != nil {
			t.Fatal(err)
		}
		managerAwaitSignal(t, liveReleased, "mixed batch live release")
	})

	t.Run("entries without ownership", func(t *testing.T) {
		manager, peerID, identity := managerBatchFixture(t, true)
		released := managerTrackedPacket(t, 32, nil)
		released.Release()
		result := manager.SendBatch(peerID, identity, []*transport.Packet{nil, released})
		if result.Status != transport.SendDroppedReleased || !errors.Is(result.Err, transport.ErrPacketReleased) || result.DroppedPackets != 1 || result.DroppedBytes != 32 {
			t.Fatalf("released-only batch result = %+v", result)
		}
		result = manager.SendBatch(peerID, identity, []*transport.Packet{nil, nil})
		if result.Status != transport.SendDroppedQueueFull || !errors.Is(result.Err, transport.ErrNilPacket) || result.DroppedPackets != 0 {
			t.Fatalf("nil-only batch result = %+v", result)
		}
	})

	t.Run("queue packet too large", func(t *testing.T) {
		manager, peerID, identity := managerBatchFixture(t, true)
		peer := manager.peers[peerID]
		if _, err := peer.queue.SetMaxBytes(1); err != nil {
			t.Fatal(err)
		}
		released := make(chan struct{})
		result := manager.SendBatch(peerID, identity, []*transport.Packet{managerTrackedPacket(t, 64, func() { close(released) })})
		if result.Status != transport.SendDroppedQueueFull || result.AcceptedPackets != 0 || result.DroppedPackets != 1 || result.DroppedBytes != 64 {
			t.Fatalf("oversize batch result = %+v", result)
		}
		managerAwaitSignal(t, released, "oversize batch release")
		snapshot := peer.metrics.snapshot(peerID)
		if snapshot.TxQueueDrops != 1 || snapshot.TxQueueDropBytes != 64 {
			t.Fatalf("oversize batch metrics = drops %d bytes %d", snapshot.TxQueueDrops, snapshot.TxQueueDropBytes)
		}
	})

	t.Run("stale identity", func(t *testing.T) {
		manager, peerID, identity := managerBatchFixture(t, true)
		identity.Incarnation++
		var released atomic.Int32
		packets := []*transport.Packet{
			managerTrackedPacket(t, 40, func() { released.Add(1) }),
			managerTrackedPacket(t, 60, func() { released.Add(1) }),
		}
		result := manager.SendBatch(peerID, identity, packets)
		if result.Status != transport.SendDroppedStaleIdentity || !errors.Is(result.Err, transport.ErrStaleIdentity) || result.DroppedPackets != 2 || result.DroppedBytes != 100 {
			t.Fatalf("stale batch result = %+v", result)
		}
		managerAwaitAtomicCount(t, &released, 2, "stale batch releases")
	})

	t.Run("not running", func(t *testing.T) {
		manager, peerID, identity := managerBatchFixture(t, false)
		released := make(chan struct{})
		result := manager.SendBatch(peerID, identity, []*transport.Packet{managerTrackedPacket(t, 64, func() { close(released) })})
		if result.Status != transport.SendDroppedNotRunning || !errors.Is(result.Err, transport.ErrNotRunning) || result.DroppedPackets != 1 {
			t.Fatalf("not-running batch result = %+v", result)
		}
		managerAwaitSignal(t, released, "not-running batch release")
	})
}

func TestManagerRejectsOversizedTUNBatchHint(t *testing.T) {
	err := validateDeviceConfig(transport.DeviceConfig{
		MaxInnerPacketSize: 1280,
		TUNBatchSize:       transport.MaxTUNBatchSize + 1,
		RunGeneration:      1,
	})
	if !errors.Is(err, ErrInvalidManagerConfig) {
		t.Fatalf("oversized TUN batch error = %v", err)
	}
}

func TestManagerCatalogActivationAndReusableLifecycle(t *testing.T) {
	resolved, peerID := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{Resolver: managerTestResolver{err: errors.New("offline")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })

	device := transport.DeviceConfig{MaxInnerPacketSize: 1500, TUNBatchSize: 16, RunGeneration: 1}
	if err := manager.Start(context.Background(), device); err != nil {
		t.Fatal(err)
	}
	firstPool := manager.run.pool
	queueBytes := resolved.Peers()[0].QueueBytes()
	unknownReleased := make(chan struct{})
	unknown := managerTrackedPacket(t, 64, func() { close(unknownReleased) })
	if result := managerSendCurrent(manager, peerID, unknown); result.Status != transport.SendDroppedUnknownPeer {
		t.Fatalf("catalog peer was activated before AddPeer: %+v", result)
	}
	managerAwaitSignal(t, unknownReleased, "unknown peer packet release")

	peerConfig := transport.PeerConfig{TxQueueBytes: queueBytes, Incarnation: 1}
	if err := manager.AddPeer(peerID, peerConfig); err != nil {
		t.Fatal(err)
	}
	if err := manager.AddPeer(peerID, peerConfig); !errors.Is(err, transport.ErrPeerExists) {
		t.Fatalf("duplicate AddPeer error = %v", err)
	}
	queuedReleased := make(chan struct{})
	queued := managerTrackedPacket(t, 1280, func() { close(queuedReleased) })
	if result := managerSendCurrent(manager, peerID, queued); !result.Accepted() {
		t.Fatalf("Send after AddPeer = %+v", result)
	}
	if err := manager.Stop(); err != nil {
		t.Fatal(err)
	}
	managerAwaitSignal(t, queuedReleased, "first run queue drain")

	device.RunGeneration = 2
	if err := manager.Start(context.Background(), device); err != nil {
		t.Fatal(err)
	}
	if manager.run.pool != firstPool || manager.receivePool != firstPool {
		t.Fatal("manager restart multiplied the process receive pool budget")
	}
	secondReleased := make(chan struct{})
	second := managerTrackedPacket(t, 256, func() { close(secondReleased) })
	if result := managerSendCurrent(manager, peerID, second); !result.Accepted() {
		t.Fatalf("Send after restart = %+v", result)
	}
	if err := manager.Stop(); err != nil {
		t.Fatal(err)
	}
	managerAwaitSignal(t, secondReleased, "second run queue drain")
	if err := manager.RemovePeer(peerID); err != nil {
		t.Fatal(err)
	}
}

func TestManagerRequiresExactCatalogQueueMapping(t *testing.T) {
	resolved, peerID := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	want := resolved.Peers()[0].QueueBytes()
	for _, queueBytes := range []int{0, want - 1, want + 1} {
		if err := manager.AddPeer(peerID, transport.PeerConfig{TxQueueBytes: queueBytes, Incarnation: 1}); !errors.Is(err, ErrPeerQueueMismatch) {
			t.Fatalf("AddPeer queue %d error = %v", queueBytes, err)
		}
	}
	if err := manager.AddPeer(peerID, transport.PeerConfig{TxQueueBytes: want}); !errors.Is(err, ErrPeerIncarnationMismatch) {
		t.Fatalf("AddPeer zero incarnation error = %v", err)
	}
	if err := manager.AddPeer(peerID, transport.PeerConfig{TxQueueBytes: want, Incarnation: 7}); err != nil {
		t.Fatal(err)
	}
	peer := manager.peers[peerID]
	_, _, before, _ := peer.queue.Stats()
	if err := manager.UpdatePeer(peerID, transport.PeerConfig{TxQueueBytes: want - 1, Incarnation: 7}); !errors.Is(err, ErrPeerQueueMismatch) {
		t.Fatalf("UpdatePeer mismatch error = %v", err)
	}
	for _, incarnation := range []uint64{0, 8} {
		if err := manager.UpdatePeer(peerID, transport.PeerConfig{TxQueueBytes: want, Incarnation: incarnation}); !errors.Is(err, ErrPeerIncarnationMismatch) {
			t.Fatalf("UpdatePeer incarnation %d error = %v", incarnation, err)
		}
	}
	if err := manager.UpdatePeer(peerID, transport.PeerConfig{TxQueueBytes: want, Incarnation: 7}); err != nil {
		t.Fatalf("UpdatePeer preserving incarnation: %v", err)
	}
	_, _, after, _ := peer.queue.Stats()
	if before != want || after != before {
		t.Fatalf("failed UpdatePeer changed queue limit from %d to %d", before, after)
	}
}

func TestManagerRejectsStaleSendIdentityAcrossMembershipAndRun(t *testing.T) {
	resolved, peerID := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{Resolver: managerTestResolver{err: errors.New("offline")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	queueBytes := resolved.Peers()[0].QueueBytes()
	if err := manager.AddPeer(peerID, transport.PeerConfig{TxQueueBytes: queueBytes, Incarnation: 7}); err != nil {
		t.Fatal(err)
	}
	device := transport.DeviceConfig{MaxInnerPacketSize: 1280, TUNBatchSize: 1, RunGeneration: 1}
	if err := manager.Start(context.Background(), device); err != nil {
		t.Fatal(err)
	}
	oldMembership := managerCurrentSendIdentity(manager, peerID)
	if err := manager.RemovePeer(peerID); err != nil {
		t.Fatal(err)
	}
	if err := manager.AddPeer(peerID, transport.PeerConfig{TxQueueBytes: queueBytes, Incarnation: 8}); err != nil {
		t.Fatal(err)
	}
	assertStale := func(identity transport.SendIdentity) {
		t.Helper()
		released := make(chan struct{})
		packet := managerTrackedPacket(t, 64, func() { close(released) })
		result := manager.Send(peerID, identity, packet)
		if result.Status != transport.SendDroppedStaleIdentity || !errors.Is(result.Err, transport.ErrStaleIdentity) ||
			result.DroppedPackets != 1 || result.DroppedBytes != 64 {
			t.Fatalf("stale identity %+v result = %+v", identity, result)
		}
		managerAwaitSignal(t, released, "stale identity packet release")
	}
	assertStale(oldMembership)

	previousRun := managerCurrentSendIdentity(manager, peerID)
	if err := manager.Stop(); err != nil {
		t.Fatal(err)
	}
	device.RunGeneration = 2
	if err := manager.Start(context.Background(), device); err != nil {
		t.Fatal(err)
	}
	assertStale(previousRun)
	currentReleased := make(chan struct{})
	if result := managerSendCurrent(manager, peerID, managerTrackedPacket(t, 64, func() { close(currentReleased) })); !result.Accepted() {
		t.Fatalf("current identity Send = %+v", result)
	}
	if err := manager.Stop(); err != nil {
		t.Fatal(err)
	}
	managerAwaitSignal(t, currentReleased, "current identity queue drain")
}

func TestManagerReloadRejectsRawDeviceConstructionChanges(t *testing.T) {
	resolved, _ := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	originalFingerprint := manager.ConfigFingerprint()

	same, _ := managerTestConfig(t, nil)
	if err := manager.ReloadConfig(same); err != nil {
		t.Fatalf("same fingerprint reload: %v", err)
	}
	if manager.ConfigFingerprint() != originalFingerprint {
		t.Fatal("same reload changed fingerprint")
	}

	tests := map[string]func(*config.Config){
		"interface name": func(c *config.Config) { c.Interface.Name = "hg1" },
		"interface MTU":  func(c *config.Config) { c.Interface.MTU = 1400 },
		"interface address": func(c *config.Config) {
			c.Interface.Address = []string{"192.0.2.1/24"}
		},
		"inbound queue": func(c *config.Config) { c.Transport.InboundQueueBytes = 1 << 20 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			next, _ := managerTestConfig(t, mutate)
			if err := manager.ReloadConfig(next); !errors.Is(err, ErrIncompatibleReload) {
				t.Fatalf("ReloadConfig error = %v", err)
			}
			if manager.ConfigFingerprint() != originalFingerprint {
				t.Fatal("failed reload changed active fingerprint")
			}
		})
	}

	compatible, _ := managerTestConfig(t, func(c *config.Config) {
		c.Transport.HandshakeTimeout = config.Duration(7 * time.Second)
	})
	if err := manager.ReloadConfig(compatible); err != nil {
		t.Fatalf("compatible reload: %v", err)
	}
	if manager.ConfigFingerprint() == originalFingerprint {
		t.Fatal("compatible reload did not install the new fingerprint")
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{MaxInnerPacketSize: 1280, TUNBatchSize: 1, RunGeneration: 1}); err != nil {
		t.Fatal(err)
	}
	runningReload, _ := managerTestConfig(t, func(c *config.Config) {
		c.Transport.HandshakeTimeout = config.Duration(8 * time.Second)
	})
	if err := manager.ReloadConfig(runningReload); !errors.Is(err, ErrManagerRunning) {
		t.Fatalf("running reload error = %v", err)
	}
	if err := manager.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestManagerPrevalidatesStaticCapsulePayloadBoundaries(t *testing.T) {
	addressPrefix := netip.MustParsePrefix("2001:db8::1/128")
	addressWire, err := connectip.MarshalCapsule(&connectip.AddressAssign{Addresses: []connectip.Address{{Prefix: addressPrefix}}}, connectip.DefaultCapsuleLimits())
	if err != nil {
		t.Fatal(err)
	}
	addressPayloadBytes := len(addressWire) - 2 // Both capsule header varints are one byte here.
	routes := prefixesToRoutes([]netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")})
	routeWire, err := connectip.MarshalCapsule(&connectip.RouteAdvertisement{Routes: routes}, connectip.DefaultCapsuleLimits())
	if err != nil {
		t.Fatal(err)
	}
	routePayloadBytes := len(routeWire) - 2

	tests := []struct {
		name      string
		field     string
		payload   int
		configure func(*config.Config)
	}{
		{
			name: "address assignment", field: "AssignedToPeer", payload: addressPayloadBytes,
			configure: func(c *config.Config) {
				c.Peers[0].AssignedToPeer = []string{addressPrefix.String()}
				c.Peers[0].SourceIPs = []string{addressPrefix.String()}
				c.Peers[0].RoutesToPeer = []string{"10.255.0.1/32"}
			},
		},
		{
			name: "route advertisement", field: "RoutesToPeer", payload: routePayloadBytes,
			configure: func(c *config.Config) { c.Peers[0].RoutesToPeer = []string{"2001:db8:1::/64"} },
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			exact, _ := managerTestConfig(t, func(c *config.Config) {
				test.configure(c)
				c.Transport.MaxCapsuleBytes = test.payload
			})
			manager, err := NewManager(exact, Options{})
			if err != nil {
				t.Fatalf("exact payload limit rejected: %v", err)
			}
			_ = manager.Close()

			tooSmall, _ := managerTestConfig(t, func(c *config.Config) {
				test.configure(c)
				c.Transport.MaxCapsuleBytes = test.payload - 1
			})
			if _, err := NewManager(tooSmall, Options{}); err == nil || !strings.Contains(err.Error(), test.field) {
				t.Fatalf("undersized limit error = %v", err)
			}

			base, _ := managerTestConfig(t, nil)
			reloadManager, err := NewManager(base, Options{})
			if err != nil {
				t.Fatal(err)
			}
			fingerprint := reloadManager.ConfigFingerprint()
			if err := reloadManager.ReloadConfig(tooSmall); err == nil || !strings.Contains(err.Error(), test.field) {
				t.Fatalf("undersized reload error = %v", err)
			}
			if reloadManager.ConfigFingerprint() != fingerprint {
				t.Fatal("failed static capsule reload changed fingerprint")
			}
			_ = reloadManager.Close()
		})
	}
}

func TestManagerSessionLimitsTrackDeviceCeiling(t *testing.T) {
	resolved, _ := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })

	for _, test := range []struct {
		device       int
		wantPacket   int
		wantDatagram int
	}{
		{device: 1280, wantPacket: 1280, wantDatagram: 1288},
		{device: transport.MaxInnerPacketSize, wantPacket: session.AbsoluteMaxPacketBytes, wantDatagram: session.AbsoluteMaxDatagramBytes},
	} {
		limits, err := manager.sessionLimits(manager.spec, transport.DeviceConfig{MaxInnerPacketSize: test.device})
		if err != nil {
			t.Fatal(err)
		}
		if limits.MaxPacketBytes != test.wantPacket || limits.MaxDatagramBytes != test.wantDatagram {
			t.Fatalf("device %d limits = packet %d datagram %d", test.device, limits.MaxPacketBytes, limits.MaxDatagramBytes)
		}
	}
}

func TestSessionGenerationExhaustionIsPermanent(t *testing.T) {
	resolved, _ := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	manager.lastSessionGeneration = ^uint64(0) - 1
	if generation, err := manager.nextGeneration(); err != nil || generation != ^uint64(0) {
		t.Fatalf("last valid generation = %d, %v", generation, err)
	}
	if generation, err := manager.nextGeneration(); generation != 0 || !errors.Is(err, ErrGenerationExhausted) {
		t.Fatalf("overflow generation = %d, %v", generation, err)
	}
	manager.lastSessionGeneration = 0
	if generation, err := manager.nextGeneration(); generation != 0 || !errors.Is(err, ErrGenerationExhausted) {
		t.Fatalf("generation after exhausted counter reset = %d, %v", generation, err)
	}
	if !manager.sessionGenerationExhausted {
		t.Fatal("generation exhaustion was not permanently latched")
	}
}

func TestSessionGenerationUsesConstantStateAcrossCatalogChurn(t *testing.T) {
	resolved, _ := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	for index := 1; index <= config.MaxPeers+1; index++ {
		resolved, peerID := managerTestConfig(t, func(c *config.Config) {
			c.Peers[0].PeerID = managerIndexedID(uint64(index + 1))
		})
		if err := manager.ReloadConfig(resolved); err != nil {
			t.Fatalf("reload %d: %v", index, err)
		}
		incarnation := uint64(index)
		if err := manager.AddPeer(peerID, transport.PeerConfig{
			TxQueueBytes: resolved.Peers()[0].QueueBytes(), Incarnation: incarnation,
		}); err != nil {
			t.Fatalf("AddPeer %d: %v", index, err)
		}
		if generation, err := manager.nextGeneration(); err != nil || generation != uint64(index) {
			t.Fatalf("generation %d = %d, %v", index, generation, err)
		}
		if err := manager.RemovePeer(peerID); err != nil {
			t.Fatalf("RemovePeer %d: %v", index, err)
		}
	}
	if manager.lastSessionGeneration != uint64(config.MaxPeers+1) {
		t.Fatalf("global generation after churn = %d", manager.lastSessionGeneration)
	}
}

func TestSessionGenerationIncreasesAcrossPeerRemoveAndAdd(t *testing.T) {
	resolved, peerID := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	queueBytes := resolved.Peers()[0].QueueBytes()
	if err := manager.AddPeer(peerID, transport.PeerConfig{TxQueueBytes: queueBytes, Incarnation: 1}); err != nil {
		t.Fatal(err)
	}
	first, err := manager.nextGeneration()
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.RemovePeer(peerID); err != nil {
		t.Fatal(err)
	}
	if err := manager.AddPeer(peerID, transport.PeerConfig{TxQueueBytes: queueBytes, Incarnation: 2}); err != nil {
		t.Fatal(err)
	}
	second, err := manager.nextGeneration()
	if err != nil {
		t.Fatal(err)
	}
	if first != 1 || second != 2 {
		t.Fatalf("remove/add generations = %d then %d", first, second)
	}
}

func TestSessionInboundQueueHasCatalogAggregateBound(t *testing.T) {
	resolved, _ := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })

	run := &managerRun{spec: manager.spec, device: transport.DeviceConfig{MaxInnerPacketSize: transport.MaxInnerPacketSize}}
	one, err := sessionInboundQueueLimit(run)
	if err != nil {
		t.Fatal(err)
	}
	if one != manager.spec.transport.InboundQueueBytes() {
		t.Fatalf("single-peer queue = %d", one)
	}
	exactResolved, _ := managerTestConfig(t, func(raw *config.Config) {
		raw.Transport.InboundQueueBytes = 1280
	})
	exactManager, err := NewManager(exactResolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exactManager.Close() })
	exact, err := sessionInboundQueueLimit(&managerRun{
		spec: exactManager.spec, device: transport.DeviceConfig{MaxInnerPacketSize: 1280},
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := transport.PacketHeadroom + 1280 + transport.PacketReceiveFramingBytes; exact != want {
		t.Fatalf("minimum configured queue with private framing = %d, want %d", exact, want)
	}

	manySpec := *manager.spec
	manySpec.peers = make(map[transport.PeerID]config.ResolvedPeer, config.MaxPeers)
	for index := range config.MaxPeers {
		var id transport.PeerID
		binary.BigEndian.PutUint32(id[:4], uint32(index))
		manySpec.peers[id] = config.ResolvedPeer{}
	}
	many, err := sessionInboundQueueLimit(&managerRun{spec: &manySpec, device: transport.DeviceConfig{MaxInnerPacketSize: transport.MaxInnerPacketSize}})
	if err != nil {
		t.Fatal(err)
	}
	if many != transport.PacketHeadroom+transport.MaxInnerPacketSize+transport.PacketReceiveFramingBytes {
		t.Fatalf("maximum catalog per-session queue = %d, want %d", many, transport.PacketHeadroom+transport.MaxInnerPacketSize+transport.PacketReceiveFramingBytes)
	}
	if many*config.MaxPeers > maximumAggregateSessionInboundQueueBytes {
		t.Fatal("derived queues exceed aggregate payload bound")
	}
	pool, err := transport.NewPacketPool(transport.MaxInnerPacketSize)
	if err != nil {
		t.Fatal(err)
	}
	queue, err := transport.NewPacketQueue(many)
	if err != nil {
		t.Fatal(err)
	}
	first, err := pool.Copy(make([]byte, 20))
	if err != nil {
		t.Fatal(err)
	}
	if first.AccountedSize() != transport.MaxInnerPacketSize {
		t.Fatalf("minimum IPv4 packet storage charge = %d", first.AccountedSize())
	}
	if result := queue.Enqueue(first); !result.Accepted {
		t.Fatalf("first maximum-pool packet rejected: %+v", result)
	}
	second, err := pool.Copy(make([]byte, 20))
	if err != nil {
		t.Fatal(err)
	}
	if result := queue.Enqueue(second); result.Accepted || result.Reason != transport.QueueDropTail || result.DroppedPackets != 1 || result.DroppedBytes != 20 {
		t.Fatalf("second maximum-pool packet was not tail-dropped within budget: %+v", result)
	}
	packets, storage, _, _ := queue.Stats()
	if packets != 1 || storage != transport.MaxInnerPacketSize {
		t.Fatalf("short-packet queue retained packets=%d storage=%d", packets, storage)
	}
	metricPeer := &managedPeer{metrics: manager.metrics.peer(transport.PeerID{9}), queue: queue}
	metricPeer.metrics.txQueue.bind(queue)
	metricPeer.metrics.rxQueue.bind(queue)
	snapshot := managerPeerSnapshot(t, manager.metrics, transport.PeerID{9})
	if snapshot.TxQueuePackets != 1 || snapshot.TxQueueBytes != int64(transport.MaxInnerPacketSize) ||
		snapshot.RxQueuePackets != 1 || snapshot.RxQueueBytes != int64(transport.MaxInnerPacketSize) {
		t.Fatalf("manager queue gauges did not report storage charge: %+v", snapshot)
	}
	queue.Close()
}

func TestQueueGaugeOldGenerationCannotClearReplacement(t *testing.T) {
	oldQueue, err := transport.NewPacketQueue(1024)
	if err != nil {
		t.Fatal(err)
	}
	newQueue, err := transport.NewPacketQueue(1024)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		oldQueue.Close()
		newQueue.Close()
	})
	metrics := new(PeerMetrics)
	oldBinding := metrics.rxQueue.bind(oldQueue)
	if result := oldQueue.Enqueue(transport.NewPacketCopy([]byte{1})); !result.Accepted {
		t.Fatalf("old enqueue = %+v", result)
	}
	newBinding := metrics.rxQueue.bind(newQueue)
	for range 2 {
		if result := newQueue.Enqueue(transport.NewPacketCopy([]byte{1, 2})); !result.Accepted {
			t.Fatalf("new enqueue = %+v", result)
		}
	}

	metrics.rxQueue.clear(oldBinding)
	if packets, bytes := metrics.rxQueue.snapshot(); packets != 2 || bytes != 4 {
		t.Fatalf("replacement gauge after stale clear = (%d,%d), want (2,4)", packets, bytes)
	}
	if packet, ok := oldQueue.TryDequeue(); !ok {
		t.Fatal("old queue packet missing")
	} else {
		packet.Release()
	}
	if packets, bytes := metrics.rxQueue.snapshot(); packets != 2 || bytes != 4 {
		t.Fatalf("replacement gauge after old mutation = (%d,%d), want (2,4)", packets, bytes)
	}
	metrics.rxQueue.clear(newBinding)
	if packets, bytes := metrics.rxQueue.snapshot(); packets != 0 || bytes != 0 {
		t.Fatalf("cleared replacement gauge = (%d,%d), want zero", packets, bytes)
	}
}

func TestManagerQueueGaugeRebindsAfterPeerReAdd(t *testing.T) {
	manager, peerID, _ := managerBatchFixture(t, false)
	oldPeer := manager.peers[peerID]
	_, _, queueBytes, _ := oldPeer.queue.Stats()
	if result := oldPeer.queue.Enqueue(transport.NewPacketCopy(make([]byte, 32))); !result.Accepted {
		t.Fatalf("old generation enqueue = %+v", result)
	}
	if snapshot := managerPeerSnapshot(t, manager.metrics, peerID); snapshot.TxQueuePackets != 1 || snapshot.TxQueueBytes != 32 {
		t.Fatalf("old generation gauge = %+v", snapshot)
	}
	if err := manager.RemovePeer(peerID); err != nil {
		t.Fatal(err)
	}
	if snapshot := managerPeerSnapshot(t, manager.metrics, peerID); snapshot.TxQueuePackets != 0 || snapshot.TxQueueBytes != 0 {
		t.Fatalf("retired generation gauge = %+v", snapshot)
	}
	if err := manager.AddPeer(peerID, transport.PeerConfig{TxQueueBytes: queueBytes, Incarnation: 2}); err != nil {
		t.Fatal(err)
	}
	newPeer := manager.peers[peerID]
	for range 2 {
		if result := newPeer.queue.Enqueue(transport.NewPacketCopy(make([]byte, 64))); !result.Accepted {
			t.Fatalf("new generation enqueue = %+v", result)
		}
	}
	if snapshot := managerPeerSnapshot(t, manager.metrics, peerID); snapshot.TxQueuePackets != 2 || snapshot.TxQueueBytes != 128 {
		t.Fatalf("new generation gauge = %+v", snapshot)
	}
	if snapshot := oldPeer.queue.Snapshot(); snapshot != (transport.PacketQueueSnapshot{}) {
		t.Fatalf("retired queue snapshot = %+v", snapshot)
	}
}

func TestQueueGaugeConcurrentChurnEndsAtCurrentStats(t *testing.T) {
	queue, err := transport.NewPacketQueue(4096)
	if err != nil {
		t.Fatal(err)
	}
	metrics := new(PeerMetrics)
	metrics.txQueue.bind(queue)
	var workers sync.WaitGroup
	for worker := range 16 {
		workers.Add(1)
		go func(worker int) {
			defer workers.Done()
			for iteration := range 500 {
				if (worker+iteration)%2 == 0 {
					queue.Enqueue(transport.NewPacketCopy([]byte{byte(worker)}))
				} else if packet, ok := queue.TryDequeue(); ok {
					packet.Release()
				}
			}
		}(worker)
	}
	workers.Wait()
	packets, bytes, _, _ := queue.Stats()
	if gotPackets, gotBytes := metrics.txQueue.snapshot(); gotPackets != int64(packets) || gotBytes != int64(bytes) {
		t.Fatalf("final queue(%d,%d) gauge(%d,%d)", packets, bytes, gotPackets, gotBytes)
	}
	queue.Close()
}

func TestSessionCapsuleStateHasCatalogAggregateBound(t *testing.T) {
	if got, err := sessionCapsuleStateLimit(32<<10, 1); err != nil || got != 32<<10 {
		t.Fatalf("configured capsule state limit = %d, %v", got, err)
	}
	wantShare := maximumAggregateSessionCapsuleStateBytes / config.MaxPeers
	if wantShare != 64<<10 {
		t.Fatalf("maximum catalog share = %d, want 64 KiB", wantShare)
	}
	if got, err := sessionCapsuleStateLimit(connectip.AbsoluteMaxCapsuleStateBytes, config.MaxPeers); err != nil || got != wantShare {
		t.Fatalf("bounded capsule state limit = %d, %v", got, err)
	}
	if wantShare*config.MaxPeers > maximumAggregateSessionCapsuleStateBytes {
		t.Fatal("derived capsule states exceed aggregate budget")
	}
	configured, _ := managerTestConfig(t, func(c *config.Config) {
		c.Transport.MaxCapsuleStateBytes = 32 << 10
	})
	configuredManager, err := NewManager(configured, Options{SessionLimits: session.DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = configuredManager.Close() })
	configuredLimits, err := configuredManager.sessionLimits(configuredManager.spec, transport.DeviceConfig{
		MaxInnerPacketSize: 1280, TUNBatchSize: 1, RunGeneration: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if configuredLimits.Capsule.MaxStateBytes != 32<<10 {
		t.Fatalf("configured session state = %d, want 32 KiB", configuredLimits.Capsule.MaxStateBytes)
	}

	resolved, _ := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	manySpec := *manager.spec
	manySpec.peers = make(map[transport.PeerID]config.ResolvedPeer, config.MaxPeers)
	for index := range config.MaxPeers {
		var id transport.PeerID
		binary.BigEndian.PutUint32(id[:4], uint32(index))
		manySpec.peers[id] = config.ResolvedPeer{}
	}
	limits, err := manager.sessionLimits(&manySpec, transport.DeviceConfig{
		MaxInnerPacketSize: 1280, TUNBatchSize: 1, RunGeneration: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if limits.Capsule.MaxStateBytes != wantShare {
		t.Fatalf("maximum catalog session state = %d, want %d", limits.Capsule.MaxStateBytes, wantShare)
	}
}

func TestQUICSessionMetricTrackerPublishesMonotonicDeltas(t *testing.T) {
	metrics := new(PeerMetrics)
	binding := metrics.datagramGauges.bind()
	var tracker quicSessionMetricTracker
	first := quic.ConnectionStats{
		BytesSent: 100, PacketsSent: 10, BytesReceived: 200, PacketsReceived: 20,
		BytesLost: 30, PacketsLost: 3, GSOEnabled: true,
		UDPSendCalls: 5, UDPGSOSends: 2, UDPGSOSegments: 7, UDPGSOPayloadBytes: 7000, UDPGSOSegmentSizeBytes: 2400,
	}
	tracker.observeTransport(first, metrics, binding)
	tracker.observeLoss(first.PacketsLost, first.BytesLost, metrics)
	second := quic.ConnectionStats{
		BytesSent: 90, PacketsSent: 11, BytesReceived: 210, PacketsReceived: 19,
		BytesLost: 25, PacketsLost: 4,
		UDPSendCalls: 4, UDPGSOSends: 3, UDPGSOSegments: 9, UDPGSOPayloadBytes: 9000, UDPGSOSegmentSizeBytes: 3600,
	}
	tracker.observeTransport(second, metrics, binding)
	tracker.observeLoss(second.PacketsLost, second.BytesLost, metrics)
	snapshot := metrics.snapshot(transport.PeerID{})
	if snapshot.OuterTXBytes != 100 || snapshot.OuterTXPackets != 11 ||
		snapshot.OuterRXBytes != 210 || snapshot.OuterRXPackets != 20 ||
		snapshot.BytesLost != 30 || snapshot.PacketsLost != 4 || snapshot.GSOEnabled ||
		snapshot.UDPSendCalls != 5 || snapshot.UDPGSOSends != 3 || snapshot.UDPGSOSegments != 9 ||
		snapshot.UDPGSOPayloadBytes != 9000 || snapshot.UDPGSOSegmentSizeBytes != 3600 {
		t.Fatalf("online session counters regressed: tracker=%+v snapshot=%+v", tracker, snapshot)
	}
}

func TestQUICSessionMetricTrackerBindsTransportGaugesByGeneration(t *testing.T) {
	metrics := new(PeerMetrics)
	oldBinding := metrics.datagramGauges.bind()
	var oldTracker quicSessionMetricTracker
	oldTracker.observeTransport(quic.ConnectionStats{
		GSOEnabled: true, UDPSendCalls: 5, UDPGSOSends: 2, UDPGSOSegments: 7,
	}, metrics, oldBinding)

	newBinding := metrics.datagramGauges.bind()
	var newTracker quicSessionMetricTracker
	newTracker.observeTransport(quic.ConnectionStats{
		GSOEnabled: true, UDPSendCalls: 1, UDPGSOSends: 1, UDPGSOSegments: 2,
	}, metrics, newBinding)

	// An old session's final sample contributes only its remaining counter
	// deltas. Its gauge update and clear cannot affect the replacement binding.
	oldTracker.observeTransport(quic.ConnectionStats{
		UDPSendCalls: 6, UDPGSOSends: 4, UDPGSOSegments: 10,
	}, metrics, oldBinding)
	metrics.datagramGauges.clear(oldBinding)
	snapshot := metrics.snapshot(transport.PeerID{})
	if !snapshot.GSOEnabled || snapshot.UDPSendCalls != 7 || snapshot.UDPGSOSends != 5 || snapshot.UDPGSOSegments != 12 {
		t.Fatalf("replacement transport metrics = %+v", snapshot)
	}

	metrics.datagramGauges.clear(newBinding)
	if snapshot := metrics.snapshot(transport.PeerID{}); snapshot.GSOEnabled {
		t.Fatalf("retired transport gauge remained active: %+v", snapshot)
	}
}

func TestCustomControllerLossCoversBothControllerSwitchSplits(t *testing.T) {
	tests := []struct {
		name       string
		native     quic.ConnectionStats
		controller congestion.ControllerStats
	}{
		{
			name:   "old Reno captured before swap and calls base after first sample",
			native: quic.ConnectionStats{PacketsLost: 1, BytesLost: 1200},
		},
		{
			name:       "new custom captured after swap and calls base after first sample",
			controller: congestion.ControllerStats{PacketsLost: 1, BytesLost: 1200},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			metrics := new(PeerMetrics)
			var tracker quicSessionMetricTracker
			// A sample can race ahead of the base callback on either controller.
			packets, bytes := customControllerLoss(quic.ConnectionStats{}, congestion.ControllerStats{})
			tracker.observeLoss(packets, bytes, metrics)
			packets, bytes = customControllerLoss(test.native, test.controller)
			tracker.observeLoss(packets, bytes, metrics)
			snapshot := metrics.snapshot(transport.PeerID{})
			if snapshot.PacketsLost != 1 || snapshot.BytesLost != 1200 {
				t.Fatalf("switch-boundary loss = %+v", snapshot)
			}
		})
	}

	native := quic.ConnectionStats{PacketsLost: 3, BytesLost: 300}
	controller := congestion.ControllerStats{PacketsLost: 5, BytesLost: 700}
	packets, bytes := customControllerLoss(native, controller)
	if packets != 8 || bytes != 1000 {
		t.Fatalf("combined loss totals = packets %d bytes %d", packets, bytes)
	}
	native = quic.ConnectionStats{PacketsLost: ^uint64(0) - 1, BytesLost: ^uint64(0) - 2}
	packets, bytes = customControllerLoss(native, congestion.ControllerStats{PacketsLost: 4, BytesLost: 5})
	if packets != ^uint64(0) || bytes != ^uint64(0) {
		t.Fatalf("saturated loss totals = packets %d bytes %d", packets, bytes)
	}
}

func TestPeerSetupLeaseAndOperationCancellation(t *testing.T) {
	lifetime, cancelLifetime := context.WithCancel(context.Background())
	peer := &managedPeer{lifetime: lifetime, lifetimeCancel: cancelLifetime, setup: make(chan struct{}, 1)}
	lease := peer.tryAcquireSetup()
	if lease == nil {
		t.Fatal("first setup lease was rejected")
	}
	var wait sync.WaitGroup
	for range 64 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if acquired := peer.tryAcquireSetup(); acquired != nil {
				acquired.release()
				t.Error("concurrent setup lease was admitted")
			}
		}()
	}
	wait.Wait()
	lease.release()
	if next := peer.tryAcquireSetup(); next == nil {
		t.Fatal("setup lease was not reusable")
	} else {
		next.release()
	}

	operationContext, finishOperation, ok := peer.beginOperation(context.Background())
	if !ok {
		t.Fatal("peer operation was rejected")
	}
	peer.mu.Lock()
	peer.removed = true
	peer.mu.Unlock()
	cancelLifetime()
	select {
	case <-operationContext.Done():
	case <-time.After(time.Second):
		t.Fatal("accepted setup context was not canceled by peer removal")
	}
	joined := make(chan struct{})
	go func() {
		peer.operations.Wait()
		close(joined)
	}()
	select {
	case <-joined:
		t.Fatal("peer removal join completed before setup returned")
	case <-time.After(20 * time.Millisecond):
	}
	finishOperation()
	managerAwaitSignal(t, joined, "peer setup join")
}

func TestLifecycleBrokerDoesNotBlockStopRemoveOrClose(t *testing.T) {
	resolved, peerID := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{EventBuffer: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.AddPeer(peerID, transport.PeerConfig{TxQueueBytes: resolved.Peers()[0].QueueBytes(), Incarnation: 1}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background(), transport.DeviceConfig{MaxInnerPacketSize: 1280, TUNBatchSize: 1, RunGeneration: 1}); err != nil {
		t.Fatal(err)
	}
	manager.events <- transport.Event{Type: transport.EventPathMTUChanged}
	up := transport.Event{PeerID: peerID, RunGeneration: 1, Incarnation: 1, Generation: 2, Type: transport.EventSessionUp, InnerMTU: 1280}
	down := transport.Event{PeerID: peerID, RunGeneration: 1, Incarnation: 1, Generation: 2, Type: transport.EventSessionDown}
	if !manager.emitLifecycle(up) || !manager.emitLifecycle(down) {
		t.Fatal("live lifecycle transition was rejected")
	}
	stopped := make(chan error, 1)
	go func() { stopped <- manager.Stop() }()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("full public Events channel blocked Stop")
	}
	removed := make(chan error, 1)
	go func() { removed <- manager.RemovePeer(peerID) }()
	select {
	case err := <-removed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("lifecycle backlog blocked RemovePeer")
	}
	closed := make(chan error, 1)
	go func() { closed <- manager.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("full public Events channel blocked Close")
	}

	interrupted, err := NewManager(resolved, Options{EventBuffer: 1})
	if err != nil {
		t.Fatal(err)
	}
	interrupted.events <- transport.Event{Type: transport.EventPathMTUChanged}
	if !interrupted.emitLifecycle(up) {
		t.Fatal("lifecycle broker rejected transition before Close")
	}
	if err := interrupted.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleBrokerCoalescesToLatestFinalState(t *testing.T) {
	resolved, peerID := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{EventBuffer: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	manager.events <- transport.Event{Type: transport.EventPathMTUChanged}
	for generation := uint64(1); generation <= 2; generation++ {
		if !manager.emitLifecycle(transport.Event{
			PeerID: peerID, RunGeneration: 1, Incarnation: 1, Generation: generation,
			Type: transport.EventSessionUp, InnerMTU: 1280,
		}) || !manager.emitLifecycle(transport.Event{
			PeerID: peerID, RunGeneration: 1, Incarnation: 1, Generation: generation,
			Type: transport.EventSessionDown,
		}) {
			t.Fatal("lifecycle transition was rejected")
		}
	}
	<-manager.Events()
	deadline := time.After(2 * time.Second)
	sawLatestUp := false
	for {
		select {
		case event := <-manager.Events():
			if event.PeerID != peerID || event.RunGeneration != 1 {
				continue
			}
			if event.Generation == 2 && event.Type == transport.EventSessionUp {
				sawLatestUp = true
			}
			if event.Generation == 2 && event.Type == transport.EventSessionDown {
				if !sawLatestUp {
					t.Fatal("coalesced Down was not preceded by its idempotent Up")
				}
				return
			}
		case <-deadline:
			t.Fatal("latest coalesced lifecycle state was not delivered")
		}
	}
}

func TestLifecycleBrokerBoundsIncarnationChurn(t *testing.T) {
	resolved, peerID := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{EventBuffer: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	initial := transport.Event{
		PeerID: peerID, RunGeneration: 1, Incarnation: 1, Generation: 1,
		Type: transport.EventSessionUp, InnerMTU: 1280,
	}
	if !manager.emitSessionUp(context.Background(), initial) {
		t.Fatal("initial SessionUp was rejected")
	}
	if manager.emitLifecycle(transport.Event{
		PeerID: peerID, RunGeneration: 1, Generation: 1, Type: transport.EventSessionDown,
	}) {
		t.Fatal("zero-incarnation lifecycle event was accepted")
	}
	latest := uint64(config.MaxPeers + 2)
	for incarnation := uint64(2); incarnation <= latest; incarnation++ {
		up := transport.Event{
			PeerID: peerID, RunGeneration: 1, Incarnation: incarnation, Generation: 1,
			Type: transport.EventSessionUp, InnerMTU: 1280,
		}
		if !manager.emitLifecycle(up) {
			t.Fatalf("incarnation %d Up was rejected", incarnation)
		}
		if !manager.emitLifecycle(transport.Event{
			PeerID: peerID, RunGeneration: 1, Incarnation: incarnation, Generation: 1,
			Type: transport.EventSessionDown, InnerMTU: 1280,
		}) {
			t.Fatalf("incarnation %d lifecycle event was rejected", incarnation)
		}
		manager.lifecycleMu.Lock()
		pending, last, sent := len(manager.lifecyclePending), len(manager.lifecycleLastUp), len(manager.lifecycleSentUp)
		manager.lifecycleMu.Unlock()
		if pending > 1 || last > 1 || sent > 1 {
			t.Fatalf("incarnation %d backlog grew to pending=%d last=%d sent=%d", incarnation, pending, last, sent)
		}
	}
	if event := <-manager.Events(); !sameLifecycleSession(event, initial) {
		t.Fatalf("initial buffered event = %+v", event)
	}
	sawLatestUp := false
	deadline := time.After(2 * time.Second)
	for {
		select {
		case event := <-manager.Events():
			if event.PeerID != peerID || event.Incarnation != latest {
				continue
			}
			switch event.Type {
			case transport.EventSessionUp:
				sawLatestUp = true
			case transport.EventSessionDown:
				if !sawLatestUp {
					t.Fatal("latest incarnation Down was not preceded by its synthetic Up")
				}
				goto recovered
			}
		case <-deadline:
			t.Fatal("latest coalesced incarnation was not delivered")
		}
	}

recovered:
	next := transport.Event{
		PeerID: peerID, RunGeneration: 1, Incarnation: latest + 1, Generation: 1,
		Type: transport.EventSessionUp, InnerMTU: 1280,
	}
	published := make(chan bool, 1)
	go func() {
		if !manager.emitSessionUp(context.Background(), next) {
			published <- false
			return
		}
		published <- manager.emitContext(context.Background(), transport.Event{
			PeerID: peerID, RunGeneration: 1, Incarnation: next.Incarnation, Generation: 1,
			Type: transport.EventPacket,
		})
	}()
	if event := <-manager.Events(); !sameLifecycleSession(event, next) || event.Type != transport.EventSessionUp {
		t.Fatalf("recovered first event = %+v, want SessionUp", event)
	}
	if event := <-manager.Events(); event.Type != transport.EventPacket || !sameLifecycleSession(event, next) {
		t.Fatalf("recovered second event = %+v, want Packet", event)
	}
	if !<-published {
		t.Fatal("recovered Up/Packet publication failed")
	}
	manager.lifecycleMu.Lock()
	pending, last, sent := len(manager.lifecyclePending), len(manager.lifecycleLastUp), len(manager.lifecycleSentUp)
	manager.lifecycleMu.Unlock()
	if pending > 1 || last > 1 || sent > 1 {
		t.Fatalf("recovered backlog pending=%d last=%d sent=%d", pending, last, sent)
	}
}

func TestSessionUpPublicationCanBeCanceled(t *testing.T) {
	resolved, peerID := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{EventBuffer: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	manager.events <- transport.Event{Type: transport.EventPathMTUChanged}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan bool, 1)
	go func() {
		result <- manager.emitSessionUp(ctx, transport.Event{
			PeerID: peerID, RunGeneration: 1, Incarnation: 1, Generation: 1,
			Type: transport.EventSessionUp, InnerMTU: 1280,
		})
	}()
	cancel()
	select {
	case published := <-result:
		if published {
			t.Fatal("canceled SessionUp was reported as published")
		}
	case <-time.After(time.Second):
		t.Fatal("active context cancellation did not release SessionUp publication")
	}
}

func TestQLogDirectoryIsCapturedAsAbsolutePath(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	resolved, _ := managerTestConfig(t, func(c *config.Config) { c.Transport.QLogDirectory = "qlog" })
	manager, err := NewManager(resolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	if err := manager.Start(context.Background(), transport.DeviceConfig{MaxInnerPacketSize: 1280, TUNBatchSize: 1, RunGeneration: 1}); err != nil {
		t.Fatal(err)
	}
	manager.mu.Lock()
	run := manager.run
	manager.mu.Unlock()
	if run == nil {
		t.Fatal("manager run is absent")
	}
	if run.qlogDirectory != filepath.Join(root, "qlog") {
		t.Fatalf("run qlog directory = %q", run.qlogDirectory)
	}
	if err := manager.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestCallbacksAfterCloseRunSynchronouslyAndMayReenter(t *testing.T) {
	resolved, peerID := managerTestConfig(t, nil)
	manager, err := NewManager(resolved, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	var called atomic.Int32
	packet := managerTrackedPacket(t, 64, func() {
		called.Add(1)
		if err := manager.Close(); err != nil {
			t.Errorf("reentrant Close: %v", err)
		}
		if err := manager.SetMark(7); !errors.Is(err, transport.ErrClosed) {
			t.Errorf("reentrant SetMark error = %v", err)
		}
	})
	if result := managerSendCurrent(manager, peerID, packet); result.Status != transport.SendDroppedClosed {
		t.Fatalf("Send after Close = %+v", result)
	}
	if called.Load() != 1 {
		t.Fatalf("callback count at Send return = %d", called.Load())
	}
}

func TestDynamicCapsuleFlagsAreEnforced(t *testing.T) {
	denied, deniedID := managerTestConfig(t, func(c *config.Config) {
		c.Peers[0].AssignedByPeer = []string{"10.0.0.0/24"}
		c.Peers[0].RoutesByPeer = []string{"10.0.0.0/24"}
	})
	deniedManager, err := NewManager(denied, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = deniedManager.Close() })
	deniedSpec := deniedManager.spec.peers[deniedID]

	allowed, allowedID := managerTestConfig(t, func(c *config.Config) {
		c.Peers[0].AcceptDynamicAddressCapsules = true
		c.Peers[0].AcceptDynamicRouteCapsules = true
	})
	allowedManager, err := NewManager(allowed, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = allowedManager.Close() })
	allowedSpec := allowedManager.spec.peers[allowedID]

	assign := &connectip.AddressAssign{Addresses: []connectip.Address{{Prefix: netip.MustParsePrefix("10.0.0.1/32")}}}
	request := &connectip.AddressRequest{Addresses: []connectip.Address{{RequestID: 1, Prefix: netip.MustParsePrefix("10.0.0.1/32")}}}
	route := &connectip.RouteAdvertisement{Routes: []connectip.Route{{Start: netip.MustParseAddr("10.0.0.1"), End: netip.MustParseAddr("10.0.0.1")}}}
	if !dynamicCapsuleAllowed(deniedSpec, assign, false, false) || !dynamicCapsuleAllowed(deniedSpec, route, false, false) {
		t.Fatal("first static capsule within its configured ceiling was rejected")
	}
	if dynamicCapsuleAllowed(deniedSpec, assign, true, false) || dynamicCapsuleAllowed(deniedSpec, route, false, true) || dynamicCapsuleAllowed(deniedSpec, request, false, false) {
		t.Fatal("dynamic capsule was allowed while its flag was disabled")
	}
	for _, capsule := range []connectip.Capsule{assign, request, route} {
		if !dynamicCapsuleAllowed(allowedSpec, capsule, true, true) {
			t.Fatalf("enabled dynamic capsule %T was rejected", capsule)
		}
	}
	state, err := newPeerCapsuleState(connectip.DefaultCapsuleLimits(), deniedSpec)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Apply(assign); err != nil {
		t.Fatalf("first static address assignment did not fit configured ceiling: %v", err)
	}
	if err := state.Apply(route); err != nil {
		t.Fatalf("first static route advertisement did not fit configured ceiling: %v", err)
	}
}

func TestResolveEndpointAndJitterAreBounded(t *testing.T) {
	resolved, _ := managerTestConfig(t, nil)
	tooMany := make([]netip.Addr, maxResolvedEndpointAddresses+1)
	for index := range tooMany {
		tooMany[index] = netip.AddrFrom4([4]byte{192, 0, 2, byte(index + 1)})
	}
	manager, err := NewManager(resolved, Options{Resolver: managerTestResolver{addresses: tooMany}, Rand: bytes.NewReader(bytes.Repeat([]byte{0xff}, 8))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	peer := resolved.Peers()[0]
	if _, err := manager.resolveEndpoint(context.Background(), peer.Endpoint()); err == nil {
		t.Fatal("oversized DNS response was accepted")
	}
	if got := manager.jitterBackoff(time.Duration(math.MaxInt64)); got != time.Duration(math.MaxInt64) {
		t.Fatalf("saturating jitter = %v", got)
	}
}

func managerTestConfig(t testing.TB, mutate func(*config.Config)) (*config.ResolvedConfig, transport.PeerID) {
	t.Helper()
	var token config.SecretRef
	if err := token.UnmarshalText([]byte("env:MANAGER_TEST_TOKEN")); err != nil {
		t.Fatal(err)
	}
	raw := &config.Config{
		Version: config.CurrentVersion,
		Interface: config.InterfaceConfig{
			Name:    "hg0",
			Address: []string{"10.255.0.1/24"},
			MTU:     1280,
			PeerID:  managerEncodedID(1),
		},
		Peers: []config.PeerConfig{{
			PeerID:      managerEncodedID(2),
			Role:        config.RoleDial,
			AuthProfile: config.ProfileMasqueradeToken,
			Endpoint:    "server.example:443",
			ServerName:  "server.example",
			SPKIPin:     managerSPKIPin(2),
			Token:       token,
			AllowedIPs:  []string{"10.0.0.0/24"},
		}},
	}
	if mutate != nil {
		mutate(raw)
	}
	resolved, err := config.Resolve(raw, config.ResolveOptions{LookupEnv: func(name string) (string, bool) {
		if name != "MANAGER_TEST_TOKEN" {
			return "", false
		}
		return managerStrongToken(9), true
	}})
	if err != nil {
		t.Fatal(err)
	}
	return resolved, transport.PeerID(resolved.Peers()[0].PeerID())
}

func managerEncodedID(value byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32))
}

func managerIndexedID(value uint64) string {
	var id [32]byte
	binary.BigEndian.PutUint64(id[len(id)-8:], value)
	return base64.RawURLEncoding.EncodeToString(id[:])
}

func managerSPKIPin(value byte) string {
	return "sha256:" + base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32))
}

func managerStrongToken(value byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{value}, config.TokenRawBytes))
}

func managerTrackedPacket(t testing.TB, size int, release func()) *transport.Packet {
	t.Helper()
	packet, err := transport.NewPacket(make([]byte, size), 0, size, release)
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func BenchmarkManagerSendAdmission(b *testing.B) {
	tests := []struct {
		name      string
		batchSize int
		useBatch  bool
	}{
		{name: "single", batchSize: 1},
		{name: "batch-1", batchSize: 1, useBatch: true},
		{name: "batch-16", batchSize: 16, useBatch: true},
		{name: "batch-128", batchSize: 128, useBatch: true},
	}
	for _, test := range tests {
		b.Run(test.name, func(b *testing.B) {
			resolved, peerID := managerTestConfig(b, nil)
			manager, err := NewManager(resolved, Options{Resolver: managerTestResolver{err: errors.New("offline")}})
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = manager.Close() })
			if err := manager.AddPeer(peerID, transport.PeerConfig{TxQueueBytes: resolved.Peers()[0].QueueBytes(), Incarnation: 1}); err != nil {
				b.Fatal(err)
			}
			if err := manager.Start(context.Background(), transport.DeviceConfig{MaxInnerPacketSize: 1280, TUNBatchSize: 128, RunGeneration: 1}); err != nil {
				b.Fatal(err)
			}
			identity := managerCurrentSendIdentity(manager, peerID)
			peer := manager.peers[peerID]
			pool, err := transport.NewPacketPool(1280)
			if err != nil {
				b.Fatal(err)
			}
			packets := make([]*transport.Packet, test.batchSize)
			dequeued := make([]*transport.Packet, test.batchSize)

			b.ReportAllocs()
			b.SetBytes(int64(1200 * test.batchSize))
			b.ReportMetric(float64(test.batchSize), "packets/op")
			b.ResetTimer()
			for range b.N {
				for index := range packets {
					packets[index], err = pool.Acquire(1200)
					if err != nil {
						b.Fatal(err)
					}
				}
				if test.useBatch {
					if result := manager.SendBatch(peerID, identity, packets); result.AcceptedPackets != len(packets) {
						b.Fatalf("SendBatch result = %+v", result)
					}
				} else if result := manager.Send(peerID, identity, packets[0]); !result.Accepted() {
					b.Fatalf("Send result = %+v", result)
				}
				count := peer.queue.TryDequeueBatch(dequeued)
				if count != len(packets) {
					b.Fatalf("dequeued = %d, want %d", count, len(packets))
				}
				for index := range count {
					dequeued[index].Release()
					dequeued[index] = nil
					packets[index] = nil
				}
			}
		})
	}
}

func managerAwaitSignal(t *testing.T, signal <-chan struct{}, description string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", description)
	}
}
