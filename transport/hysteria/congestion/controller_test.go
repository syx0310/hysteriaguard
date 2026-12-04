package congestion

import (
	"errors"
	"sync"
	"testing"
	"time"

	quiccongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"

	"github.com/syx0310/hysteriaguard/transport/hysteria/congestion/bbr"
	"github.com/syx0310/hysteriaguard/transport/hysteria/congestion/brutal"
)

func TestSelectServer(t *testing.T) {
	tests := []struct {
		name       string
		clientRX   uint64
		serverTX   uint64
		serverRX   uint64
		ignore     bool
		fallback   Algorithm
		want       Selection
		wantAdvert ReceiveAdvertisement
	}{
		{
			name:       "unknown client bandwidth uses BBR",
			serverTX:   2_000_000,
			serverRX:   3_000_000,
			fallback:   AlgorithmBBR,
			want:       Selection{Direction: DirectionServerToClient, Algorithm: AlgorithmBBR},
			wantAdvert: ReceiveAdvertisement{Limit: 3_000_000},
		},
		{
			name:       "server caps client receive limit",
			clientRX:   2_000_000,
			serverTX:   1_000_000,
			serverRX:   3_000_000,
			fallback:   AlgorithmBBR,
			want:       Selection{Direction: DirectionServerToClient, Algorithm: AlgorithmBrutal, BytesPerSecond: 1_000_000},
			wantAdvert: ReceiveAdvertisement{Limit: 3_000_000},
		},
		{
			name:       "unlimited server uses client receive limit",
			clientRX:   700_000,
			serverRX:   900_000,
			fallback:   AlgorithmBBR,
			want:       Selection{Direction: DirectionServerToClient, Algorithm: AlgorithmBrutal, BytesPerSecond: 700_000},
			wantAdvert: ReceiveAdvertisement{Limit: 900_000},
		},
		{
			name:       "ignore forces Reno and auto",
			clientRX:   2_000_000,
			serverTX:   1_000_000,
			serverRX:   3_000_000,
			ignore:     true,
			fallback:   AlgorithmReno,
			want:       Selection{Direction: DirectionServerToClient, Algorithm: AlgorithmReno},
			wantAdvert: ReceiveAdvertisement{Auto: true},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := SelectServer(test.clientRX, test.serverTX, test.serverRX, test.ignore, test.fallback)
			if err != nil {
				t.Fatal(err)
			}
			if got.TX != test.want || got.Response != test.wantAdvert {
				t.Fatalf("SelectServer() = %+v, want TX=%+v response=%+v", got, test.want, test.wantAdvert)
			}
		})
	}
}

func TestSelectClient(t *testing.T) {
	tests := []struct {
		name     string
		clientTX uint64
		server   ReceiveAdvertisement
		fallback Algorithm
		want     Selection
	}{
		{
			name:     "unlimited server uses local maximum",
			clientTX: 1_000_000,
			fallback: AlgorithmBBR,
			want:     Selection{Direction: DirectionClientToServer, Algorithm: AlgorithmBrutal, BytesPerSecond: 1_000_000},
		},
		{
			name:     "server receive limit wins",
			clientTX: 1_000_000,
			server:   ReceiveAdvertisement{Limit: 600_000},
			fallback: AlgorithmBBR,
			want:     Selection{Direction: DirectionClientToServer, Algorithm: AlgorithmBrutal, BytesPerSecond: 600_000},
		},
		{
			name:     "client transmit limit wins",
			clientTX: 600_000,
			server:   ReceiveAdvertisement{Limit: 1_000_000},
			fallback: AlgorithmBBR,
			want:     Selection{Direction: DirectionClientToServer, Algorithm: AlgorithmBrutal, BytesPerSecond: 600_000},
		},
		{
			name:     "unknown local maximum uses fallback",
			server:   ReceiveAdvertisement{Limit: 1_000_000},
			fallback: AlgorithmReno,
			want:     Selection{Direction: DirectionClientToServer, Algorithm: AlgorithmReno},
		},
		{
			name:     "auto overrides local maximum",
			clientTX: 1_000_000,
			server:   ReceiveAdvertisement{Auto: true, Limit: 500_000},
			fallback: AlgorithmBBR,
			want:     Selection{Direction: DirectionClientToServer, Algorithm: AlgorithmBBR},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := SelectClient(test.clientTX, test.server, test.fallback)
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("SelectClient() = %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestSelectionsAreDirectionLocal(t *testing.T) {
	server, err := SelectServer(900_000, 800_000, 300_000, false, AlgorithmBBR)
	if err != nil {
		t.Fatal(err)
	}
	client, err := SelectClient(700_000, server.Response, AlgorithmBBR)
	if err != nil {
		t.Fatal(err)
	}
	if server.TX.Direction != DirectionServerToClient || server.TX.BytesPerSecond != 800_000 {
		t.Fatalf("unexpected server direction: %+v", server.TX)
	}
	if client.Direction != DirectionClientToServer || client.BytesPerSecond != 300_000 {
		t.Fatalf("unexpected client direction: %+v", client)
	}
}

func TestParseFallback(t *testing.T) {
	for input, want := range map[string]Algorithm{
		"":     AlgorithmBBR,
		"BBR":  AlgorithmBBR,
		"reno": AlgorithmReno,
	} {
		got, err := ParseFallback(input)
		if err != nil || got != want {
			t.Fatalf("ParseFallback(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	if _, err := ParseFallback("brutal"); err == nil {
		t.Fatal("Brutal must not be accepted as an unknown-bandwidth fallback")
	}
}

type recordingSetter struct {
	controller quiccongestion.CongestionControl
	calls      int
}

func (s *recordingSetter) SetCongestionControl(controller quiccongestion.CongestionControl) {
	s.controller = controller
	s.calls++
}

func TestNewControllerAndInstall(t *testing.T) {
	t.Run("Brutal", func(t *testing.T) {
		setter := new(recordingSetter)
		installed, err := Install(setter, ControllerConfig{
			Selection:               Selection{Algorithm: AlgorithmBrutal, BytesPerSecond: 1_000_000},
			InstallState:            InstallStateFreshDefaultReno,
			CurrentMaxDatagramSize:  1400,
			DisableLossCompensation: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if installed == nil || installed != setter.controller || setter.calls != 1 {
			t.Fatalf("installed=%v calls=%d", installed, setter.calls)
		}
		wrapped, ok := installed.(*synchronizedExtendedController)
		if !ok {
			t.Fatalf("installed %T, want synchronized extended controller", installed)
		}
		brutalController, ok := wrapped.controller.(*brutal.BrutalSender)
		if !ok {
			t.Fatalf("wrapped %T, want BrutalSender", wrapped.controller)
		}
		if got := brutalController.Snapshot().MaxDatagramSize; got != 1400 {
			t.Fatalf("max datagram size = %d, want 1400", got)
		}
		if window := installed.GetCongestionWindow(); window <= 0 {
			t.Fatalf("installed Brutal congestion window = %d", window)
		}
	})

	t.Run("BBR", func(t *testing.T) {
		setter := new(recordingSetter)
		controller, err := Install(setter, ControllerConfig{
			Selection:              Selection{Algorithm: AlgorithmBBR},
			BBRProfile:             bbr.ProfileConservative,
			InstallState:           InstallStateFreshDefaultReno,
			CurrentMaxDatagramSize: 1400,
		})
		if err != nil {
			t.Fatal(err)
		}
		if controller == nil || controller != setter.controller || setter.calls != 1 {
			t.Fatalf("controller=%T setter=%T calls=%d", controller, setter.controller, setter.calls)
		}
		if got, want := controller.GetCongestionWindow(), quiccongestion.ByteCount(32*1400); got != want {
			t.Fatalf("initial BBR window = %d, want current-PMTU-derived %d", got, want)
		}
	})

	t.Run("Reno retains connection default", func(t *testing.T) {
		setter := new(recordingSetter)
		installed, err := Install(setter, ControllerConfig{
			Selection:              Selection{Algorithm: AlgorithmReno},
			InstallState:           InstallStateFreshDefaultReno,
			CurrentMaxDatagramSize: 1280,
		})
		if err != nil {
			t.Fatal(err)
		}
		if installed != nil || setter.calls != 0 {
			t.Fatalf("installed=%v calls=%d", installed, setter.calls)
		}
	})

	t.Run("Reno rejects an existing custom controller", func(t *testing.T) {
		setter := new(recordingSetter)
		installed, err := Install(setter, ControllerConfig{
			Selection:              Selection{Algorithm: AlgorithmReno},
			InstallState:           InstallStateCustom,
			CurrentMaxDatagramSize: 1280,
		})
		if !errors.Is(err, ErrRenoRequiresFreshConnection) {
			t.Fatalf("Install error = %v, want ErrRenoRequiresFreshConnection", err)
		}
		if installed != nil || setter.calls != 0 {
			t.Fatalf("installed=%v calls=%d", installed, setter.calls)
		}
	})
}

func TestExtendedControllerSnapshotCountsForkLossCallbacksOnce(t *testing.T) {
	setter := new(recordingSetter)
	installed, err := Install(setter, ControllerConfig{
		Selection:               Selection{Algorithm: AlgorithmBrutal, BytesPerSecond: 1_000_000},
		InstallState:            InstallStateFreshDefaultReno,
		CurrentMaxDatagramSize:  1400,
		DisableLossCompensation: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	extended, ok := installed.(quiccongestion.CongestionControlEx)
	if !ok {
		t.Fatalf("installed %T does not implement CongestionControlEx", installed)
	}
	lost := []quiccongestion.LostPacketInfo{
		{PacketNumber: 1, BytesLost: 1200},
		{PacketNumber: 2, BytesLost: 800},
	}
	timeoutLost := []quiccongestion.LostPacketInfo{{PacketNumber: 3, BytesLost: 600}}
	acked := []quiccongestion.AckedPacketInfo{{PacketNumber: 4, BytesAcked: 1000}}

	const iterations = 500
	var workers sync.WaitGroup
	workers.Add(2)
	go func() {
		defer workers.Done()
		for range iterations {
			// ACK processing calls base once per loss, then Ex with ACK/loss batches.
			for _, packet := range lost {
				extended.OnCongestionEvent(packet.PacketNumber, packet.BytesLost, 4000)
			}
			extended.OnCongestionEventEx(4000, monotime.Now(), acked, lost)
			// A loss-detection timeout follows the same base-then-Ex ownership.
			extended.OnCongestionEvent(timeoutLost[0].PacketNumber, timeoutLost[0].BytesLost, 4000)
			extended.OnCongestionEventEx(4000, monotime.Now(), nil, timeoutLost)
		}
	}()
	go func() {
		defer workers.Done()
		for range iterations {
			if snapshot, observed := Snapshot(installed); !observed || snapshot.CongestionWindow <= 0 {
				t.Errorf("Snapshot() = %+v, observed=%v", snapshot, observed)
				return
			}
		}
	}()
	workers.Wait()

	snapshot, observed := Snapshot(installed)
	if !observed {
		t.Fatal("installed controller is not observable")
	}
	if want := uint64(iterations * (len(lost) + len(timeoutLost))); snapshot.PacketsLost != want {
		t.Fatalf("lost packets = %d, want %d", snapshot.PacketsLost, want)
	}
	if want := uint64(iterations * 2600); snapshot.BytesLost != want {
		t.Fatalf("lost bytes = %d, want %d", snapshot.BytesLost, want)
	}
	extended.OnCongestionEventEx(4000, monotime.Now(), nil, lost)
	if after, _ := Snapshot(installed); after.PacketsLost != snapshot.PacketsLost || after.BytesLost != snapshot.BytesLost {
		t.Fatalf("aggregate Ex callback changed wrapper loss: before=%+v after=%+v", snapshot, after)
	}
}

func TestNewControllerRejectsInvalidConfiguration(t *testing.T) {
	tests := []ControllerConfig{
		{Selection: Selection{Algorithm: AlgorithmBrutal}, InstallState: InstallStateFreshDefaultReno, CurrentMaxDatagramSize: 1280},
		{Selection: Selection{Algorithm: AlgorithmBBR, BytesPerSecond: 1}, InstallState: InstallStateFreshDefaultReno, CurrentMaxDatagramSize: 1280},
		{Selection: Selection{Algorithm: AlgorithmReno, BytesPerSecond: 1}, InstallState: InstallStateFreshDefaultReno, CurrentMaxDatagramSize: 1280},
		{Selection: Selection{Algorithm: AlgorithmBBR}, BBRProfile: "turbo", InstallState: InstallStateFreshDefaultReno, CurrentMaxDatagramSize: 1280},
		{Selection: Selection{Algorithm: AlgorithmBBR}, InstallState: InstallStateFreshDefaultReno, CurrentMaxDatagramSize: 1000},
		{Selection: Selection{Algorithm: AlgorithmBrutal, BytesPerSecond: 1}, InstallState: InstallStateFreshDefaultReno, CurrentMaxDatagramSize: 2000},
		{Selection: Selection{Algorithm: "cubic"}, InstallState: InstallStateFreshDefaultReno, CurrentMaxDatagramSize: 1280},
		{Selection: Selection{Algorithm: AlgorithmBBR}, CurrentMaxDatagramSize: 1280},
		{Selection: Selection{Algorithm: AlgorithmBBR}, InstallState: InstallStateFreshDefaultReno},
	}
	for _, test := range tests {
		if _, _, err := NewController(test); err == nil {
			t.Errorf("NewController(%+v) succeeded", test)
		}
	}
	if _, err := Install(nil, ControllerConfig{Selection: Selection{Algorithm: AlgorithmReno}}); err == nil {
		t.Fatal("Install accepted a nil setter")
	}
}

type stubRTTStats struct{}

func (stubRTTStats) MinRTT() time.Duration                  { return 40 * time.Millisecond }
func (stubRTTStats) LatestRTT() time.Duration               { return 40 * time.Millisecond }
func (stubRTTStats) SmoothedRTT() time.Duration             { return 40 * time.Millisecond }
func (stubRTTStats) MeanDeviation() time.Duration           { return 0 }
func (stubRTTStats) MaxAckDelay() time.Duration             { return 0 }
func (stubRTTStats) PTO(bool) time.Duration                 { return 40 * time.Millisecond }
func (stubRTTStats) UpdateRTT(time.Duration, time.Duration) {}
func (stubRTTStats) SetMaxAckDelay(time.Duration)           {}
func (stubRTTStats) SetInitialRTT(time.Duration)            {}

func TestReinstallRestoresControllerAndPreservesCumulativeStats(t *testing.T) {
	setter := new(recordingSetter)
	cfg := ControllerConfig{
		Selection:              Selection{Algorithm: AlgorithmBBR},
		BBRProfile:             bbr.ProfileConservative,
		InstallState:           InstallStateFreshDefaultReno,
		CurrentMaxDatagramSize: 1400,
	}
	installed, err := Install(setter, cfg)
	if err != nil {
		t.Fatal(err)
	}
	installed.SetRTTStatsProvider(stubRTTStats{})
	now := monotime.Now()
	installed.OnPacketSent(now, 1400, 1, 1400, true)
	installed.OnCongestionEvent(1, 1400, 1400)

	before, observed := Snapshot(installed)
	if !observed || before.PacketsSent != 1 || before.PacketsLost != 1 || before.BytesLost != 1400 {
		t.Fatalf("Snapshot before migration = %+v, observed=%v", before, observed)
	}

	// Simulate QUIC MigratedPath overwriting setter's active controller and resetting MTU to 1280.
	setter.controller = nil
	cfg.CurrentMaxDatagramSize = 1280
	if err := Reinstall(setter, installed, cfg); err != nil {
		t.Fatalf("Reinstall failed: %v", err)
	}
	if setter.controller != installed || setter.calls != 2 {
		t.Fatalf("setter.controller = %v calls = %d, want reinstalled wrapper", setter.controller, setter.calls)
	}

	installed.OnPacketSent(now, 1280, 2, 1280, true)
	after, observed := Snapshot(installed)
	if !observed || after.PacketsSent != 2 || after.PacketsLost != 1 || after.BytesLost != 1400 {
		t.Fatalf("Snapshot after migration = %+v, observed=%v", after, observed)
	}
	if want := quiccongestion.ByteCount(32 * 1280); after.CongestionWindow != want {
		t.Fatalf("reinstalled BBR window = %d, want %d", after.CongestionWindow, want)
	}
}
