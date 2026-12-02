package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const version = "benchtool v2.0.0"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: benchtool <version|tcp-server|tcp-client|udp-server|udp-client|rpc-server|rpc-client> [flags]\n")
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]
	var err error
	switch sub {
	case "version":
		fmt.Println(version)
	case "tcp-server":
		err = runTCPServer(args)
	case "tcp-client":
		err = runTCPClient(args)
	case "udp-server":
		err = runUDPServer(args)
	case "udp-client":
		err = runUDPClient(args)
	case "rpc-server":
		err = runRPCServer(args)
	case "rpc-client":
		err = runRPCClient(args)
	default:
		err = fmt.Errorf("unknown subcommand %q", sub)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "benchtool %s: %v\n", sub, err)
		os.Exit(1)
	}
}

// ============================================================================
// TCP Server (tracks exact receiver bytes for cross-checking bytes_acked)
// ============================================================================

type tcpServerStats struct {
	RxBytes        int64 `json:"rx_bytes"`
	ActiveConns    int64 `json:"active_conns"`
	CompletedConns int64 `json:"completed_conns"`
	LastRxUnixNs   int64 `json:"last_rx_unix_ns"`
}

func runTCPServer(args []string) error {
	fs := flag.NewFlagSet("tcp-server", flag.ExitOnError)
	listen := fs.String("listen", ":5201", "TCP data listen address")
	ctl := fs.String("ctl", ":5202", "HTTP control listen address")
	_ = fs.Parse(args)

	var rxBytes atomic.Int64
	var activeConns atomic.Int64
	var completedConns atomic.Int64
	var lastRxNs atomic.Int64

	mux := http.NewServeMux()
	mux.HandleFunc("/reset", func(w http.ResponseWriter, r *http.Request) {
		rxBytes.Store(0)
		completedConns.Store(0)
		lastRxNs.Store(0)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		st := tcpServerStats{
			RxBytes:        rxBytes.Load(),
			ActiveConns:    activeConns.Load(),
			CompletedConns: completedConns.Load(),
			LastRxUnixNs:   lastRxNs.Load(),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	})

	ctlLn, err := net.Listen("tcp", *ctl)
	if err != nil {
		return fmt.Errorf("listen ctl %s: %w", *ctl, err)
	}
	go func() {
		_ = http.Serve(ctlLn, mux)
	}()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("listen tcp %s: %w", *listen, err)
	}
	fmt.Fprintf(os.Stderr, "tcp-server ready data=%s ctl=%s\n", *listen, *ctl)
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		activeConns.Add(1)
		go func(conn net.Conn) {
			defer func() {
				_ = conn.Close()
				activeConns.Add(-1)
				completedConns.Add(1)
			}()
			buf := make([]byte, 256*1024)
			for {
				n, rerr := conn.Read(buf)
				if n > 0 {
					rxBytes.Add(int64(n))
					lastRxNs.Store(time.Now().UnixNano())
				}
				if rerr != nil {
					return
				}
			}
		}(c)
	}
}

// ============================================================================
// TCP Client (per-second TCP_INFO bytes_acked + receiver cross-check)
// ============================================================================

type tcpSnap struct {
	bytesAcked   uint64
	totalRetrans uint64
	rttUs        uint32
	rttVarUs     uint32
	sndCwnd      uint32
	sndMSS       uint32
	rcvMSS       uint32
	sndWnd       uint32
	rcvSpace     uint32
	unacked      uint32
	pacingRate   uint64
	deliveryRate uint64
}

func getTCPInfo(c *net.TCPConn) (tcpSnap, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return tcpSnap{}, err
	}
	var snap tcpSnap
	var sockErr error
	ctrlErr := rc.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			sockErr = err
			return
		}
		snap = tcpSnap{
			bytesAcked:   info.Bytes_acked,
			totalRetrans: uint64(info.Total_retrans),
			rttUs:        info.Rtt,
			rttVarUs:     info.Rttvar,
			sndCwnd:      info.Snd_cwnd,
			sndMSS:       info.Snd_mss,
			rcvMSS:       info.Rcv_mss,
			sndWnd:       info.Snd_wnd,
			rcvSpace:     info.Rcv_space,
			unacked:      info.Unacked,
			pacingRate:   info.Pacing_rate,
			deliveryRate: info.Delivery_rate,
		}
	})
	if ctrlErr != nil {
		return tcpSnap{}, ctrlErr
	}
	return snap, sockErr
}

type tcpPerSecRow struct {
	Sec            int     `json:"sec"`
	ElapsedS       float64 `json:"elapsed_s"`
	DeltaBytes     uint64  `json:"delta_bytes_acked"`
	Mbps           float64 `json:"mbps"`
	CumBytes       uint64  `json:"cum_bytes_acked"`
	RetransDelta   uint64  `json:"retrans_delta"`
	TotalRetrans   uint64  `json:"total_retrans"`
	AvgRTTMs       float64 `json:"avg_rtt_ms"`
	MaxRTTMs       float64 `json:"max_rtt_ms"`
	AvgCwndPkts    float64 `json:"avg_cwnd_pkts"`
	MinCwndPkts    uint32  `json:"min_cwnd_pkts"`
	AvgMSSBytes    float64 `json:"avg_mss_bytes"`
	AvgSndWndBytes float64 `json:"avg_snd_wnd_bytes"`
	AvgRcvSpace    float64 `json:"avg_rcv_space_bytes"`
	TotalUnacked   uint64  `json:"total_unacked"`
	SumPacingMbps  float64 `json:"sum_pacing_mbps"`
	SumDelivMbps   float64 `json:"sum_delivery_mbps"`
}

type tcpSummary struct {
	Tool               string    `json:"tool"`
	Target             string    `json:"target"`
	Streams            int       `json:"streams"`
	ConnectedStreams   int       `json:"connected_streams"`
	FailedStreams      int       `json:"failed_streams"`
	DurationSec        int       `json:"duration_sec"`
	RateLimitMbps      float64   `json:"rate_limit_mbps"`
	ConnectMs          []float64 `json:"connect_ms"`
	ConnectMedianMs    float64   `json:"connect_median_ms"`
	ConnectMaxMs       float64   `json:"connect_max_ms"`
	SenderBytesAcked   uint64    `json:"sender_bytes_acked"`
	ReceiverBytes      int64     `json:"receiver_bytes"`
	ReceiverBytesEnd   int64     `json:"receiver_bytes_after_close"`
	ReceiverStatsOK    bool      `json:"receiver_stats_ok"`
	ReceiverStatsError string    `json:"receiver_stats_error,omitempty"`
	RxTxRatio          float64   `json:"rx_tx_ratio"`
	FullMbps           float64   `json:"full_mbps"`
	First8sMbps        float64   `json:"first_8s_mbps"`
	Legacy40msMbps     float64   `json:"legacy_40ms_mbps"`
	Legacy200msMbps    float64   `json:"legacy_200ms_mbps"`
	LastHalfMbps       float64   `json:"last_half_mbps"`
	Last8sMbps         float64   `json:"last_8s_mbps"`
	TotalRetrans       uint64    `json:"total_retrans"`
	AvgRTTMs           float64   `json:"avg_rtt_ms"`
	P95RTTMs           float64   `json:"p95_rtt_ms"`
	AvgCwndPkts        float64   `json:"avg_cwnd_pkts"`
	MaxCwndPkts        float64   `json:"max_cwnd_pkts"`
	AvgMSSBytes        float64   `json:"avg_mss_bytes"`
	MinMSSBytes        uint32    `json:"min_mss_bytes"`
	AvgSndWndBytes     float64   `json:"avg_snd_wnd_bytes"`
	AvgRcvSpaceBytes   float64   `json:"avg_rcv_space_bytes"`
	IntervalMbps       []float64 `json:"interval_mbps"`
	Error              string    `json:"error,omitempty"`
}

func httpGetJSON(client *http.Client, url string, dst any) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s status %d", url, resp.StatusCode)
	}
	if dst == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(dst)
}

func runTCPClient(args []string) error {
	fs := flag.NewFlagSet("tcp-client", flag.ExitOnError)
	target := fs.String("target", "", "TCP target host:port")
	ctlURL := fs.String("ctl", "", "optional server HTTP control base URL (e.g. http://10.70.0.1:5202)")
	streams := fs.Int("streams", 1, "number of parallel TCP streams")
	durationSec := fs.Int("duration", 12, "measurement duration in seconds")
	rateMbps := fs.Float64("rate-mbps", 0, "optional total send rate cap in Mbps (0=unlimited)")
	connectTimeout := fs.Duration("connect-timeout", 10*time.Second, "per-stream TCP connect timeout")
	perSecCSV := fs.String("per-sec-csv", "", "path to write per-second CSV")
	summaryJSON := fs.String("summary-json", "", "path to write summary JSON (stdout if empty)")
	_ = fs.Parse(args)

	if *target == "" || *streams < 1 || *durationSec < 1 {
		return fmt.Errorf("invalid flags: target=%q streams=%d duration=%d", *target, *streams, *durationSec)
	}

	httpCli := &http.Client{Timeout: 3 * time.Second}
	if *ctlURL != "" {
		_ = httpGetJSON(httpCli, *ctlURL+"/reset", nil)
	}

	type connEntry struct {
		conn      *net.TCPConn
		connectMs float64
		baseAcked uint64
		baseRetr  uint64
		err       error
	}
	entries := make([]connEntry, *streams)
	var dialWG sync.WaitGroup
	for i := 0; i < *streams; i++ {
		dialWG.Add(1)
		go func(idx int) {
			defer dialWG.Done()
			t0 := time.Now()
			d := net.Dialer{Timeout: *connectTimeout}
			c, err := d.Dial("tcp", *target)
			dt := float64(time.Since(t0).Microseconds()) / 1000.0
			if err != nil {
				entries[idx] = connEntry{err: err, connectMs: dt}
				return
			}
			tc := c.(*net.TCPConn)
			_ = tc.SetNoDelay(true)
			snap, _ := getTCPInfo(tc)
			entries[idx] = connEntry{
				conn:      tc,
				connectMs: dt,
				baseAcked: snap.bytesAcked,
				baseRetr:  snap.totalRetrans,
			}
		}(i)
	}
	dialWG.Wait()

	var conns []*net.TCPConn
	var baseAcked []uint64
	var baseRetr []uint64
	var connectMs []float64
	var failed int
	var firstErr string
	for _, e := range entries {
		if e.err != nil {
			failed++
			if firstErr == "" {
				firstErr = e.err.Error()
			}
			continue
		}
		conns = append(conns, e.conn)
		baseAcked = append(baseAcked, e.baseAcked)
		baseRetr = append(baseRetr, e.baseRetr)
		connectMs = append(connectMs, e.connectMs)
	}

	sum := tcpSummary{
		Tool:             version,
		Target:           *target,
		Streams:          *streams,
		ConnectedStreams: len(conns),
		FailedStreams:    failed,
		DurationSec:      *durationSec,
		RateLimitMbps:    *rateMbps,
		ConnectMs:        connectMs,
		Error:            firstErr,
	}
	if len(connectMs) > 0 {
		cp := append([]float64(nil), connectMs...)
		sort.Float64s(cp)
		sum.ConnectMedianMs = percentile(cp, 50)
		sum.ConnectMaxMs = cp[len(cp)-1]
	}

	if len(conns) == 0 {
		return writeTCPSummary(sum, nil, *perSecCSV, *summaryJSON)
	}

	stopCh := make(chan struct{})
	var sendWG sync.WaitGroup
	perStreamBytesPerSec := 0.0
	if *rateMbps > 0 {
		perStreamBytesPerSec = (*rateMbps * 1e6 / 8.0) / float64(len(conns))
	}

	chunkSize := 64 * 1024
	if perStreamBytesPerSec > 0 {
		chunkSize = 16 * 1024
	}
	payload := bytes.Repeat([]byte("HysteriaGuardBenchPayload0123456"), chunkSize/32)

	tStart := time.Now()
	for _, tc := range conns {
		sendWG.Add(1)
		go func(c *net.TCPConn) {
			defer sendWG.Done()
			var sent int64
			for {
				select {
				case <-stopCh:
					return
				default:
				}
				if perStreamBytesPerSec > 0 {
					targetElapsed := time.Duration(float64(sent) / perStreamBytesPerSec * float64(time.Second))
					if wait := targetElapsed - time.Since(tStart); wait > 0 {
						if wait > 50*time.Millisecond {
							wait = 50 * time.Millisecond
						}
						time.Sleep(wait)
						continue
					}
				}
				n, werr := c.Write(payload)
				if n > 0 {
					sent += int64(n)
				}
				if werr != nil {
					return
				}
			}
		}(tc)
	}

	rows := make([]tcpPerSecRow, 0, *durationSec)
	var prevCumAcked uint64
	var prevCumRetr uint64
	var lastTickTime = tStart
	var rttSamples []float64
	var cwndSum, mssSum, sndWndSum, rcvSpaceSum float64
	var maxCwnd float64
	var minMSS uint32 = math.MaxUint32

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for sec := 1; sec <= *durationSec; sec++ {
		now := <-ticker.C
		dt := now.Sub(lastTickTime).Seconds()
		if dt <= 0 {
			dt = 1.0
		}
		lastTickTime = now

		var cumAcked, cumRetr, unackedSum uint64
		var rttSumMs, maxRTTMs, cwndSecSum, mssSecSum, sndWndSecSum, rcvSpaceSecSum float64
		var pacingSumBps, delivSumBps float64
		var minCwnd uint32 = math.MaxUint32
		var okCount int

		for i, c := range conns {
			snap, err := getTCPInfo(c)
			if err != nil {
				continue
			}
			okCount++
			if snap.bytesAcked >= baseAcked[i] {
				cumAcked += snap.bytesAcked - baseAcked[i]
			}
			if snap.totalRetrans >= baseRetr[i] {
				cumRetr += snap.totalRetrans - baseRetr[i]
			}
			rttMs := float64(snap.rttUs) / 1000.0
			rttSumMs += rttMs
			if rttMs > maxRTTMs {
				maxRTTMs = rttMs
			}
			cwndSecSum += float64(snap.sndCwnd)
			if snap.sndCwnd < minCwnd {
				minCwnd = snap.sndCwnd
			}
			mssSecSum += float64(snap.sndMSS)
			if snap.sndMSS > 0 && snap.sndMSS < minMSS {
				minMSS = snap.sndMSS
			}
			sndWndSecSum += float64(snap.sndWnd)
			rcvSpaceSecSum += float64(snap.rcvSpace)
			unackedSum += uint64(snap.unacked)
			pacingSumBps += float64(snap.pacingRate) * 8.0 / 1e6
			delivSumBps += float64(snap.deliveryRate) * 8.0 / 1e6
		}
		if minCwnd == math.MaxUint32 {
			minCwnd = 0
		}
		var deltaBytes uint64
		if cumAcked >= prevCumAcked {
			deltaBytes = cumAcked - prevCumAcked
		}
		var deltaRetr uint64
		if cumRetr >= prevCumRetr {
			deltaRetr = cumRetr - prevCumRetr
		}
		prevCumAcked = cumAcked
		prevCumRetr = cumRetr

		mbps := float64(deltaBytes) * 8.0 / (dt * 1e6)
		avgRTT := 0.0
		avgCwnd := 0.0
		avgMSS := 0.0
		avgSndWnd := 0.0
		avgRcvSpace := 0.0
		if okCount > 0 {
			avgRTT = rttSumMs / float64(okCount)
			avgCwnd = cwndSecSum / float64(okCount)
			avgMSS = mssSecSum / float64(okCount)
			avgSndWnd = sndWndSecSum / float64(okCount)
			avgRcvSpace = rcvSpaceSecSum / float64(okCount)
			rttSamples = append(rttSamples, avgRTT)
			cwndSum += avgCwnd
			if avgCwnd > maxCwnd {
				maxCwnd = avgCwnd
			}
			mssSum += avgMSS
			sndWndSum += avgSndWnd
			rcvSpaceSum += avgRcvSpace
		}

		rows = append(rows, tcpPerSecRow{
			Sec:            sec,
			ElapsedS:       now.Sub(tStart).Seconds(),
			DeltaBytes:     deltaBytes,
			Mbps:           mbps,
			CumBytes:       cumAcked,
			RetransDelta:   deltaRetr,
			TotalRetrans:   cumRetr,
			AvgRTTMs:       avgRTT,
			MaxRTTMs:       maxRTTMs,
			AvgCwndPkts:    avgCwnd,
			MinCwndPkts:    minCwnd,
			AvgMSSBytes:    avgMSS,
			AvgSndWndBytes: avgSndWnd,
			AvgRcvSpace:    avgRcvSpace,
			TotalUnacked:   unackedSum,
			SumPacingMbps:  pacingSumBps,
			SumDelivMbps:   delivSumBps,
		})
		sum.IntervalMbps = append(sum.IntervalMbps, round3(mbps))
	}

	// Capture server receiver bytes at exact end of measurement window
	if *ctlURL != "" {
		var lastErr error
		for attempt := 0; attempt < 2; attempt++ {
			var st tcpServerStats
			if err := httpGetJSON(httpCli, *ctlURL+"/stats", &st); err == nil {
				sum.ReceiverBytes = st.RxBytes
				sum.ReceiverStatsOK = true
				lastErr = nil
				break
			} else {
				lastErr = err
				time.Sleep(100 * time.Millisecond)
			}
		}
		if lastErr != nil {
			sum.ReceiverStatsError = lastErr.Error()
		}
	} else {
		sum.ReceiverStatsOK = true
	}

	close(stopCh)
	for _, c := range conns {
		_ = c.Close()
	}
	sendWG.Wait()

	if *ctlURL != "" {
		// Wait briefly for server drain
		deadline := time.Now().Add(400 * time.Millisecond)
		for time.Now().Before(deadline) {
			var st tcpServerStats
			if err := httpGetJSON(httpCli, *ctlURL+"/stats", &st); err == nil {
				sum.ReceiverBytesEnd = st.RxBytes
				if st.ActiveConns == 0 {
					break
				}
			}
			time.Sleep(40 * time.Millisecond)
		}
	}

	sum.SenderBytesAcked = prevCumAcked
	sum.TotalRetrans = prevCumRetr
	if prevCumAcked > 0 && sum.ReceiverBytes > 0 {
		sum.RxTxRatio = round4(float64(sum.ReceiverBytes) / float64(prevCumAcked))
	}

	windowMbps := func(startSec, endSec int) float64 {
		if startSec < 0 {
			startSec = 0
		}
		if endSec > len(rows) {
			endSec = len(rows)
		}
		if endSec <= startSec {
			return 0
		}
		var b uint64
		for i := startSec; i < endSec; i++ {
			b += rows[i].DeltaBytes
		}
		return round3(float64(b) * 8.0 / (float64(endSec-startSec) * 1e6))
	}

	sum.FullMbps = windowMbps(0, len(rows))
	sum.First8sMbps = windowMbps(0, minInt(8, len(rows)))
	if len(rows) >= 9 {
		sum.Legacy40msMbps = windowMbps(1, 9) // 1s warmup + 8s
	}
	if len(rows) >= 10 {
		sum.Legacy200msMbps = windowMbps(2, 10) // 2s warmup + 8s
	}
	sum.LastHalfMbps = windowMbps(len(rows)/2, len(rows))
	sum.Last8sMbps = windowMbps(maxInt(0, len(rows)-8), len(rows))

	if len(rttSamples) > 0 {
		var s float64
		for _, v := range rttSamples {
			s += v
		}
		sum.AvgRTTMs = round3(s / float64(len(rttSamples)))
		cp := append([]float64(nil), rttSamples...)
		sort.Float64s(cp)
		sum.P95RTTMs = round3(percentile(cp, 95))
		n := float64(len(rttSamples))
		sum.AvgCwndPkts = round2(cwndSum / n)
		sum.MaxCwndPkts = round2(maxCwnd)
		sum.AvgMSSBytes = round2(mssSum / n)
		if minMSS != math.MaxUint32 {
			sum.MinMSSBytes = minMSS
		}
		sum.AvgSndWndBytes = round2(sndWndSum / n)
		sum.AvgRcvSpaceBytes = round2(rcvSpaceSum / n)
	}

	return writeTCPSummary(sum, rows, *perSecCSV, *summaryJSON)
}

func writeTCPSummary(sum tcpSummary, rows []tcpPerSecRow, csvPath, jsonPath string) error {
	if csvPath != "" {
		f, err := os.Create(csvPath)
		if err != nil {
			return err
		}
		w := csv.NewWriter(f)
		_ = w.Write([]string{
			"sec", "elapsed_s", "delta_bytes_acked", "mbps", "cum_bytes_acked",
			"retrans_delta", "total_retrans", "avg_rtt_ms", "max_rtt_ms",
			"avg_cwnd_pkts", "min_cwnd_pkts", "avg_mss_bytes",
			"avg_snd_wnd_bytes", "avg_rcv_space_bytes", "total_unacked",
			"sum_pacing_mbps", "sum_delivery_mbps",
		})
		for _, r := range rows {
			_ = w.Write([]string{
				strconv.Itoa(r.Sec),
				fmt.Sprintf("%.3f", r.ElapsedS),
				strconv.FormatUint(r.DeltaBytes, 10),
				fmt.Sprintf("%.3f", r.Mbps),
				strconv.FormatUint(r.CumBytes, 10),
				strconv.FormatUint(r.RetransDelta, 10),
				strconv.FormatUint(r.TotalRetrans, 10),
				fmt.Sprintf("%.3f", r.AvgRTTMs),
				fmt.Sprintf("%.3f", r.MaxRTTMs),
				fmt.Sprintf("%.2f", r.AvgCwndPkts),
				strconv.FormatUint(uint64(r.MinCwndPkts), 10),
				fmt.Sprintf("%.1f", r.AvgMSSBytes),
				fmt.Sprintf("%.0f", r.AvgSndWndBytes),
				fmt.Sprintf("%.0f", r.AvgRcvSpace),
				strconv.FormatUint(r.TotalUnacked, 10),
				fmt.Sprintf("%.3f", r.SumPacingMbps),
				fmt.Sprintf("%.3f", r.SumDelivMbps),
			})
		}
		w.Flush()
		if err := w.Error(); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	b, err := json.Marshal(sum)
	if err != nil {
		return err
	}
	if jsonPath != "" {
		if err := os.WriteFile(jsonPath, append(b, '\n'), 0644); err != nil {
			return err
		}
	}
	fmt.Println(string(b))
	return nil
}

// ============================================================================
// UDP Server & Client (Preheat + Sequenced Tail-Packet Delivery)
// ============================================================================

var (
	magicWarm = [8]byte{'H', 'G', 'W', 'A', 'R', 'M', '0', '1'}
	magicTail = [8]byte{'H', 'G', 'T', 'A', 'I', 'L', '0', '1'}
)

type udpTailPacket struct {
	Seq    uint32
	SendNs int64
	RecvNs int64
}

type udpServerStats struct {
	WarmPkts    int64           `json:"warm_pkts"`
	WarmBytes   int64           `json:"warm_bytes"`
	TailRecords []udpTailPacket `json:"tail_records"`
	Duplicates  int             `json:"duplicates"`
	OutOfOrder  int             `json:"out_of_order"`
}

func runUDPServer(args []string) error {
	fs := flag.NewFlagSet("udp-server", flag.ExitOnError)
	listen := fs.String("listen", ":5301", "UDP listen address")
	ctl := fs.String("ctl", ":5302", "HTTP control listen address")
	_ = fs.Parse(args)

	var mu sync.Mutex
	var warmPkts, warmBytes int64
	seen := make(map[uint32]bool)
	var records []udpTailPacket
	var dups, ooo int
	var maxSeq uint32
	var haveSeq bool

	mux := http.NewServeMux()
	mux.HandleFunc("/reset", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		warmPkts = 0
		warmBytes = 0
		seen = make(map[uint32]bool)
		records = nil
		dups = 0
		ooo = 0
		maxSeq = 0
		haveSeq = false
		mu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		st := udpServerStats{
			WarmPkts:    warmPkts,
			WarmBytes:   warmBytes,
			TailRecords: append([]udpTailPacket(nil), records...),
			Duplicates:  dups,
			OutOfOrder:  ooo,
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	})

	ctlLn, err := net.Listen("tcp", *ctl)
	if err != nil {
		return err
	}
	go func() {
		_ = http.Serve(ctlLn, mux)
	}()

	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "udp-server ready data=%s ctl=%s\n", *listen, *ctl)
	buf := make([]byte, 65536)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		nowNs := time.Now().UnixNano()
		if n < 8 {
			continue
		}
		if bytes.Equal(buf[:8], magicWarm[:]) {
			mu.Lock()
			warmPkts++
			warmBytes += int64(n)
			mu.Unlock()
			continue
		}
		if bytes.Equal(buf[:8], magicTail[:]) && n >= 24 {
			seq := binary.BigEndian.Uint32(buf[8:12])
			sendNs := int64(binary.BigEndian.Uint64(buf[12:20]))
			mu.Lock()
			if seen[seq] {
				dups++
			} else {
				seen[seq] = true
				if haveSeq && seq < maxSeq {
					ooo++
				}
				if !haveSeq || seq > maxSeq {
					maxSeq = seq
					haveSeq = true
				}
				records = append(records, udpTailPacket{Seq: seq, SendNs: sendNs, RecvNs: nowNs})
			}
			mu.Unlock()
		}
	}
}

type udpTailSummary struct {
	Sent          int     `json:"sent"`
	UniqueRecv    int     `json:"unique_received"`
	Lost          int     `json:"lost"`
	LossPct       float64 `json:"loss_pct"`
	Duplicates    int     `json:"duplicates"`
	OutOfOrder    int     `json:"out_of_order"`
	P50Ms         float64 `json:"p50_ms"`
	P95Ms         float64 `json:"p95_ms"`
	P99Ms         float64 `json:"p99_ms"`
	MaxMs         float64 `json:"max_ms"`
	TailLastMs    float64 `json:"tail_last_pkt_ms"`
	Last10Lost    int     `json:"last_10_pkts_lost"`
	Last10MaxMs   float64 `json:"last_10_pkts_max_ms"`
	TailSpanMs    float64 `json:"tail_after_last_send_ms"`
	WarmPktsSent  int64   `json:"warm_pkts_sent,omitempty"`
	WarmPktsRecv  int64   `json:"warm_pkts_recv,omitempty"`
	WarmDurationS float64 `json:"warm_duration_s,omitempty"`
}

func runUDPClient(args []string) error {
	fs := flag.NewFlagSet("udp-client", flag.ExitOnError)
	mode := fs.String("mode", "preheat", "preheat or tail")
	target := fs.String("target", "", "UDP target host:port")
	ctlURL := fs.String("ctl", "", "UDP server HTTP control URL")
	rateMbps := fs.Float64("rate-mbps", 25, "preheat rate in Mbps")
	duration := fs.Duration("duration", 6*time.Second, "preheat duration")
	count := fs.Int("count", 200, "tail burst packet count")
	intervalMs := fs.Float64("interval-ms", 2.0, "tail burst inter-packet spacing in ms")
	pktSize := fs.Int("pkt-size", 1000, "UDP payload bytes")
	silenceMs := fs.Int("silence-ms", 1500, "wait after last tail packet in ms")
	summaryJSON := fs.String("summary-json", "", "optional output JSON path")
	_ = fs.Parse(args)

	if *target == "" {
		return errors.New("missing -target")
	}
	conn, err := net.Dial("udp", *target)
	if err != nil {
		return err
	}
	defer conn.Close()

	httpCli := &http.Client{Timeout: 3 * time.Second}
	if *ctlURL != "" {
		_ = httpGetJSON(httpCli, *ctlURL+"/reset", nil)
	}

	if *mode == "preheat" {
		if *pktSize < 24 {
			*pktSize = 24
		}
		buf := make([]byte, *pktSize)
		copy(buf[:8], magicWarm[:])
		bytesPerSec := *rateMbps * 1e6 / 8.0
		t0 := time.Now()
		var sentPkts, sentBytes int64
		for time.Since(t0) < *duration {
			targetElapsed := time.Duration(float64(sentBytes) / bytesPerSec * float64(time.Second))
			if wait := targetElapsed - time.Since(t0); wait > 200*time.Microsecond {
				time.Sleep(wait)
			}
			binary.BigEndian.PutUint64(buf[8:16], uint64(sentPkts))
			_, _ = conn.Write(buf)
			sentPkts++
			sentBytes += int64(*pktSize)
		}
		var recvPkts int64
		if *ctlURL != "" {
			time.Sleep(150 * time.Millisecond)
			var st udpServerStats
			if err := httpGetJSON(httpCli, *ctlURL+"/stats", &st); err == nil {
				recvPkts = st.WarmPkts
			}
		}
		out := udpTailSummary{
			WarmPktsSent:  sentPkts,
			WarmPktsRecv:  recvPkts,
			WarmDurationS: round3(time.Since(t0).Seconds()),
		}
		b, _ := json.Marshal(out)
		if *summaryJSON != "" {
			_ = os.WriteFile(*summaryJSON, append(b, '\n'), 0644)
		}
		fmt.Println(string(b))
		return nil
	}

	// Tail-burst mode
	if *pktSize < 32 {
		*pktSize = 32
	}
	buf := make([]byte, *pktSize)
	copy(buf[:8], magicTail[:])
	spacing := time.Duration(*intervalMs * float64(time.Millisecond))
	t0 := time.Now()
	var lastSendNs int64
	for seq := 0; seq < *count; seq++ {
		targetTime := t0.Add(time.Duration(seq) * spacing)
		if w := time.Until(targetTime); w > 0 {
			time.Sleep(w)
		}
		nowNs := time.Now().UnixNano()
		lastSendNs = nowNs
		binary.BigEndian.PutUint32(buf[8:12], uint32(seq))
		binary.BigEndian.PutUint64(buf[12:20], uint64(nowNs))
		binary.BigEndian.PutUint32(buf[20:24], 1)
		_, _ = conn.Write(buf)
	}
	time.Sleep(time.Duration(*silenceMs) * time.Millisecond)

	var st udpServerStats
	if *ctlURL != "" {
		if err := httpGetJSON(httpCli, *ctlURL+"/stats", &st); err != nil {
			return fmt.Errorf("fetch udp stats: %w", err)
		}
	}

	lats := make([]float64, 0, len(st.TailRecords))
	bySeq := make(map[uint32]udpTailPacket, len(st.TailRecords))
	var maxRecvNs int64
	for _, rec := range st.TailRecords {
		lat := float64(rec.RecvNs-rec.SendNs) / 1e6
		lats = append(lats, lat)
		bySeq[rec.Seq] = rec
		if rec.RecvNs > maxRecvNs {
			maxRecvNs = rec.RecvNs
		}
	}
	sort.Float64s(lats)

	lost := *count - len(st.TailRecords)
	if lost < 0 {
		lost = 0
	}
	last10Start := *count - 10
	if last10Start < 0 {
		last10Start = 0
	}
	var last10Lost int
	var last10Max float64
	for s := last10Start; s < *count; s++ {
		rec, ok := bySeq[uint32(s)]
		if !ok {
			last10Lost++
			continue
		}
		lat := float64(rec.RecvNs-rec.SendNs) / 1e6
		if lat > last10Max {
			last10Max = lat
		}
	}
	tailLastMs := -1.0
	if rec, ok := bySeq[uint32(*count-1)]; ok {
		tailLastMs = round3(float64(rec.RecvNs-rec.SendNs) / 1e6)
	}
	tailSpanMs := 0.0
	if maxRecvNs > lastSendNs {
		tailSpanMs = round3(float64(maxRecvNs-lastSendNs) / 1e6)
	}

	out := udpTailSummary{
		Sent:        *count,
		UniqueRecv:  len(st.TailRecords),
		Lost:        lost,
		LossPct:     round2(float64(lost) * 100.0 / float64(*count)),
		Duplicates:  st.Duplicates,
		OutOfOrder:  st.OutOfOrder,
		TailLastMs:  tailLastMs,
		Last10Lost:  last10Lost,
		Last10MaxMs: round3(last10Max),
		TailSpanMs:  tailSpanMs,
	}
	if len(lats) > 0 {
		out.P50Ms = round3(percentile(lats, 50))
		out.P95Ms = round3(percentile(lats, 95))
		out.P99Ms = round3(percentile(lats, 99))
		out.MaxMs = round3(lats[len(lats)-1])
	}
	b, _ := json.Marshal(out)
	if *summaryJSON != "" {
		_ = os.WriteFile(*summaryJSON, append(b, '\n'), 0644)
	}
	fmt.Println(string(b))
	return nil
}

// ============================================================================
// Interactive Small TCP RPC Server & Client (Special 3)
// ============================================================================

func runRPCServer(args []string) error {
	fs := flag.NewFlagSet("rpc-server", flag.ExitOnError)
	listen := fs.String("listen", ":5401", "RPC TCP listen address")
	_ = fs.Parse(args)

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "rpc-server ready listen=%s\n", *listen)
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(conn net.Conn) {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			var hdr [8]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			reqLen := binary.BigEndian.Uint32(hdr[0:4])
			respLen := binary.BigEndian.Uint32(hdr[4:8])
			if reqLen > 1<<20 || respLen > 1<<20 {
				return
			}
			if reqLen > 0 {
				if _, err := io.CopyN(io.Discard, conn, int64(reqLen)); err != nil {
					return
				}
			}
			resp := make([]byte, respLen)
			_, _ = conn.Write(resp)
		}(c)
	}
}

type rpcSample struct {
	Seq       int
	StartS    float64
	ConnectMs float64
	TotalMs   float64
	Status    string
}

type rpcSummary struct {
	Target     string  `json:"target"`
	Total      int     `json:"total"`
	Succeeded  int     `json:"succeeded"`
	Timeouts   int     `json:"timeouts"`
	Errors     int     `json:"errors"`
	TimeoutPct float64 `json:"timeout_pct"`
	P50Ms      float64 `json:"p50_ms"`
	P95Ms      float64 `json:"p95_ms"`
	P99Ms      float64 `json:"p99_ms"`
	MaxMs      float64 `json:"max_ms"`
}

func runRPCClient(args []string) error {
	fs := flag.NewFlagSet("rpc-client", flag.ExitOnError)
	target := fs.String("target", "", "RPC target host:port")
	duration := fs.Duration("duration", 12*time.Second, "probe duration")
	intervalMs := fs.Int("interval-ms", 100, "inter-request interval ms")
	timeoutMs := fs.Int("timeout-ms", 2000, "per-request timeout ms")
	reqBytes := fs.Int("req-bytes", 256, "request body bytes")
	respBytes := fs.Int("resp-bytes", 256, "response body bytes")
	csvPath := fs.String("csv", "", "optional per-request CSV path")
	summaryJSON := fs.String("summary-json", "", "optional summary JSON path")
	_ = fs.Parse(args)

	if *target == "" {
		return errors.New("missing -target")
	}

	reqBuf := make([]byte, 8+*reqBytes)
	binary.BigEndian.PutUint32(reqBuf[0:4], uint32(*reqBytes))
	binary.BigEndian.PutUint32(reqBuf[4:8], uint32(*respBytes))

	var mu sync.Mutex
	var samples []rpcSample
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup

	t0 := time.Now()
	timeout := time.Duration(*timeoutMs) * time.Millisecond
	ticker := time.NewTicker(time.Duration(*intervalMs) * time.Millisecond)
	defer ticker.Stop()

	seq := 0
	for time.Since(t0) < *duration {
		seq++
		mySeq := seq
		select {
		case sem <- struct{}{}:
			wg.Add(1)
			go func(id int) {
				defer func() { <-sem; wg.Done() }()
				reqStart := time.Now()
				startS := reqStart.Sub(t0).Seconds()
				ctx, cancel := context.WithTimeout(context.Background(), timeout)
				defer cancel()
				d := net.Dialer{}
				c, err := d.DialContext(ctx, "tcp", *target)
				connMs := float64(time.Since(reqStart).Microseconds()) / 1000.0
				if err != nil {
					status := "error"
					if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) {
						status = "timeout"
					}
					mu.Lock()
					samples = append(samples, rpcSample{Seq: id, StartS: startS, ConnectMs: connMs, TotalMs: float64(time.Since(reqStart).Microseconds()) / 1000.0, Status: status})
					mu.Unlock()
					return
				}
				_ = c.SetDeadline(reqStart.Add(timeout))
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetNoDelay(true)
				}
				_, werr := c.Write(reqBuf)
				var rerr error
				if werr == nil {
					resp := make([]byte, *respBytes)
					_, rerr = io.ReadFull(c, resp)
				}
				_ = c.Close()
				totMs := float64(time.Since(reqStart).Microseconds()) / 1000.0
				status := "ok"
				if werr != nil || rerr != nil {
					errObj := werr
					if errObj == nil {
						errObj = rerr
					}
					if os.IsTimeout(errObj) {
						status = "timeout"
					} else {
						status = "error"
					}
				}
				mu.Lock()
				samples = append(samples, rpcSample{Seq: id, StartS: startS, ConnectMs: connMs, TotalMs: totMs, Status: status})
				mu.Unlock()
			}(mySeq)
		default:
			mu.Lock()
			samples = append(samples, rpcSample{Seq: mySeq, StartS: time.Since(t0).Seconds(), Status: "timeout"})
			mu.Unlock()
		}
		<-ticker.C
	}
	wg.Wait()

	sort.Slice(samples, func(i, j int) bool { return samples[i].Seq < samples[j].Seq })
	var okLats []float64
	var timeouts, errs int
	for _, s := range samples {
		switch s.Status {
		case "ok":
			okLats = append(okLats, s.TotalMs)
		case "timeout":
			timeouts++
		default:
			errs++
		}
	}
	sort.Float64s(okLats)

	if *csvPath != "" {
		f, err := os.Create(*csvPath)
		if err == nil {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"seq", "start_s", "connect_ms", "total_ms", "status"})
			for _, s := range samples {
				_ = w.Write([]string{
					strconv.Itoa(s.Seq),
					fmt.Sprintf("%.3f", s.StartS),
					fmt.Sprintf("%.3f", s.ConnectMs),
					fmt.Sprintf("%.3f", s.TotalMs),
					s.Status,
				})
			}
			w.Flush()
			_ = f.Close()
		}
	}

	out := rpcSummary{
		Target:    *target,
		Total:     len(samples),
		Succeeded: len(okLats),
		Timeouts:  timeouts,
		Errors:    errs,
	}
	if out.Total > 0 {
		out.TimeoutPct = round2(float64(timeouts+errs) * 100.0 / float64(out.Total))
	}
	if len(okLats) > 0 {
		out.P50Ms = round3(percentile(okLats, 50))
		out.P95Ms = round3(percentile(okLats, 95))
		out.P99Ms = round3(percentile(okLats, 99))
		out.MaxMs = round3(okLats[len(okLats)-1])
	}
	b, _ := json.Marshal(out)
	if *summaryJSON != "" {
		_ = os.WriteFile(*summaryJSON, append(b, '\n'), 0644)
	}
	fmt.Println(string(b))
	return nil
}

// ============================================================================
// Math Helpers
// ============================================================================

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	idx := (p / 100.0) * float64(len(sorted)-1)
	lo := int(math.Floor(idx))
	hi := int(math.Ceil(idx))
	if lo == hi {
		return sorted[lo]
	}
	frac := idx - float64(lo)
	return sorted[lo]*(1-frac) + sorted[hi]*frac
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
func round3(v float64) float64 { return math.Round(v*1000) / 1000 }
func round4(v float64) float64 { return math.Round(v*10000) / 10000 }
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
