// SPDX-License-Identifier: MIT

package hysteria

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	quic "github.com/apernet/quic-go"

	"github.com/syx0310/hysteriaguard/transport"
	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
	"github.com/syx0310/hysteriaguard/transport/hysteria/fec"
	"github.com/syx0310/hysteriaguard/transport/hysteria/pmtu"
)

const (
	icmpv6TypeEchoRequest = 128
	icmpv6TypeEchoReply   = 129
	pmtuProbeICMPID       = uint16(0x4847) // "HG"
	pmtuProbeHeaderLen    = 40 + 8 + 16    // IPv6 (40) + ICMPv6 (8) + magic (8) + nonce (8)
)

var (
	pmtuProbeMagic          = [8]byte{'H', 'G', 'P', 'M', 'T', 'U', 'v', '1'}
	pmtuProbeFallbackClient = netip.MustParseAddr("fe80::4847:1")
	pmtuProbeFallbackServer = netip.MustParseAddr("fe80::4847:2")
)

// buildPMTUProbeEcho constructs a valid RFC 4443 / RFC 9484 §7.2 IPv6 ICMPv6
// Echo Request or Reply of exact totalSize bytes (>= 64). At totalSize == 1280,
// the ICMPv6 payload is 1232 bytes, directly verifying the mandatory IPv6
// minimum inner MTU over CONNECT-IP Context ID 0.
func buildPMTUProbeEcho(src, dst netip.Addr, icmpType byte, seq uint16, nonce uint64, totalSize int) []byte {
	if totalSize < pmtuProbeHeaderLen {
		totalSize = pmtuProbeHeaderLen
	}
	pkt := make([]byte, totalSize)
	payloadLen := totalSize - 40
	pkt[0] = 0x60 // IPv6 version 6
	binary.BigEndian.PutUint16(pkt[4:6], uint16(payloadLen))
	pkt[6] = connectip.IPProtocolICMPv6
	pkt[7] = 64 // Hop Limit
	copy(pkt[8:24], src.AsSlice())
	copy(pkt[24:40], dst.AsSlice())

	icmp := pkt[40:]
	icmp[0] = icmpType
	icmp[1] = 0
	binary.BigEndian.PutUint16(icmp[4:6], pmtuProbeICMPID)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	copy(icmp[8:16], pmtuProbeMagic[:])
	binary.BigEndian.PutUint64(icmp[16:24], nonce)
	binary.BigEndian.PutUint16(icmp[2:4], icmpv6Checksum(pkt[8:24], pkt[24:40], icmp))
	return pkt
}

// parsePMTUProbeEcho identifies an internal HysteriaGuard RFC 9484 §7.2
// ICMPv6 Echo probe packet in O(1) prefix checks before checksum verification.
func parsePMTUProbeEcho(pkt []byte) (icmpType byte, seq uint16, nonce uint64, ok bool) {
	if len(pkt) < pmtuProbeHeaderLen || pkt[0]>>4 != 6 || pkt[6] != connectip.IPProtocolICMPv6 {
		return 0, 0, 0, false
	}
	icmpType = pkt[40]
	if (icmpType != icmpv6TypeEchoRequest && icmpType != icmpv6TypeEchoReply) || pkt[41] != 0 {
		return 0, 0, 0, false
	}
	if binary.BigEndian.Uint16(pkt[44:46]) != pmtuProbeICMPID {
		return 0, 0, 0, false
	}
	if !bytes.Equal(pkt[48:56], pmtuProbeMagic[:]) {
		return 0, 0, 0, false
	}
	if 40+int(binary.BigEndian.Uint16(pkt[4:6])) != len(pkt) {
		return 0, 0, 0, false
	}
	if icmpv6Checksum(pkt[8:24], pkt[24:40], pkt[40:]) != 0 {
		return 0, 0, 0, false
	}
	return icmpType, binary.BigEndian.Uint16(pkt[46:48]), binary.BigEndian.Uint64(pkt[56:64]), true
}

func buildPMTUProbeReply(req []byte) []byte {
	reply := make([]byte, len(req))
	copy(reply, req)
	reply[7] = 64
	copy(reply[8:24], req[24:40])
	copy(reply[24:40], req[8:24])
	reply[40] = icmpv6TypeEchoReply
	reply[42], reply[43] = 0, 0
	binary.BigEndian.PutUint16(reply[42:44], icmpv6Checksum(reply[8:24], reply[24:40], reply[40:]))
	return reply
}

func icmpv6Checksum(src, dst, payload []byte) uint16 {
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
	}
	length := uint32(len(payload))
	sum += length >> 16
	sum += length & 0xffff
	sum += uint32(connectip.IPProtocolICMPv6)
	for i := 0; i+1 < len(payload); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(payload[i : i+2]))
	}
	if len(payload)%2 == 1 {
		sum += uint32(payload[len(payload)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func (a *activeSession) clockNow() time.Time {
	if a.manager != nil && a.manager.options.Clock != nil {
		return a.manager.options.Clock()
	}
	return time.Now()
}

func (a *activeSession) pmtuProbeAddrs() (src, dst netip.Addr) {
	if a.run != nil && a.run.spec != nil {
		for _, p := range a.run.spec.interface_.Addresses() {
			addr := p.Addr()
			if addr.Is6() && connectip.IsValidUnicastSource(addr) {
				src = addr
				break
			}
		}
	}
	for _, p := range a.spec.AllowedIPs() {
		addr := p.Addr()
		if p.Bits() == 128 && addr.Is6() && connectip.IsValidUnicastSource(addr) && addr != src {
			dst = addr
			break
		}
	}
	if src.IsValid() && dst.IsValid() {
		return src, dst
	}
	if a.server {
		return pmtuProbeFallbackServer, pmtuProbeFallbackClient
	}
	return pmtuProbeFallbackClient, pmtuProbeFallbackServer
}

func (a *activeSession) nextPMTUProbeNonce() uint64 {
	var raw [8]byte
	if a.manager != nil {
		a.manager.randMu.Lock()
		_, err := a.manager.options.Rand.Read(raw[:])
		a.manager.randMu.Unlock()
		if err == nil {
			if n := binary.BigEndian.Uint64(raw[:]); n != 0 {
				return n
			}
		}
	}
	return uint64(a.pmtuSeq.Add(1)) | (uint64(a.clockNow().UnixNano()) << 16)
}

// handleInboundPMTUProbe intercepts internal RFC 9484 §7.2 ICMPv6 Echo
// Requests/Replies so they never enter rxQueue/TUN and are immune to RX
// bandwidth policing. Returns true if the packet was consumed.
func (a *activeSession) handleInboundPMTUProbe(data []byte) bool {
	icmpType, _, nonce, ok := parsePMTUProbeEcho(data)
	if !ok {
		return false
	}
	if icmpType == icmpv6TypeEchoRequest {
		reply := buildPMTUProbeReply(data)
		a.enqueueOrSendControlReply(reply)
		// If the peer is running a mid-session 1280B fallback probe while our own
		// direction still sits above 1280B (e.g. asymmetric traffic where our side
		// was only sending small ACKs), trigger a reciprocal reprobe so reverse
		// large replies/fragments also converge without blackholing.
		if len(data) == pmtu.MinimumIPv6InnerMTU && a.minMTUVerified.Load() {
			if cur := int(a.innerMTU.Load()); cur > pmtu.MinimumIPv6InnerMTU {
				nowNS := a.clockNow().UnixNano()
				last := a.lastReprobeAt.Load()
				if last == 0 || nowNS-last >= int64(2*time.Second) {
					a.triggerMidSessionPMTUReprobe(cur, false)
				}
			}
		}
		return true
	}
	a.pmtuProbeMu.Lock()
	ch := a.pmtuProbeWaiters[nonce]
	a.pmtuProbeMu.Unlock()
	if ch != nil {
		select {
		case ch <- len(data):
		default:
		}
	}
	return true
}

func (a *activeSession) sendControlPacket(pkt []byte) error {
	if a.session != nil && (a.outbound == nil || a.outbound == a.session) {
		return a.session.SendControlPacket(a.ctx, pkt)
	}
	sender := a.outbound
	if sender == nil {
		return transport.ErrNotRunning
	}
	_, err := sender.SendPackets(a.ctx, [][]byte{pkt})
	return err
}

func (a *activeSession) enqueueOrSendControlReply(pkt []byte) bool {
	if a.session != nil && (a.outbound == nil || a.outbound == a.session) {
		if err := a.session.SendControlPacket(a.ctx, pkt); err != nil {
			var tooLarge *quic.DatagramTooLargeError
			if errors.As(err, &tooLarge) {
				_ = a.session.TryWakePathMTUDiscovery()
			}
			return false
		}
		return true
	}
	if a.pmtuReplyCh != nil {
		select {
		case a.pmtuReplyCh <- pkt:
			if a.peer != nil {
				a.peer.signalSend()
			}
			return true
		default:
		}
	}
	return false
}

func (a *activeSession) drainPMTUReply() bool {
	if a.pmtuReplyCh == nil {
		return true
	}
	sender := a.outbound
	if sender == nil {
		sender = a.session
	}
	if sender == nil {
		return true
	}
	for batches := 0; batches < 64; batches++ {
		select {
		case reply := <-a.pmtuReplyCh:
			if err := a.sendControlPacket(reply); err != nil {
				if a.ctx.Err() != nil {
					return false
				}
				var tooLarge *quic.DatagramTooLargeError
				if errors.As(err, &tooLarge) {
					if a.session != nil {
						_ = a.session.TryWakePathMTUDiscovery()
					} else {
						_ = sender.WakePathMTUDiscovery(a.ctx)
					}
					continue
				}
				return true
			}
		default:
			return true
		}
	}
	if a.peer != nil && len(a.pmtuReplyCh) > 0 {
		a.peer.signalSend()
	}
	return true
}

// probeRoundTripMTU sends one exact-size RFC 9484 §7.2 ICMPv6 Echo Request
// over Context ID 0 and waits up to wait for the matching same-size Echo Reply.
func (a *activeSession) probeRoundTripMTU(size int, wait time.Duration) bool {
	sender := a.outbound
	if sender == nil {
		sender = a.session
	}
	if sender == nil || a.ctx.Err() != nil || size < pmtuProbeHeaderLen || size > a.maxInnerMTU {
		return false
	}
	nonce := a.nextPMTUProbeNonce()
	seq := uint16(a.pmtuSeq.Add(1))
	src, dst := a.pmtuProbeAddrs()
	pkt := buildPMTUProbeEcho(src, dst, icmpv6TypeEchoRequest, seq, nonce, size)

	replyCh := make(chan int, 1)
	a.pmtuProbeMu.Lock()
	if a.pmtuProbeWaiters == nil {
		a.pmtuProbeWaiters = make(map[uint64]chan int, 4)
	}
	a.pmtuProbeWaiters[nonce] = replyCh
	a.pmtuProbeMu.Unlock()
	defer func() {
		a.pmtuProbeMu.Lock()
		delete(a.pmtuProbeWaiters, nonce)
		a.pmtuProbeMu.Unlock()
	}()

	if err := a.sendControlPacket(pkt); err != nil {
		return false
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()
	var sessionDone <-chan struct{}
	if a.session != nil {
		sessionDone = a.session.Done()
	}
	select {
	case replySize := <-replyCh:
		return replySize == size
	case <-timer.C:
		return false
	case <-a.ctx.Done():
		return false
	case <-sessionDone:
		return false
	}
}

func (a *activeSession) probeRoundTripWithRetry(size, attempts int, perAttempt time.Duration) bool {
	for i := 0; i < attempts; i++ {
		if a.ctx.Err() != nil {
			return false
		}
		if a.probeRoundTripMTU(size, perAttempt) {
			return true
		}
	}
	return false
}

func (a *activeSession) probeAttemptWait() time.Duration {
	wait := 100 * time.Millisecond
	if a.session != nil && a.session.QUICConn() != nil {
		if rtt := a.session.QUICConn().ConnectionStats().SmoothedRTT; rtt > 0 {
			if scaled := 2*rtt + 40*time.Millisecond; scaled > wait {
				wait = scaled
			}
		}
	}
	return min(wait, 1500*time.Millisecond)
}

func (a *activeSession) triggerMidSessionPMTUReprobe(targetMTU int, upwardOnly bool) {
	if a.session == nil || a.ctx.Err() != nil || targetMTU < pmtu.MinimumIPv6InnerMTU {
		return
	}
	if !a.reprobing.CompareAndSwap(false, true) {
		return
	}
	a.startWorker(func() {
		defer a.reprobing.Store(false)
		a.runMidSessionPMTUReprobe(targetMTU, upwardOnly)
	})
}

func (a *activeSession) runMidSessionPMTUReprobe(targetMTU int, upwardOnly bool) {
	perAttempt := a.probeAttemptWait()

	// Step 1: Confirm whether targetMTU actually delivers end-to-end.
	if a.probeRoundTripWithRetry(targetMTU, 2, perAttempt) {
		nowNS := a.clockNow().UnixNano()
		a.lastReprobeAt.Store(nowNS)
		if !upwardOnly {
			a.pmtuStallClearedAt.Store(nowNS)
			a.pmtuClearedSeq.Store(a.pmtuOrderSeq.Load())
		}
		if capMTU := int(a.verifiedMaxMTU.Load()); capMTU > 0 && targetMTU > capMTU {
			if targetMTU >= a.maxInnerMTU {
				a.verifiedMaxMTU.Store(0)
			} else {
				a.verifiedMaxMTU.Store(int64(targetMTU))
			}
			a.syncPathMTU()
		}
		return
	}
	if upwardOnly {
		// Periodic recovery check failed: keep the current verified cap intact
		// without knocking innerMTU down or churning active flows.
		// Inconclusive (e.g. temporary outage or PTO backoff): retry after 1s
		// instead of suppressing stall detection for the full 5s cooldown.
		a.lastReprobeAt.Store(a.clockNow().Add(-4 * time.Second).UnixNano())
		return
	}

	// Step 2: targetMTU failed. Test the mandatory 1280-byte IPv6 minimum.
	// Allow up to 4 attempts (>= 300ms each) so if a sudden blackhole caught a
	// full BDP cwnd in flight, QUIC's PTO PING/ACK has time to declare the
	// oversized in-flight packets lost and unblock DATAGRAM transmission.
	fallbackWait := max(perAttempt, 300*time.Millisecond)
	if !a.probeRoundTripWithRetry(pmtu.MinimumIPv6InnerMTU, 4, fallbackWait) {
		// Distinguish total connectivity outage from a path MTU drop below 1280B.
		if a.probeRoundTripWithRetry(pmtuProbeHeaderLen, 3, fallbackWait) {
			timeout, interval := a.minMTUProbeParams()
			verifyEnd := a.clockNow().Add(min(timeout, 5*time.Second))
			wakeSender := a.outbound
			if wakeSender == nil {
				wakeSender = a.session
			}
			var retryTimer *time.Timer
			for a.clockNow().Before(verifyEnd) && a.ctx.Err() == nil {
				if wakeSender != nil {
					_ = wakeSender.WakePathMTUDiscovery(a.ctx)
				}
				attemptStart := a.clockNow()
				if a.probeRoundTripMTU(pmtu.MinimumIPv6InnerMTU, perAttempt) {
					if retryTimer != nil {
						retryTimer.Stop()
					}
					goto recoveredMinimum
				}
				now := a.clockNow()
				if !now.Before(verifyEnd) {
					break
				}
				if elapsed := now.Sub(attemptStart); elapsed < interval {
					wait := min(interval-elapsed, verifyEnd.Sub(now))
					if wait > 0 {
						if retryTimer == nil {
							retryTimer = time.NewTimer(wait)
						} else {
							retryTimer.Reset(wait)
						}
						var sessionDone <-chan struct{}
						if a.session != nil {
							sessionDone = a.session.Done()
						}
						select {
						case <-retryTimer.C:
						case <-a.ctx.Done():
							retryTimer.Stop()
							return
						case <-sessionDone:
							retryTimer.Stop()
							return
						}
					}
				}
			}
			if retryTimer != nil {
				retryTimer.Stop()
			}
			if a.probeRoundTripMTU(pmtuProbeHeaderLen, perAttempt) {
				a.failMinimumMTU(fmt.Errorf("%w: mid-session path MTU dropped below %d bytes", pmtu.ErrMinimumMTUUnavailable, pmtu.MinimumIPv6InnerMTU))
				return
			}
		}
		// Inconclusive (e.g. temporary outage or PTO backoff): retry after 1s
		// instead of suppressing stall detection for the full 5s cooldown.
		a.lastReprobeAt.Store(a.clockNow().Add(-4 * time.Second).UnixNano())
		return
	}

recoveredMinimum:
	// Confirmed mid-session path MTU downgrade (1280B works, targetMTU fails).
	// Immediately drop verifiedSendMTU (innerMTU) to 1280B so IPv4 DF=0 fragments
	// immediately with zero blackhole, while debouncing kernel PTB publication
	// across the short binary search window (<= min(4*RTT, 400ms)) so the kernel
	// route cache receives the exact safe MTU rather than locking to 1280B.
	debounceWait := 250 * time.Millisecond
	if a.session != nil && a.session.QUICConn() != nil {
		if srtt := a.session.QUICConn().ConnectionStats().SmoothedRTT; srtt > 0 {
			debounceWait = min(max(4*srtt, 150*time.Millisecond), 400*time.Millisecond)
		}
	}
	a.beginMidSessionMTUDowngrade(pmtu.MinimumIPv6InnerMTU, debounceWait)

	low := pmtu.MinimumIPv6InnerMTU
	high := targetMTU - 1
	for high-low >= 16 && a.ctx.Err() == nil {
		mid := low + (high-low+1)/2
		if a.probeRoundTripWithRetry(mid, 2, perAttempt) {
			low = mid
		} else {
			high = mid - 1
		}
	}
	// Reserve headroom for 4-byte QUIC packet numbers and coalesced ACK/control
	// frames so bulk traffic never intermittently exceeds the downgraded outer
	// path MTU (matching session.probePackerSafetyMargin).
	const verifiedSafetyMargin = 12
	safe := max(pmtu.MinimumIPv6InnerMTU, low-verifiedSafetyMargin)
	a.applyVerifiedMaxMTU(safe)
	nowNS := a.clockNow().UnixNano()
	a.lastReprobeAt.Store(nowNS)
	a.pmtuStallClearedAt.Store(nowNS)
	a.pmtuClearedSeq.Store(a.pmtuOrderSeq.Load())
	if a.manager != nil && a.manager.logger != nil {
		a.manager.logger.Info("recovered from mid-session path MTU downgrade",
			"peer_id", encodeTransportPeerID(a.peer.id),
			"previous_mtu", targetMTU,
			"probed_mtu", low,
			"recovered_mtu", safe,
		)
	}
}

func (a *activeSession) beginMidSessionMTUDowngrade(floor int, debounce time.Duration) {
	if floor < pmtu.MinimumIPv6InnerMTU {
		floor = pmtu.MinimumIPv6InnerMTU
	}
	deadline := a.clockNow().Add(debounce)
	deadlineNS := deadline.UnixNano()
	a.mtuMu.Lock()
	if a.ctx.Err() != nil || !a.current() {
		a.mtuMu.Unlock()
		return
	}
	a.startupClimbUntilNS.Store(0)
	a.ptbDebounceUntilNS.Store(deadlineNS)
	a.verifiedMaxMTU.Store(int64(floor))
	if a.fecEncoder != nil {
		fecCap := max(0, floor-fec.MaxDatagramOverhead)
		a.fecMaxInner.Store(int64(fecCap))
	}
	a.innerMTU.Store(int64(floor))
	a.peer.metrics.innerMTU.Store(int64(floor))
	a.mtuMu.Unlock()

	// Hard fallback timer: if binary search has not completed before debounce
	// expires, publish 1280B and flush held PTB packets immediately so TCP flows
	// never stall past min(4*RTT, 400ms).
	a.startWorker(func() {
		timer := time.NewTimer(debounce)
		defer timer.Stop()
		select {
		case <-a.ctx.Done():
			return
		case <-timer.C:
		}
		if a.ptbDebounceUntilNS.CompareAndSwap(deadlineNS, 0) {
			a.syncPathMTU()
		}
	})
}

func (a *activeSession) applyVerifiedMaxMTU(limit int) {
	if limit < pmtu.MinimumIPv6InnerMTU {
		limit = pmtu.MinimumIPv6InnerMTU
	}
	if limit > a.maxInnerMTU {
		limit = a.maxInnerMTU
	}
	a.mtuMu.Lock()
	defer a.mtuMu.Unlock()
	if a.ctx.Err() != nil || !a.current() {
		return
	}
	a.ptbDebounceUntilNS.Store(0)
	a.verifiedMaxMTU.Store(int64(limit))
	target := limit
	if a.session != nil {
		if size, err := a.manager.currentDatagramSize(a.session); err == nil {
			probedTarget, fecSafe := sessionPathMTU(a.session, size, limit)
			target = probedTarget
			if a.fecEncoder != nil {
				fecCap := min(fecSafe, max(0, limit-fec.MaxDatagramOverhead))
				a.fecMaxInner.Store(int64(fecCap))
				if fecCap >= pmtu.MinimumIPv6InnerMTU {
					target = min(target, fecCap)
				}
			}
		} else if a.fecEncoder != nil {
			fecCap := max(0, limit-fec.MaxDatagramOverhead)
			a.fecMaxInner.Store(int64(fecCap))
			if fecCap >= pmtu.MinimumIPv6InnerMTU {
				target = min(target, fecCap)
			}
		}
	} else if a.fecEncoder != nil {
		fecCap := max(0, limit-fec.MaxDatagramOverhead)
		a.fecMaxInner.Store(int64(fecCap))
		if fecCap >= pmtu.MinimumIPv6InnerMTU {
			target = min(target, fecCap)
		}
	}
	prev := int(a.innerMTU.Load())
	prevPub := int(a.publishedMTU.Load())
	if prevPub == 0 {
		prevPub = prev
	}
	if target != prev {
		a.innerMTU.Store(int64(target))
		a.peer.metrics.innerMTU.Store(int64(target))
	}
	if target != prevPub || len(a.pendingPTBPackets) > 0 {
		a.publishedMTU.Store(int64(target))
		a.manager.emitContext(a.ctx, transport.Event{
			PeerID:        a.peer.id,
			RunGeneration: a.run.device.RunGeneration,
			Incarnation:   a.incarnation,
			Generation:    a.generation,
			Type:          transport.EventPathMTUChanged,
			InnerMTU:      target,
		})
		a.flushPendingPTBLocked(target)
	}
}
