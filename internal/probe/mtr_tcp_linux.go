//go:build linux

package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/sys/unix"
)

type (
	tcpPendingProbe struct {
		start time.Time
		done  chan struct{}
		res   waveHopOutcome
	}
	tcpWaveSession struct {
		isIPv4    bool
		targetIP  net.IP
		targetStr string
		tr        *icmpTransport
		mu        sync.Mutex
		pending   map[uint32]*tcpPendingProbe
	}
)

func executeTCPWaveMTR(ctx context.Context, targetIP net.IP, maxHops, cycles int, timeout time.Duration) *MTRResult {
	return executeTCPProbeWaves(ctx, targetIP, maxHops, cycles, timeout, true, true)
}

func executeTCPProbeWaves(
	ctx context.Context,
	targetIP net.IP,
	maxHops, cycles int,
	timeout time.Duration,
	useRawICMP, allowDirectFallback bool,
) *MTRResult {
	if targetIP == nil || targetIP.To16() == nil {
		return &MTRResult{ProbeMode: "tcp_traceroute_fallback"}
	}
	maxHops, cycles = clampMTRParam(maxHops, defaultMTRMaxHops, 1, maxMTRMaxHops), max(cycles, 1)
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}

	var tr *icmpTransport
	var hasRawICMP bool
	if useRawICMP {
		tr, hasRawICMP = openICMPTransport(targetIP)
	}
	sess := &tcpWaveSession{
		isIPv4:    targetIP.To4() != nil,
		targetIP:  targetIP,
		targetStr: targetIP.String(),
		tr:        tr,
		pending:   make(map[uint32]*tcpPendingProbe, maxHops),
	}
	if hasRawICMP {
		readerDone := make(chan struct{})
		go sess.readICMP(ctx, readerDone)
		defer func() {
			_ = tr.conn.Close()
			<-readerDone
		}()
	}

	accs := make([]hopAccumulator, maxHops)
	activeMaxHops, reached, activePort, mode, executedCycles := maxHops, false, uint16(443), "tcp_443", 0
	for cycle := 0; cycle < cycles && ctx.Err() == nil; cycle++ {
		executedCycles = cycle + 1
		outcomes, waveReached, score := runParallelTTLWave(ctx, activeMaxHops, func(ttl int, wt *waveTracker) waveHopOutcome {
			return sess.probeHop(ctx, ttl, activePort, timeout, wt)
		})
		if cycle == 0 && !waveReached && ctx.Err() == nil {
			alt, altReached, altScore := runParallelTTLWave(ctx, activeMaxHops, func(ttl int, wt *waveTracker) waveHopOutcome {
				return sess.probeHop(ctx, ttl, 80, timeout, wt)
			})
			if altReached || (ctx.Err() == nil && altScore > score) {
				outcomes, waveReached, score, activePort, mode = alt, altReached, altScore, 80, "tcp_80"
			}
			if allowDirectFallback && !waveReached && score == 0 && ctx.Err() == nil {
				return executeDirectTCPFallback(ctx, targetIP, cycles, timeout)
			}
		}
		var cycleReached bool
		cycleReached, activeMaxHops = recordWaveOutcomes(accs, outcomes, cycle, activeMaxHops, sess.targetStr)
		reached = reached || cycleReached
	}
	return &MTRResult{ProbeMode: mode, Cycles: executedCycles, Reached: reached, Hops: buildMTRHopsFromAccs(accs, activeMaxHops)}
}

func (s *tcpWaveSession) probeHop(ctx context.Context, ttl int, dstPort uint16, timeout time.Duration, wt *waveTracker) waveHopOutcome {
	fd, ok := openWaveSocket(s.isIPv4, unix.SOCK_STREAM, ttl, false)
	if !ok {
		return waveHopOutcome{}
	}
	defer func() { _ = unix.Close(fd) }()

	_ = unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1, Linger: 0})

	bindSA, dstSA := buildWaveSockaddrs(s.targetIP, s.isIPv4, int(dstPort))
	var key uint32
	var probe *tcpPendingProbe
	start := time.Now()
	if s.tr != nil {
		if srcPort := bindTCPEphemeralPort(fd, bindSA); srcPort > 0 && srcPort <= math.MaxUint16 {
			key = (uint32(srcPort) << 16) | uint32(dstPort)
			probe = &tcpPendingProbe{start: start, done: make(chan struct{})}
			s.mu.Lock()
			s.pending[key] = probe
			s.mu.Unlock()
			defer func() {
				s.mu.Lock()
				delete(s.pending, key)
				s.mu.Unlock()
			}()
		}
	}

	out := waveHopOutcome{sent: true}
	err := unix.Connect(fd, dstSA)
	if err == nil || errors.Is(err, unix.ECONNREFUSED) {
		return waveHopOutcome{hopIP: s.targetStr, rttMs: elapsedMs(start), sent: true, matched: true, reached: true}
	}
	if !errors.Is(err, unix.EINPROGRESS) && !errors.Is(err, unix.EALREADY) {
		if reply, ok := readRecverrFromFD(fd, s.targetStr, start); ok {
			return reply
		}
		return out
	}
	return s.pollTCPHop(ctx, fd, ttl, start, timeout, probe, wt)
}

func recordWaveOutcomes(accs []hopAccumulator, outcomes []waveHopOutcome, cycle, activeMaxHops int, targetStr string) (bool, int) {
	reached := false
	for i, out := range outcomes {
		if !out.sent {
			continue
		}
		accs[i].record(cycle, out.hopIP, out.rttMs, out.matched, targetStr)
		if out.matched && out.reached {
			reached, activeMaxHops = true, min(activeMaxHops, i+1)
		}
	}
	return reached, activeMaxHops
}

func bindTCPEphemeralPort(fd int, bindSA unix.Sockaddr) int {
	if unix.Bind(fd, bindSA) != nil {
		return 0
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return 0
	}
	switch addr := sa.(type) {
	case *unix.SockaddrInet4:
		return addr.Port
	case *unix.SockaddrInet6:
		return addr.Port
	default:
		return 0
	}
}

func (s *tcpWaveSession) pollTCPHop(ctx context.Context, fd, ttl int, start time.Time, timeout time.Duration, probe *tcpPendingProbe, wt *waveTracker) waveHopOutcome {
	deadline := capWaveDeadline(ctx, start.Add(timeout))
	var probeDone <-chan struct{}
	if probe != nil {
		probeDone = probe.done
	}
	emptyErr := 0
	for ctx.Err() == nil && !wt.exceeded(ttl) {
		select {
		case <-probeDone:
			return s.readPendingOutcome(probe)
		default:
		}
		rev, ready, fatal := pollSocketStep(fd, unix.POLLOUT|unix.POLLERR, deadline, 40*time.Millisecond)
		if fatal {
			break
		}
		if !ready || rev&(unix.POLLOUT|unix.POLLERR|unix.POLLHUP) == 0 {
			continue
		}
		if rev&unix.POLLERR != 0 {
			if reply, ok := readRecverrFromFD(fd, s.targetStr, start); ok {
				return reply
			}
		}
		soErr, sockErr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
		if sockErr == nil && ((soErr == 0 && rev&(unix.POLLOUT|unix.POLLERR) == unix.POLLOUT) || soErr == int(unix.ECONNREFUSED)) {
			return waveHopOutcome{hopIP: s.targetStr, rttMs: elapsedMs(start), sent: true, matched: true, reached: true}
		}
		if rev&unix.POLLERR != 0 && sockErr == nil && soErr == 0 && rev&unix.POLLHUP == 0 {
			emptyErr++
			if emptyErr < 2 {
				continue
			}
		}
		if sockErr != nil || (soErr != int(unix.EINPROGRESS) && soErr != int(unix.EALREADY)) {
			s.waitICMPGrace(ctx, probeDone, deadline)
			break
		}
	}
	if probe != nil {
		return s.readPendingOutcome(probe)
	}
	return waveHopOutcome{sent: true}
}

func (s *tcpWaveSession) waitICMPGrace(ctx context.Context, probeDone <-chan struct{}, deadline time.Time) {
	if probeDone == nil {
		return
	}
	if grace := min(time.Until(deadline), 25*time.Millisecond); grace > 0 {
		t := time.NewTimer(grace)
		select {
		case <-probeDone:
		case <-t.C:
		case <-ctx.Done():
		}
		t.Stop()
	}
}

func (s *tcpWaveSession) readPendingOutcome(probe *tcpPendingProbe) waveHopOutcome {
	s.mu.Lock()
	out := probe.res
	s.mu.Unlock()
	out.sent = true
	return out
}

func (s *tcpWaveSession) readICMP(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	buf := make([]byte, 1500)
	for ctx.Err() == nil {
		n, peer, err := s.tr.conn.ReadFrom(buf)
		if err != nil {
			if !isTimeoutErr(err) || ctx.Err() != nil {
				return
			}
			continue
		}
		now := time.Now()
		rm, parseErr := icmp.ParseMessage(s.tr.protoNum, buf[:n])
		if parseErr != nil {
			continue
		}
		peerIP, reached := peerIPString(peer), false
		var data []byte
		switch body := rm.Body.(type) {
		case *icmp.TimeExceeded:
			data = body.Data
		case *icmp.DstUnreach:
			data, reached = body.Data, peerIP == s.targetStr
		default:
			continue
		}
		off := ipv6HeaderLen
		if s.isIPv4 && len(data) >= ipv4HeaderLen {
			off = int(data[0]&0x0f) * 4
		}
		if len(data) < off+l4HeaderLen || (s.isIPv4 && (off < ipv4HeaderLen || data[9] != unix.IPPROTO_TCP)) || (!s.isIPv4 && data[6] != unix.IPPROTO_TCP) {
			continue
		}
		key := (uint32(binary.BigEndian.Uint16(data[off:off+2])) << 16) | uint32(binary.BigEndian.Uint16(data[off+2:off+4]))
		s.mu.Lock()
		if p := s.pending[key]; p != nil {
			delete(s.pending, key)
			p.res = waveHopOutcome{hopIP: peerIP, rttMs: max(float64(now.Sub(p.start))/float64(time.Millisecond), 0), sent: true, matched: true, reached: reached}
			close(p.done)
		}
		s.mu.Unlock()
	}
}

func executeDirectTCPFallback(ctx context.Context, targetIP net.IP, cycles int, timeout time.Duration) *MTRResult {
	ports := []string{"443", "80", "22", "53"}
	preferred, mode, targetStr := "", "tcp_traceroute_fallback", targetIP.String()
	var acc hopAccumulator
	reached := false
	for cycle := 0; cycle < cycles && ctx.Err() == nil; cycle++ {
		perAttempt := timeout
		if preferred == "" {
			perAttempt = max(timeout/time.Duration(len(ports)), 25*time.Millisecond)
		}
		dialer := net.Dialer{Timeout: perAttempt}
		refusedRTT, refusedPort := 0.0, ""
		for i := 0; i < len(ports) && ctx.Err() == nil; i++ {
			port := ports[i]
			if preferred != "" && port != preferred {
				continue
			}
			start := time.Now()
			conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(targetStr, port))
			rtt := elapsedMs(start)
			if err == nil {
				_ = conn.Close()
				refusedPort, refusedRTT = port, rtt
				break
			}
			if (isConnRefusedErr(err) || errors.Is(err, unix.ECONNREFUSED)) && refusedPort == "" {
				refusedPort, refusedRTT = port, rtt
			}
		}
		if refusedPort != "" {
			reached = true
			if preferred = refusedPort; preferred == "443" || preferred == "80" {
				mode = "tcp_" + preferred
			}
		}
		acc.record(cycle, targetStr, refusedRTT, refusedPort != "", targetStr)
	}
	return &MTRResult{ProbeMode: mode, Cycles: acc.sent, Reached: reached, Hops: []MTRHop{buildECMPHop(1, &acc)}}
}

func capWaveDeadline(ctx context.Context, deadline time.Time) time.Time {
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		return d
	}
	return deadline
}

func elapsedMs(start time.Time) float64 {
	return max(float64(time.Since(start))/float64(time.Millisecond), 0)
}
