//go:build linux

package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

type (
	waveHopOutcome struct {
		hopIP                  string
		rttMs                  float64
		sent, matched, reached bool
	}
	waveTracker struct {
		minReached atomic.Int32
		mu         sync.Mutex
		notifyCh   chan struct{}
	}
)

const (
	recverrStaggerStep  = 5 * time.Millisecond
	recverrUDPBasePort  = 33434
	recverrProbePayload = "mcp-adv-netutils-mtr"
	sockExtendedErrSize = 16
)

// ExecuteRecverrWave executes parallel TTL probe waves using Linux IP_RECVERR / IPV6_RECVERR
// (MSG_ERRQUEUE) with UDP (ports 33434+) or TCP (ports 443/80) sockets without raw ICMP privileges.
func ExecuteRecverrWave(ctx context.Context, targetIP net.IP, protocol string, maxHops, cycles int, timeout time.Duration) *MTRResult {
	proto := strings.ToLower(strings.TrimSpace(protocol))
	if proto == "" {
		proto = "udp"
	}
	if ctx == nil || targetIP == nil || targetIP.To16() == nil {
		return &MTRResult{ProbeMode: map[bool]string{true: "tcp_443", false: "udp_recverr"}[proto == "tcp"], DestLossPct: 100}
	}
	maxHops, cycles = clampMTRParam(maxHops, defaultMTRMaxHops, 1, maxMTRMaxHops), clampMTRParam(cycles, 4, 1, 10)
	if timeout <= 0 {
		timeout = 900 * time.Millisecond
	}
	var res *MTRResult
	switch proto {
	case "udp":
		res = executeUDPRecverrWaves(ctx, targetIP, maxHops, cycles, timeout)
	case "tcp":
		res = executeTCPProbeWaves(ctx, targetIP, maxHops, cycles, timeout, false, false)
	default:
		return &MTRResult{ProbeMode: "recverr_unsupported", ResolvedIP: targetIP.String(), MaxHops: maxHops, DestLossPct: 100}
	}
	finalizeMTRMetadata(res, targetIP)
	res.ResolvedIP, res.MaxHops, res.Timestamp = targetIP.String(), maxHops, time.Now().UTC().Format(time.RFC3339)
	if res.Cycles == 0 {
		res.Cycles = cycles
	}
	return res
}

// ParseRecverrControlMessage decodes a Linux MSG_ERRQUEUE control message buffer for
// IP_RECVERR / IPV6_RECVERR SockExtendedErr headers and offender IP addresses.
func ParseRecverrControlMessage(oob []byte) (RecverrEvent, bool) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return RecverrEvent{}, false
	}
	for i := range msgs {
		m := &msgs[i]
		isV4 := m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_RECVERR
		isV6 := m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_RECVERR
		if (!isV4 && !isV6) || len(m.Data) < sockExtendedErrSize {
			continue
		}
		ee := unix.SockExtendedErr{
			Errno: binary.NativeEndian.Uint32(m.Data[0:4]), Origin: m.Data[4], Type: m.Data[5], Code: m.Data[6],
			Pad: m.Data[7], Info: binary.NativeEndian.Uint32(m.Data[8:12]), Data: binary.NativeEndian.Uint32(m.Data[12:16]),
		}
		ev := RecverrEvent{Errno: ee.Errno, Origin: ee.Origin, Type: ee.Type, Code: ee.Code, IsIPv4: isV4}
		if ee.Origin == unix.SO_EE_ORIGIN_ICMP || ee.Origin == unix.SO_EE_ORIGIN_ICMP6 {
			ev.IsICMP, ev.IsIPv4 = true, ee.Origin == unix.SO_EE_ORIGIN_ICMP
			teType, duType, puCode := uint8(11), uint8(3), uint8(3)
			if !ev.IsIPv4 {
				teType, duType, puCode = 3, 1, 4
			}
			ev.TimeExceed, ev.DestUnreach, ev.PortUnreach = ee.Type == teType, ee.Type == duType, ee.Type == duType && ee.Code == puCode
		}
		if ipStr, ipIsV4, ok := parseRecverrOffenderIP(m.Data[sockExtendedErrSize:]); ok {
			ev.OffenderIP, ev.IsIPv4 = ipStr, ipIsV4
		}
		return ev, true
	}
	return RecverrEvent{}, false
}

func parseRecverrOffenderIP(offender []byte) (string, bool, bool) {
	if len(offender) < 2 {
		return "", false, false
	}
	family := binary.NativeEndian.Uint16(offender[0:2])
	if family == unix.AF_INET && len(offender) >= unix.SizeofSockaddrInet4 {
		ip := net.IPv4(offender[4], offender[5], offender[6], offender[7])
		return ip.String(), true, !ip.IsUnspecified()
	}
	if family == unix.AF_INET6 && len(offender) >= unix.SizeofSockaddrInet6 {
		var addr16 [16]byte
		copy(addr16[:], offender[8:24])
		ip := net.IP(addr16[:])
		return ip.String(), ip.To4() != nil, !ip.IsUnspecified()
	}
	return "", false, false
}

func executeUDPRecverrWaves(ctx context.Context, targetIP net.IP, maxHops, cycles int, timeout time.Duration) *MTRResult {
	isIPv4, targetStr := targetIP.To4() != nil, targetIP.String()
	accs := make([]hopAccumulator, maxHops)
	activeMaxHops, reached, executedCycles := maxHops, false, 0
	for cycle := 0; cycle < cycles && ctx.Err() == nil; cycle++ {
		executedCycles = cycle + 1
		outcomes, _, _ := runParallelTTLWave(ctx, activeMaxHops, func(ttl int, tr *waveTracker) waveHopOutcome {
			dstPort := recverrUDPBasePort + cycle*maxHops + (ttl - 1)
			if dstPort > math.MaxUint16 {
				dstPort = recverrUDPBasePort + (ttl - 1)
			}
			return probeUDPHopRecverr(ctx, targetIP, isIPv4, targetStr, ttl, dstPort, timeout, tr)
		})
		var cycleReached bool
		cycleReached, activeMaxHops = recordWaveOutcomes(accs, outcomes, cycle, activeMaxHops, targetStr)
		reached = reached || cycleReached
	}
	return &MTRResult{ProbeMode: "udp_recverr", Cycles: executedCycles, Reached: reached, Hops: buildMTRHopsFromAccs(accs, activeMaxHops)}
}

func probeUDPHopRecverr(ctx context.Context, targetIP net.IP, isIPv4 bool, targetStr string, ttl, dstPort int, timeout time.Duration, tr *waveTracker) waveHopOutcome {
	fd, ok := openWaveSocket(isIPv4, unix.SOCK_DGRAM, ttl, true)
	if !ok {
		return waveHopOutcome{}
	}
	defer func() { _ = unix.Close(fd) }()
	_, dstSA := buildWaveSockaddrs(targetIP, isIPv4, dstPort)
	if unix.Connect(fd, dstSA) != nil {
		return waveHopOutcome{}
	}
	start, out := time.Now(), waveHopOutcome{sent: true}
	if _, wErr := unix.Write(fd, []byte(recverrProbePayload)); wErr != nil {
		if reply, got := readRecverrFromFD(fd, targetStr, start); got {
			return reply
		}
		if errors.Is(wErr, unix.ECONNREFUSED) {
			return waveHopOutcome{hopIP: targetStr, rttMs: elapsedMs(start), sent: true, matched: true, reached: true}
		}
		if !errors.Is(wErr, unix.EAGAIN) && !errors.Is(wErr, unix.EWOULDBLOCK) {
			return out
		}
	}
	return pollUDPRecverr(ctx, fd, ttl, targetStr, start, timeout, tr)
}

func pollUDPRecverr(ctx context.Context, fd, ttl int, targetStr string, start time.Time, timeout time.Duration, tr *waveTracker) waveHopOutcome {
	deadline, out, emptyErr := capWaveDeadline(ctx, start.Add(timeout)), waveHopOutcome{sent: true}, 0
	for ctx.Err() == nil && !tr.exceeded(ttl) {
		rev, ready, fatal := pollSocketStep(fd, unix.POLLIN|unix.POLLERR, deadline, 25*time.Millisecond)
		if fatal {
			break
		}
		if !ready {
			continue
		}
		if rev&unix.POLLERR != 0 {
			if reply, ok := readRecverrFromFD(fd, targetStr, start); ok {
				return reply
			}
			soErr, sErr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
			if sErr == nil && soErr == int(unix.ECONNREFUSED) {
				return waveHopOutcome{hopIP: targetStr, rttMs: elapsedMs(start), sent: true, matched: true, reached: true}
			}
			emptyErr++
			if sErr != nil || (soErr != 0 && soErr != int(unix.EAGAIN) && soErr != int(unix.EINTR)) || emptyErr >= 2 {
				return out
			}
		}
		if rev&unix.POLLIN != 0 {
			if _, _, rErr := unix.Recvfrom(fd, make([]byte, 64), 0); rErr == nil {
				return waveHopOutcome{hopIP: targetStr, rttMs: elapsedMs(start), sent: true, matched: true, reached: true}
			}
			if reply, ok := readRecverrFromFD(fd, targetStr, start); ok {
				return reply
			}
			return out
		}
	}
	return out
}

func pollSocketStep(fd int, events int16, deadline time.Time, maxWait time.Duration) (int16, bool, bool) {
	rem := time.Until(deadline)
	if rem <= 0 {
		return 0, false, true
	}
	// #nosec G115 -- fd is explicitly bounds-checked to [0, math.MaxInt32] by openWaveSocket.
	fds := []unix.PollFd{{Fd: int32(fd), Events: events}}
	n, err := unix.Poll(fds, max(int(min(rem, maxWait)/time.Millisecond), 1))
	if err != nil {
		return 0, false, !errors.Is(err, unix.EINTR)
	}
	return fds[0].Revents, n > 0, false
}

func openWaveSocket(isIPv4 bool, sockType, ttl int, requireRecverr bool) (int, bool) {
	dom := map[bool]int{true: unix.AF_INET, false: unix.AF_INET6}[isIPv4]
	fd, err := unix.Socket(dom, sockType|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil || fd < 0 || fd > math.MaxInt32 || !setRecverrAndTTL(fd, isIPv4, ttl, requireRecverr) {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return -1, false
	}
	return fd, true
}

func readRecverrFromFD(fd int, targetStr string, start time.Time) (waveHopOutcome, bool) {
	pBuf, oobBuf := make([]byte, 256), make([]byte, 512)
	for {
		_, oobn, _, _, err := unix.Recvmsg(fd, pBuf, oobBuf, unix.MSG_ERRQUEUE)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return waveHopOutcome{}, false
		}
		ev, ok := ParseRecverrControlMessage(oobBuf[:oobn])
		if !ok || !ev.IsICMP || ev.OffenderIP == "" {
			continue
		}
		reached := !ev.TimeExceed && (ev.OffenderIP == targetStr || ev.PortUnreach)
		return waveHopOutcome{hopIP: ev.OffenderIP, rttMs: elapsedMs(start), sent: true, matched: true, reached: reached}, true
	}
}

func setRecverrAndTTL(fd int, isIPv4 bool, ttl int, requireRecverr bool) bool {
	lvl, errOpt, ttlOpt := unix.IPPROTO_IP, unix.IP_RECVERR, unix.IP_TTL
	if !isIPv4 {
		lvl, errOpt, ttlOpt = unix.IPPROTO_IPV6, unix.IPV6_RECVERR, unix.IPV6_UNICAST_HOPS
	}
	if unix.SetsockoptInt(fd, lvl, errOpt, 1) != nil && requireRecverr {
		return false
	}
	return unix.SetsockoptInt(fd, lvl, ttlOpt, ttl) == nil
}

func buildWaveSockaddrs(targetIP net.IP, isIPv4 bool, port int) (unix.Sockaddr, unix.Sockaddr) { //nolint:ireturn // unix.Sockaddr is the syscall-level sum type for IPv4/IPv6 addresses.
	if isIPv4 {
		var dst4 [4]byte
		copy(dst4[:], targetIP.To4())
		return &unix.SockaddrInet4{}, &unix.SockaddrInet4{Port: port, Addr: dst4}
	}
	var dst6 [16]byte
	copy(dst6[:], targetIP.To16())
	return &unix.SockaddrInet6{}, &unix.SockaddrInet6{Port: port, Addr: dst6}
}

func runParallelTTLWave(ctx context.Context, activeMaxHops int, probeFn func(ttl int, tr *waveTracker) waveHopOutcome) ([]waveHopOutcome, bool, int) {
	outcomes, tr := make([]waveHopOutcome, activeMaxHops), &waveTracker{notifyCh: make(chan struct{})}
	var wg sync.WaitGroup
	for i := range activeMaxHops {
		wg.Go(func() {
			ttl := i + 1
			if !tr.waitStagger(ctx, ttl, time.Duration(i)*recverrStaggerStep) {
				return
			}
			out := probeFn(ttl, tr)
			if out.matched && out.reached {
				tr.markReached(ttl)
			}
			outcomes[i] = out
		})
	}
	wg.Wait()
	waveReached, score := false, 0
	for i := range outcomes {
		if outcomes[i].matched {
			score++
			waveReached = waveReached || outcomes[i].reached
		}
	}
	return outcomes, waveReached, score
}

func (w *waveTracker) exceeded(ttl int) bool {
	mr := int(w.minReached.Load())
	return mr > 0 && ttl > mr
}

func (w *waveTracker) markReached(ttl int) {
	w.mu.Lock()
	if cur := int(w.minReached.Load()); cur == 0 || ttl < cur {
		w.minReached.Store(int32(ttl)) // #nosec G115 -- ttl is bounded to [1, 30].
		close(w.notifyCh)
		w.notifyCh = make(chan struct{})
	}
	w.mu.Unlock()
}

func (w *waveTracker) waitStagger(ctx context.Context, ttl int, delay time.Duration) bool {
	if delay <= 0 {
		return ctx.Err() == nil && !w.exceeded(ttl)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		if w.exceeded(ttl) {
			return false
		}
		w.mu.Lock()
		ch := w.notifyCh
		w.mu.Unlock()
		select {
		case <-timer.C:
			return ctx.Err() == nil && !w.exceeded(ttl)
		case <-ch:
		case <-ctx.Done():
			return false
		}
	}
}
