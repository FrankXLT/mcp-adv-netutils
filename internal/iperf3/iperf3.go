// Package iperf3 implements a pure-Go ESnet iPerf3 v3.x control and data plane client.
package iperf3

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
)

// Config controls security validation and timeouts for an iPerf3 measurement.
type Config struct {
	Guard                    *security.TargetGuard
	DialTimeout, MaxDuration time.Duration
}

// Params defines user-configurable iPerf3 test parameters.
type Params struct {
	Target          string  `json:"target"`
	Port            int     `json:"port"`
	Protocol        string  `json:"protocol"`
	DurationSeconds int     `json:"duration_seconds"`
	Parallel        int     `json:"parallel"`
	Reverse         bool    `json:"reverse"`
	BandwidthMbps   float64 `json:"bandwidth_mbps"`
}

// IntervalSample represents one 1-second throughput and quality interval.
type IntervalSample struct {
	Second       int     `json:"second"`
	StartSec     float64 `json:"start_sec"`
	EndSec       float64 `json:"end_sec"`
	Bytes        int64   `json:"bytes"`
	Mbps         float64 `json:"mbps"`
	Retransmits  int     `json:"retransmits"`
	JitterMS     float64 `json:"jitter_ms"`
	LostPackets  int     `json:"lost_packets"`
	TotalPackets int     `json:"total_packets"`
	LossPct      float64 `json:"loss_pct"`
}

// StreamSummary reports final per-stream statistics.
type StreamSummary struct {
	ID           int     `json:"id"`
	Bytes        int64   `json:"bytes"`
	Mbps         float64 `json:"mbps"`
	Retransmits  int     `json:"retransmits"`
	JitterMS     float64 `json:"jitter_ms"`
	LostPackets  int     `json:"lost_packets"`
	TotalPackets int     `json:"total_packets"`
	LossPct      float64 `json:"loss_pct"`
}

// Result contains the complete output of an iPerf3 bandwidth test.
type Result struct {
	Target          string           `json:"target"`
	ResolvedIP      string           `json:"resolved_ip"`
	Port            int              `json:"port"`
	Protocol        string           `json:"protocol"`
	Direction       string           `json:"direction"`
	Reverse         bool             `json:"reverse"`
	Parallel        int              `json:"parallel"`
	DurationSeconds float64          `json:"duration_seconds"`
	SentBytes       int64            `json:"sent_bytes"`
	ReceivedBytes   int64            `json:"received_bytes"`
	SentMbps        float64          `json:"sent_mbps"`
	ReceivedMbps    float64          `json:"received_mbps"`
	ThroughputMbps  float64          `json:"throughput_mbps"`
	Retransmits     int              `json:"retransmits"`
	JitterMS        float64          `json:"jitter_ms"`
	LostPackets     int              `json:"lost_packets"`
	TotalPackets    int              `json:"total_packets"`
	LossPct         float64          `json:"loss_pct"`
	Status          string           `json:"status"`
	Intervals       []IntervalSample `json:"intervals"`
	Streams         []StreamSummary  `json:"streams"`
	ServerVersion   string           `json:"server_version,omitempty"`
	DurationMS      int64            `json:"duration_ms"`
}

type wireResults struct {
	ServerVersion string `json:"server_version,omitempty"`
	Version       string `json:"version,omitempty"`
	Streams       []struct {
		ID          int     `json:"id"`
		Bytes       int64   `json:"bytes"`
		Retransmits int     `json:"retransmits"`
		Jitter      float64 `json:"jitter"`
		Errors      int     `json:"errors"`
		Packets     int     `json:"packets"`
	} `json:"streams"`
}

type dataStream struct {
	id                   int
	conn                 net.Conn
	bytes, packets, lost atomic.Int64
	jitterBits           atomic.Uint64
}

const stateTestStart, stateTestRunning, stateTestEnd, stateParamExchange, stateCreateStreams, stateServerTerm, stateExchangeResult, stateDisplayResult, stateIperfDone, stateAccessDenied, stateServerError byte = 1, 2, 4, 9, 10, 11, 13, 14, 16, 0xff, 0xfe

// Sentinel errors returned by Execute for validation, access control, and protocol failures.
var (
	ErrInvalidParams = errors.New("invalid iperf3 parameters")
	ErrAccessDenied  = errors.New("iperf3 server denied access")
	ErrServerError   = errors.New("iperf3 server error")
	ErrProtocol      = errors.New("iperf3 protocol error")
)

// Execute runs a pure-Go iPerf3 bandwidth test against params.Target.
func Execute(ctx context.Context, p Params, cfg *Config) (*Result, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: nil context", ErrInvalidParams)
	}
	cfg = cmp.Or(cfg, &Config{})
	guard, timeout, maxDur := cfg.Guard, cmp.Or(cfg.DialTimeout, 5*time.Second), cmp.Or(cfg.MaxDuration, 15*time.Second)
	if guard == nil {
		var err error
		if guard, err = security.NewTargetGuard(nil, nil); err != nil {
			return nil, fmt.Errorf("create target guard: %w", err)
		}
	}
	p.Target, p.Protocol = strings.TrimSpace(p.Target), strings.ToLower(strings.TrimSpace(p.Protocol))
	if p.Target == "" || p.Port < 0 || p.Port > 65535 || (p.Protocol != "" && p.Protocol != "tcp" && p.Protocol != "udp") {
		return nil, fmt.Errorf("%w: invalid target/port/protocol", ErrInvalidParams)
	}
	p.Port, p.Protocol = cmp.Or(p.Port, 5201), cmp.Or(p.Protocol, "tcp")
	p.DurationSeconds = max(1, min(cmp.Or(p.DurationSeconds, 5), 15, max(1, int(maxDur/time.Second))))
	p.Parallel = min(max(1, p.Parallel), 8)
	p.BandwidthMbps = min(cmp.Or(max(0, p.BandwidthMbps), 10.0), 1000.0)
	ips, err := guard.ValidateHostOrIP(ctx, p.Target)
	if err != nil {
		return nil, fmt.Errorf("target validation failed: %w", err)
	}
	resolvedIP := ips[max(0, slices.IndexFunc(ips, func(ip net.IP) bool { return ip.To4() != nil }))].String()
	dCtx, cancel := context.WithTimeout(ctx, timeout)
	ctrlConn, err := guard.DialContext(dCtx, "tcp", net.JoinHostPort(resolvedIP, strconv.Itoa(p.Port)))
	cancel()
	if err != nil {
		return nil, fmt.Errorf("dial iperf3 control: %w", err)
	}
	defer func() { _ = ctrlConn.Close() }()
	defer context.AfterFunc(ctx, func() { _ = ctrlConn.Close() })()
	return runSession(ctx, &p, guard, timeout, resolvedIP, ctrlConn)
}

func runSession(ctx context.Context, p *Params, guard *security.TargetGuard, timeout time.Duration, resolvedIP string, ctrlConn net.Conn) (*Result, error) {
	started := time.Now()
	var raw [18]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, fmt.Errorf("crypto rand: %w", err)
	}
	cookie := append([]byte(hex.EncodeToString(raw[:])), 0)
	if err := rwAll(ctrlConn, cookie, timeout, true); err != nil {
		return nil, err
	}
	var streams []*dataStream
	defer func() {
		for _, s := range streams {
			_ = s.conn.Close()
		}
	}()
	intervals, srv, err := []IntervalSample(nil), (*wireResults)(nil), error(nil)
	for elapsed, pending := time.Duration(0), byte(0); err == nil; {
		state := pending
		if pending = 0; state == 0 {
			var b [1]byte
			if err := rwAll(ctrlConn, b[:], timeout+time.Duration(p.DurationSeconds)*time.Second, false); err != nil {
				return nil, err
			}
			state = b[0]
		}
		switch state {
		case stateParamExchange:
			msg := map[string]any{p.Protocol: true, "omit": 0, "time": p.DurationSeconds, "parallel": p.Parallel, "len": 131072, "client_version": "3.16"}
			if p.Protocol == "udp" {
				msg["len"], msg["bandwidth"] = 1460, max(int64(1), int64((p.BandwidthMbps*1e6)/float64(p.Parallel))) // ESnet per-stream bps
			}
			if p.Reverse {
				msg["reverse"] = true
			}
			err = rwJSON(ctrlConn, msg, timeout, true)
		case stateCreateStreams:
			addr := net.JoinHostPort(resolvedIP, strconv.Itoa(p.Port))
			for i := 1; i <= p.Parallel; i++ {
				dCtx, cancel := context.WithTimeout(ctx, timeout)
				conn, dErr := guard.DialContext(dCtx, p.Protocol, addr)
				cancel()
				if dErr != nil {
					return nil, fmt.Errorf("stream %d connect %s: %w", i, addr, dErr)
				}
				streams = append(streams, &dataStream{id: i, conn: conn})
				if p.Protocol == "tcp" {
					dErr = rwAll(conn, cookie, timeout, true)
				} else if dErr = rwAll(conn, []byte{0x36, 0x37, 0x38, 0x39}, timeout, true); dErr == nil {
					dErr = rwAll(conn, make([]byte, 4), timeout, false)
				}
				if dErr != nil {
					return nil, fmt.Errorf("stream %d handshake %s: %w", i, addr, dErr)
				}
			}
		case stateTestStart, stateTestEnd:
		case stateTestRunning:
			intervals, elapsed, pending, err = runTransfer(ctx, ctrlConn, streams, p, timeout)
		case stateExchangeResult:
			ws := make([]map[string]any, 0, len(streams))
			for _, s := range streams {
				ws = append(ws, map[string]any{"id": s.id, "bytes": s.bytes.Load(), "jitter": math.Float64frombits(s.jitterBits.Load()) / 1000.0, "errors": int(s.lost.Load()), "packets": int(s.packets.Load()), "end_time": max(0.001, elapsed.Seconds())})
			}
			srv = new(wireResults)
			if err = rwJSON(ctrlConn, map[string]any{"cpu_util_total": 0.0, "sender_has_retransmits": 0, "streams": ws}, timeout, true); err == nil {
				err = rwJSON(ctrlConn, srv, timeout, false)
			}
		case stateDisplayResult:
			if err = rwAll(ctrlConn, []byte{stateIperfDone}, timeout, true); err == nil {
				return buildResult(p, resolvedIP, streams, intervals, elapsed, started, srv), nil
			}
		default:
			return nil, handleUnexpectedState(ctrlConn, state)
		}
	}
	return nil, err
}

func runTransfer(ctx context.Context, ctrlConn net.Conn, streams []*dataStream, p *Params, timeout time.Duration) ([]IntervalSample, time.Duration, byte, error) {
	start, wg, dur := time.Now(), sync.WaitGroup{}, time.Duration(p.DurationSeconds)*time.Second
	tCtx, tCancel := context.WithTimeout(ctx, dur+map[bool]time.Duration{true: timeout}[p.Reverse])
	defer tCancel()
	deadlineStreams := func() {
		for _, s := range streams {
			_ = s.conn.SetDeadline(time.Now())
		}
	}
	defer context.AfterFunc(tCtx, deadlineStreams)()
	for _, s := range streams {
		wg.Go(func() { runWorker(tCtx, s, p, start) })
	}
	var ctrlCh chan any
	if p.Reverse {
		ctrlCh = make(chan any, 1)
		go func() {
			for b := [1]byte{}; ; {
				if err := rwAll(ctrlConn, b[:], dur+timeout, false); err != nil {
					ctrlCh <- err
					return
				}
				if b[0] != stateTestStart && b[0] != stateTestRunning {
					ctrlCh <- b[0]
					return
				}
			}
		}()
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	intervals, pending, pB, pP, pL, prevStreamPkts, transferErr := make([]IntervalSample, 0, p.DurationSeconds+1), byte(0), int64(0), int64(0), int64(0), make([]int64, len(streams)), error(nil)
	sample := func(startSec, endSec float64) {
		tb, tp, tl, wj, dpWeight := int64(0), int64(0), int64(0), 0.0, int64(0)
		for i, s := range streams {
			b, pk, l := s.bytes.Load(), s.packets.Load(), s.lost.Load()
			spDelta := max(0, pk-prevStreamPkts[i]) // interval-weighted RFC 3550 EWMA jitter
			tb, tp, tl, wj, dpWeight, prevStreamPkts[i] = tb+b, tp+pk, tl+l, wj+math.Float64frombits(s.jitterBits.Load())*float64(spDelta), dpWeight+spDelta, pk
		}
		db, dp, dl := max(0, tb-pB), max(0, tp-pP), max(0, tl-pL)
		iv := IntervalSample{Second: len(intervals) + 1, StartSec: startSec, EndSec: endSec, Bytes: db, Mbps: float64(db*8) / (max(0.001, endSec-startSec) * 1e6)}
		if p.Reverse {
			iv.LostPackets, iv.TotalPackets, iv.JitterMS, iv.LossPct = int(dl), int(dp), wj/float64(max(1, dpWeight)), float64(dl)/float64(max(1, dp))*100.0
		}
		intervals, pB, pP, pL = append(intervals, iv), tb, tp, tl
	}
	for done := false; !done; {
		select {
		case <-tCtx.Done():
			done = true
			if ctx.Err() != nil {
				transferErr = fmt.Errorf("transfer cancelled: %w", ctx.Err())
			} else if p.Reverse {
				_ = ctrlConn.Close()
				transferErr = fmt.Errorf("%w: timed out waiting for TEST_END", ErrProtocol)
			}
		case <-ticker.C:
			sample(float64(len(intervals)), float64(len(intervals)+1))
		case v := <-ctrlCh:
			done = true
			if err, ok := v.(error); ok {
				transferErr = err
			} else if st := v.(byte); st == stateExchangeResult {
				pending = stateExchangeResult
			} else if st != stateTestEnd {
				transferErr = handleUnexpectedState(ctrlConn, st)
			}
		}
	}
	tCancel()
	deadlineStreams()
	wg.Wait()
	elapsed := time.Since(start)
	if transferErr == nil && !p.Reverse {
		transferErr = rwAll(ctrlConn, []byte{stateTestEnd}, timeout, true)
	}
	if transferErr != nil {
		return nil, elapsed, 0, transferErr
	}
	if len(intervals) == 0 || elapsed.Seconds()-float64(len(intervals)) >= 0.05 {
		sample(float64(len(intervals)), elapsed.Seconds())
	}
	return intervals, elapsed, pending, nil
}

func runWorker(ctx context.Context, s *dataStream, p *Params, start time.Time) {
	var n int
	if p.Protocol == "tcp" {
		buf, ioFn := make([]byte, 131072), map[bool]func([]byte) (int, error){false: s.conn.Write, true: s.conn.Read}[p.Reverse]
		for err := error(nil); err == nil && ctx.Err() == nil; {
			n, err = ioFn(buf)
			s.bytes.Add(int64(max(0, n)))
		}
		return
	}
	if !p.Reverse {
		buf, interval := make([]byte, 1460), max(time.Microsecond, time.Duration(float64(1460*8)/max(1.0, (p.BandwidthMbps*1e6)/float64(p.Parallel))*float64(time.Second)))
		nextSend, timer := start, time.NewTimer(interval)
		defer timer.Stop()
		for pcount, err := uint32(1), error(nil); err == nil && ctx.Err() == nil; pcount, nextSend = pcount+1, nextSend.Add(interval) {
			if wait := time.Until(nextSend); wait > 0 {
				timer.Reset(wait)
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
				}
			}
			el := time.Since(start)
			binary.BigEndian.PutUint32(buf[0:4], uint32(min(max(int64(el/time.Second), 0), int64(math.MaxUint32))))
			binary.BigEndian.PutUint32(buf[4:8], uint32(min(max(int64((el%time.Second)/time.Microsecond), 0), int64(999_999))))
			binary.BigEndian.PutUint32(buf[8:12], pcount)
			if n, err = s.conn.Write(buf); n > 0 {
				s.bytes.Add(int64(n))
				s.packets.Add(1)
			}
		}
		return
	}
	buf, hasPkt, maxSeq, prevTransit, jitterSec, received, lost := make([]byte, 65535), false, uint32(0), 0.0, 0.0, int64(0), int64(0)
	for err := error(nil); err == nil && ctx.Err() == nil; {
		n, err = s.conn.Read(buf)
		s.bytes.Add(int64(max(0, n)))
		if n >= 12 {
			pcount := binary.BigEndian.Uint32(buf[8:12])
			transit := time.Since(start).Seconds() - (float64(binary.BigEndian.Uint32(buf[0:4])) + float64(binary.BigEndian.Uint32(buf[4:8]))/1e6)
			received++
			if !hasPkt {
				hasPkt, maxSeq, prevTransit, lost = true, pcount, transit, lost+max(0, int64(pcount)-1)
			} else if jitterSec, prevTransit = jitterSec+(math.Abs(transit-prevTransit)-jitterSec)/16.0, transit; pcount > maxSeq {
				lost, maxSeq = lost+int64(pcount-maxSeq-1), pcount
			} else if pcount < maxSeq && lost > 0 {
				lost--
			}
			s.packets.Store(received + lost)
			s.lost.Store(lost)
			s.jitterBits.Store(math.Float64bits(jitterSec * 1000.0))
		}
	}
}

func buildResult(p *Params, resolvedIP string, streams []*dataStream, intervals []IntervalSample, elapsed time.Duration, started time.Time, srv *wireResults) *Result {
	elSec := max(0.001, elapsed.Seconds())
	res := &Result{Target: p.Target, ResolvedIP: resolvedIP, Port: p.Port, Protocol: p.Protocol, Direction: map[bool]string{false: "upload", true: "download"}[p.Reverse], Reverse: p.Reverse, Parallel: p.Parallel, DurationSeconds: elSec, Intervals: intervals, Streams: make([]StreamSummary, 0, len(streams)), Status: "OK", DurationMS: time.Since(started).Milliseconds()}
	cliBytes, srvBytes, jSum, jPlain, srvByID := int64(0), int64(0), 0.0, 0.0, make(map[int]int)
	if srv != nil {
		res.ServerVersion = cmp.Or(srv.ServerVersion, srv.Version)
		for i, ss := range srv.Streams {
			srvBytes, srvByID[ss.ID] = srvBytes+ss.Bytes, i+1
		}
	}
	for idx, s := range streams {
		b, pk, l, j := s.bytes.Load(), int(s.packets.Load()), int(s.lost.Load()), math.Float64frombits(s.jitterBits.Load())
		cliBytes += b
		sum := StreamSummary{ID: s.id}
		if p.Reverse || srv == nil {
			sum.Bytes, sum.JitterMS, sum.LostPackets, sum.TotalPackets = b, j, l, pk
		}
		if srv != nil && len(srv.Streams) > 0 {
			ss := srv.Streams[cmp.Or(srvByID[s.id], min(idx, len(srv.Streams)-1)+1)-1]
			sum.Retransmits, res.Retransmits = ss.Retransmits, res.Retransmits+ss.Retransmits
			if !p.Reverse {
				sum.Bytes, sum.JitterMS, sum.LostPackets, sum.TotalPackets = ss.Bytes, ss.Jitter*1000.0, ss.Errors, ss.Packets
			}
		}
		if srv != nil && !p.Reverse && p.Protocol == "udp" && sum.TotalPackets == 0 && pk > 0 {
			sum.TotalPackets, sum.LostPackets = pk, pk
		}
		sum.Mbps = float64(sum.Bytes*8) / (elSec * 1e6)
		if sum.TotalPackets > 0 {
			sum.LossPct = float64(sum.LostPackets) / float64(sum.TotalPackets) * 100.0
		}
		res.LostPackets, res.TotalPackets, jSum, jPlain = res.LostPackets+sum.LostPackets, res.TotalPackets+sum.TotalPackets, jSum+sum.JitterMS*float64(sum.TotalPackets), jPlain+sum.JitterMS
		res.Streams = append(res.Streams, sum)
	}
	res.SentBytes, res.ReceivedBytes = cliBytes, srvBytes
	if p.Reverse {
		res.SentBytes, res.ReceivedBytes = srvBytes, cliBytes
	}
	res.SentMbps, res.ReceivedMbps = float64(res.SentBytes*8)/(elSec*1e6), float64(res.ReceivedBytes*8)/(elSec*1e6)
	res.ThroughputMbps, res.JitterMS = map[bool]float64{false: res.ReceivedMbps, true: cmp.Or(res.ReceivedMbps, res.SentMbps)}[!p.Reverse && srv == nil], jPlain/float64(max(1, len(res.Streams)))
	if res.TotalPackets > 0 {
		res.LossPct, res.JitterMS = float64(res.LostPackets)/float64(res.TotalPackets)*100.0, jSum/float64(res.TotalPackets)
	}
	if res.ThroughputMbps <= 0 || res.LossPct >= 20.0 || (p.Protocol == "udp" && res.TotalPackets > 0 && res.LostPackets >= res.TotalPackets) {
		res.Status = "FAIL"
	} else if res.LossPct >= 1.0 || res.JitterMS >= 30.0 || res.Retransmits > 0 {
		res.Status = "WARN"
	}
	return res
}

func rwJSON(conn net.Conn, v any, timeout time.Duration, write bool) error {
	const maxJSONFrameBytes = 1 << 20
	if write {
		payload, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("json marshal: %w", err)
		}
		if len(payload) > maxJSONFrameBytes {
			return fmt.Errorf("%w: JSON payload too large (%d)", ErrProtocol, len(payload))
		}
		pkt := append(make([]byte, 4, 4+len(payload)), payload...)
		binary.BigEndian.PutUint32(pkt[:4], uint32(min(max(0, len(payload)), maxJSONFrameBytes)))
		return rwAll(conn, pkt, timeout, true)
	}
	var hdr [4]byte
	if err := rwAll(conn, hdr[:], timeout, false); err != nil {
		return err
	}
	msgLen := binary.BigEndian.Uint32(hdr[:])
	if msgLen == 0 || msgLen > maxJSONFrameBytes {
		return fmt.Errorf("%w: invalid JSON length %d", ErrProtocol, msgLen)
	}
	buf := make([]byte, msgLen)
	if err := rwAll(conn, buf, timeout, false); err != nil {
		return err
	}
	if err := json.Unmarshal(buf, v); err != nil {
		return fmt.Errorf("decode JSON payload: %w", err)
	}
	return nil
}

func handleUnexpectedState(conn net.Conn, st byte) error {
	switch st {
	case stateAccessDenied:
		return fmt.Errorf("%w: server busy", ErrAccessDenied)
	case stateServerTerm:
		return fmt.Errorf("%w: server terminated session", ErrServerError)
	case stateServerError:
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		var buf [256]byte
		n, _ := conn.Read(buf[:])
		_ = conn.SetReadDeadline(time.Time{})
		if msg := strings.TrimSpace(string(buf[:n])); n > 0 && !strings.ContainsFunc(msg, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
			return fmt.Errorf("%w: %s", ErrServerError, msg)
		}
		if n >= 8 {
			dec := func(u uint32) int64 { return int64(u) - map[bool]int64{true: 1 << 32}[u > math.MaxInt32] }
			return fmt.Errorf("%w: i_errno=%d errno=%d", ErrServerError, dec(binary.BigEndian.Uint32(buf[0:4])), dec(binary.BigEndian.Uint32(buf[4:8])))
		}
		return fmt.Errorf("%w: remote server aborted test", ErrServerError)
	default:
		return fmt.Errorf("%w: unexpected state %d", ErrProtocol, map[bool]int{false: int(st), true: int(st) - 256}[st >= 128])
	}
}

func rwAll(conn net.Conn, buf []byte, timeout time.Duration, write bool) error {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	_, err := map[bool]func([]byte) (int, error){true: conn.Write, false: func(b []byte) (int, error) { return io.ReadFull(conn, b) }}[write](buf)
	_ = conn.SetDeadline(time.Time{})
	if err != nil {
		return fmt.Errorf("socket io: %w", err)
	}
	return nil
}
