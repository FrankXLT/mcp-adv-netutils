package iperf3_test

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/iperf3"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockConfig struct {
	rejectState  int8
	errPayload   string
	jitterSec    float64
	lostPackets  int
	totalPkts    int
	hangRunning  bool
	dropUDPData  bool
	udpReordered bool
	onParams     func(map[string]any)
}

type mockServer struct {
	t         *testing.T
	port      int
	tcpLn     net.Listener
	udpConn   net.PacketConn
	cfg       mockConfig
	wg        sync.WaitGroup
	ctx       context.Context
	cancel    context.CancelFunc
	udpAddrs  sync.Map
	udpReady  chan struct{}
	udpRxByte atomic.Int64
}

func startMockServer(t *testing.T, cfg mockConfig) *mockServer {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	pc, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", net.JoinHostPort("127.0.0.1", itoa(port)))
	require.NoError(t, err)

	s := &mockServer{t: t, port: port, tcpLn: ln, udpConn: pc, cfg: cfg, ctx: ctx, cancel: cancel, udpReady: make(chan struct{}, 16)}
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		_ = pc.Close()
		s.wg.Wait()
	})
	s.wg.Add(2)
	go s.acceptTCP()
	go s.serveUDP()
	return s
}

func (s *mockServer) acceptTCP() {
	defer s.wg.Done()
	var ctrlMu sync.Mutex
	var cookie string
	var params map[string]any
	var dataConns []net.Conn
	var rxBytes atomic.Int64
	tcpReady := make(chan struct{}, 16)

	for {
		c, err := s.tcpLn.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(conn net.Conn) {
			defer s.wg.Done()
			defer func() { _ = conn.Close() }()
			var cbuf [37]byte
			if _, err := io.ReadFull(conn, cbuf[:]); err != nil {
				return
			}
			ctrlMu.Lock()
			if cookie == "" {
				cookie = string(cbuf[:36])
				ctrlMu.Unlock()
				s.handleControl(conn, &ctrlMu, &params, &dataConns, &rxBytes, tcpReady)
				return
			}
			isData := string(cbuf[:36]) == cookie
			if isData {
				dataConns = append(dataConns, conn)
			}
			rev, _ := params["reverse"].(bool)
			ctrlMu.Unlock()
			if !isData {
				return
			}
			tcpReady <- struct{}{}
			if rev {
				<-s.ctx.Done()
				return
			}
			buf := make([]byte, 65536)
			for {
				n, rerr := conn.Read(buf)
				if n > 0 {
					rxBytes.Add(int64(n))
				}
				if rerr != nil {
					return
				}
			}
		}(c)
	}
}

func (s *mockServer) handleControl(conn net.Conn, mu *sync.Mutex, params *map[string]any, dataConns *[]net.Conn, rxBytes *atomic.Int64, tcpReady <-chan struct{}) {
	if s.cfg.rejectState != 0 {
		_, _ = conn.Write([]byte{byte(s.cfg.rejectState)})
		if s.cfg.errPayload != "" {
			_, _ = conn.Write([]byte(s.cfg.errPayload))
		}
		return
	}
	if _, err := conn.Write([]byte{9}); err != nil {
		return
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	pbuf := make([]byte, binary.BigEndian.Uint32(hdr[:]))
	if _, err := io.ReadFull(conn, pbuf); err != nil {
		return
	}
	mu.Lock()
	_ = json.Unmarshal(pbuf, params)
	p := *params
	mu.Unlock()
	if s.cfg.onParams != nil {
		s.cfg.onParams(p)
	}
	if _, err := conn.Write([]byte{10}); err != nil {
		return
	}
	par := int(p["parallel"].(float64))
	isUDP, _ := p["udp"].(bool)
	rev, _ := p["reverse"].(bool)
	readyCh := tcpReady
	if isUDP {
		readyCh = s.udpReady
	}
	for range par {
		select {
		case <-readyCh:
		case <-s.ctx.Done():
			return
		}
	}
	_, _ = conn.Write([]byte{1, 2})
	if s.cfg.hangRunning {
		<-s.ctx.Done()
		return
	}
	if rev {
		mu.Lock()
		dcs := append([]net.Conn(nil), (*dataConns)...)
		mu.Unlock()
		s.sendReverseData(isUDP, dcs)
		_, _ = conn.Write([]byte{4})
	} else {
		var b [1]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil || b[0] != 4 {
			return
		}
		mu.Lock()
		for _, dc := range *dataConns {
			_ = dc.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
		}
		mu.Unlock()
		time.Sleep(40 * time.Millisecond)
	}
	s.exchangeResults(conn, par, isUDP, rev, rxBytes.Load())
}

func (s *mockServer) sendReverseData(isUDP bool, dataConns []net.Conn) {
	if !isUDP {
		payload := make([]byte, 32768)
		for _, dc := range dataConns {
			for range 6 {
				_, _ = dc.Write(payload)
			}
		}
		time.Sleep(50 * time.Millisecond)
		return
	}
	var dest net.Addr
	s.udpAddrs.Range(func(_, v any) bool {
		dest = v.(net.Addr)
		return false
	})
	if dest == nil {
		return
	}
	pkt, seqs, pauseAt, pauseDur := make([]byte, 1460), []uint32{1, 2, 4, 5, 6}, 2, 20*time.Millisecond
	if s.cfg.udpReordered {
		seqs, pauseDur = []uint32{1, 3, 2, 4}, 1100*time.Millisecond
	}
	start := time.Now()
	for idx, seq := range seqs {
		if idx == pauseAt {
			time.Sleep(pauseDur)
		}
		el := time.Since(start)
		binary.BigEndian.PutUint32(pkt[0:4], uint32(el/time.Second))
		binary.BigEndian.PutUint32(pkt[4:8], uint32((el%time.Second)/time.Microsecond))
		binary.BigEndian.PutUint32(pkt[8:12], seq)
		_, _ = s.udpConn.WriteTo(pkt, dest)
		time.Sleep(5 * time.Millisecond)
	}
}

func (s *mockServer) exchangeResults(conn net.Conn, par int, isUDP, rev bool, tcpRx int64) {
	if _, err := conn.Write([]byte{13}); err != nil {
		return
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	cbuf := make([]byte, binary.BigEndian.Uint32(hdr[:]))
	if _, err := io.ReadFull(conn, cbuf); err != nil {
		return
	}
	streams := make([]map[string]any, 0, par)
	for i := 1; i <= par; i++ {
		bytesVal := tcpRx / int64(par)
		if rev {
			bytesVal = 6 * 32768
		}
		if isUDP && !rev {
			bytesVal = s.udpRxByte.Load() / int64(par)
		}
		streams = append(streams, map[string]any{
			"id": i, "bytes": bytesVal, "retransmits": 0,
			"jitter": s.cfg.jitterSec, "errors": s.cfg.lostPackets, "packets": s.cfg.totalPkts,
		})
	}
	resp, _ := json.Marshal(map[string]any{"server_version": "3.16-mock", "streams": streams})
	binary.BigEndian.PutUint32(hdr[:], uint32(len(resp)))
	_, _ = conn.Write(hdr[:])
	_, _ = conn.Write(resp)
	_, _ = conn.Write([]byte{14})
	var done [1]byte
	_, _ = io.ReadFull(conn, done[:])
}

func (s *mockServer) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, addr, err := s.udpConn.ReadFrom(buf)
		if err != nil {
			return
		}
		if n == 4 && binary.BigEndian.Uint32(buf[:4]) == 0x36373839 {
			s.udpAddrs.Store(addr.String(), addr)
			_, _ = s.udpConn.WriteTo([]byte{0x39, 0x38, 0x37, 0x36}, addr)
			s.udpReady <- struct{}{}
			continue
		}
		if n >= 12 && !s.cfg.dropUDPData {
			s.udpRxByte.Add(int64(n))
		}
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var out [16]byte
	i := len(out)
	for v > 0 {
		i--
		out[i] = byte('0' + v%10)
		v /= 10
	}
	return string(out[i:])
}

func TestExecuteTCP_Upload(t *testing.T) {
	t.Parallel()
	var gotParams map[string]any
	srv := startMockServer(t, mockConfig{onParams: func(m map[string]any) { gotParams = m }})
	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)

	res, err := iperf3.Execute(context.Background(), iperf3.Params{
		Target: "127.0.0.1", Port: srv.port, Protocol: "tcp", DurationSeconds: 1,
	}, &iperf3.Config{Guard: guard, DialTimeout: 2 * time.Second})
	require.NoError(t, err)
	assert.Equal(t, "upload", res.Direction)
	assert.Equal(t, "OK", res.Status)
	assert.Equal(t, "3.16-mock", res.ServerVersion)
	assert.Positive(t, res.SentBytes)
	assert.Positive(t, res.ReceivedBytes)
	assert.Positive(t, res.ThroughputMbps)
	assert.NotEmpty(t, res.Intervals)
	require.Len(t, res.Streams, 1)
	assert.Equal(t, true, gotParams["tcp"])
	assert.InDelta(t, 0, gotParams["omit"], 0.001)
}

func TestExecuteTCP_ReverseDownload(t *testing.T) {
	t.Parallel()
	srv := startMockServer(t, mockConfig{})
	res, err := iperf3.Execute(context.Background(), iperf3.Params{
		Target: "127.0.0.1", Port: srv.port, Protocol: "tcp", DurationSeconds: 1, Reverse: true,
	}, &iperf3.Config{DialTimeout: 2 * time.Second})
	require.NoError(t, err)
	assert.Equal(t, "download", res.Direction)
	assert.True(t, res.Reverse)
	assert.Equal(t, "OK", res.Status)
	assert.GreaterOrEqual(t, res.ReceivedBytes, int64(6*32768))
	assert.Positive(t, res.ThroughputMbps)
}

func TestExecuteTCP_MultiStreamParallel(t *testing.T) {
	t.Parallel()
	srv := startMockServer(t, mockConfig{})
	res, err := iperf3.Execute(context.Background(), iperf3.Params{
		Target: "127.0.0.1", Port: srv.port, Protocol: "tcp", DurationSeconds: 1, Parallel: 3,
	}, &iperf3.Config{DialTimeout: 2 * time.Second})
	require.NoError(t, err)
	assert.Equal(t, 3, res.Parallel)
	require.Len(t, res.Streams, 3)
	for _, st := range res.Streams {
		assert.Positive(t, st.Bytes)
		assert.Positive(t, st.Mbps)
	}
}

func TestExecuteUDP_UploadJitterLossConversion(t *testing.T) {
	t.Parallel()
	var gotParams map[string]any
	srv := startMockServer(t, mockConfig{
		jitterSec: 0.0045, lostPackets: 2, totalPkts: 100,
		onParams: func(m map[string]any) { gotParams = m },
	})
	res, err := iperf3.Execute(context.Background(), iperf3.Params{
		Target: "127.0.0.1", Port: srv.port, Protocol: "udp", DurationSeconds: 1, BandwidthMbps: 5,
	}, &iperf3.Config{DialTimeout: 2 * time.Second})
	require.NoError(t, err)
	assert.Equal(t, "udp", res.Protocol)
	assert.Equal(t, true, gotParams["udp"])
	assert.InDelta(t, 5_000_000, gotParams["bandwidth"], 1.0)
	assert.InDelta(t, 4.5, res.JitterMS, 0.001)
	assert.Equal(t, 2, res.LostPackets)
	assert.Equal(t, 100, res.TotalPackets)
	assert.InDelta(t, 2.0, res.LossPct, 0.001)
	assert.Equal(t, "WARN", res.Status)
}

func TestExecuteUDP_ReverseJitterAndLoss(t *testing.T) {
	t.Parallel()
	srv := startMockServer(t, mockConfig{})
	res, err := iperf3.Execute(context.Background(), iperf3.Params{
		Target: "127.0.0.1", Port: srv.port, Protocol: "udp", DurationSeconds: 2, Reverse: true,
	}, &iperf3.Config{DialTimeout: 2 * time.Second})
	require.NoError(t, err)
	assert.Equal(t, "download", res.Direction)
	assert.GreaterOrEqual(t, res.LostPackets, 1)
	assert.GreaterOrEqual(t, res.TotalPackets, 6)
	assert.Positive(t, res.JitterMS)
	assert.Positive(t, res.LossPct)
}

func TestExecute_ServerErrorsAndTargetGuard(t *testing.T) {
	t.Parallel()
	busySrv := startMockServer(t, mockConfig{rejectState: -1})
	_, err := iperf3.Execute(context.Background(), iperf3.Params{Target: "127.0.0.1", Port: busySrv.port}, nil)
	require.ErrorIs(t, err, iperf3.ErrAccessDenied)

	errSrv := startMockServer(t, mockConfig{rejectState: -2, errPayload: "server overloaded"})
	_, err = iperf3.Execute(context.Background(), iperf3.Params{Target: "127.0.0.1", Port: errSrv.port}, nil)
	require.ErrorIs(t, err, iperf3.ErrServerError)
	assert.Contains(t, err.Error(), "server overloaded")

	_, err = iperf3.Execute(context.Background(), iperf3.Params{Target: "169.254.169.254"}, nil)
	require.ErrorIs(t, err, security.ErrTargetDenied)

	_, err = iperf3.Execute(context.Background(), iperf3.Params{Target: "127.0.0.1", Protocol: "sctp"}, nil)
	require.ErrorIs(t, err, iperf3.ErrInvalidParams)
}

func TestExecute_ContextCancellation(t *testing.T) {
	t.Parallel()
	srv := startMockServer(t, mockConfig{hangRunning: true})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := iperf3.Execute(ctx, iperf3.Params{
		Target: "127.0.0.1", Port: srv.port, Protocol: "tcp", DurationSeconds: 5,
	}, &iperf3.Config{DialTimeout: 2 * time.Second})
	require.Error(t, err)
	assert.Less(t, time.Since(start), time.Second)
}

func TestExecuteUDP_Upload100PctLoss(t *testing.T) {
	t.Parallel()
	srv := startMockServer(t, mockConfig{dropUDPData: true})
	res, err := iperf3.Execute(context.Background(), iperf3.Params{
		Target: "127.0.0.1", Port: srv.port, Protocol: "udp", DurationSeconds: 1, BandwidthMbps: 2,
	}, &iperf3.Config{DialTimeout: 2 * time.Second})
	require.NoError(t, err)
	assert.Positive(t, res.SentBytes)
	assert.Zero(t, res.ReceivedBytes)
	assert.Zero(t, res.ThroughputMbps)
	assert.Positive(t, res.TotalPackets)
	assert.Equal(t, res.TotalPackets, res.LostPackets)
	assert.InDelta(t, 100.0, res.LossPct, 0.001)
	assert.Equal(t, "FAIL", res.Status)
}

func TestExecuteUDP_MultiStreamBandwidthAndOutOfOrder(t *testing.T) {
	t.Parallel()
	var gotParams map[string]any
	upSrv := startMockServer(t, mockConfig{
		jitterSec: 0.001, totalPkts: 50,
		onParams: func(m map[string]any) { gotParams = m },
	})
	upRes, err := iperf3.Execute(context.Background(), iperf3.Params{
		Target: "127.0.0.1", Port: upSrv.port, Protocol: "udp", DurationSeconds: 1, Parallel: 2, BandwidthMbps: 10,
	}, &iperf3.Config{DialTimeout: 2 * time.Second})
	require.NoError(t, err)
	assert.InDelta(t, 5_000_000, gotParams["bandwidth"], 1.0)
	require.Len(t, upRes.Streams, 2)

	revSrv := startMockServer(t, mockConfig{udpReordered: true})
	revRes, err := iperf3.Execute(context.Background(), iperf3.Params{
		Target: "127.0.0.1", Port: revSrv.port, Protocol: "udp", DurationSeconds: 3, Reverse: true,
	}, &iperf3.Config{DialTimeout: 2 * time.Second})
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(revRes.Intervals), 2)
	for _, iv := range revRes.Intervals {
		assert.GreaterOrEqual(t, iv.LostPackets, 0)
	}
	assert.Zero(t, revRes.LostPackets)
}
