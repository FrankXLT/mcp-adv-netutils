package dispatch

import (
	"context"
	cryptotls "crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/ascii"
	"github.com/FrankXLT/mcp-adv-netutils/internal/cronmon"
	"github.com/FrankXLT/mcp-adv-netutils/internal/geoping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/http_ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/iperf3"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/speedtest"
	"github.com/FrankXLT/mcp-adv-netutils/internal/tls"
	"github.com/FrankXLT/mcp-adv-netutils/internal/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func assertWave2Styles(t *testing.T, ctx context.Context, d *Dispatcher, tool string, args map[string]any) *Outcome {
	t.Helper()
	out, err := d.Dispatch(ctx, Request{Tool: tool, Args: args, Style: ascii.StyleDefault, SkipDeadbolt: true})
	require.NoError(t, err)
	assertASCIIWidths(t, out)

	jsonOut, err := d.Dispatch(ctx, Request{Tool: tool, Args: args, Style: ascii.StyleJSON, SkipDeadbolt: true})
	require.NoError(t, err)
	assert.True(t, json.Valid([]byte(jsonOut.Output)), "%s json output invalid", tool)
	assert.Less(t, len(jsonOut.Output), 18500, "%s json output exceeded 18.5KB", tool)
	return out
}

func startMockIPerf3TCP(t *testing.T) int {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	var cookie string
	var rxBytes atomic.Int64
	ready := make(chan struct{}, 4)
	readJSON := func(c net.Conn) {
		var h [4]byte
		if _, rerr := io.ReadFull(c, h[:]); rerr == nil {
			b := make([]byte, binary.BigEndian.Uint32(h[:]))
			_, _ = io.ReadFull(c, b)
		}
	}
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				var cbuf [37]byte
				if _, rerr := io.ReadFull(c, cbuf[:]); rerr != nil {
					return
				}
				mu.Lock()
				if cookie == "" {
					cookie = string(cbuf[:36])
					rxBytes.Store(0)
					mu.Unlock()
					defer func() { mu.Lock(); cookie = ""; mu.Unlock() }()
					_, _ = c.Write([]byte{9})
					readJSON(c)
					_, _ = c.Write([]byte{10})
					<-ready
					_, _ = c.Write([]byte{1, 2})
					var st [1]byte
					_, _ = io.ReadFull(c, st[:])
					_, _ = c.Write([]byte{13})
					readJSON(c)
					resp, _ := json.Marshal(map[string]any{"server_version": "3.16-mock", "streams": []map[string]any{{"id": 1, "bytes": rxBytes.Load(), "retransmits": 0}}})
					var hdr [4]byte
					binary.BigEndian.PutUint32(hdr[:], uint32(len(resp)))
					_, _ = c.Write(hdr[:])
					_, _ = c.Write(resp)
					_, _ = c.Write([]byte{14})
					_, _ = io.ReadFull(c, st[:])
					return
				}
				isData := string(cbuf[:36]) == cookie
				mu.Unlock()
				if !isData {
					return
				}
				ready <- struct{}{}
				buf := make([]byte, 32*1024)
				for {
					n, rerr := c.Read(buf)
					if n > 0 {
						rxBytes.Add(int64(n))
					}
					if rerr != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func startMockSpeedServer(t *testing.T) *httptest.Server {
	t.Helper()
	payload := make([]byte, 64*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/__down" {
			w.WriteHeader(http.StatusOK)
			if r.URL.Query().Get("bytes") != "0" {
				_, _ = w.Write(payload)
			}
			return
		}
		if r.URL.Path == "/__up" {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestWave2GeoPingIPerf3AndWanSpeedStyles(t *testing.T) {
	t.Parallel()
	ctx, st := context.Background(), openTestStore(t)
	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)

	var sawAuth atomic.Bool
	gpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer gp-secret-token" {
			sawAuth.Store(true)
		}
		if r.Method == http.MethodPost && r.URL.Path == "/measurements" {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"id":"m-1","probesCount":1}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"m-1","status":"finished","results":[{"probe":{"continent":"NA","region":"Northern America","country":"US","city":"NYC","asn":13335,"network":"CF"},"result":{"status":"finished","stats":{"min":8.1,"avg":9.2,"max":11.0,"loss":0},"timings":[{"rtt":9.2}]}}]}`))
	}))
	t.Cleanup(gpSrv.Close)

	iperfPort := startMockIPerf3TCP(t)
	speedSrv := startMockSpeedServer(t)

	d, err := New(Config{
		Version: "test", Guard: guard, Store: st, GlobalpingToken: "gp-secret-token",
		GeoPing:   &geoping.Config{BaseURL: gpSrv.URL, Timeout: 3 * time.Second, PollInterval: 5 * time.Millisecond, HTTPClient: gpSrv.Client()},
		IPerf3:    &iperf3.Config{DialTimeout: 2 * time.Second, MaxDuration: 5 * time.Second},
		SpeedTest: &speedtest.Config{DownloadURL: speedSrv.URL + "/__down", UploadURL: speedSrv.URL + "/__up", ProbeURL: speedSrv.URL + "/__down?bytes=0", HTTPClient: speedSrv.Client()},
	})
	require.NoError(t, err)

	geoOut := assertWave2Styles(t, ctx, d, "geo_ping", map[string]any{"target": "1.1.1.1", "limit": 1})
	assert.True(t, sawAuth.Load())
	assert.NotEmpty(t, geoOut.Whiskers)

	ipOut := assertWave2Styles(t, ctx, d, "iperf3_probe", map[string]any{"target": "127.0.0.1", "port": iperfPort, "duration_seconds": 1})
	assert.Equal(t, "OK", ipOut.Status)

	spOut := assertWave2Styles(t, ctx, d, "wan_speed_test", map[string]any{"duration_seconds": 2, "parallel": 1, "probe_interval_ms": 50})
	assert.Contains(t, spOut.Output, "WAN SPEED & LAG UNDER LOAD")
	assert.Contains(t, spOut.Output, "Lag Grade")
	assert.Contains(t, spOut.Output, "Added Lag")
	assert.Contains(t, spOut.Summary, "lag under load")
	assert.NotContains(t, spOut.Output, "BUFFERBLOAT")
	assert.NotContains(t, spOut.Output, "Bloat Grade")
}

func TestWave2DeadboltBlocksIPerf3AndWanSpeed(t *testing.T) {
	t.Parallel()
	db := security.NewDeadbolt(security.DeadboltConfig{PassHash: security.NormalizePhrase("secret phrase"), TTL: time.Minute})
	d, err := New(Config{Deadbolt: db})
	require.NoError(t, err)

	remoteCtx := transport.WithDoorway(context.Background(), transport.DoorwayRemote)
	for _, tool := range []string{"iperf3_probe", "wan_speed_test"} {
		_, dErr := d.Dispatch(remoteCtx, Request{Tool: tool, Args: map[string]any{"target": "127.0.0.1"}})
		require.ErrorIs(t, dErr, ErrDeadboltLocked, "tool=%s", tool)
	}
}

func TestWave2HTTPPingAssertionsAndTLSMinDays(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("service-healthy-ok"))
	}))
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)
	d, err := New(Config{
		Guard: guard,
		HTTP:  &http_ping.Config{Timeout: 2 * time.Second, Count: 1, TLSConfig: &cryptotls.Config{RootCAs: pool}},
		TLS:   &tls.Config{Timeout: 2 * time.Second, RootCAs: pool},
	})
	require.NoError(t, err)

	passOut, err := d.Dispatch(ctx, Request{
		Tool: "http_ping", SkipDeadbolt: true,
		Args: map[string]any{"url": srv.URL, "expected_status": "200", "body_contains": "healthy", "body_regex": "^service-.*-ok$"},
	})
	require.NoError(t, err)
	assert.Equal(t, "OK", passOut.Status)
	res := passOut.Data.(*http_ping.HTTPPingResponse)
	require.NotNil(t, res.AssertionPassed)
	assert.True(t, *res.AssertionPassed)

	failOut, err := d.Dispatch(ctx, Request{
		Tool: "http_ping", SkipDeadbolt: true,
		Args: map[string]any{"url": srv.URL, "expected_status": "204", "body_contains": "missing"},
	})
	require.NoError(t, err)
	assert.Equal(t, "FAIL", failOut.Status)
	failRes := failOut.Data.(*http_ping.HTTPPingResponse)
	require.NotNil(t, failRes.AssertionPassed)
	assert.False(t, *failRes.AssertionPassed)

	hostPort := strings.TrimPrefix(srv.URL, "https://")
	host, port, _ := net.SplitHostPort(hostPort)
	tlsFail, err := d.Dispatch(ctx, Request{
		Tool: "tls_certificate_check", SkipDeadbolt: true,
		Args: map[string]any{"domain": host, "port": port, "min_tls_days": 30000},
	})
	require.NoError(t, err)
	assert.Equal(t, "FAIL", tlsFail.Status)
	assert.Contains(t, tlsFail.Summary, "min_tls_days")
}

func TestWave2DestinationsAndWatchlistAssertions(t *testing.T) {
	t.Parallel()
	ctx, st := context.Background(), openTestStore(t)
	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready"))
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	d, err := New(Config{
		Store: st, Guard: guard,
		HTTP: &http_ping.Config{Timeout: 2 * time.Second, Count: 1, TLSConfig: &cryptotls.Config{RootCAs: pool}},
	})
	require.NoError(t, err)
	sched, err := cronmon.NewScheduler(&cronmon.SchedulerConfig{Store: st, Runner: d.CronRunner(), Guard: guard})
	require.NoError(t, err)
	d.SetScheduler(sched)

	for _, blocked := range []string{"wan_speed_test", "iperf3_probe"} {
		_, bErr := d.Dispatch(ctx, Request{
			Tool: "manage_saved_destinations", SkipDeadbolt: true,
			Args: map[string]any{"action": "save", "name": "Bad", "target": "127.0.0.1", "default_check": blocked},
		})
		require.ErrorIs(t, bErr, ErrInvalidArgs)
	}

	saveOut, err := d.Dispatch(ctx, Request{
		Tool: "manage_saved_destinations", SkipDeadbolt: true,
		Args: map[string]any{
			"action": "save", "name": "EdgeHealth", "target": srv.URL, "default_check": "http_ping",
			"monitor_enabled": true,
			"assertions":      map[string]any{"node": "edge-1", "http_method": "GET", "expected_status": "200", "body_contains": "ready"},
		},
	})
	require.NoError(t, err)
	saved := saveOut.Data.(*DestinationResult).Item
	require.NotNil(t, saved.Assertions)
	assert.Equal(t, "edge-1", saved.Assertions.Node)

	runOut, err := d.Dispatch(ctx, Request{
		Tool: "manage_saved_destinations", SkipDeadbolt: true,
		Args: map[string]any{"action": "run", "id": saved.ID},
	})
	require.NoError(t, err)
	assert.Equal(t, "OK", runOut.Data.(*DestinationResult).Outcome.Status)

	wl, err := sched.ManageWatchlist(ctx, cronmon.ManageParams{Action: "list"})
	require.NoError(t, err)
	require.Len(t, wl.Items, 1)
	assert.Equal(t, "edge-1", wl.Items[0].Node)
	require.NotNil(t, wl.Items[0].Assertions)
	assert.Equal(t, "200", wl.Items[0].Assertions.ExpectedStatus)

	// Clearing assertions via empty object removes them from SQLite and cronmon watchlist.
	_, err = d.Dispatch(ctx, Request{
		Tool: "manage_saved_destinations", SkipDeadbolt: true,
		Args: map[string]any{"action": "save", "id": saved.ID, "assertions": map[string]any{}},
	})
	require.NoError(t, err)
	got, err := st.GetDestination(ctx, saved.ID)
	require.NoError(t, err)
	assert.Nil(t, got.Assertions)

	wlAfterClear, err := sched.ManageWatchlist(ctx, cronmon.ManageParams{Action: "list"})
	require.NoError(t, err)
	require.Len(t, wlAfterClear.Items, 1)
	assert.Empty(t, wlAfterClear.Items[0].Node)
	assert.Nil(t, wlAfterClear.Items[0].Assertions)

	// manage_cron_watchlist passes node & assertions directly and clears them on "" / null.
	_, err = d.Dispatch(ctx, Request{
		Tool: "manage_cron_watchlist", SkipDeadbolt: true,
		Args: map[string]any{
			"action": "add", "key": "wl-1", "schedule": "*/10 * * * *", "tool": "http_ping",
			"target": srv.URL, "node": "core-1",
			"assertions": map[string]any{"http_method": "HEAD", "expected_status": "200"},
		},
	})
	require.NoError(t, err)
	clearedWL, err := d.Dispatch(ctx, Request{
		Tool: "manage_cron_watchlist", SkipDeadbolt: true,
		Args: map[string]any{"action": "update", "key": "wl-1", "node": "", "assertions": nil},
	})
	require.NoError(t, err)
	wlRes := clearedWL.Data.(*cronmon.ManageResult)
	require.NotNil(t, wlRes.Item)
	assert.Empty(t, wlRes.Item.Node)
	assert.Nil(t, wlRes.Item.Assertions)

	// recipe_diff_http evaluates expected_status and body_contains assertions.
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready"))
	}))
	t.Cleanup(httpSrv.Close)

	diffOK, err := d.Dispatch(ctx, Request{
		Tool: "recipe_diff_http", SkipDeadbolt: true,
		Args: map[string]any{"url": httpSrv.URL, "count": 1, "expected_status": "200", "body_contains": "ready"},
	})
	require.NoError(t, err)
	assert.Equal(t, "OK", diffOK.Status)

	for _, failArgs := range []map[string]any{
		{"url": httpSrv.URL, "count": 1, "expected_status": "503"},
		{"url": httpSrv.URL, "count": 1, "body_contains": "not-present"},
	} {
		diffFail, fErr := d.Dispatch(ctx, Request{Tool: "recipe_diff_http", SkipDeadbolt: true, Args: failArgs})
		require.NoError(t, fErr)
		assert.Equal(t, "FAIL", diffFail.Status)
	}
}
