package dispatch

import (
	"context"
	cryptotls "crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/geoping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/http_ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/iperf3"
	"github.com/FrankXLT/mcp-adv-netutils/internal/ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/tls"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func assertNoSanitizeRejection(t *testing.T, err error, tool string) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	assert.NotContains(t, msg, "forbidden character", "tool=%s", tool)
	assert.NotContains(t, msg, "invalid target", "tool=%s", tool)
	assert.NotContains(t, msg, "invalid domain", "tool=%s", tool)
	assert.NotContains(t, msg, "invalid hostname", "tool=%s", tool)
}

func TestHostSanitizeAllHostOnlyToolsLocalSuccess(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	env := newMockEnv(t)
	iperfPort := startMockIPerf3TCP(t)
	st := openTestStore(t)
	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)
	iperfDisp, err := New(Config{
		Version: "test",
		Guard:   guard,
		Store:   st,
		IPerf3:  &iperf3.Config{DialTimeout: 2 * time.Second, MaxDuration: 5 * time.Second},
	})
	require.NoError(t, err)

	cases := []struct {
		tool       string
		disp       *Dispatcher
		args       map[string]any
		wantTarget string
	}{
		{"local_dns_query", env.disp, map[string]any{"domain": "http://ok.example.com:8080/health?a=1#h", "record_type": "A"}, "ok.example.com"},
		{"remote_dns_query", env.disp, map[string]any{"target": "http://ok.example.com:8080/health?a=1#h", "record_type": "A"}, "ok.example.com"},
		{"whois_query", env.disp, map[string]any{"target": "https://127.0.0.1:8443/docs?x=1#top"}, "127.0.0.1"},
		{"resolve_hostname", env.disp, map[string]any{"hostname": "http://localhost:8080/health?a=1#h", "ip_version": "both"}, "localhost"},
		{"split_dns_audit", env.disp, map[string]any{"domain": "http://split.example.com:8080/health?a=1#h", "record_types": []any{"A"}}, "split.example.com"},
		{"recipe_diff_dns", env.disp, map[string]any{"domain": "http://localhost:8080/health?a=1#h", "record_types": "A"}, "localhost"},
		{"tcp_port_scan", env.disp, map[string]any{"target": "https://127.0.0.1:8443/docs?x=1#top", "ports": env.openTCPPort}, "127.0.0.1"},
		{"snmp_switch_port", env.disp, map[string]any{"target": "https://127.0.0.1:8443/docs?x=1#top", "port": int(env.snmpPort), "version": "2c", "community": "test-ro", "mode": "all", "max_entries": 10}, "127.0.0.1"},
		{"iperf3_probe", iperfDisp, map[string]any{"target": "https://127.0.0.1:8443/docs?x=1#top", "port": iperfPort, "duration_seconds": 1}, "127.0.0.1"},
		{"ping", env.disp, map[string]any{"target": "https://127.0.0.1:8443/docs?x=1#top", "count": 1}, "127.0.0.1"},
		{"recipe_diff_ping", env.disp, map[string]any{"target": "https://127.0.0.1:8443/docs?x=1#top", "gateway": "127.0.0.1", "canary": "127.0.0.1", "count": 1}, "127.0.0.1"},
		{"traceroute", env.disp, map[string]any{"target": "https://127.0.0.1:8443/docs?x=1#top", "max_hops": 1, "timeout_seconds": 1}, "127.0.0.1"},
		{"mtr_path_quality", env.disp, map[string]any{"target": "https://127.0.0.1:8443/docs?x=1#top", "max_hops": 1, "cycles": 1, "timeout_ms": 200}, "127.0.0.1"},
		{"mtu_path_probe", env.disp, map[string]any{"target": "https://127.0.0.1:8443/docs?x=1#top", "min_mtu": 1280, "max_mtu": 1500, "protocol": "udp"}, "127.0.0.1"},
		{"recipe_path_autopsy", env.disp, map[string]any{"target": "https://127.0.0.1:8443/docs?x=1#top", "max_hops": 1, "cycles": 1}, "127.0.0.1"},
		{"recipe_host_card", env.disp, map[string]any{"target": "https://127.0.0.1:8443/docs?x=1#top", "port_preset": env.openTCPPort, "check_snmp": true, "snmp_params": map[string]any{"target": "127.0.0.1", "port": int(env.snmpPort), "version": "2c", "community": "test-ro"}}, "127.0.0.1"},
	}

	for _, tc := range cases {
		out, callErr := tc.disp.Dispatch(ctx, Request{Tool: tc.tool, SkipDeadbolt: true, Args: tc.args})
		assertNoSanitizeRejection(t, callErr, tc.tool)
		if tc.tool == "traceroute" && errors.Is(callErr, exec.ErrNotFound) {
			continue
		}
		require.NoError(t, callErr, "tool=%s", tc.tool)
		assert.Equal(t, tc.wantTarget, out.Target, "tool=%s", tc.tool)
	}
}

func TestHostSanitizeURLAndIPv6ShapesAcrossHostTools(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	env := newMockEnv(t)
	loopbackGuard, err := security.NewTargetGuard([]string{"127.0.0.1/32"}, nil)
	require.NoError(t, err)
	guardedDisp, err := New(Config{
		Version: "test",
		Guard:   loopbackGuard,
		Ping:    &ping.Config{Timeout: 200 * time.Millisecond, Count: 1},
	})
	require.NoError(t, err)

	mockedCases := []struct {
		tool       string
		args       map[string]any
		wantTarget string
	}{
		{"local_dns_query", map[string]any{"domain": "https://127.0.0.1:8443/docs?x=1#top", "record_type": "A"}, "127.0.0.1"},
		{"local_dns_query", map[string]any{"domain": "[2606:4700:4700::1111]:443", "record_type": "A"}, "2606:4700:4700::1111"},
		{"remote_dns_query", map[string]any{"target": "https://127.0.0.1:8443/docs?x=1#top", "record_type": "A"}, "127.0.0.1"},
		{"remote_dns_query", map[string]any{"target": "[2606:4700:4700::1111]:443", "record_type": "A"}, "2606:4700:4700::1111"},
		{"whois_query", map[string]any{"target": "[2606:4700:4700::1111]:443"}, "2606:4700:4700::1111"},
		{"resolve_hostname", map[string]any{"hostname": "https://127.0.0.1:8443/docs?x=1#top", "ip_version": "ipv4"}, "127.0.0.1"},
		{"resolve_hostname", map[string]any{"hostname": "[2606:4700:4700::1111]:443", "ip_version": "ipv6"}, "2606:4700:4700::1111"},
		{"split_dns_audit", map[string]any{"domain": "http://example.com:8080/health?a=1#h", "record_types": []any{"A"}}, "example.com"},
		{"recipe_diff_dns", map[string]any{"domain": "http://example.com:8080/health?a=1#h", "record_types": "A"}, "example.com"},
	}
	for _, tc := range mockedCases {
		out, callErr := env.disp.Dispatch(ctx, Request{Tool: tc.tool, SkipDeadbolt: true, Args: tc.args})
		assertNoSanitizeRejection(t, callErr, tc.tool)
		require.NoError(t, callErr, "tool=%s", tc.tool)
		assert.Equal(t, tc.wantTarget, out.Target, "tool=%s", tc.tool)
	}

	// Verify bracketed IPv6:port is stripped cleanly before TargetGuard allowlist validation
	// across network-probing host-only tools without sending any external packets.
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"tcp_port_scan", map[string]any{"target": "[2606:4700:4700::1111]:443", "ports": "80"}},
		{"snmp_switch_port", map[string]any{"target": "[2606:4700:4700::1111]:443", "port": 161, "version": "2c", "community": "public"}},
		{"iperf3_probe", map[string]any{"target": "[2606:4700:4700::1111]:443", "port": 5201, "duration_seconds": 1}},
		{"ping", map[string]any{"target": "[2606:4700:4700::1111]:443", "count": 1}},
		{"recipe_diff_ping", map[string]any{"target": "[2606:4700:4700::1111]:443", "count": 1}},
		{"traceroute", map[string]any{"target": "[2606:4700:4700::1111]:443", "max_hops": 1, "timeout_seconds": 1}},
		{"mtr_path_quality", map[string]any{"target": "[2606:4700:4700::1111]:443", "max_hops": 1, "cycles": 1}},
		{"mtu_path_probe", map[string]any{"target": "[2606:4700:4700::1111]:443", "min_mtu": 1280, "max_mtu": 1500}},
		{"recipe_path_autopsy", map[string]any{"target": "[2606:4700:4700::1111]:443", "max_hops": 1, "cycles": 1}},
		{"recipe_host_card", map[string]any{"target": "[2606:4700:4700::1111]:443", "port_preset": "80"}},
	} {
		out, callErr := guardedDisp.Dispatch(ctx, Request{Tool: tc.tool, SkipDeadbolt: true, Args: tc.args})
		assertNoSanitizeRejection(t, callErr, tc.tool)
		if callErr == nil {
			assert.Equal(t, "2606:4700:4700::1111", out.Target, "tool=%s", tc.tool)
		}
	}
}

func TestHostSanitizeGeoPingModes(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var mu sync.Mutex
	var captured []map[string]any
	gpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/measurements" {
			var body map[string]any
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			mu.Lock()
			captured = append(captured, body)
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"id":"m-san-1","probesCount":1}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"m-san-1","status":"finished","results":[{"probe":{"continent":"NA","region":"Northern America","country":"US","city":"NYC","asn":13335,"network":"CF"},"result":{"status":"finished","stats":{"min":8.0,"avg":9.0,"max":10.0,"loss":0},"timings":[{"rtt":9.0}]}}]}`))
	}))
	t.Cleanup(gpSrv.Close)

	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)
	d, err := New(Config{
		Version: "test",
		Guard:   guard,
		GeoPing: &geoping.Config{BaseURL: gpSrv.URL, Timeout: 3 * time.Second, PollInterval: 5 * time.Millisecond, HTTPClient: gpSrv.Client()},
	})
	require.NoError(t, err)

	// Non-HTTP mode strips URL/IPv6:port shapes to bare host/IP before validation.
	for _, tc := range []struct {
		rawTarget  string
		geoType    string
		wantTarget string
	}{
		{"[2606:4700:4700::1111]:443", "", "2606:4700:4700::1111"},
		{"https://1.1.1.1:8443/docs?x=1#top", "ping", "1.1.1.1"},
	} {
		out, gErr := d.Dispatch(ctx, Request{
			Tool: "geo_ping", SkipDeadbolt: true,
			Args: map[string]any{"target": tc.rawTarget, "type": tc.geoType, "limit": 1},
		})
		assertNoSanitizeRejection(t, gErr, "geo_ping")
		require.NoError(t, gErr)
		assert.Equal(t, tc.wantTarget, out.Target)
	}

	// Loopback URL is stripped to 127.0.0.1 and rejected by public-only policy, not SanitizeTarget.
	_, denyErr := d.Dispatch(ctx, Request{
		Tool: "geo_ping", SkipDeadbolt: true,
		Args: map[string]any{"target": "https://127.0.0.1:8443/docs?x=1#top", "type": "ping", "limit": 1},
	})
	require.Error(t, denyErr)
	assertNoSanitizeRejection(t, denyErr, "geo_ping")
	assert.ErrorIs(t, denyErr, security.ErrTargetDenied)

	// HTTP mode preserves scheme and path before geoping.Execute.
	httpOut, httpErr := d.Dispatch(ctx, Request{
		Tool: "geo_ping", SkipDeadbolt: true,
		Args: map[string]any{"target": "http://example.com:8080/healthz", "type": "http", "limit": 1},
	})
	require.NoError(t, httpErr)
	assert.Equal(t, "example.com", httpOut.Target)

	// Bare IPv6 literal in HTTP mode is bracketed before URL parsing so default HTTPS works.
	ipv6HTTPOut, ipv6HTTPErr := d.Dispatch(ctx, Request{
		Tool: "geo_ping", SkipDeadbolt: true,
		Args: map[string]any{"target": "2606:4700:4700::1111", "type": "http", "limit": 1},
	})
	require.NoError(t, ipv6HTTPErr)
	assert.Equal(t, "2606:4700:4700::1111", ipv6HTTPOut.Target)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, captured, 4)
	assert.Equal(t, "2606:4700:4700::1111", captured[0]["target"])
	assert.Equal(t, "1.1.1.1", captured[1]["target"])
	httpBody := captured[2]
	assert.Equal(t, "http", httpBody["type"])
	assert.Equal(t, "example.com", httpBody["target"])
	opts, ok := httpBody["measurementOptions"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "HTTP", opts["protocol"])
	assert.Equal(t, float64(8080), opts["port"])
	reqOpts, ok := opts["request"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "/healthz", reqOpts["path"])

	ipv6HTTPBody := captured[3]
	assert.Equal(t, "http", ipv6HTTPBody["type"])
	assert.Equal(t, "2606:4700:4700::1111", ipv6HTTPBody["target"])
	ipv6Opts, ok := ipv6HTTPBody["measurementOptions"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "HTTPS", ipv6Opts["protocol"])
}

func TestHostSanitizeHTTPPingAndDiffHTTPSchemeless(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var mu sync.Mutex
	var seenURIs []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenURIs = append(seenURIs, r.URL.RequestURI())
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)
	d, err := New(Config{
		Version: "test",
		Guard:   guard,
		HTTP:    &http_ping.Config{Timeout: 2 * time.Second, Count: 1, TLSConfig: &cryptotls.Config{RootCAs: pool}},
		TLS:     &tls.Config{Timeout: 2 * time.Second, RootCAs: pool},
	})
	require.NoError(t, err)

	schemeless := strings.TrimPrefix(srv.URL, "https://") + "/healthz?a=1"

	httpOut, err := d.Dispatch(ctx, Request{
		Tool: "http_ping", SkipDeadbolt: true,
		Args: map[string]any{"url": schemeless, "expected_status": "200"},
	})
	require.NoError(t, err)
	assert.Equal(t, "OK", httpOut.Status)

	diffOut, err := d.Dispatch(ctx, Request{
		Tool: "recipe_diff_http", SkipDeadbolt: true,
		Args: map[string]any{"url": schemeless, "count": 1, "expected_status": "200"},
	})
	require.NoError(t, err)
	assert.Equal(t, "OK", diffOut.Status)
	require.NotNil(t, diffOut.TLSHealth)
	assert.True(t, diffOut.TLSHealth.Valid)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, seenURIs, 2)
	assert.Equal(t, "/healthz?a=1", seenURIs[0])
	assert.Equal(t, "/healthz?a=1", seenURIs[1])
}

func TestHostSanitizeTLSCertAndWakeVerifyURL(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	ln6, err6 := net.Listen("tcp6", "[::1]:0")
	var srv6 *httptest.Server
	var port6 int
	if err6 == nil {
		srv6 = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		srv6.Listener = ln6
		srv6.StartTLS()
		t.Cleanup(srv6.Close)
		pool.AddCert(srv6.Certificate())
		_, p6Str, splitErr := net.SplitHostPort(srv6.Listener.Addr().String())
		require.NoError(t, splitErr)
		port6, splitErr = strconv.Atoi(p6Str)
		require.NoError(t, splitErr)
	}

	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)
	d, err := New(Config{
		Version: "test",
		Guard:   guard,
		TLS:     &tls.Config{Timeout: 2 * time.Second, RootCAs: pool},
	})
	require.NoError(t, err)

	addr := strings.TrimPrefix(srv.URL, "https://")
	_, portStr, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	tlsPort, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	// URL normalization + port==0 fallback to URL port.
	tlsOut, tlsErr := d.Dispatch(ctx, Request{
		Tool: "tls_certificate_check", SkipDeadbolt: true,
		Args: map[string]any{"domain": "https://" + addr + "/docs?x=1"},
	})
	assertNoSanitizeRejection(t, tlsErr, "tls_certificate_check")
	require.NoError(t, tlsErr)
	assert.Contains(t, []string{"OK", "WARN"}, tlsOut.Status)
	assert.Equal(t, "127.0.0.1", tlsOut.Target)
	tlsRes, ok := tlsOut.Data.(*tls.CheckResult)
	require.True(t, ok)
	assert.True(t, tlsRes.ChainValid)
	assert.Equal(t, tlsPort, tlsRes.Port)

	// Explicit port takes precedence over URL port when port != 0.
	explicitOut, explicitErr := d.Dispatch(ctx, Request{
		Tool: "tls_certificate_check", SkipDeadbolt: true,
		Args: map[string]any{"domain": "https://127.0.0.1:1/docs?x=1", "port": tlsPort},
	})
	assertNoSanitizeRejection(t, explicitErr, "tls_certificate_check")
	require.NoError(t, explicitErr)
	assert.Contains(t, []string{"OK", "WARN"}, explicitOut.Status)
	explicitRes, ok := explicitOut.Data.(*tls.CheckResult)
	require.True(t, ok)
	assert.True(t, explicitRes.ChainValid)
	assert.Equal(t, tlsPort, explicitRes.Port)

	// Bracketed IPv6 [::1]:<port> with port==0 URL port fallback.
	if srv6 != nil {
		out6, err6 := d.Dispatch(ctx, Request{
			Tool: "tls_certificate_check", SkipDeadbolt: true,
			Args: map[string]any{"domain": srv6.Listener.Addr().String()},
		})
		assertNoSanitizeRejection(t, err6, "tls_certificate_check")
		require.NoError(t, err6)
		assert.Contains(t, []string{"OK", "WARN"}, out6.Status)
		assert.Equal(t, "::1", out6.Target)
		res6, ok := out6.Data.(*tls.CheckResult)
		require.True(t, ok)
		assert.True(t, res6.ChainValid)
		assert.Equal(t, port6, res6.Port)
	} else {
		v4OnlyGuard, gErr := security.NewTargetGuard([]string{"127.0.0.1/32"}, nil)
		require.NoError(t, gErr)
		v4Disp, dErr := New(Config{Version: "test", Guard: v4OnlyGuard, TLS: &tls.Config{Timeout: 2 * time.Second}})
		require.NoError(t, dErr)
		_, err6 := v4Disp.Dispatch(ctx, Request{
			Tool: "tls_certificate_check", SkipDeadbolt: true,
			Args: map[string]any{"domain": "[::1]:8443"},
		})
		require.Error(t, err6)
		assertNoSanitizeRejection(t, err6, "tls_certificate_check")
		assert.ErrorIs(t, err6, security.ErrTargetNotAllowed)
	}

	// recipe_wake_verify normalizes URL targets cleanly without sanitization rejection.
	env := newMockEnv(t)
	udpPort := listenTestUDPPort(t)
	wakeOut, wakeErr := env.disp.Dispatch(ctx, Request{
		Tool: "recipe_wake_verify", SkipDeadbolt: true,
		Args: map[string]any{
			"mac":          "00:00:5E:00:53:42",
			"target":       "http://127.0.0.1:8080/status",
			"broadcast_ip": "127.0.0.1",
			"port":         udpPort,
			"wait_seconds": 1,
			"ports":        env.openTCPPort,
		},
	})
	assertNoSanitizeRejection(t, wakeErr, "recipe_wake_verify")
	require.NoError(t, wakeErr)
	assert.Equal(t, "127.0.0.1", wakeOut.Target)

	allowGuard, err := security.NewTargetGuard([]string{"10.0.0.0/8"}, nil)
	require.NoError(t, err)
	allowDisp, err := New(Config{Version: "test", Guard: allowGuard})
	require.NoError(t, err)
	_, allowErr := allowDisp.Dispatch(ctx, Request{
		Tool: "recipe_wake_verify", SkipDeadbolt: true,
		Args: map[string]any{"mac": "00:00:5E:00:53:42", "target": "http://127.0.0.1:8080/status"},
	})
	require.Error(t, allowErr)
	assertNoSanitizeRejection(t, allowErr, "recipe_wake_verify")
	assert.ErrorIs(t, allowErr, security.ErrTargetNotAllowed)
}

func TestHostSanitizeCIDRNotTruncated(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	env := newMockEnv(t)
	_, callErr := env.disp.Dispatch(ctx, Request{
		Tool: "ping", SkipDeadbolt: true,
		Args: map[string]any{"target": "192.0.2.0/24", "count": 1},
	})
	require.Error(t, callErr)
	assert.ErrorIs(t, callErr, security.ErrTargetInvalid)
	assert.Contains(t, callErr.Error(), "forbidden character")
}
