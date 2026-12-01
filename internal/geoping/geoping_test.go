package geoping_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/geoping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newMockServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *geoping.Config) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv, &geoping.Config{
		BaseURL:      srv.URL,
		Timeout:      5 * time.Second,
		PollInterval: 5 * time.Millisecond,
		HTTPClient:   srv.Client(),
	}
}

func TestExecute_PingPollAndNoAuth(t *testing.T) {
	t.Parallel()
	var polls atomic.Int32
	_, cfg := newMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Get("Authorization"))
		if r.Method == http.MethodPost && r.URL.Path == "/measurements" {
			var body map[string]any
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			assert.Equal(t, "ping", body["type"])
			assert.Equal(t, "1.1.1.1", body["target"])
			assert.Equal(t, float64(6), body["limit"])
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"id":"m-ping-1","probesCount":2}`))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/measurements/m-ping-1" {
			if polls.Add(1) == 1 {
				_, _ = w.Write([]byte(`{"id":"m-ping-1","status":"in-progress","results":[]}`))
				return
			}
			_, _ = w.Write([]byte(`{"id":"m-ping-1","status":"finished","results":[
				{"probe":{"continent":"NA","region":"Northern America","country":"US","city":"New York","asn":13335,"network":"Cloudflare"},"result":{"status":"finished","stats":{"min":10.2,"avg":12.4,"max":15.1,"loss":0,"total":3,"rcv":3},"timings":[{"ttl":56,"rtt":12.4}]}},
				{"probe":{"continent":"EU","region":"Western Europe","country":"DE","city":"Frankfurt","asn":3320,"network":"DTAG"},"result":{"status":"finished","stats":{"min":20.0,"avg":22.0,"max":25.0,"loss":50,"total":2,"rcv":1},"timings":[{"ttl":54,"rtt":22.0}]}}
			]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})

	res, err := geoping.Execute(context.Background(), geoping.Params{Target: "1.1.1.1"}, cfg)
	require.NoError(t, err)
	assert.Equal(t, "ping", res.Type)
	assert.Equal(t, "world", res.Region)
	assert.Equal(t, "m-ping-1", res.MeasurementID)
	assert.False(t, res.Authenticated)
	assert.Equal(t, 2, res.ProbeCount)
	assert.Equal(t, 2, res.ReachableCount)
	assert.Equal(t, "WARN", res.Status)
	assert.Equal(t, 17.2, res.AvgRTTMS)
	assert.Equal(t, 10.2, res.MinRTTMS)
	assert.Equal(t, 25.0, res.MaxRTTMS)
	assert.Equal(t, "OK", res.Probes[0].Status)
	assert.Equal(t, "WARN", res.Probes[1].Status)
	assert.Equal(t, int32(2), polls.Load())
}

func TestExecute_HTTPMeasurement(t *testing.T) {
	t.Parallel()
	_, cfg := newMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var body map[string]any
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			assert.Equal(t, "http", body["type"])
			assert.Equal(t, "1.1.1.1", body["target"])
			opts := body["measurementOptions"].(map[string]any)
			assert.Equal(t, "HTTPS", opts["protocol"])
			assert.Equal(t, float64(8443), opts["port"])
			reqOpts := opts["request"].(map[string]any)
			assert.Equal(t, "/health?ok=1", reqOpts["path"])
			_, _ = w.Write([]byte(`{"id":"m-http-1"}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"m-http-1","status":"finished","results":[
			{"probe":{"region":"Northern America","country":"US","city":"Ashburn"},"result":{"status":"finished","statusCode":200,"statusCodeName":"OK","timings":{"total":84.5,"firstByte":41.2}}},
			{"probe":{"region":"Eastern Asia","country":"JP","city":"Tokyo"},"result":{"status":"finished","statusCode":503,"statusCodeName":"Service Unavailable","timings":{"total":120.0,"firstByte":110.0}}}
		]}`))
	})

	res, err := geoping.Execute(context.Background(), geoping.Params{
		Target: "https://1.1.1.1:8443/health?ok=1",
		Type:   "http",
		Limit:  2,
	}, cfg)
	require.NoError(t, err)
	assert.Equal(t, "WARN", res.Status)
	assert.Equal(t, 2, res.ProbeCount)
	assert.Equal(t, 1, res.ReachableCount)
	assert.Equal(t, 200, res.Probes[0].HTTPStatus)
	assert.Equal(t, 41.2, res.Probes[0].TTFBMS)
	assert.Equal(t, "OK", res.Probes[0].Status)
	assert.Equal(t, "FAIL", res.Probes[1].Status)
	assert.Equal(t, "Service Unavailable", res.Probes[1].Error)
}

func TestExecute_DNSAndTraceroute(t *testing.T) {
	t.Parallel()
	t.Run("dns", func(t *testing.T) {
		t.Parallel()
		_, cfg := newMockServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				var body map[string]any
				require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
				opts := body["measurementOptions"].(map[string]any)
				assert.Equal(t, "AAAA", opts["query"].(map[string]any)["type"])
				_, _ = w.Write([]byte(`{"id":"m-dns-1"}`))
				return
			}
			_, _ = w.Write([]byte(`{"id":"m-dns-1","status":"finished","results":[
				{"probe":{"region":"Western Europe","country":"NL"},"result":{"status":"finished","statusCode":0,"statusCodeName":"NOERROR","timings":{"total":9.4},"answers":[{"type":"AAAA","value":"2606:4700:4700::1111"}]}}
			]}`))
		})
		res, err := geoping.Execute(context.Background(), geoping.Params{
			Target:     "1.1.1.1",
			Type:       "dns",
			RecordType: "aaaa",
		}, cfg)
		require.NoError(t, err)
		assert.Equal(t, "OK", res.Status)
		assert.Equal(t, []string{"AAAA 2606:4700:4700::1111"}, res.Probes[0].DNSAnswers)
	})

	t.Run("traceroute", func(t *testing.T) {
		t.Parallel()
		_, cfg := newMockServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				_, _ = w.Write([]byte(`{"id":"m-trace-1"}`))
				return
			}
			_, _ = w.Write([]byte(`{"id":"m-trace-1","status":"finished","results":[
				{"probe":{"region":"Northern America","country":"US"},"result":{"status":"finished","hops":[
					{"resolvedHostname":"gw.local","resolvedAddress":"198.51.100.1","timings":[{"rtt":1.5},{"rtt":2.5}]},
					{"resolvedHostname":"","resolvedAddress":"","timings":[]},
					{"resolvedHostname":"one.one.one.one","resolvedAddress":"1.1.1.1","timings":[{"rtt":10.0},{"rtt":12.0}]}
				]}}
			]}`))
		})
		res, err := geoping.Execute(context.Background(), geoping.Params{Target: "1.1.1.1", Type: "traceroute"}, cfg)
		require.NoError(t, err)
		assert.Equal(t, "OK", res.Status)
		require.Len(t, res.Probes[0].Hops, 3)
		assert.Equal(t, 2.0, res.Probes[0].Hops[0].AvgRTTMS)
		assert.Equal(t, 100.0, res.Probes[0].Hops[1].LossPct)
		assert.Equal(t, 11.0, res.Probes[0].AvgRTTMS)
	})
}

func TestExecute_TokenAuthAndRedactionAndErrors(t *testing.T) {
	t.Parallel()
	const secret = "gp_tok_super_secret_12345"

	t.Run("auth header and 429 rate limit", func(t *testing.T) {
		t.Parallel()
		_, cfg := newMockServer(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "Bearer "+secret, r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"message":"rate limited for ` + secret + `"}}`))
		})
		cfg.Token = secret
		_, err := geoping.Execute(context.Background(), geoping.Params{Target: "1.1.1.1"}, cfg)
		require.Error(t, err)
		assert.ErrorIs(t, err, geoping.ErrRateLimited)
		assert.Contains(t, err.Error(), "GLOBALPING_TOKEN")
		assert.NotContains(t, err.Error(), secret)
		assert.Contains(t, err.Error(), "[REDACTED]")
	})

	t.Run("authenticated success", func(t *testing.T) {
		t.Parallel()
		_, cfg := newMockServer(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "Bearer "+secret, r.Header.Get("Authorization"))
			if r.Method == http.MethodPost {
				_, _ = w.Write([]byte(`{"id":"m-auth-1"}`))
				return
			}
			_, _ = w.Write([]byte(`{"id":"m-auth-1","status":"finished","results":[{"probe":{"region":"Europe","country":"GB"},"result":{"status":"finished","stats":{"min":5,"avg":6,"max":7,"loss":0,"total":3,"rcv":3}}}]}`))
		})
		cfg.Token = secret
		res, err := geoping.Execute(context.Background(), geoping.Params{Target: "1.1.1.1"}, cfg)
		require.NoError(t, err)
		assert.True(t, res.Authenticated)
		rawJSON, err := json.Marshal(res)
		require.NoError(t, err)
		assert.NotContains(t, string(rawJSON), secret)
	})

	t.Run("offline unreachable error", func(t *testing.T) {
		t.Parallel()
		srv, cfg := newMockServer(t, func(w http.ResponseWriter, _ *http.Request) {})
		srv.Close()
		_, err := geoping.Execute(context.Background(), geoping.Params{Target: "1.1.1.1"}, cfg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unreachable")
	})
}

func TestExecute_SafetyBlocksBeforeDialing(t *testing.T) {
	t.Parallel()
	var dialed atomic.Bool
	_, cfg := newMockServer(t, func(w http.ResponseWriter, _ *http.Request) {
		dialed.Store(true)
		w.WriteHeader(http.StatusOK)
	})

	blocked := []struct {
		target string
		mType  string
	}{
		{"10.0.0.1", "ping"},
		{"172.16.5.4", "ping"},
		{"192.168.1.1", "ping"},
		{"127.0.0.1", "ping"},
		{"169.254.169.254", "ping"},
		{"100.64.0.1", "ping"},
		{"::1", "ping"},
		{"fc00::1", "ping"},
		{"fe80::1", "ping"},
		{"224.0.0.1", "ping"},
		{"localhost", "ping"},
		{"nas.local", "ping"},
		{"printer.lan", "ping"},
		{"db.internal", "ping"},
		{"router.home.arpa", "ping"},
		{"http://169.254.169.254/latest/meta-data/", "http"},
		{"https://localhost:8443/admin", "http"},
	}

	for _, tc := range blocked {
		_, err := geoping.Execute(context.Background(), geoping.Params{Target: tc.target, Type: tc.mType}, cfg)
		require.Error(t, err, "expected target %q to be blocked", tc.target)
		assert.Contains(t, err.Error(), "geo_ping targets public internet endpoints only", tc.target)
	}
	assert.False(t, dialed.Load(), "Globalping API must never be dialed for blocked targets")
}

func TestExecute_OfflineLocalDNSAllowsPublicDomain(t *testing.T) {
	t.Parallel()
	_, cfg := newMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_, _ = w.Write([]byte(`{"id":"m-dns-off"}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"m-dns-off","status":"finished","results":[]}`))
	})
	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)
	cfg.Guard = guard

	// A non-existent public TLD triggers *net.DNSError locally; geoping must allow it to proceed to Globalping.
	res, err := geoping.Execute(context.Background(), geoping.Params{Target: "offline-dns-check.invalid"}, cfg)
	require.NoError(t, err)
	assert.Equal(t, "FAIL", res.Status)
	assert.Equal(t, []string{"no probes returned results"}, res.Notes)
}

func TestExecute_OfflineLocalDNSRejectedWithAllowlist(t *testing.T) {
	t.Parallel()
	var dialed atomic.Bool
	_, cfg := newMockServer(t, func(w http.ResponseWriter, _ *http.Request) {
		dialed.Store(true)
		w.WriteHeader(http.StatusOK)
	})
	guard, err := security.NewTargetGuard([]string{"1.1.1.1/32"}, nil)
	require.NoError(t, err)
	cfg.Guard = guard

	_, err = geoping.Execute(context.Background(), geoping.Params{Target: "offline-dns-check.invalid"}, cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "geo_ping targets public internet endpoints only")
	assert.False(t, dialed.Load(), "Globalping API must never be dialed when allowlist DNS resolution fails")
}

func TestExecute_RegionPresetsAndLocations(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		region   string
		locs     []string
		expected []map[string]any
	}{
		{
			name:   "world default",
			region: "",
			expected: []map[string]any{
				{"magic": "North America"}, {"magic": "Europe"}, {"magic": "Asia"},
				{"magic": "South America"}, {"magic": "Oceania"},
			},
		},
		{
			name:     "asia-pacific",
			region:   "Asia-Pacific",
			expected: []map[string]any{{"magic": "Asia"}, {"magic": "Oceania"}},
		},
		{
			name:     "comma plus countries and asn",
			region:   "US+DE,AS13335,London",
			expected: []map[string]any{{"country": "US"}, {"country": "DE"}, {"asn": float64(13335)}, {"magic": "London"}},
		},
		{
			name:     "explicit locations slice",
			locs:     []string{"FR", "AS15169"},
			expected: []map[string]any{{"country": "FR"}, {"asn": float64(15169)}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var gotLocs []map[string]any
			_, cfg := newMockServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					var body struct {
						Locations []map[string]any `json:"locations"`
					}
					require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
					gotLocs = body.Locations
					_, _ = w.Write([]byte(`{"id":"m-loc-1"}`))
					return
				}
				_, _ = w.Write([]byte(`{"id":"m-loc-1","status":"finished","results":[]}`))
			})
			_, err := geoping.Execute(context.Background(), geoping.Params{
				Target:    "1.1.1.1",
				Region:    tc.region,
				Locations: tc.locs,
			}, cfg)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, gotLocs)
		})
	}
}

func TestExecute_ContextCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	_, cfg := newMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_, _ = w.Write([]byte(`{"id":"m-cancel-1"}`))
			return
		}
		cancel()
		_, _ = w.Write([]byte(`{"id":"m-cancel-1","status":"in-progress","results":[]}`))
	})
	cfg.PollInterval = 50 * time.Millisecond

	_, err := geoping.Execute(ctx, geoping.Params{Target: "1.1.1.1"}, cfg)
	require.Error(t, err)
	assert.True(t, errors.Is(err, context.Canceled))
}
