package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type capturedUpstreamReq struct {
	Path      string
	Query     string
	UserAgent string
	Accept    string
	Cookie    string
	Auth      string
	APIKey    string
}

func TestHandlePulseHappyPath(t *testing.T) {
	var (
		mu       sync.Mutex
		captured []capturedUpstreamReq
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		captured = append(captured, capturedUpstreamReq{
			Path:      r.URL.Path,
			Query:     r.URL.RawQuery,
			UserAgent: r.Header.Get("User-Agent"),
			Accept:    r.Header.Get("Accept"),
			Cookie:    r.Header.Get("Cookie"),
			Auth:      r.Header.Get("Authorization"),
			APIKey:    r.Header.Get("X-Api-Key"),
		})
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/feed":
			assert.Equal(t, "mcp-adv-netutils", r.URL.Query().Get("project"))
			assert.Equal(t, "8", r.URL.Query().Get("limit"))
			items := make([]pulseFeedItem, 0, 9)
			for i := 1; i <= 9; i++ {
				items = append(items, pulseFeedItem{
					ID:          "item-" + strconv.Itoa(i),
					ProjectSlug: "mcp-adv-netutils",
					Kind:        "release",
					Version:     "2.9.0",
					Title:       "Release Highlight " + strconv.Itoa(i),
					Summary:     "Summary " + strconv.Itoa(i),
					URL:         "https://pulse.oaworkbench.org/releases/" + strconv.Itoa(i),
					Pinned:      i == 1,
				})
			}
			_ = json.NewEncoder(w).Encode(pulseUpstreamFeed{Items: items})
		case "/v1/pricing":
			assert.Equal(t, "mcp-adv-netutils", r.URL.Query().Get("project"))
			assert.Equal(t, "2.7.0", r.URL.Query().Get("v"))
			_ = json.NewEncoder(w).Encode(pulseUpstreamPricing{
				CurrentVersion:  "2.7.0",
				LatestVersion:   "2.9.0",
				UpdateAvailable: true,
				ReleasesBehind:  2,
				ChangelogURL:    "https://pulse.oaworkbench.org/mcp-adv-netutils/changelog",
				CheckedAt:       "2026-12-12T14:00:00Z",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	h := &studioHandler{
		version:      "2.7.0",
		pulseBaseURL: ts.URL,
		pulseCache:   newPulseFeedCache(),
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/pulse", http.NoBody)
	req.Header.Set("Cookie", "netutils_session=secret-session-cookie")
	req.Header.Set("Authorization", "Bearer local-secret-token")
	req.Header.Set("X-Api-Key", "local-api-key")

	rec := httptest.NewRecorder()
	h.handlePulse(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp pulseResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "mcp-adv-netutils", resp.ProjectSlug)
	assert.Equal(t, "2.7.0", resp.CurrentVersion)
	assert.Equal(t, "2.9.0", resp.LatestVersion)
	assert.Equal(t, 2, resp.ReleasesBehind)
	assert.True(t, resp.UpdateAvailable)
	assert.Equal(t, "https://pulse.oaworkbench.org/mcp-adv-netutils/changelog", resp.ChangelogURL)
	assert.Equal(t, "2026-12-12T14:00:00Z", resp.CheckedAt)
	assert.False(t, resp.Offline)
	assert.False(t, resp.Stale)
	require.Len(t, resp.Items, 8)
	assert.Equal(t, "item-1", resp.Items[0].ID)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, captured, 4)
	for _, c := range captured {
		assert.Equal(t, "mcp-adv-netutils/2.7.0", c.UserAgent)
		assert.Equal(t, "application/json", c.Accept)
		assert.Empty(t, c.Cookie)
		assert.Empty(t, c.Auth)
		assert.Empty(t, c.APIKey)
	}
}

func TestHandlePulseCacheHitRefreshAndStaleFallback(t *testing.T) {
	var feedCalls atomic.Int32
	var pricingCalls atomic.Int32
	var failUpstream atomic.Bool

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failUpstream.Load() {
			http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/feed":
			n := feedCalls.Add(1)
			_ = json.NewEncoder(w).Encode(pulseUpstreamFeed{
				Items: []pulseFeedItem{{
					ID:      "feed-" + strconv.Itoa(int(n)),
					Version: "2.8.0",
					Title:   "Cached Release " + strconv.Itoa(int(n)),
				}},
			})
		case "/v1/pricing":
			pricingCalls.Add(1)
			_ = json.NewEncoder(w).Encode(pulseUpstreamPricing{
				CurrentVersion: "2.7.0",
				LatestVersion:  "2.8.0",
				ReleasesBehind: 1,
				CheckedAt:      "2026-12-12T14:05:00Z",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	h := &studioHandler{
		version:      "2.7.0",
		pulseBaseURL: ts.URL,
		pulseCache:   newPulseFeedCache(),
	}

	// First call populates the 5-minute cache.
	fetchPulsePath(t, http.HandlerFunc(h.handlePulse), "/api/pulse")
	assert.Equal(t, int32(1), feedCalls.Load())
	assert.Equal(t, int32(1), pricingCalls.Load())

	// Second call hits memory cache without contacting upstream.
	cachedResp := fetchPulsePath(t, http.HandlerFunc(h.handlePulse), "/api/pulse")
	assert.Equal(t, int32(1), feedCalls.Load())
	assert.Equal(t, int32(1), pricingCalls.Load())
	assert.True(t, cachedResp.UpdateAvailable)
	assert.False(t, cachedResp.Offline)
	assert.False(t, cachedResp.Stale)
	require.Len(t, cachedResp.Items, 1)
	assert.Equal(t, "feed-1", cachedResp.Items[0].ID)

	// ?refresh=1 bypasses the 5-minute memory cache.
	refreshedResp := fetchPulsePath(t, http.HandlerFunc(h.handlePulse), "/api/pulse?refresh=1")
	assert.Equal(t, int32(2), feedCalls.Load())
	assert.Equal(t, int32(2), pricingCalls.Load())
	require.Len(t, refreshedResp.Items, 1)
	assert.Equal(t, "feed-2", refreshedResp.Items[0].ID)

	// Upstream failure after cache warm returns 200 OK with offline=true, stale=true, and prior cached items.
	failUpstream.Store(true)
	staleResp := fetchPulsePath(t, http.HandlerFunc(h.handlePulse), "/api/pulse?refresh=1")
	assert.True(t, staleResp.Offline)
	assert.True(t, staleResp.Stale)
	require.Len(t, staleResp.Items, 1)
	assert.Equal(t, "feed-2", staleResp.Items[0].ID)
}

func TestHandlePulseOfflineFallbacks(t *testing.T) {
	tests := []struct {
		name          string
		clientTimeout time.Duration
		handler       http.HandlerFunc
	}{
		{
			name:          "slow_timeout",
			clientTimeout: 25 * time.Millisecond,
			handler: func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-time.After(150 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
				w.WriteHeader(http.StatusOK)
			},
		},
		{
			name:          "non_2xx",
			clientTimeout: pulseHTTPTimeout,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "bad gateway", http.StatusBadGateway)
			},
		},
		{
			name:          "invalid_json",
			clientTimeout: pulseHTTPTimeout,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte("{invalid-json"))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(tc.handler)
			defer ts.Close()

			cache := newPulseFeedCache()
			cache.client = &http.Client{Timeout: tc.clientTimeout}
			h := &studioHandler{
				version:      "2.7.0",
				pulseBaseURL: ts.URL,
				pulseCache:   cache,
			}

			rec := httptest.NewRecorder()
			h.handlePulse(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/pulse", http.NoBody))
			require.Equal(t, http.StatusOK, rec.Code)

			var resp pulseResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			assert.True(t, resp.Offline)
			assert.False(t, resp.Stale)
			assert.Equal(t, "2.7.0", resp.CurrentVersion)
			assert.Equal(t, "2.7.0", resp.LatestVersion)
			assert.Equal(t, 0, resp.ReleasesBehind)
			assert.False(t, resp.UpdateAvailable)
			require.Len(t, resp.Items, 2)
			assert.Equal(t, "2.7.0", resp.Items[0].Version)
			assert.Equal(t, "2.6.0", resp.Items[1].Version)
		})
	}
}

func TestHandlePulseReadableWhenDeadboltLocked(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/feed":
			_ = json.NewEncoder(w).Encode(pulseUpstreamFeed{
				Items: []pulseFeedItem{
					{ID: "rel-1", Version: "2.7.0", Title: "Public Release 2.7.0", Summary: "Public summary"},
					{ID: "rel-2", Version: "2.6.0", Title: "Public Release 2.6.0", Summary: "Passkeys and Trusted IPs"},
				},
			})
		case "/v1/pricing":
			_ = json.NewEncoder(w).Encode(pulseUpstreamPricing{
				CurrentVersion:  "2.7.0",
				LatestVersion:   "2.7.0",
				UpdateAvailable: false,
				ReleasesBehind:  0,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	db := security.NewDeadbolt(security.DeadboltConfig{
		PassHash: security.NormalizePhrase("correct-horse-battery-staple"),
		TTL:      5 * time.Minute,
	})
	require.True(t, db.IsEnabled())

	h := &studioHandler{
		version:      "2.7.0",
		deadbolt:     db,
		pulseBaseURL: ts.URL,
		pulseCache:   newPulseFeedCache(),
	}

	// No session cookie present (Deadbolt locked).
	rec := httptest.NewRecorder()
	h.handlePulse(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/pulse", http.NoBody))
	require.Equal(t, http.StatusOK, rec.Code)

	var resp pulseResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.False(t, resp.Offline)
	require.Len(t, resp.Items, 2)
	assert.Equal(t, "Public Release 2.7.0", resp.Items[0].Title)
	assert.Equal(t, "Public summary", resp.Items[0].Summary)
}

func TestHandlePulseMethodNotAllowed(t *testing.T) {
	h := &studioHandler{
		version:    "2.7.0",
		pulseCache: newPulseFeedCache(),
	}
	rec := httptest.NewRecorder()
	h.handlePulse(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/pulse", http.NoBody))

	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	assert.Equal(t, http.MethodGet, rec.Header().Get("Allow"))
}

func TestHandlePulseRefreshIgnoredWhenLocked(t *testing.T) {
	var upstreamCalls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/feed":
			_ = json.NewEncoder(w).Encode(pulseUpstreamFeed{
				Items: []pulseFeedItem{{ID: "rel-locked", Version: "2.7.0", Title: "Cached Release"}},
			})
		case "/v1/pricing":
			_ = json.NewEncoder(w).Encode(pulseUpstreamPricing{CurrentVersion: "2.7.0", LatestVersion: "2.7.0"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	db := security.NewDeadbolt(security.DeadboltConfig{
		PassHash: security.NormalizePhrase("correct-horse-battery-staple"),
		TTL:      5 * time.Minute,
	})
	require.True(t, db.IsEnabled())

	h := &studioHandler{
		version:      "2.7.0",
		deadbolt:     db,
		pulseBaseURL: ts.URL,
		pulseCache:   newPulseFeedCache(),
	}

	// Prime cache with initial public fetch.
	fetchPulsePath(t, http.HandlerFunc(h.handlePulse), "/api/pulse")
	assert.Equal(t, int32(4), upstreamCalls.Load())

	// Unauthenticated ?refresh=1 while locked must hit cache and NOT re-fetch upstream.
	fetchPulsePath(t, http.HandlerFunc(h.handlePulse), "/api/pulse?refresh=1")
	assert.Equal(t, int32(4), upstreamCalls.Load())
}

func fetchPulsePath(t *testing.T, handler http.Handler, target string) pulseResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody))
	require.Equal(t, http.StatusOK, rec.Code)
	var resp pulseResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp
}

func newPulseTestServer(t *testing.T, calls *atomic.Int32, extra http.HandlerFunc) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls != nil {
			calls.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/feed":
			_ = json.NewEncoder(w).Encode(pulseUpstreamFeed{Items: []pulseFeedItem{{ID: "rel-1", Version: "2.9.0", Title: "Release 2.9.0"}}})
		case "/v1/pricing":
			_ = json.NewEncoder(w).Encode(pulseUpstreamPricing{CurrentVersion: "2.7.0", LatestVersion: "2.9.0", ReleasesBehind: 2})
		default:
			if extra != nil {
				extra(w, r)
				return
			}
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

func TestHandlePulseMetricsAndPipelinePayloads(t *testing.T) {
	ts := newPulseTestServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/metrics/public" {
			_ = json.NewEncoder(w).Encode(map[string]any{"metrics": []pulseMetricItem{{MetricKey: "stars", Pillar: "projects", BucketDate: "2026-12-12", MetricValue: 42}}})
			return
		}
		_ = json.NewEncoder(w).Encode(pulseUpstreamPipeline{
			SchemaVersion: "1.0", GeneratedAt: "2026-12-12T15:00:00Z", Summary: pulsePipelineCounts{TotalNodes: 4, Passing: 3, MirrorLag: 1},
			DAGs: []pulsePipelineDAG{{DAGID: "release-dag", OverallStatus: "passing", Nodes: []pulsePipelineNode{
				{NodeID: "github-release", Status: "passing", Version: "2.9.0", Environments: []pulsePipelineEnvironment{{EnvironmentName: "github-release", DriftStatus: "synced", LastProbedAt: "2026-12-12T15:00:00Z"}}},
				{NodeID: "ghcr-image", Status: "mirror_lag", Version: "2.8.0"}, {NodeID: "mcp-registry", Status: "passing", Version: "2.9.0"}, {NodeID: "oaw-pages", Status: "passing", Version: "2.9.0"},
			}}},
		})
	})
	h := &studioHandler{version: "2.7.0", pulseBaseURL: ts.URL, pulseCache: newPulseFeedCache()}
	resp := fetchPulsePath(t, http.HandlerFunc(h.handlePulse), "/api/pulse")
	assert.True(t, resp.MetricsAvailable)
	require.Len(t, resp.Metrics, 1)
	assert.Equal(t, "stars", resp.Metrics[0].MetricKey)
	assert.Equal(t, float64(42), resp.Metrics[0].MetricValue)
	assert.True(t, resp.PipelineAvailable)
	require.NotNil(t, resp.Pipeline)
	assert.Equal(t, "mirror_lag", resp.Pipeline.OverallStatus)
	assert.Equal(t, []int{3, 1}, []int{resp.Pipeline.Passing, resp.Pipeline.MirrorLag})
	require.Len(t, resp.Channels, 4)
	assert.Equal(t, []string{"synced", "mirror_lag", "passing", "passing"}, []string{resp.Channels[0].Status, resp.Channels[1].Status, resp.Channels[2].Status, resp.Channels[3].Status})
}

func TestHandlePulsePartialUpstreamFailure(t *testing.T) {
	ts := newPulseTestServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/pipelines/status" {
			http.Error(w, "pipeline error", http.StatusInternalServerError)
			return
		}
		http.NotFound(w, r)
	})
	h := &studioHandler{version: "2.7.0", pulseBaseURL: ts.URL, pulseCache: newPulseFeedCache()}
	resp := fetchPulsePath(t, http.HandlerFunc(h.handlePulse), "/api/pulse")
	assert.False(t, resp.Offline)
	assert.False(t, resp.MetricsAvailable)
	assert.Empty(t, resp.Metrics)
	assert.False(t, resp.PipelineAvailable)
	assert.Nil(t, resp.Pipeline)
	require.Len(t, resp.Channels, 4)
	assert.Equal(t, "unknown", resp.Channels[0].Status)
}

func TestHandlePulseCachedTelemetryOptInLiveUpdate(t *testing.T) {
	var upstreamCalls atomic.Int32
	ts := newPulseTestServer(t, &upstreamCalls, nil)
	st, err := store.Open(t.Context(), ":memory:", 8)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	db := security.NewDeadbolt(security.DeadboltConfig{PassHash: security.NormalizePhrase("alpha bravo charlie"), TTL: 5 * time.Minute})
	handler, err := NewHandler(Config{Version: "2.7.0", Store: st, Deadbolt: db, PulseBaseURL: ts.URL})
	require.NoError(t, err)

	unlockRec := httptest.NewRecorder()
	handler.ServeHTTP(unlockRec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/unlock", strings.NewReader(`{"passphrase":"alpha bravo charlie"}`)))
	require.Equal(t, http.StatusOK, unlockRec.Code)
	res := unlockRec.Result()
	cookies := res.Cookies()
	_ = res.Body.Close()

	assert.False(t, fetchPulsePath(t, handler, "/api/pulse").TelemetryOptIn)
	assert.Equal(t, int32(4), upstreamCalls.Load())

	patchReq := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/api/profile", strings.NewReader(`{"telemetry_opt_in":true}`))
	for _, c := range cookies {
		patchReq.AddCookie(c)
	}
	patchRec := httptest.NewRecorder()
	handler.ServeHTTP(patchRec, patchReq)
	require.Equal(t, http.StatusOK, patchRec.Code)
	assert.True(t, fetchPulsePath(t, handler, "/api/pulse").TelemetryOptIn)
	assert.Equal(t, int32(4), upstreamCalls.Load())
}
