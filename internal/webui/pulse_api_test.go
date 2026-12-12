package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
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
	require.Len(t, captured, 2)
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
	rec1 := httptest.NewRecorder()
	h.handlePulse(rec1, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/pulse", http.NoBody))
	require.Equal(t, http.StatusOK, rec1.Code)
	assert.Equal(t, int32(1), feedCalls.Load())
	assert.Equal(t, int32(1), pricingCalls.Load())

	// Second call hits memory cache without contacting upstream.
	rec2 := httptest.NewRecorder()
	h.handlePulse(rec2, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/pulse", http.NoBody))
	require.Equal(t, http.StatusOK, rec2.Code)
	assert.Equal(t, int32(1), feedCalls.Load())
	assert.Equal(t, int32(1), pricingCalls.Load())

	var cachedResp pulseResponse
	require.NoError(t, json.Unmarshal(rec2.Body.Bytes(), &cachedResp))
	assert.True(t, cachedResp.UpdateAvailable)
	assert.False(t, cachedResp.Offline)
	assert.False(t, cachedResp.Stale)
	require.Len(t, cachedResp.Items, 1)
	assert.Equal(t, "feed-1", cachedResp.Items[0].ID)

	// ?refresh=1 bypasses the 5-minute memory cache.
	rec3 := httptest.NewRecorder()
	h.handlePulse(rec3, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/pulse?refresh=1", http.NoBody))
	require.Equal(t, http.StatusOK, rec3.Code)
	assert.Equal(t, int32(2), feedCalls.Load())
	assert.Equal(t, int32(2), pricingCalls.Load())

	var refreshedResp pulseResponse
	require.NoError(t, json.Unmarshal(rec3.Body.Bytes(), &refreshedResp))
	require.Len(t, refreshedResp.Items, 1)
	assert.Equal(t, "feed-2", refreshedResp.Items[0].ID)

	// Upstream failure after cache warm returns 200 OK with offline=true, stale=true, and prior cached items.
	failUpstream.Store(true)
	rec4 := httptest.NewRecorder()
	h.handlePulse(rec4, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/pulse?refresh=1", http.NoBody))
	require.Equal(t, http.StatusOK, rec4.Code)

	var staleResp pulseResponse
	require.NoError(t, json.Unmarshal(rec4.Body.Bytes(), &staleResp))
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
	rec1 := httptest.NewRecorder()
	h.handlePulse(rec1, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/pulse", http.NoBody))
	require.Equal(t, http.StatusOK, rec1.Code)
	assert.Equal(t, int32(2), upstreamCalls.Load())

	// Unauthenticated ?refresh=1 while locked must hit cache and NOT re-fetch upstream.
	rec2 := httptest.NewRecorder()
	h.handlePulse(rec2, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/pulse?refresh=1", http.NoBody))
	require.Equal(t, http.StatusOK, rec2.Code)
	assert.Equal(t, int32(2), upstreamCalls.Load())
}
