package webui_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/cronmon"
	"github.com/FrankXLT/mcp-adv-netutils/internal/dispatch"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
	"github.com/FrankXLT/mcp-adv-netutils/internal/webui"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDestinationsDeadboltEnforcement(t *testing.T) {
	t.Parallel()
	deps := newTestStudio(t, "alpha bravo charlie")

	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodGet, "/api/destinations", ""},
		{http.MethodPost, "/api/destinations", `{"name":"GW","target":"127.0.0.1"}`},
		{http.MethodPut, "/api/destinations/dest-1", `{"name":"GW","target":"127.0.0.1"}`},
		{http.MethodDelete, "/api/destinations/dest-1", ""},
		{http.MethodPost, "/api/destinations/dest-1/run", `{}`},
		{http.MethodPost, "/api/scan-pinned", `{}`},
	} {
		rr := doReq(t, deps.handler, tc.method, tc.path, tc.body)
		assert.Equal(t, http.StatusUnauthorized, rr.Code, "%s %s", tc.method, tc.path)
		assert.Equal(t, map[string]any{"locked": true, "error": "operator studio locked"}, decodeMap(t, rr))
	}

	unlock := doReq(t, deps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"alpha bravo charlie"}`)
	require.Equal(t, http.StatusOK, unlock.Code)
	cookie := findCookie(t, unlock, "netutils_session")
	require.NotNil(t, cookie)

	listOK := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/destinations", "", []*http.Cookie{cookie})
	require.Equal(t, http.StatusOK, listOK.Code)
	assert.Equal(t, []any{}, decodeMap(t, listOK)["destinations"])
}

func TestDestinationsCRUDValidationAndMonitorSync(t *testing.T) {
	t.Parallel()
	deps := newTestStudio(t, "")

	// Empty list returns [] (not null).
	emptyList := doReq(t, deps.handler, http.MethodGet, "/api/destinations", "")
	require.Equal(t, http.StatusOK, emptyList.Code)
	assert.Equal(t, []any{}, decodeMap(t, emptyList)["destinations"])

	// Validation errors -> 400 Bad Request.
	missingFields := doReq(t, deps.handler, http.MethodPost, "/api/destinations", `{"name":"OnlyName"}`)
	assert.Equal(t, http.StatusBadRequest, missingFields.Code)

	ssrfBlocked := doReq(t, deps.handler, http.MethodPost, "/api/destinations", `{"name":"Meta","target":"169.254.169.254"}`)
	assert.Equal(t, http.StatusBadRequest, ssrfBlocked.Code)

	badCheck := doReq(t, deps.handler, http.MethodPost, "/api/destinations", `{"name":"BadCheck","target":"127.0.0.1","default_check":"unlock_netutils"}`)
	assert.Equal(t, http.StatusBadRequest, badCheck.Code)

	// 404 on unknown IDs.
	delMissing := doReq(t, deps.handler, http.MethodDelete, "/api/destinations/dest-does-not-exist", "")
	assert.Equal(t, http.StatusNotFound, delMissing.Code)

	runMissing := doReq(t, deps.handler, http.MethodPost, "/api/destinations/dest-does-not-exist/run", `{}`)
	assert.Equal(t, http.StatusNotFound, runMissing.Code)

	// Create with monitor_enabled=true and verify cron scheduler sync.
	createResp := doReq(t, deps.handler, http.MethodPost, "/api/destinations", `{
		"name":"Core Switch","target":"192.0.2.10","category":"Core",
		"mac":"00:00:5E:00:53:10","default_check":"mac_vendor_lookup",
		"pinned":true,"monitor_enabled":true,"monitor_schedule":"*/10 * * * *"
	}`)
	require.Equal(t, http.StatusOK, createResp.Code, "body=%s", createResp.Body.String())
	var saved struct {
		Item         store.SavedDestination   `json:"item"`
		Destinations []store.SavedDestination `json:"destinations"`
	}
	require.NoError(t, json.Unmarshal(createResp.Body.Bytes(), &saved))
	require.NotEmpty(t, saved.Item.ID)
	assert.Equal(t, "Core Switch", saved.Item.Name)
	assert.True(t, saved.Item.Pinned)
	assert.True(t, saved.Item.MonitorEnabled)
	require.Len(t, saved.Destinations, 1)

	cronKey := "dest_" + saved.Item.ID
	assertWatchlistHasKey(t, deps.handler, cronKey, true)

	// PUT updates fields and toggles monitor_enabled=false, removing cron entry.
	putResp := doReq(t, deps.handler, http.MethodPut, "/api/destinations/"+saved.Item.ID, `{
		"name":"Core Switch Updated","pinned":false,"monitor_enabled":false
	}`)
	require.Equal(t, http.StatusOK, putResp.Code, "body=%s", putResp.Body.String())
	var updated struct {
		Item         store.SavedDestination   `json:"item"`
		Destinations []store.SavedDestination `json:"destinations"`
	}
	require.NoError(t, json.Unmarshal(putResp.Body.Bytes(), &updated))
	assert.Equal(t, saved.Item.ID, updated.Item.ID)
	assert.Equal(t, "Core Switch Updated", updated.Item.Name)
	assert.Equal(t, "00:00:5E:00:53:10", updated.Item.MAC)
	assert.False(t, updated.Item.Pinned)
	assert.False(t, updated.Item.MonitorEnabled)
	assertWatchlistHasKey(t, deps.handler, cronKey, false)

	// PUT with explicit "mac": "" clears MAC.
	clearMAC := doReq(t, deps.handler, http.MethodPut, "/api/destinations/"+saved.Item.ID, `{"mac":""}`)
	require.Equal(t, http.StatusOK, clearMAC.Code)
	var cleared struct {
		Item store.SavedDestination `json:"item"`
	}
	require.NoError(t, json.Unmarshal(clearMAC.Body.Bytes(), &cleared))
	assert.Empty(t, cleared.Item.MAC)

	// PUT toggling monitor_enabled=true re-adds cron entry.
	reEnable := doReq(t, deps.handler, http.MethodPut, "/api/destinations/"+saved.Item.ID, `{"monitor_enabled":true}`)
	require.Equal(t, http.StatusOK, reEnable.Code)
	assertWatchlistHasKey(t, deps.handler, cronKey, true)

	// DELETE removes destination and cleans up cron watchlist entry.
	delOK := doReq(t, deps.handler, http.MethodDelete, "/api/destinations/"+saved.Item.ID, "")
	require.Equal(t, http.StatusOK, delOK.Code)
	assert.Equal(t, []any{}, decodeMap(t, delOK)["destinations"])
	assertWatchlistHasKey(t, deps.handler, cronKey, false)
}

func TestDestinationRunAndScanPinned(t *testing.T) {
	t.Parallel()
	deps := newTestStudio(t, "")

	// Empty pinned sweep returns count=0 and empty array.
	emptySweep := doReq(t, deps.handler, http.MethodPost, "/api/scan-pinned", `{}`)
	require.Equal(t, http.StatusOK, emptySweep.Code)
	assert.Equal(t, float64(0), decodeMap(t, emptySweep)["count"])
	assert.Equal(t, []any{}, decodeMap(t, emptySweep)["results"])

	// Create 2 pinned and 1 unpinned destination.
	id1 := mustCreateDest(t, deps.handler, `{"name":"Pinned-1","target":"192.0.2.10","mac":"00:00:5E:00:53:10","default_check":"mac_vendor_lookup","pinned":true}`)
	_ = mustCreateDest(t, deps.handler, `{"name":"Pinned-2","target":"192.0.2.11","mac":"00:00:5E:00:53:11","default_check":"mac_vendor_lookup","pinned":true}`)
	_ = mustCreateDest(t, deps.handler, `{"name":"Unpinned-3","target":"192.0.2.12","mac":"00:00:5E:00:53:12","default_check":"mac_vendor_lookup","pinned":false}`)

	// Single destination run with empty body defaults cleanly.
	runResp := doReq(t, deps.handler, http.MethodPost, "/api/destinations/"+id1+"/run", "")
	require.Equal(t, http.StatusOK, runResp.Code, "body=%s", runResp.Body.String())
	runOut := decodeMap(t, runResp)
	assert.Equal(t, "mac_vendor_lookup", runOut["tool"])
	assert.Equal(t, "OK", runOut["status"])
	assert.Equal(t, "json", runOut["style"])

	// Batch sweep runs only the 2 pinned destinations.
	sweepResp := doReq(t, deps.handler, http.MethodPost, "/api/scan-pinned", `{"style":"quick"}`)
	require.Equal(t, http.StatusOK, sweepResp.Code, "body=%s", sweepResp.Body.String())
	var sweep struct {
		Count   int `json:"count"`
		Results []struct {
			Destination store.SavedDestination `json:"destination"`
			Outcome     *dispatch.Outcome      `json:"outcome"`
			Error       string                 `json:"error"`
		} `json:"results"`
	}
	require.NoError(t, json.Unmarshal(sweepResp.Body.Bytes(), &sweep))
	assert.Equal(t, 2, sweep.Count)
	require.Len(t, sweep.Results, 2)
	for _, r := range sweep.Results {
		assert.True(t, r.Destination.Pinned)
		assert.Empty(t, r.Error)
		require.NotNil(t, r.Outcome)
		assert.Equal(t, "OK", r.Outcome.Status)
		assert.Equal(t, "quick", r.Outcome.Style)
	}
}

func TestCronTimeseriesSummaryAndLockedRedaction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.Open(ctx, ":memory:", 16)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)

	db := security.NewDeadbolt(security.DeadboltConfig{
		PassHash:               security.NormalizePhrase("victor uniform"),
		TTL:                    5 * time.Minute,
		AllowLockedCronSummary: true,
	})
	wl := &cronmon.WatchlistFile{
		Version: 1,
		Items: []cronmon.WatchItem{
			{Key: "secret-gw", Schedule: "*/5 * * * *", Tool: "ping", Target: "secret-internal.corp.example", Enabled: true},
		},
	}
	sched, err := cronmon.NewScheduler(&cronmon.SchedulerConfig{
		Store: st, Watchlist: wl, Guard: guard,
		Runner: func(_ context.Context, _ cronmon.WatchItem) (*cronmon.RunResult, error) {
			return &cronmon.RunResult{Status: "OK", DurationMS: 10}, nil
		},
	})
	require.NoError(t, err)
	disp, err := dispatch.New(dispatch.Config{
		Version: "1.0-test", Deadbolt: db, Guard: guard, Store: st, Scheduler: sched, AllowLockedCronSummary: true,
	})
	require.NoError(t, err)
	h, err := webui.NewHandler(webui.Config{
		Version: "1.0-test", Dispatcher: disp, Store: st, Scheduler: sched, Deadbolt: db, AllowLockedCronSummary: true,
	})
	require.NoError(t, err)

	// Seed 1 saved destination and 2 jobs in the last 24h.
	require.NoError(t, st.SaveDestination(ctx, &store.SavedDestination{
		Name: "Hidden Host", Target: "hidden.internal.example", DefaultCheck: "ping",
	}))
	now := time.Now().UTC()
	require.NoError(t, st.SaveJob(ctx, &store.JobRecord{
		JobID: "ts-1", ToolName: "ping", Target: "secret-internal.corp.example", Source: "cron",
		Status: "OK", Summary: "ok", DurationMS: 10, CreatedAt: now.Add(-2 * time.Hour).Unix(),
	}))
	require.NoError(t, st.SaveJob(ctx, &store.JobRecord{
		JobID: "ts-2", ToolName: "ping", Target: "secret-internal.corp.example", Source: "cron",
		Status: "WARN", Summary: "slow", DurationMS: 50, CreatedAt: now.Add(-10 * time.Minute).Unix(), IsIncident: true,
	}))

	// Invalid range returns 400.
	badRange := doReq(t, h, http.MethodGet, "/api/cron?range=99d", "")
	assert.Equal(t, http.StatusBadRequest, badRange.Code)

	// While locked with AllowLockedCronSummary=true, /api/cron returns aggregates + timeseries without leaking hostnames.
	for _, rng := range []string{"24h", "7d", "30d"} {
		rr := doReq(t, h, http.MethodGet, "/api/cron?range="+rng, "")
		require.Equal(t, http.StatusOK, rr.Code, "range=%s body=%s", rng, rr.Body.String())
		rawBody := rr.Body.String()
		assert.NotContains(t, rawBody, "secret-internal.corp.example")
		assert.NotContains(t, rawBody, "hidden.internal.example")

		var payload struct {
			Locked  bool   `json:"locked"`
			Range   string `json:"range"`
			Summary struct {
				ArchiveMaxMB      float64 `json:"archive_max_mb"`
				SavedDestinations int     `json:"saved_destinations"`
				SampleCount       int64   `json:"sample_count"`
			} `json:"summary"`
			Watchlist  []any                        `json:"watchlist"`
			Jobs       []any                        `json:"jobs"`
			Timeseries []webui.CronTimeseriesBucket `json:"timeseries"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &payload))
		assert.True(t, payload.Locked)
		assert.Equal(t, rng, payload.Range)
		assert.Equal(t, float64(16), payload.Summary.ArchiveMaxMB)
		assert.Equal(t, 1, payload.Summary.SavedDestinations)
		assert.Equal(t, int64(2), payload.Summary.SampleCount)
		assert.Empty(t, payload.Watchlist)
		assert.Empty(t, payload.Jobs)
		assert.NotEmpty(t, payload.Timeseries)
	}
}

func mustCreateDest(t *testing.T, h http.Handler, body string) string {
	t.Helper()
	rr := doReq(t, h, http.MethodPost, "/api/destinations", body)
	require.Equal(t, http.StatusOK, rr.Code, "body=%s", rr.Body.String())
	var out struct {
		Item struct {
			ID string `json:"id"`
		} `json:"item"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &out))
	require.NotEmpty(t, out.Item.ID)
	return out.Item.ID
}

func assertWatchlistHasKey(t *testing.T, h http.Handler, key string, want bool) {
	t.Helper()
	rr := doReq(t, h, http.MethodGet, "/api/watchlist", "")
	require.Equal(t, http.StatusOK, rr.Code)
	var out struct {
		Items []cronmon.WatchItem `json:"items"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &out))
	found := false
	for i := range out.Items {
		if out.Items[i].Key == key {
			found = true
			break
		}
	}
	assert.Equal(t, want, found, "watchlist key=%s", key)
}

func TestDestinationsAssertionsValidationAndWatchlistSync(t *testing.T) {
	t.Parallel()
	deps := newTestStudio(t, "")

	for _, badBody := range []string{
		`{"name":"BadStatus","target":"https://api.example.com","default_check":"http_ping","assertions":{"expected_status":"999"}}`,
		`{"name":"BadMethod","target":"https://api.example.com","default_check":"http_ping","assertions":{"http_method":"TRACE"}}`,
		`{"name":"BadTLS","target":"https://api.example.com","default_check":"http_ping","assertions":{"min_tls_days":-1}}`,
		`{"name":"BadRegex","target":"https://api.example.com","default_check":"http_ping","assertions":{"body_regex":"[unclosed"}}`,
		`{"name":"LongRegex","target":"https://api.example.com","default_check":"http_ping","assertions":{"body_regex":"` + strings.Repeat("a", 257) + `"}}`,
	} {
		rr := doReq(t, deps.handler, http.MethodPost, "/api/destinations", badBody)
		assert.Equal(t, http.StatusBadRequest, rr.Code, "body=%s resp=%s", badBody, rr.Body.String())
		assert.NotEmpty(t, decodeMap(t, rr)["error"])
	}

	createResp := doReq(t, deps.handler, http.MethodPost, "/api/destinations", `{
		"name":"Edge API","target":"https://192.0.2.10/health","default_check":"http_ping",
		"monitor_enabled":true,"monitor_schedule":"*/5 * * * *",
		"assertions":{"node":" edge-api ","http_method":"get","expected_status":" 200-299 ","min_tls_days":14,"body_contains":" ok ","body_regex":"^ok$"}
	}`)
	require.Equal(t, http.StatusOK, createResp.Code, "body=%s", createResp.Body.String())
	var saved struct {
		Item store.SavedDestination `json:"item"`
	}
	require.NoError(t, json.Unmarshal(createResp.Body.Bytes(), &saved))
	require.NotNil(t, saved.Item.Assertions)
	assert.Equal(t, "edge-api", saved.Item.Assertions.Node)
	assert.Equal(t, "GET", saved.Item.Assertions.HTTPMethod)
	assert.Equal(t, "200-299", saved.Item.Assertions.ExpectedStatus)
	assert.Equal(t, 14, saved.Item.Assertions.MinTLSDays)
	assert.Equal(t, "ok", saved.Item.Assertions.BodyContains)
	assert.Equal(t, "^ok$", saved.Item.Assertions.BodyRegex)

	listResp := doReq(t, deps.handler, http.MethodGet, "/api/destinations", "")
	require.Equal(t, http.StatusOK, listResp.Code)
	var listed struct {
		Destinations []store.SavedDestination `json:"destinations"`
	}
	require.NoError(t, json.Unmarshal(listResp.Body.Bytes(), &listed))
	require.Len(t, listed.Destinations, 1)
	require.NotNil(t, listed.Destinations[0].Assertions)
	assert.Equal(t, "200-299", listed.Destinations[0].Assertions.ExpectedStatus)

	wlResp := doReq(t, deps.handler, http.MethodGet, "/api/watchlist", "")
	require.Equal(t, http.StatusOK, wlResp.Code)
	var wlOut struct {
		Items []cronmon.WatchItem `json:"items"`
	}
	require.NoError(t, json.Unmarshal(wlResp.Body.Bytes(), &wlOut))
	var synced *cronmon.WatchItem
	for i := range wlOut.Items {
		if wlOut.Items[i].Key == "dest_"+saved.Item.ID {
			synced = &wlOut.Items[i]
			break
		}
	}
	require.NotNil(t, synced)
	assert.Equal(t, "edge-api", synced.Node)
	require.NotNil(t, synced.Assertions)
	assert.Equal(t, "GET", synced.Assertions.HTTPMethod)
	assert.Equal(t, "200-299", synced.Assertions.ExpectedStatus)

	clearResp := doReq(t, deps.handler, http.MethodPut, "/api/destinations/"+saved.Item.ID, `{"assertions":{}}`)
	require.Equal(t, http.StatusOK, clearResp.Code, "body=%s", clearResp.Body.String())
	var cleared struct {
		Item store.SavedDestination `json:"item"`
	}
	require.NoError(t, json.Unmarshal(clearResp.Body.Bytes(), &cleared))
	assert.Nil(t, cleared.Item.Assertions)
}

func TestDestinationsIncludesRecentTargetsAndDeadboltGate(t *testing.T) {
	t.Parallel()

	openDeps := newTestStudio(t, "")
	emptyResp := doReq(t, openDeps.handler, http.MethodGet, "/api/destinations", "")
	require.Equal(t, http.StatusOK, emptyResp.Code)
	emptyMap := decodeMap(t, emptyResp)
	assert.Equal(t, []any{}, emptyMap["destinations"])
	assert.Equal(t, []any{}, emptyMap["recent_targets"])

	deps := newTestStudio(t, "alpha bravo charlie")
	ctx := context.Background()
	now := time.Now().UTC().Unix()
	jobs := []store.JobRecord{
		{JobID: "job-cidr", ToolName: "arp_neighbor_sweep", Target: "198.51.100.0/24", Source: "interactive", Status: "ok", Summary: "ok", CreatedAt: now - 300},
		{JobID: "job-http", ToolName: "http_ping", Target: "http://oaworkbench.org", Source: "interactive", Status: "ok", Summary: "ok", CreatedAt: now - 200},
		{JobID: "job-https", ToolName: "tls_certificate_check", Target: "https://oaworkbench.org:8443/docs?x=1", Source: "interactive", Status: "ok", Summary: "ok", CreatedAt: now - 100},
		{JobID: "job-mdns", ToolName: "mdns_ssdp_discover", Target: "mdns", Source: "interactive", Status: "ok", Summary: "ok", CreatedAt: now - 50},
	}
	for i := range jobs {
		require.NoError(t, deps.store.SaveJob(ctx, &jobs[i]))
	}

	lockedResp := doReq(t, deps.handler, http.MethodGet, "/api/destinations", "")
	require.Equal(t, http.StatusUnauthorized, lockedResp.Code)
	lockedMap := decodeMap(t, lockedResp)
	assert.Equal(t, true, lockedMap["locked"])
	assert.NotContains(t, lockedMap, "recent_targets")

	unlock := doReq(t, deps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"alpha bravo charlie"}`)
	require.Equal(t, http.StatusOK, unlock.Code)
	cookie := findCookie(t, unlock, "netutils_session")
	require.NotNil(t, cookie)

	listResp := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/destinations", "", []*http.Cookie{cookie})
	require.Equal(t, http.StatusOK, listResp.Code)
	var out struct {
		Destinations  []store.SavedDestination `json:"destinations"`
		RecentTargets []store.RecentTarget     `json:"recent_targets"`
	}
	require.NoError(t, json.Unmarshal(listResp.Body.Bytes(), &out))
	assert.Empty(t, out.Destinations)
	require.Len(t, out.RecentTargets, 2)
	assert.Equal(t, "oaworkbench.org", out.RecentTargets[0].Target)
	assert.Equal(t, "tls_certificate_check", out.RecentTargets[0].LastTool)
	assert.Equal(t, now-100, out.RecentTargets[0].LastUsed)
	assert.Equal(t, "198.51.100.0/24", out.RecentTargets[1].Target)
	assert.Equal(t, "arp_neighbor_sweep", out.RecentTargets[1].LastTool)
	assert.Equal(t, now-300, out.RecentTargets[1].LastUsed)
}
