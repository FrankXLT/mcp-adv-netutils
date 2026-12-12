package webui_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/dispatch"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
	"github.com/FrankXLT/mcp-adv-netutils/internal/webui"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStaticAssetsAndDemoSnapshot(t *testing.T) {
	t.Parallel()
	deps := newTestStudio(t, "")

	for _, p := range []string{"/", "/index.html", "/tokens.css", "/studio.css", "/studio_rail.css", "/studio_overlays.css", "/studio_profile.css", "/charts.js", "/studio_visuals.js", "/studio_rail.js", "/studio_inspector.js", "/studio_home_views.js", "/studio_tool_views.js", "/studio_results.js", "/studio_destinations.js", "/studio_progress.js", "/studio_target_combobox.js", "/studio_profile.js", "/studio_passkeys.js", "/studio_news_stats.js", "/studio_changelog.js", "/studio.js", "/demo_snapshots/demo_snapshot.json", "/fonts/JetBrainsMono-Regular.woff2", "/fonts/OFL.txt"} {
		rr := doReq(t, deps.handler, http.MethodGet, p, "")
		assert.Equal(t, http.StatusOK, rr.Code, "path=%s", p)
		assert.Equal(t, "nosniff", rr.Header().Get("X-Content-Type-Options"))
		if p == "/" || p == "/index.html" {
			assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
			html := rr.Body.String()
			for _, id := range []string{
				`Advanced Network Utils w/ MCP`,
				`id="userProfileBtn"`,
				`id="userProfileDrawer"`,
				`id="profileSectionTabs"`,
				`id="profileTabSettings"`,
				`id="profileTabSecurity"`,
				`id="profileTabAbout"`,
				`id="profileTabNewsfeed"`,
				`id="telemetryOptInInput"`,
				`id="pulseHealthBadge"`,
				`id="unlockPasskeyBtn"`,
				`studio_profile.css`,
				`studio_profile.js`,
				`studio_passkeys.js`,
				`studio_news_stats.js`,
				`studio_changelog.js`,
				`id="demoBadgeBtn"`,
				`id="demoModePopover"`,
				`id="exitDemoLink"`,
				`id="cmdSchemeGroup"`,
				`id="targetSuggestPopover"`,
				`id="webEndpointInput"`,
				`id="runFailureState"`,
				`id="runProgressCard"`,
				`id="runCancelBtn"`,
				`id="drawerProgressCard"`,
				`id="drawerCancelBtn"`,
			} {
				assert.Contains(t, html, id, "path=%s", p)
			}
			for _, removed := range []string{
				"themeSelect",
				`id="demoBanner"`,
				`id="profilePanelStats"`,
				`id="statsMetricsRoot"`,
				"Diagnostic Stats",
				"/api/stats",
			} {
				assert.NotContains(t, html, removed, "path=%s", p)
			}
		}
		switch p {
		case "/studio_overlays.css", "/studio_profile.css":
			assert.Contains(t, rr.Header().Get("Content-Type"), "text/css")
		case "/studio_progress.js", "/studio_visuals.js", "/studio_target_combobox.js", "/studio_profile.js", "/studio_passkeys.js", "/studio_news_stats.js", "/studio_changelog.js":
			assert.Contains(t, rr.Header().Get("Content-Type"), "javascript")
			assert.NotEmpty(t, rr.Body.String())
		case "/fonts/JetBrainsMono-Regular.woff2":
			assert.Contains(t, rr.Header().Get("Content-Type"), "font/woff2")
			assert.NotEmpty(t, rr.Body.Bytes())
			assert.True(t, bytes.HasPrefix(rr.Body.Bytes(), []byte("wOF2")), "expected WOFF2 magic header")
		case "/fonts/OFL.txt":
			assert.NotEmpty(t, rr.Body.String())
		case "/demo_snapshots/demo_snapshot.json":
			snapMap := decodeMap(t, rr)
			recentTargets, ok := snapMap["recent_targets"].([]any)
			require.True(t, ok, "demo_snapshot.json missing recent_targets array")
			assert.GreaterOrEqual(t, len(recentTargets), 3)
			toolSamples, ok := snapMap["tool_samples"].(map[string]any)
			require.True(t, ok, "demo_snapshot.json missing tool_samples object")
			pingSample, ok := toolSamples["ping"].(map[string]any)
			require.True(t, ok, "demo_snapshot.json missing tool_samples.ping object")
			pingData, ok := pingSample["data"].(map[string]any)
			require.True(t, ok, "demo_snapshot.json missing tool_samples.ping.data object")
			pingResults, ok := pingData["results"].([]any)
			require.True(t, ok, "demo_snapshot.json missing tool_samples.ping.data.results array")
			assert.GreaterOrEqual(t, len(pingResults), 4)
			assert.NotContains(t, snapMap, "diagnostic_stats")
		}
	}

	head := doReq(t, deps.handler, http.MethodHead, "/index.html", "")
	assert.Equal(t, http.StatusOK, head.Code)
	assert.Empty(t, head.Body.String())

	for _, bad := range []string{"/../handler.go", "/demo_snapshots/../../go.mod", `/..\handler.go`} {
		rr := doReq(t, deps.handler, http.MethodGet, bad, "")
		assert.Equal(t, http.StatusNotFound, rr.Code, "bad=%s", bad)
	}

	methodErr := doReq(t, deps.handler, http.MethodPost, "/index.html", "")
	assert.Equal(t, http.StatusMethodNotAllowed, methodErr.Code)

	snap := doReq(t, deps.handler, http.MethodGet, "/api/demo_snapshot", "")
	assert.Equal(t, http.StatusOK, snap.Code)
	assert.Equal(t, "application/json; charset=utf-8", snap.Header().Get("Content-Type"))
	assert.Equal(t, "no-store", snap.Header().Get("Cache-Control"))
	body := decodeMap(t, snap)
	assert.Contains(t, body, "summary")
	assert.Contains(t, body, "cron")
}

func TestSessionCookieEpochRotationRejectsPreLockReplay(t *testing.T) {
	t.Parallel()
	deps := newTestStudio(t, "alpha bravo charlie")

	unlock1 := doReq(t, deps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"alpha bravo charlie"}`)
	require.Equal(t, http.StatusOK, unlock1.Code)
	preLockCookie := findCookie(t, unlock1, "netutils_session")
	require.NotNil(t, preLockCookie)
	assert.Contains(t, preLockCookie.Value, ":")
	epoch1 := deps.deadbolt.UnlockEpoch()
	require.NotZero(t, epoch1)

	require.Equal(t, http.StatusOK, doReqWithCookies(t, deps.handler, http.MethodGet, "/api/jobs", "", []*http.Cookie{preLockCookie}).Code)
	stBefore := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/status", "", []*http.Cookie{preLockCookie})
	require.Equal(t, http.StatusOK, stBefore.Code)
	assert.Equal(t, false, decodeMap(t, stBefore)["locked"])

	// Lock then immediately re-unlock within the same second; UnlockEpoch must rotate.
	require.Equal(t, http.StatusOK, doReqWithCookies(t, deps.handler, http.MethodPost, "/api/lock", "", []*http.Cookie{preLockCookie}).Code)
	unlock2 := doReq(t, deps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"alpha bravo charlie"}`)
	require.Equal(t, http.StatusOK, unlock2.Code)
	postUnlockCookie := findCookie(t, unlock2, "netutils_session")
	require.NotNil(t, postUnlockCookie)
	assert.Greater(t, deps.deadbolt.UnlockEpoch(), epoch1)

	// Replaying the pre-lock cookie after re-unlock must fail 401 and report locked=true on /api/status.
	replayJobs := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/jobs", "", []*http.Cookie{preLockCookie})
	assert.Equal(t, http.StatusUnauthorized, replayJobs.Code)
	if cleared := findCookie(t, replayJobs, "netutils_session"); assert.NotNil(t, cleared) {
		assert.Equal(t, -1, cleared.MaxAge)
	}
	replayStatus := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/status", "", []*http.Cookie{preLockCookie})
	assert.Equal(t, http.StatusOK, replayStatus.Code)
	replayBody := decodeMap(t, replayStatus)
	assert.Equal(t, true, replayBody["locked"])
	assert.Empty(t, replayBody["expires_at"])
	if cleared := findCookie(t, replayStatus, "netutils_session"); assert.NotNil(t, cleared) {
		assert.Equal(t, -1, cleared.MaxAge)
	}

	// Current post-unlock cookie remains authorized while unauthenticated browser sees locked.
	assert.Equal(t, http.StatusOK, doReqWithCookies(t, deps.handler, http.MethodGet, "/api/jobs", "", []*http.Cookie{postUnlockCookie}).Code)
	stAfter := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/status", "", []*http.Cookie{postUnlockCookie})
	require.Equal(t, http.StatusOK, stAfter.Code)
	assert.Equal(t, false, decodeMap(t, stAfter)["locked"])
	assert.Equal(t, http.StatusUnauthorized, doReq(t, deps.handler, http.MethodGet, "/api/jobs", "").Code)
	stNoCookie := doReq(t, deps.handler, http.MethodGet, "/api/status", "")
	require.Equal(t, http.StatusOK, stNoCookie.Code)
	assert.Equal(t, true, decodeMap(t, stNoCookie)["locked"])
}

func TestSessionCookieSlidingRefreshFollowsDeadboltTTL(t *testing.T) {
	t.Parallel()
	for _, badKey := range [][]byte{bytes.Repeat([]byte{0x01}, 16), make([]byte, 32)} {
		_, keyErr := webui.NewHandler(webui.Config{SessionKey: badKey})
		require.Error(t, keyErr)
		assert.Contains(t, keyErr.Error(), "session key")
	}

	sessionKey := bytes.Repeat([]byte{0x42}, 32)
	deps := newTestStudioWithKey(t, "alpha bravo charlie", sessionKey)

	unlockResp := doReq(t, deps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"alpha bravo charlie"}`)
	require.Equal(t, http.StatusOK, unlockResp.Code)
	initialCookie := findCookie(t, unlockResp, "netutils_session")
	require.NotNil(t, initialCookie)
	epoch1 := deps.deadbolt.UnlockEpoch()
	require.NotZero(t, epoch1)

	stBefore := deps.deadbolt.Status()
	require.True(t, stBefore.Unlocked)
	require.False(t, stBefore.ExpiresAt.IsZero())

	// Unauthenticated requests (no cookie or invalid cookie) must fail 401 without sliding Deadbolt TTL.
	time.Sleep(1100 * time.Millisecond)
	assert.Equal(t, http.StatusUnauthorized, doReq(t, deps.handler, http.MethodGet, "/api/jobs", "").Code)
	assert.Equal(t, stBefore.ExpiresAt, deps.deadbolt.Status().ExpiresAt)
	invalidCookie := &http.Cookie{Name: "netutils_session", Value: "tampered.deadbeef"}
	assert.Equal(t, http.StatusUnauthorized, doReqWithCookies(t, deps.handler, http.MethodGet, "/api/jobs", "", []*http.Cookie{invalidCookie}).Code)
	assert.Equal(t, stBefore.ExpiresAt, deps.deadbolt.Status().ExpiresAt)

	// Rapid follow-up within the +30s refresh threshold must not re-send Set-Cookie.
	freshResp := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/jobs", "", []*http.Cookie{initialCookie})
	require.Equal(t, http.StatusOK, freshResp.Code)
	assert.Nil(t, findCookie(t, freshResp, "netutils_session"))

	// A valid non-expired cookie >30s behind Deadbolt's sliding ExpiresAt must be refreshed.
	staleExp := stBefore.ExpiresAt.Add(-2 * time.Minute)
	staleCookie := signTestSessionCookie(sessionKey, staleExp, epoch1)

	refreshResp := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/jobs", "", []*http.Cookie{staleCookie})
	require.Equal(t, http.StatusOK, refreshResp.Code)
	refreshed := findCookie(t, refreshResp, "netutils_session")
	require.NotNil(t, refreshed)
	assert.True(t, refreshed.HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, refreshed.SameSite)
	assert.Equal(t, "/", refreshed.Path)
	assert.Greater(t, refreshed.MaxAge, 0)
	assert.False(t, refreshed.Secure)

	stAfter := deps.deadbolt.Status()
	refreshedExp, refreshedEpoch := parseTestSessionCookie(t, refreshed.Value)
	assert.Equal(t, epoch1, refreshedEpoch)
	assert.Greater(t, refreshedExp, staleExp.Unix()+30)
	assert.GreaterOrEqual(t, refreshedExp, stBefore.ExpiresAt.Unix())
	assert.LessOrEqual(t, refreshedExp, stAfter.ExpiresAt.Unix())

	// Subsequent request using the refreshed cookie does not emit another Set-Cookie.
	followUp := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/jobs", "", []*http.Cookie{refreshed})
	require.Equal(t, http.StatusOK, followUp.Code)
	assert.Nil(t, findCookie(t, followUp, "netutils_session"))

	// Spoofed X-Forwarded-Proto from an untrusted peer does NOT set Secure on refresh.
	spoofedRefresh := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/jobs", "", []*http.Cookie{staleCookie}, [2]string{"X-Forwarded-Proto", "https"})
	require.Equal(t, http.StatusOK, spoofedRefresh.Code)
	spoofedRefreshed := findCookie(t, spoofedRefresh, "netutils_session")
	require.NotNil(t, spoofedRefreshed)
	assert.False(t, spoofedRefreshed.Secure)

	// Direct TLS refresh sets Secure on the newly emitted cookie.
	httpsResp := doTLSReqWithCookies(t, deps.handler, http.MethodGet, "/api/jobs", "", true, []*http.Cookie{staleCookie})
	require.Equal(t, http.StatusOK, httpsResp.Code)
	httpsRefreshed := findCookie(t, httpsResp, "netutils_session")
	require.NotNil(t, httpsRefreshed)
	assert.True(t, httpsRefreshed.Secure)

	// Locking invalidates and clears the refreshed cookie.
	require.Equal(t, http.StatusOK, doReqWithCookies(t, deps.handler, http.MethodPost, "/api/lock", "", []*http.Cookie{refreshed}).Code)
	lockedReplay := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/jobs", "", []*http.Cookie{refreshed})
	assert.Equal(t, http.StatusUnauthorized, lockedReplay.Code)
	if cleared := findCookie(t, lockedReplay, "netutils_session"); assert.NotNil(t, cleared) {
		assert.Equal(t, -1, cleared.MaxAge)
	}

	// Re-unlocking rotates epoch so pre-lock cookies remain rejected.
	require.Equal(t, http.StatusOK, doReq(t, deps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"alpha bravo charlie"}`).Code)
	require.Greater(t, deps.deadbolt.UnlockEpoch(), epoch1)
	for _, oldCookie := range []*http.Cookie{staleCookie, refreshed} {
		rotatedReplay := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/jobs", "", []*http.Cookie{oldCookie})
		assert.Equal(t, http.StatusUnauthorized, rotatedReplay.Code)
		if cleared := findCookie(t, rotatedReplay, "netutils_session"); assert.NotNil(t, cleared) {
			assert.Equal(t, -1, cleared.MaxAge)
		}
	}
}

func TestRunAndJobsEndpoints(t *testing.T) {
	t.Parallel()
	deps := newTestStudio(t, "")

	badTool := doReq(t, deps.handler, http.MethodPost, "/api/run", `{"tool":"no_such_tool"}`)
	assert.Equal(t, http.StatusBadRequest, badTool.Code)
	assert.NotEmpty(t, decodeMap(t, badTool)["error"])

	blockedTarget := doReq(t, deps.handler, http.MethodPost, "/api/run", `{"tool":"ping","target":"169.254.169.254"}`)
	assert.Equal(t, http.StatusBadRequest, blockedTarget.Code)
	assert.NotEmpty(t, decodeMap(t, blockedTarget)["error"])

	runOK := doReq(t, deps.handler, http.MethodPost, "/api/run", `{"tool":"mac_vendor_lookup","target":"00:00:5E:00:53:10","style":"quick"}`)
	require.Equal(t, http.StatusOK, runOK.Code, "body=%s", runOK.Body.String())
	runOut := decodeMap(t, runOK)
	jobID, _ := runOut["job_id"].(string)
	require.NotEmpty(t, jobID)
	assert.Equal(t, "mac_vendor_lookup", runOut["tool"])
	assert.Equal(t, "00:00:5E:00:53:10", runOut["target"])
	assert.NotEmpty(t, runOut["ascii"])

	jobByID := doReq(t, deps.handler, http.MethodGet, "/api/jobs/"+jobID+"?style=rich", "")
	require.Equal(t, http.StatusOK, jobByID.Code, "body=%s", jobByID.Body.String())
	report := decodeMap(t, jobByID)
	assert.Equal(t, jobID, report["job_id"])
	assert.Equal(t, "rich", report["style"])

	missingJob := doReq(t, deps.handler, http.MethodGet, "/api/jobs/job-does-not-exist", "")
	assert.Equal(t, http.StatusNotFound, missingJob.Code)

	badJobsLimit := doReq(t, deps.handler, http.MethodGet, "/api/jobs?limit=abc", "")
	assert.Equal(t, http.StatusBadRequest, badJobsLimit.Code)
}

func TestCronJobsFiltersAndWatchlistEndpoints(t *testing.T) {
	t.Parallel()
	deps := newTestStudio(t, "")
	ctx := context.Background()
	now := time.Now().UTC()

	// Seed cron states for 0/2 clear and 2/2 alert hysteresis plus a 1/2 warn extra state.
	_, _, err := deps.store.RecordCronTick(ctx, "gw-ping", "ping", "192.0.2.1", "OK", "job-ok", "ok", 10, now)
	require.NoError(t, err)
	_, _, err = deps.store.RecordCronTick(ctx, "edge-http", "http_ping", "https://api.example.com", "WARN", "job-w1", "slow", 120, now.Add(-2*time.Minute))
	require.NoError(t, err)
	_, _, err = deps.store.RecordCronTick(ctx, "edge-http", "http_ping", "https://api.example.com", "FAIL", "job-f2", "down", 240, now)
	require.NoError(t, err)
	_, _, err = deps.store.RecordCronTick(ctx, "dns-warn", "local_dns_query", "api.example.com", "WARN", "job-w2", "timeout", 55, now)
	require.NoError(t, err)

	// Seed jobs including an incident and a LAN radar payload containing lan_inventory.
	require.NoError(t, deps.store.SaveJob(ctx, &store.JobRecord{
		JobID: "job-inc-1", ToolName: "http_ping", Target: "https://api.example.com", Source: "cron",
		Status: "FAIL", Summary: "502 bad gateway", DurationMS: 240, CreatedAt: now.Unix(), IsIncident: true,
	}))
	lanPayload, err := json.Marshal(map[string]any{
		"lan_inventory": map[string]any{
			"physical": []map[string]any{{"ip": "192.0.2.10", "mac": "00:00:5E:00:53:10", "segment": "uaa"}},
			"virtual":  []map[string]any{{"ip": "198.51.100.11", "mac": "02:42:00:00:02:11", "segment": "laa"}},
		},
	})
	require.NoError(t, err)
	require.NoError(t, deps.store.SaveJob(ctx, &store.JobRecord{
		JobID: "job-lan-1", ToolName: "recipe_lan_radar", Target: "192.0.2.0/24", Source: "web",
		Status: "OK", Summary: "2 hosts", PayloadJSON: string(lanPayload), DurationMS: 35, CreatedAt: now.Unix(),
	}))

	badPeriod := doReq(t, deps.handler, http.MethodGet, "/api/cron?period=99d", "")
	assert.Equal(t, http.StatusBadRequest, badPeriod.Code)

	cronResp := doReq(t, deps.handler, http.MethodGet, "/api/cron?period=7d", "")
	require.Equal(t, http.StatusOK, cronResp.Code, "body=%s", cronResp.Body.String())
	var cronBody struct {
		Summary struct {
			TotalTargets   int      `json:"total_targets"`
			HealthyTargets int      `json:"healthy_targets"`
			ActiveAlerts   int      `json:"active_alerts"`
			RetainedJobs   int64    `json:"retained_jobs"`
			RetentionDays  int      `json:"retention_days"`
			CronHealthPct  *float64 `json:"cron_health_pct"`
		} `json:"summary"`
		Warmup    bool             `json:"warmup"`
		Strip     []map[string]any `json:"strip"`
		Watchlist []struct {
			Key            string   `json:"key"`
			Hysteresis     string   `json:"hysteresis"`
			LastTick       string   `json:"last_tick"`
			RecentStatuses []string `json:"recent_statuses"`
		} `json:"watchlist"`
		Jobs         []map[string]any           `json:"jobs"`
		LANInventory *dispatch.LANInventoryView `json:"lan_inventory"`
	}
	require.NoError(t, json.Unmarshal(cronResp.Body.Bytes(), &cronBody))
	assert.Equal(t, 3, cronBody.Summary.TotalTargets)
	assert.Equal(t, 1, cronBody.Summary.HealthyTargets)
	assert.Equal(t, 1, cronBody.Summary.ActiveAlerts)
	assert.Equal(t, int64(2), cronBody.Summary.RetainedJobs)
	assert.Equal(t, 30, cronBody.Summary.RetentionDays)
	require.NotNil(t, cronBody.Summary.CronHealthPct)
	assert.True(t, cronBody.Warmup)
	assert.NotEmpty(t, cronBody.Strip)
	assert.Len(t, cronBody.Jobs, 2)
	assert.NotZero(t, cronBody.Jobs[0]["duration_ms"])
	require.NotNil(t, cronBody.LANInventory)
	assert.Len(t, cronBody.LANInventory.Physical, 1)
	assert.Len(t, cronBody.LANInventory.Virtual, 1)

	hystByKey := make(map[string]string)
	recentByKey := make(map[string][]string)
	for _, w := range cronBody.Watchlist {
		hystByKey[w.Key] = w.Hysteresis
		recentByKey[w.Key] = w.RecentStatuses
		assert.NotEmpty(t, w.LastTick)
	}
	assert.Equal(t, "Healthy", hystByKey["gw-ping"])
	assert.Equal(t, "Alerting", hystByKey["edge-http"])
	assert.Equal(t, "1/2 failed", hystByKey["dns-warn"])
	assert.Nil(t, recentByKey["gw-ping"])
	assert.Equal(t, []string{"FAIL"}, recentByKey["edge-http"])

	incJobs := doReq(t, deps.handler, http.MethodGet, "/api/jobs?incidents=1&tool=http_ping", "")
	require.Equal(t, http.StatusOK, incJobs.Code)
	incMap := decodeMap(t, incJobs)
	incList := incMap["jobs"].([]any)
	require.Len(t, incList, 1)
	assert.Equal(t, "job-inc-1", incList[0].(map[string]any)["job_id"])

	// Watchlist GET & POST delegation.
	wlList := doReq(t, deps.handler, http.MethodGet, "/api/watchlist", "")
	assert.Equal(t, http.StatusOK, wlList.Code)
	assert.Len(t, decodeMap(t, wlList)["items"].([]any), 2)

	addBody, _ := json.Marshal(map[string]any{
		"action": "add", "key": "dns-check", "schedule": "*/10 * * * *", "tool": "local_dns_query", "target": "example.com",
	})
	wlAdd := doReq(t, deps.handler, http.MethodPost, "/api/watchlist", bytes.NewBuffer(addBody).String())
	require.Equal(t, http.StatusOK, wlAdd.Code, "body=%s", wlAdd.Body.String())
	assert.Len(t, decodeMap(t, wlAdd)["items"].([]any), 3)

	wlMissing := doReq(t, deps.handler, http.MethodPost, "/api/watchlist", `{"action":"remove","key":"unknown"}`)
	assert.Equal(t, http.StatusNotFound, wlMissing.Code)
}
