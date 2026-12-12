package webui_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
	"github.com/FrankXLT/mcp-adv-netutils/internal/webui"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type statsTestPayload struct {
	Locked              bool     `json:"locked"`
	Redacted            bool     `json:"redacted"`
	Empty               bool     `json:"empty"`
	Total               int      `json:"total"`
	OK                  int      `json:"ok"`
	Warn                int      `json:"warn"`
	Fail                int      `json:"fail"`
	IncidentCount       int      `json:"incident_count"`
	PassRatePct         float64  `json:"pass_rate_pct"`
	AvgDurationMS       int64    `json:"avg_duration_ms"`
	WatcherUptime24hPct *float64 `json:"watcher_uptime_24h_pct"`
	WatcherUptime30dPct *float64 `json:"watcher_uptime_30d_pct"`
	WatcherStatesCount  int      `json:"watcher_states_count"`
	DestinationsCount   int64    `json:"destinations_count"`
	TotalJobsAllTime    int64    `json:"total_jobs_all_time"`
	DBSizeBytes         int64    `json:"db_size_bytes"`
	TopTools            []struct {
		Tool      string  `json:"tool"`
		Total     int     `json:"total"`
		FailCount int     `json:"fail_count"`
		AvgMS     float64 `json:"avg_ms"`
	} `json:"top_tools"`
	TopProblemTargets []struct {
		Target        string `json:"target"`
		WarnCount     int    `json:"warn_count"`
		FailCount     int    `json:"fail_count"`
		TotalProblems int    `json:"total_problems"`
	} `json:"top_problem_targets"`
	Devices struct {
		Total         int `json:"total"`
		Physical      int `json:"physical"`
		ContainersVMs int `json:"containers_vms"`
		Routed        int `json:"routed"`
	} `json:"devices"`
}

func TestStatsAPI_MethodNotAllowed(t *testing.T) {
	t.Parallel()
	deps := newTestStudio(t, "")

	rr := doReq(t, deps.handler, http.MethodPost, "/api/stats", "")
	assert.Equal(t, http.StatusMethodNotAllowed, rr.Code)
	assert.Equal(t, http.MethodGet, rr.Header().Get("Allow"))
}

func TestStatsAPI_LockedRedactsAllMetrics(t *testing.T) {
	t.Parallel()
	deps := newTestStudio(t, "correct horse battery staple")
	ctx := context.Background()
	now := time.Now().UTC()

	require.NoError(t, deps.store.SaveJob(ctx, &store.JobRecord{
		ToolName:   "secret_tool_ping",
		Target:     "sensitive-target.internal",
		Source:     "mcp",
		Status:     "FAIL",
		Summary:    "down",
		DurationMS: 42,
		CreatedAt:  now.Add(-time.Hour).Unix(),
		IsIncident: true,
	}))
	_, _, err := deps.store.RecordCronTick(ctx, "secret-watch", "ping", "sensitive-target.internal", "OK", "j1", "ok", 10, now)
	require.NoError(t, err)
	_, err = deps.store.UpsertLANDevices(ctx, []store.LANDeviceRecord{
		{DeviceKey: "aa:bb:cc:dd:ee:01", IP: "10.0.0.5", MAC: "aa:bb:cc:dd:ee:01", Segment: "uaa"},
	}, now.Unix())
	require.NoError(t, err)
	require.NoError(t, deps.store.SaveDestination(ctx, &store.SavedDestination{
		Name:   "Secret Core",
		Target: "sensitive-target.internal",
	}))

	// Locked request must return strictly { "locked": true, "redacted": true } with zero leaked identifiers.
	rr := doReq(t, deps.handler, http.MethodGet, "/api/stats", "")
	require.Equal(t, http.StatusOK, rr.Code)

	body := rr.Body.String()
	assert.NotContains(t, body, "sensitive-target.internal")
	assert.NotContains(t, body, "secret_tool_ping")
	assert.NotContains(t, body, "top_tools")
	assert.NotContains(t, body, "top_problem_targets")
	assert.NotContains(t, body, "devices")
	assert.NotContains(t, body, "db_size_bytes")

	rawMap := decodeMap(t, rr)
	assert.Equal(t, map[string]any{"locked": true, "redacted": true}, rawMap)

	// Unlock via /api/unlock and confirm stats become visible.
	unlockRR := doReq(t, deps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"correct horse battery staple"}`)
	require.Equal(t, http.StatusOK, unlockRR.Code)
	sessionCookie := findCookie(t, unlockRR, "netutils_session")
	require.NotNil(t, sessionCookie)

	unlockedRR := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/stats", "", []*http.Cookie{sessionCookie})
	require.Equal(t, http.StatusOK, unlockedRR.Code)
	var unlocked statsTestPayload
	require.NoError(t, json.Unmarshal(unlockedRR.Body.Bytes(), &unlocked))
	assert.False(t, unlocked.Locked)
	assert.False(t, unlocked.Redacted)
	assert.Equal(t, 1, unlocked.Total)
	assert.Equal(t, 1, unlocked.Devices.Total)
	assert.Equal(t, int64(1), unlocked.DestinationsCount)
}

func TestStatsAPI_NilStoreAndEmptyDB(t *testing.T) {
	t.Parallel()

	nilHandler, err := webui.NewHandler(webui.Config{Version: "test"})
	require.NoError(t, err)

	nilRR := doReq(t, nilHandler, http.MethodGet, "/api/stats", "")
	require.Equal(t, http.StatusOK, nilRR.Code)
	assert.Equal(t, map[string]any{
		"locked":   false,
		"redacted": false,
		"empty":    true,
	}, decodeMap(t, nilRR))

	deps := newTestStudio(t, "")
	emptyRR := doReq(t, deps.handler, http.MethodGet, "/api/stats", "")
	require.Equal(t, http.StatusOK, emptyRR.Code)

	var emptyStats statsTestPayload
	require.NoError(t, json.Unmarshal(emptyRR.Body.Bytes(), &emptyStats))
	assert.False(t, emptyStats.Locked)
	assert.False(t, emptyStats.Redacted)
	assert.False(t, emptyStats.Empty)
	assert.Equal(t, 0, emptyStats.Total)
	assert.Equal(t, float64(0), emptyStats.PassRatePct)
	assert.Equal(t, int64(0), emptyStats.AvgDurationMS)
	assert.Empty(t, emptyStats.TopTools)
	assert.Empty(t, emptyStats.TopProblemTargets)
	assert.Nil(t, emptyStats.WatcherUptime24hPct)
	assert.Nil(t, emptyStats.WatcherUptime30dPct)
	assert.Equal(t, 0, emptyStats.WatcherStatesCount)
	assert.Equal(t, 0, emptyStats.Devices.Total)
	assert.Equal(t, int64(0), emptyStats.DestinationsCount)
	assert.Equal(t, int64(0), emptyStats.TotalJobsAllTime)
	assert.Positive(t, emptyStats.DBSizeBytes)
}

func TestStatsAPI_PopulatedStore(t *testing.T) {
	t.Parallel()
	deps := newTestStudio(t, "")
	ctx := context.Background()
	now := time.Now().UTC()

	seedStatsTestJobs(t, ctx, deps.store, now)
	seedStatsTestWatcherAndAssets(t, ctx, deps.store, now)

	rr := doReq(t, deps.handler, http.MethodGet, "/api/stats", "")
	require.Equal(t, http.StatusOK, rr.Code)

	var got statsTestPayload
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))

	assert.False(t, got.Locked)
	assert.False(t, got.Redacted)
	// 13 mcp jobs + 3 recent cron jobs inside 30d window (10 OK, 3 WARN, 3 FAIL);
	// 1 legacy job outside 30d window; 3 10d-old cron OK jobs compacted to rollups.
	assert.Equal(t, 16, got.Total)
	assert.Equal(t, 10, got.OK)
	assert.Equal(t, 3, got.Warn)
	assert.Equal(t, 3, got.Fail)
	assert.Equal(t, 3, got.IncidentCount)
	assert.Equal(t, 62.5, got.PassRatePct)
	assert.Equal(t, int64(23), got.AvgDurationMS)
	assert.Equal(t, int64(17), got.TotalJobsAllTime)

	// Top 5 tools sorted by Total DESC then Tool ASC:
	// ping(5), dns(4), http_ping(2), tls(2), mtr(1); snmp_walk(1) and z_trace(1) dropped by cap.
	require.Len(t, got.TopTools, 5)
	assert.Equal(t, "ping", got.TopTools[0].Tool)
	assert.Equal(t, 5, got.TopTools[0].Total)
	assert.Equal(t, "dns", got.TopTools[1].Tool)
	assert.Equal(t, 4, got.TopTools[1].Total)
	assert.Equal(t, "http_ping", got.TopTools[2].Tool)
	assert.Equal(t, 2, got.TopTools[2].Total)
	assert.Equal(t, 2, got.TopTools[2].FailCount)
	assert.Equal(t, "tls", got.TopTools[3].Tool)
	assert.Equal(t, 2, got.TopTools[3].Total)
	assert.Equal(t, "mtr", got.TopTools[4].Tool)

	// Top problem targets capped at 5 (6 distinct targets had non-OK outcomes in 30d).
	require.Len(t, got.TopProblemTargets, 5)
	assert.Equal(t, 1, got.TopProblemTargets[0].FailCount)
	assert.Equal(t, 1, got.TopProblemTargets[0].TotalProblems)

	// Watcher: 24h has 2 OK + 1 FAIL = 66.7%; 30d adds 3 compacted OK (10d ago) => 5 OK + 1 FAIL = 83.3%.
	require.NotNil(t, got.WatcherUptime24hPct)
	require.NotNil(t, got.WatcherUptime30dPct)
	assert.Equal(t, 66.7, *got.WatcherUptime24hPct)
	assert.Equal(t, 83.3, *got.WatcherUptime30dPct)
	assert.Equal(t, 2, got.WatcherStatesCount)

	// Devices: 2 uaa, 3 laa, 1 routed => total 6.
	assert.Equal(t, 6, got.Devices.Total)
	assert.Equal(t, 2, got.Devices.Physical)
	assert.Equal(t, 3, got.Devices.ContainersVMs)
	assert.Equal(t, 1, got.Devices.Routed)

	assert.Equal(t, int64(2), got.DestinationsCount)
	assert.Positive(t, got.DBSizeBytes)
}

func seedStatsTestJobs(t *testing.T, ctx context.Context, st *store.JobStore, now time.Time) {
	t.Helper()
	recent := now.Add(-2 * time.Hour).Unix()
	jobs := []store.JobRecord{
		{ToolName: "dns", Target: "a.example", Status: "OK", DurationMS: 10, CreatedAt: recent},
		{ToolName: "dns", Target: "a.example", Status: "OK", DurationMS: 20, CreatedAt: recent},
		{ToolName: "dns", Target: "a.example", Status: "OK", DurationMS: 30, CreatedAt: recent},
		{ToolName: "dns", Target: "a.example", Status: "OK", DurationMS: 20, CreatedAt: recent},
		{ToolName: "ping", Target: "b.example", Status: "OK", DurationMS: 20, CreatedAt: recent},
		{ToolName: "ping", Target: "b.example", Status: "OK", DurationMS: 20, CreatedAt: recent},
		{ToolName: "ping", Target: "p1.example", Status: "WARN", DurationMS: 30, CreatedAt: recent},
		{ToolName: "tls", Target: "c.example", Status: "OK", DurationMS: 20, CreatedAt: recent},
		{ToolName: "tls", Target: "p2.example", Status: "WARN", DurationMS: 40, CreatedAt: recent},
		{ToolName: "http_ping", Target: "p3.example", Status: "FAIL", DurationMS: 50, CreatedAt: recent, IsIncident: true},
		{ToolName: "mtr", Target: "d.example", Status: "OK", DurationMS: 20, CreatedAt: recent},
		{ToolName: "snmp_walk", Target: "p6.example", Status: "WARN", DurationMS: 20, CreatedAt: recent},
		{ToolName: "z_trace", Target: "p4.example", Status: "FAIL", DurationMS: 20, CreatedAt: recent, IsIncident: true},
		// Outside 30d window: counted in total_jobs_all_time only.
		{ToolName: "legacy_tool", Target: "old.example", Status: "FAIL", DurationMS: 999, CreatedAt: now.Add(-35 * 24 * time.Hour).Unix(), IsIncident: true},
	}
	for i := range jobs {
		jobs[i].Source = "mcp"
		jobs[i].Summary = "seeded"
		require.NoError(t, st.SaveJob(ctx, &jobs[i]))
	}
}

func seedStatsTestWatcherAndAssets(t *testing.T, ctx context.Context, st *store.JobStore, now time.Time) {
	t.Helper()
	t24h := now.Add(-1 * time.Hour)
	t10d := now.Add(-10 * 24 * time.Hour)

	ticks := []struct {
		key        string
		tool       string
		target     string
		status     string
		isIncident bool
		ts         time.Time
	}{
		{key: "w-core", tool: "ping", target: "192.0.2.1", status: "OK", ts: t10d},
		{key: "w-core", tool: "ping", target: "192.0.2.1", status: "OK", ts: t10d.Add(5 * time.Minute)},
		{key: "w-core", tool: "ping", target: "192.0.2.1", status: "OK", ts: t10d.Add(10 * time.Minute)},
		{key: "w-core", tool: "ping", target: "192.0.2.1", status: "OK", ts: t24h},
		{key: "w-core", tool: "ping", target: "192.0.2.1", status: "OK", ts: t24h.Add(5 * time.Minute)},
		{key: "w-edge", tool: "http_ping", target: "p5.example", status: "FAIL", isIncident: true, ts: t24h.Add(10 * time.Minute)},
	}
	for i, tc := range ticks {
		jobID := "cron-seed-" + string(rune('a'+i))
		require.NoError(t, st.SaveJob(ctx, &store.JobRecord{
			JobID:      jobID,
			ToolName:   tc.tool,
			Target:     tc.target,
			Source:     "cron",
			Status:     tc.status,
			Summary:    tc.status,
			DurationMS: 15,
			CreatedAt:  tc.ts.Unix(),
			IsIncident: tc.isIncident,
		}))
		_, _, err := st.RecordCronTick(ctx, tc.key, tc.tool, tc.target, tc.status, jobID, tc.status, 15, tc.ts)
		require.NoError(t, err)
	}
	compacted, err := st.DownAgeHealthyTicks(ctx, now)
	require.NoError(t, err)
	require.Equal(t, int64(3), compacted)

	_, err = st.UpsertLANDevices(ctx, []store.LANDeviceRecord{
		{DeviceKey: "uaa-1", IP: "192.0.2.10", MAC: "00:11:22:33:44:01", Segment: "uaa"},
		{DeviceKey: "uaa-2", IP: "192.0.2.11", MAC: "00:11:22:33:44:02", Segment: "uaa"},
		{DeviceKey: "laa-1", IP: "192.0.2.20", MAC: "02:42:ac:11:00:01", Segment: "laa"},
		{DeviceKey: "laa-2", IP: "192.0.2.21", MAC: "02:42:ac:11:00:02", Segment: "laa"},
		{DeviceKey: "laa-3", IP: "192.0.2.22", MAC: "02:42:ac:11:00:03", Segment: "laa"},
		{DeviceKey: "routed-1", IP: "198.51.100.1", Segment: "routed"},
	}, now.Unix())
	require.NoError(t, err)

	require.NoError(t, st.SaveDestination(ctx, &store.SavedDestination{Name: "Gateway", Target: "192.0.2.1"}))
	require.NoError(t, st.SaveDestination(ctx, &store.SavedDestination{Name: "API", Target: "https://api.example"}))
}
