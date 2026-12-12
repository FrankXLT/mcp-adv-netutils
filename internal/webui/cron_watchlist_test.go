package webui

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/cronmon"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildWatchlistRowsDeduplicatesTargetAndTool(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

	items := []cronmon.WatchItem{
		{Key: "dest_pub_dns", Tool: "recipe_diff_ping", Target: "1.1.1.1"},
		{Key: "wan-public-dns-ping", Tool: "recipe_diff_ping", Target: "1.1.1.1"},
		{Key: "daily-only", Tool: "ping", Target: "192.0.2.88"},
		{Key: "unpolled-check", Tool: "ping", Target: "192.0.2.55"},
	}
	cronStatus := &store.CronSummary{
		States: []store.CronStateRecord{
			{
				JobKey: "dest_pub_dns", ToolName: "recipe_diff_ping", Target: "1.1.1.1",
				LastStatus: "WARN", ConsecutiveNonOK: 1, LastTickAt: now.Unix(),
			},
			{
				JobKey: "wan-public-dns-ping", ToolName: "recipe_diff_ping", Target: "1.1.1.1",
				LastStatus: "OK", ConsecutiveNonOK: 0, LastTickAt: now.Add(-5 * time.Minute).Unix(),
			},
			{
				JobKey: "daily-only", ToolName: "ping", Target: "192.0.2.88",
				LastStatus: "OK", ConsecutiveNonOK: 0, LastTickAt: now.Unix(),
			},
		},
		DailyStats: []store.CronDailyStat{
			{DayUTC: "2026-11-27", JobKey: "wan-public-dns-ping", OKCount: 2, AvgDurationMS: 10},
			{DayUTC: "2026-11-27", JobKey: "dest_pub_dns", OKCount: 1, WarnCount: 1, AvgDurationMS: 30},
			{DayUTC: "2026-11-26", JobKey: "daily-only", OKCount: 6, WarnCount: 2, AvgDurationMS: 15},
		},
	}
	// Jobs are ordered newest-first as returned by store.JobStore.ListJobs.
	// Includes >8 matching runs (to verify cap=8, oldest->newest) and an unrelated FAIL.
	jobs := []store.JobRecord{
		{JobID: "unrelated-fail", Source: "cron", ToolName: "http_ping", Target: "https://other.example", Status: "FAIL", DurationMS: 999},
		{JobID: "manual-web-ignored", Source: "web", ToolName: "recipe_diff_ping", Target: "1.1.1.1", Status: "FAIL", DurationMS: 9999},
		{JobID: "j10", Source: "cron", ToolName: "recipe_diff_ping", Target: "1.1.1.1", Status: "WARN", DurationMS: 44},
		{JobID: "j9", Source: "cron", ToolName: "recipe_diff_ping", Target: "1.1.1.1", Status: "OK", DurationMS: 12},
		{JobID: "j8", Source: "cron", ToolName: "recipe_diff_ping", Target: "1.1.1.1", Status: "OK", DurationMS: 14},
		{JobID: "j7", Source: "cron", ToolName: "recipe_diff_ping", Target: "1.1.1.1", Status: "FAIL", DurationMS: 55},
		{JobID: "j6", Source: "cron", ToolName: "recipe_diff_ping", Target: "1.1.1.1", Status: "OK", DurationMS: 11},
		{JobID: "j5", Source: "cron", ToolName: "recipe_diff_ping", Target: "1.1.1.1", Status: "OK", DurationMS: 13},
		{JobID: "j4", Source: "cron", ToolName: "recipe_diff_ping", Target: "1.1.1.1", Status: "OK", DurationMS: 15},
		{JobID: "j3", Source: "cron", ToolName: "recipe_diff_ping", Target: "1.1.1.1", Status: "OK", DurationMS: 10},
		{JobID: "j2", Source: "cron", ToolName: "recipe_diff_ping", Target: "1.1.1.1", Status: "FAIL", DurationMS: 12}, // dropped (>8)
	}

	rows := buildWatchlistRows(items, cronStatus, jobs)
	require.Len(t, rows, 3)

	merged := rows[0]
	assert.Equal(t, "wan-public-dns-ping", merged.Key)
	assert.Equal(t, "recipe_diff_ping", merged.Check)
	assert.Equal(t, "1.1.1.1", merged.Target)
	assert.Equal(t, "WARN", merged.Health)
	assert.Equal(t, "1/2 failed", merged.Hysteresis)
	assert.Equal(t, now.Format(time.RFC3339), merged.LastTick)
	// Weighted avg across both keys: (2*10 + 2*30) / 4 = 20.0; max from matching cron jobs = 55.0.
	require.NotNil(t, merged.AvgMS)
	require.NotNil(t, merged.MaxMS)
	require.NotNil(t, merged.UptimePct)
	assert.InDelta(t, 20.0, *merged.AvgMS, 0.01)
	assert.InDelta(t, 55.0, *merged.MaxMS, 0.01)
	assert.InDelta(t, 75.0, *merged.UptimePct, 0.01)
	assert.Equal(t, []string{"OK", "OK", "OK", "OK", "FAIL", "OK", "OK", "WARN"}, merged.RecentStatuses)

	dailyOnly := rows[1]
	assert.Equal(t, "daily-only", dailyOnly.Key)
	assert.Equal(t, "Healthy", dailyOnly.Hysteresis)
	require.NotNil(t, dailyOnly.AvgMS)
	assert.InDelta(t, 15.0, *dailyOnly.AvgMS, 0.01)
	assert.Nil(t, dailyOnly.MaxMS)
	require.NotNil(t, dailyOnly.UptimePct)
	assert.InDelta(t, 75.0, *dailyOnly.UptimePct, 0.01)
	assert.Nil(t, dailyOnly.RecentStatuses)

	unpolled := rows[2]
	assert.Equal(t, "unpolled-check", unpolled.Key)
	assert.Equal(t, "PENDING", unpolled.Health)
	assert.Equal(t, "Not run yet", unpolled.Hysteresis)
	assert.Nil(t, unpolled.AvgMS)
	assert.Nil(t, unpolled.MaxMS)
	assert.Nil(t, unpolled.UptimePct)
	assert.Nil(t, unpolled.RecentStatuses)

	summaryNoTicks := buildWorkspaceSummary(&store.CronSummary{}, nil, rows, 0)
	assert.Nil(t, summaryNoTicks.CronHealthPct)
	assert.Equal(t, 30, summaryNoTicks.RetentionDays)
	assert.Equal(t, 1, summaryNoTicks.HealthyTargets)

	transientFail := buildWatchlistRows(
		[]cronmon.WatchItem{{Key: "t-fail", Tool: "ping", Target: "192.0.2.99"}},
		&store.CronSummary{States: []store.CronStateRecord{{JobKey: "t-fail", ToolName: "ping", Target: "192.0.2.99", LastStatus: "FAIL", ConsecutiveNonOK: 1, LastTickAt: now.Unix()}}},
		nil,
	)
	require.Len(t, transientFail, 1)
	assert.Equal(t, "FAIL", transientFail[0].Health)
	assert.Equal(t, "1/2 failed", transientFail[0].Hysteresis)
}

func TestBuildWatchlistRowsSkipsStaleDestStateAndUsesNewestTick(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 15, 0, 0, 0, time.UTC)

	items := []cronmon.WatchItem{
		{Key: "wan-public-dns-ping", Tool: "recipe_diff_ping", Target: "1.1.1.1"},
		{Key: "dest_active_dns", Tool: "recipe_diff_ping", Target: "1.1.1.1"},
	}
	cronStatus := &store.CronSummary{
		States: []store.CronStateRecord{
			{
				JobKey: "dest_removed_orphan", ToolName: "http_ping", Target: "https://removed.example",
				LastStatus: "FAIL", ActiveAlert: true, ConsecutiveNonOK: 2, LastTickAt: now.Unix(),
			},
			{
				JobKey: "dest_disabled_old", ToolName: "recipe_diff_ping", Target: "1.1.1.1",
				LastStatus: "FAIL", ActiveAlert: true, ConsecutiveNonOK: 3, LastTickAt: now.Add(-15 * time.Minute).Unix(),
			},
			{
				JobKey: "dest_active_dns", ToolName: "recipe_diff_ping", Target: "1.1.1.1",
				LastStatus: "FAIL", ActiveAlert: true, ConsecutiveNonOK: 2, LastTickAt: now.Add(-5 * time.Minute).Unix(),
			},
			{
				JobKey: "wan-public-dns-ping", ToolName: "recipe_diff_ping", Target: "1.1.1.1",
				LastStatus: "OK", ActiveAlert: false, ConsecutiveNonOK: 0, LastTickAt: now.Unix(),
			},
		},
	}

	rows := buildWatchlistRows(items, cronStatus, nil)
	require.Len(t, rows, 1)
	assert.Equal(t, "wan-public-dns-ping", rows[0].Key)
	assert.Equal(t, "OK", rows[0].Health)
	assert.Equal(t, "Healthy", rows[0].Hysteresis)
	assert.Equal(t, now.Format(time.RFC3339), rows[0].LastTick)
}

func TestIsLatencyComparableTool(t *testing.T) {
	t.Parallel()
	for _, tool := range []string{
		"", "ping", " HTTP_PING ", "recipe_diff_ping", "recipe_diff_http",
		"local_dns_query", "remote_dns_query", "split_dns_audit", "recipe_diff_dns", "tcp_port_scan",
	} {
		assert.True(t, isLatencyComparableTool(tool), "expected comparable: %q", tool)
	}
	for _, tool := range []string{"recipe_lan_radar", "arp_neighbor_sweep", "whois_query", "traceroute", "mtr_path_quality", "network_info"} {
		assert.False(t, isLatencyComparableTool(tool), "expected non-comparable: %q", tool)
	}
}

func TestAggregateJobsToBucketsLatencyScoping(t *testing.T) {
	t.Parallel()
	base := time.Date(2026, 11, 20, 10, 15, 0, 0, time.UTC)
	jobs := []store.JobRecord{
		{ToolName: "ping", Status: "OK", DurationMS: 10, CreatedAt: base.Unix()},
		{ToolName: "http_ping", Status: "WARN", DurationMS: 30, CreatedAt: base.Add(5 * time.Minute).Unix()},
		{ToolName: "recipe_lan_radar", Status: "OK", DurationMS: 25000, CreatedAt: base.Add(10 * time.Minute).Unix()},
		{ToolName: "whois_query", Status: "FAIL", DurationMS: 8000, CreatedAt: base.Add(15 * time.Minute).Unix()},
		{ToolName: "recipe_lan_radar", Status: "OK", DurationMS: 24000, CreatedAt: base.Add(2 * time.Hour).Unix()},
		{ToolName: "whois_query", Status: "WARN", DurationMS: 5000, CreatedAt: base.Add(2*time.Hour + 5*time.Minute).Unix()},
	}
	byTS, _ := aggregateJobsToBuckets(jobs, 3600)
	buckets, _, samples := finalizeTimeseriesBuckets(byTS, "24h")
	assert.Equal(t, int64(6), samples)
	require.Len(t, buckets, 2)

	// Bucket 0: 4 total jobs (2 OK, 1 WARN, 1 FAIL), latency only from ping (10) + http_ping (30).
	assert.Equal(t, "2026-11-20T10:00:00Z", buckets[0].BucketStart)
	assert.Equal(t, [4]int64{4, 2, 1, 1}, [4]int64{buckets[0].TotalCount, buckets[0].OKCount, buckets[0].WarnCount, buckets[0].FailCount})
	assert.InDelta(t, 50.0, buckets[0].UptimePct, 0.01)
	assert.Equal(t, "FAIL", buckets[0].Status)
	assertBucketLatency(t, buckets[0], 20.0, 10.0, 30.0)

	// Bucket 1: only non-comparable tools -> health counted, latency pointers nil and omitted in JSON.
	assert.Equal(t, "2026-11-20T12:00:00Z", buckets[1].BucketStart)
	assert.Equal(t, [3]int64{2, 1, 1}, [3]int64{buckets[1].TotalCount, buckets[1].OKCount, buckets[1].WarnCount})
	assert.InDelta(t, 50.0, buckets[1].UptimePct, 0.01)
	assert.Equal(t, "WARN", buckets[1].Status)
	assertBucketNoLatency(t, buckets[1])
	b1JSON, err := json.Marshal(buckets[1])
	require.NoError(t, err)
	assert.NotContains(t, string(b1JSON), `"avg_ms"`)
	assert.NotContains(t, string(b1JSON), `"min_ms"`)
	assert.NotContains(t, string(b1JSON), `"max_ms"`)
}

func assertBucketLatency(t *testing.T, b CronTimeseriesBucket, avg, minMS, maxMS float64) {
	t.Helper()
	require.NotNil(t, b.AvgMS)
	require.NotNil(t, b.MinMS)
	require.NotNil(t, b.MaxMS)
	assert.InDelta(t, avg, *b.AvgMS, 0.01)
	assert.InDelta(t, minMS, *b.MinMS, 0.01)
	assert.InDelta(t, maxMS, *b.MaxMS, 0.01)
}

func assertBucketNoLatency(t *testing.T, b CronTimeseriesBucket) {
	t.Helper()
	assert.Nil(t, b.AvgMS)
	assert.Nil(t, b.MinMS)
	assert.Nil(t, b.MaxMS)
}

func TestBuildCronTimeseriesWindowMetadataAndPerRunScoping(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 11, 20, 14, 30, 0, 0, time.UTC)
	st, err := store.Open(ctx, ":memory:", 8)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	t1, t2 := now.Add(-20*time.Minute), now.Add(-10*time.Minute)
	require.NoError(t, st.SaveJob(ctx, &store.JobRecord{
		JobID: "p1", ToolName: "ping", Target: "1.1.1.1", Source: "cron",
		Status: "OK", DurationMS: 15, CreatedAt: t1.Unix(),
	}))
	require.NoError(t, st.SaveJob(ctx, &store.JobRecord{
		JobID: "r1", ToolName: "recipe_lan_radar", Target: "192.168.1.0/24", Source: "cron",
		Status: "FAIL", DurationMS: 22000, CreatedAt: t2.Unix(),
	}))

	buckets, norm, samples, err := buildCronTimeseries(ctx, st, nil, "24h", now)
	require.NoError(t, err)
	assert.Equal(t, "24h", norm)
	assert.Equal(t, int64(2), samples)
	require.Len(t, buckets, 2)

	wantStart, wantEnd := now.Add(-24*time.Hour).Format(time.RFC3339), now.Format(time.RFC3339)
	assert.Equal(t, t1.Format(time.RFC3339), buckets[0].BucketStart)
	assert.Equal(t, wantStart, buckets[0].WindowStart)
	assert.Equal(t, wantEnd, buckets[0].WindowEnd)
	assertBucketLatency(t, buckets[0], 15.0, 15.0, 15.0)

	assert.Equal(t, t2.Format(time.RFC3339), buckets[1].BucketStart)
	assert.Equal(t, wantStart, buckets[1].WindowStart)
	assert.Equal(t, wantEnd, buckets[1].WindowEnd)
	assert.Equal(t, "FAIL", buckets[1].Status)
	assert.Equal(t, int64(1), buckets[1].FailCount)
	assertBucketNoLatency(t, buckets[1])

	raw, err := json.Marshal(cronResponse{Range: "24h", Timeseries: buckets})
	require.NoError(t, err)
	var decoded cronResponse
	require.NoError(t, json.Unmarshal(raw, &decoded))
	assert.Equal(t, wantStart, decoded.WindowStart)
	assert.Equal(t, wantEnd, decoded.WindowEnd)

	emptyRaw, err := json.Marshal(cronResponse{Range: "7d", Timeseries: []CronTimeseriesBucket{}})
	require.NoError(t, err)
	var emptyDecoded cronResponse
	require.NoError(t, json.Unmarshal(emptyRaw, &emptyDecoded))
	ws, err := time.Parse(time.RFC3339, emptyDecoded.WindowStart)
	require.NoError(t, err)
	we, err := time.Parse(time.RFC3339, emptyDecoded.WindowEnd)
	require.NoError(t, err)
	assert.Equal(t, 7*24*time.Hour, we.Sub(ws))
}

func TestBuildCronTimeseriesDailyRollupLatencyScoping(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, ":memory:", 8)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	summary := &store.CronSummary{
		States: []store.CronStateRecord{{JobKey: "lan-sweep", ToolName: "recipe_lan_radar", Target: "192.168.1.0/24"}},
		DailyStats: []store.CronDailyStat{
			{DayUTC: "2026-11-16", JobKey: "lan-sweep", OKCount: 2, FailCount: 1, AvgDurationMS: 25000},
			{DayUTC: "2026-11-16", JobKey: "ping:1.1.1.1", OKCount: 3, AvgDurationMS: 15},
			{DayUTC: "2026-11-17", JobKey: "recipe_lan_radar:192.168.1.0/24", OKCount: 1, WarnCount: 1, AvgDurationMS: 24000},
		},
	}

	buckets, norm, samples, err := buildCronTimeseries(ctx, st, summary, "7d", now)
	require.NoError(t, err)
	assert.Equal(t, "7d", norm)
	assert.Equal(t, int64(8), samples)
	require.Len(t, buckets, 2)

	// Day 1 counts all 6 ticks (5 OK, 1 FAIL) while latency reflects only ping (15ms).
	assert.Equal(t, [3]int64{6, 5, 1}, [3]int64{buckets[0].TotalCount, buckets[0].OKCount, buckets[0].FailCount})
	assert.Equal(t, "FAIL", buckets[0].Status)
	assertBucketLatency(t, buckets[0], 15.0, 15.0, 15.0)

	// Day 2 has health counts but nil latency pointers.
	assert.Equal(t, [3]int64{2, 1, 1}, [3]int64{buckets[1].TotalCount, buckets[1].OKCount, buckets[1].WarnCount})
	assert.Equal(t, "WARN", buckets[1].Status)
	assertBucketNoLatency(t, buckets[1])
}
