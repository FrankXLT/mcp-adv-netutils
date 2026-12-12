package webui

import (
	"cmp"
	"context"
	"math"
	"net/http"
	"slices"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
)

const (
	statsQueryTimeout      = 3 * time.Second
	statsWindowDays        = 30
	statsTopToolsCap       = 5
	statsProblemTargetsCap = 5
)

type statsLockedResponse struct {
	Locked   bool `json:"locked"`
	Redacted bool `json:"redacted"`
}

type statsEmptyResponse struct {
	Locked   bool `json:"locked"`
	Redacted bool `json:"redacted"`
	Empty    bool `json:"empty"`
}

type statsToolSummary struct {
	Tool      string  `json:"tool"`
	Total     int     `json:"total"`
	FailCount int     `json:"fail_count"`
	AvgMS     float64 `json:"avg_ms"`
}

type statsTargetProblem struct {
	Target        string `json:"target"`
	WarnCount     int    `json:"warn_count"`
	FailCount     int    `json:"fail_count"`
	TotalProblems int    `json:"total_problems"`
}

type statsDeviceCounts struct {
	Total         int `json:"total"`
	Physical      int `json:"physical"`
	ContainersVMs int `json:"containers_vms"`
	Routed        int `json:"routed"`
}

type statsResponse struct {
	Locked              bool                 `json:"locked"`
	Redacted            bool                 `json:"redacted"`
	Total               int                  `json:"total"`
	OK                  int                  `json:"ok"`
	Warn                int                  `json:"warn"`
	Fail                int                  `json:"fail"`
	IncidentCount       int                  `json:"incident_count"`
	PassRatePct         float64              `json:"pass_rate_pct"`
	AvgDurationMS       int64                `json:"avg_duration_ms"`
	TopTools            []statsToolSummary   `json:"top_tools"`
	TopProblemTargets   []statsTargetProblem `json:"top_problem_targets"`
	WatcherUptime24hPct *float64             `json:"watcher_uptime_24h_pct"`
	WatcherUptime30dPct *float64             `json:"watcher_uptime_30d_pct"`
	WatcherStatesCount  int                  `json:"watcher_states_count"`
	Devices             statsDeviceCounts    `json:"devices"`
	DestinationsCount   int64                `json:"destinations_count"`
	TotalJobsAllTime    int64                `json:"total_jobs_all_time"`
	DBSizeBytes         int64                `json:"db_size_bytes"`
}

// handleStats returns local diagnostic, Watcher, device, and store metrics,
// redacting all counts and identifiers when Deadbolt is enabled and locked.
func (h *studioHandler) handleStats(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	if h.deadbolt != nil && h.deadbolt.IsEnabled() && !h.isUnlocked(w, r) {
		writeJSON(w, http.StatusOK, statsLockedResponse{Locked: true, Redacted: true})
		return
	}
	if h.store == nil {
		writeJSON(w, http.StatusOK, statsEmptyResponse{Locked: false, Redacted: false, Empty: true})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), statsQueryTimeout)
	defer cancel()

	since := time.Now().UTC().Add(-statsWindowDays * 24 * time.Hour).Unix()
	jobsSummary, err := h.store.SummarizeJobs(ctx, store.JobFilter{Since: since})
	if err != nil {
		writeMappedError(w, err)
		return
	}
	cron24h, err := h.store.GetCronStatus(ctx, "24h")
	if err != nil {
		writeMappedError(w, err)
		return
	}
	cron30d, err := h.store.GetCronStatus(ctx, "30d")
	if err != nil {
		writeMappedError(w, err)
		return
	}
	devCounts, err := h.store.CountLANDevicesBySegment(ctx)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	storeStats, err := h.store.Stats(ctx)
	if err != nil {
		writeMappedError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, buildStatsResponse(jobsSummary, cron24h, cron30d, devCounts, &storeStats))
}

func buildStatsResponse(
	jobsSummary *store.JobWindowSummary,
	cron24h, cron30d *store.CronSummary,
	devCounts store.LANDeviceSegmentCounts,
	storeStats *store.StoreStats,
) statsResponse {
	resp := statsResponse{
		TopTools:            []statsToolSummary{},
		TopProblemTargets:   []statsTargetProblem{},
		WatcherUptime24hPct: computeWatcherUptimePct(cron24h),
		WatcherUptime30dPct: computeWatcherUptimePct(cron30d),
		Devices: statsDeviceCounts{
			Total:         devCounts.Total,
			Physical:      devCounts.PhysicalUAA,
			ContainersVMs: devCounts.ContainerLAA,
			Routed:        devCounts.Routed,
		},
	}
	if jobsSummary != nil {
		resp.Total = jobsSummary.TotalMatching
		resp.OK = jobsSummary.OKCount
		resp.Warn = jobsSummary.WarnCount
		resp.Fail = jobsSummary.FailCount
		resp.IncidentCount = jobsSummary.IncidentCount
		resp.PassRatePct = roundTo(jobsSummary.PassRatePct, 1)
		resp.AvgDurationMS = int64(math.Round(jobsSummary.AvgDurationMS))
		resp.TopTools = buildTopTools(jobsSummary.ToolBreakdown)
		resp.TopProblemTargets = buildTopProblemTargets(jobsSummary.TopProblemTargets)
	}
	if cron30d != nil {
		resp.WatcherStatesCount = len(cron30d.States)
	}
	if storeStats != nil {
		resp.DestinationsCount = storeStats.DestinationCount
		resp.TotalJobsAllTime = storeStats.JobCount
		resp.DBSizeBytes = storeStats.DBSizeBytes
		if cron30d == nil {
			resp.WatcherStatesCount = int(storeStats.CronStateCount)
		}
	}
	return resp
}

func buildTopTools(breakdown []store.ToolDigestCount) []statsToolSummary {
	if len(breakdown) == 0 {
		return []statsToolSummary{}
	}
	sorted := slices.Clone(breakdown)
	slices.SortFunc(sorted, func(a, b store.ToolDigestCount) int {
		if c := cmp.Compare(b.Total, a.Total); c != 0 {
			return c
		}
		return cmp.Compare(a.ToolName, b.ToolName)
	})
	if len(sorted) > statsTopToolsCap {
		sorted = sorted[:statsTopToolsCap]
	}
	out := make([]statsToolSummary, 0, len(sorted))
	for i := range sorted {
		item := &sorted[i]
		out = append(out, statsToolSummary{
			Tool:      item.ToolName,
			Total:     item.Total,
			FailCount: item.FailCount,
			AvgMS:     roundTo(item.AvgDurationMS, 1),
		})
	}
	return out
}

func buildTopProblemTargets(targets []store.TargetProblemCount) []statsTargetProblem {
	if len(targets) == 0 {
		return []statsTargetProblem{}
	}
	limit := min(len(targets), statsProblemTargetsCap)
	out := make([]statsTargetProblem, 0, limit)
	for i := range targets[:limit] {
		item := &targets[i]
		out = append(out, statsTargetProblem{
			Target:        item.Target,
			WarnCount:     item.WarnCount,
			FailCount:     item.FailCount,
			TotalProblems: item.TotalNonOK,
		})
	}
	return out
}

// computeWatcherUptimePct computes the OK-tick percentage across DailyStats,
// returning nil when no Watcher ticks were recorded in the period.
func computeWatcherUptimePct(summary *store.CronSummary) *float64 {
	if summary == nil {
		return nil
	}
	var okTicks, totalTicks int64
	for i := range summary.DailyStats {
		d := &summary.DailyStats[i]
		okTicks += d.OKCount
		totalTicks += d.OKCount + d.WarnCount + d.FailCount
	}
	if totalTicks == 0 {
		return nil
	}
	pct := roundTo((float64(okTicks)/float64(totalTicks))*100, 1)
	return &pct
}
