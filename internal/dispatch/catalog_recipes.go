package dispatch

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/ascii"
	"github.com/FrankXLT/mcp-adv-netutils/internal/cronmon"
	"github.com/FrankXLT/mcp-adv-netutils/internal/http_ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/recipes"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
)

var (
	fixedSampleNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	recipeCatalogTools = []string{
		"recipe_diff_ping",
		"recipe_diff_dns",
		"recipe_diff_http",
		"recipe_diff_snapshot",
		"recipe_host_card",
		"recipe_lan_radar",
		"recipe_path_autopsy",
		"recipe_wake_verify",
	}
)

// CatalogCategories returns the ordered list of canonical tool catalog categories.
func CatalogCategories() []string {
	return []string{
		categoryCoreUtility,
		categoryActiveProbes,
		categoryRecipes,
		categoryOpsAndControl,
	}
}

// CanonicalCatalog renders deterministic default, quick, and rich ASCII cards for all 38 tools.
func CanonicalCatalog() ([]CatalogEntry, error) {
	coreEntries, err := BuildCoreCatalogEntries()
	if err != nil {
		return nil, err
	}
	recipeEntries, err := buildRecipeCatalogEntries()
	if err != nil {
		return nil, err
	}
	opsEntries, err := buildOpsCatalogEntries()
	if err != nil {
		return nil, err
	}
	out := make([]CatalogEntry, 0, len(coreEntries)+len(recipeEntries)+len(opsEntries))
	out = append(out, coreEntries...)
	out = append(out, recipeEntries...)
	out = append(out, opsEntries...)
	return out, nil
}

// CatalogByTool returns all 38 canonical catalog entries indexed by tool name.
func CatalogByTool() (map[string]CatalogEntry, error) {
	entries, err := CanonicalCatalog()
	if err != nil {
		return nil, err
	}
	byTool := make(map[string]CatalogEntry, len(entries))
	for i := range entries {
		byTool[entries[i].Tool] = entries[i]
	}
	return byTool, nil
}

func buildRecipeCatalogEntries() ([]CatalogEntry, error) {
	entries := make([]CatalogEntry, 0, len(recipeCatalogTools))
	for _, tool := range recipeCatalogTools {
		entry, err := buildRecipeCatalogEntry(tool, categoryRecipes)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func buildRecipeCatalogEntry(tool, category string) (CatalogEntry, error) {
	res, err := recipes.SampleRecipeResult(tool)
	if err != nil {
		return CatalogEntry{}, fmt.Errorf("sample recipe %s: %w", tool, err)
	}
	return renderCatalogEntry(tool, category, buildSampleRecipeExec(tool, res))
}

// RenderExtraDocCard renders non-catalog documentation example cards via the canonical ASCII renderer.
func RenderExtraDocCard(key, style string) (string, error) {
	switch strings.TrimSpace(key) {
	case "recipe_diff_http_expiring":
		res, err := recipes.SampleDiffHTTPExpiringResult()
		if err != nil {
			return "", fmt.Errorf("sample recipe_diff_http_expiring: %w", err)
		}
		ex := buildSampleRecipeExec("recipe_diff_http", res)
		if ex == nil || ex.Card == nil {
			return "", fmt.Errorf("missing report card for %s", key)
		}
		if shouldSuppressStaticVisuals("recipe_diff_http") {
			ex.Card.SuppressVisuals = true
		}
		if ex.Card.DurationMS <= 0 {
			ex.Card.DurationMS = 1
		}
		rendered, err := ascii.Render(ex.Card, style)
		if err != nil {
			return "", fmt.Errorf("render extra doc card %s: %w", key, err)
		}
		return rendered, nil
	default:
		return "", fmt.Errorf("unknown extra doc card %q", key)
	}
}

func buildSampleRecipeExec(tool string, res *recipes.RecipeResult) *toolExec {
	if res == nil {
		return nil
	}
	var resTarget string
	var durMS int64 = 1
	if res.Card != nil {
		resTarget = res.Card.Target
		if res.Card.DurationMS > 0 {
			durMS = res.Card.DurationMS
		}
	}
	ex := buildRecipeExec(tool, res, resTarget, durMS, fixedSampleNow)
	if ex != nil && ex.Card != nil {
		ex.Card.ToolName = tool
		if ex.Card.DurationMS <= 0 {
			ex.Card.DurationMS = durMS
		}
	}
	return ex
}

func buildOpsCatalogEntries() ([]CatalogEntry, error) {
	digestEntry, err := buildRecipeCatalogEntry("render_run_digest", categoryOpsAndControl)
	if err != nil {
		return nil, err
	}
	cronEntry, err := buildCronStatusCatalogEntry()
	if err != nil {
		return nil, err
	}
	jobEntry, err := buildJobReportCatalogEntry()
	if err != nil {
		return nil, err
	}
	watchEntry, err := buildWatchlistCatalogEntry()
	if err != nil {
		return nil, err
	}
	destEntry, err := buildDestinationsCatalogEntry()
	if err != nil {
		return nil, err
	}
	unlockEntry, lockEntry, err := buildDeadboltCatalogEntries()
	if err != nil {
		return nil, err
	}
	return []CatalogEntry{
		digestEntry,
		cronEntry,
		jobEntry,
		watchEntry,
		destEntry,
		unlockEntry,
		lockEntry,
	}, nil
}

func buildCronStatusCatalogEntry() (CatalogEntry, error) {
	dailyStats := make([]store.CronDailyStat, 0, 14)
	for i := 13; i >= 0; i-- {
		day := fixedSampleNow.AddDate(0, 0, -i).Format("2006-01-02")
		stat := store.CronDailyStat{
			DayUTC: day, JobKey: "relay-path", OKCount: 24, AvgDurationMS: 42.5,
			UpdatedAt: fixedSampleNow.Unix(),
		}
		switch i {
		case 2:
			stat.WarnCount = 1
			stat.OKCount = 23
		case 0:
			stat.FailCount = 2
			stat.WarnCount = 1
			stat.OKCount = 21
		}
		dailyStats = append(dailyStats, stat)
	}
	summary := &store.CronSummary{
		Period: "24h",
		Since:  fixedSampleNow.Add(-24 * time.Hour).Unix(),
		States: []store.CronStateRecord{
			{
				JobKey: "relay-path", ToolName: "recipe_diff_ping", Target: "198.51.100.10",
				ConsecutiveNonOK: 2, ActiveAlert: true, LastStatus: statusFAIL,
				LastTickAt:      fixedSampleNow.Add(-5 * time.Minute).Unix(),
				LastAlertFlipAt: fixedSampleNow.Add(-5 * time.Minute).Unix(),
				LastJobID:       "job-cron-101", LastSummary: "2/2 probes failed (100% loss)",
			},
			{
				JobKey: "api-tls", ToolName: "tls_certificate_check", Target: "api.example.com",
				ConsecutiveNonOK: 1, ActiveAlert: false, LastStatus: statusWARN,
				LastTickAt: fixedSampleNow.Add(-10 * time.Minute).Unix(),
				LastJobID:  "job-cron-102", LastSummary: "Cert expires in 14d (<30d threshold)",
			},
			{
				JobKey: "gw-ping", ToolName: "ping", Target: "192.0.2.1",
				ConsecutiveNonOK: 0, ActiveAlert: false, LastStatus: statusOK,
				LastTickAt: fixedSampleNow.Add(-2 * time.Minute).Unix(),
				LastJobID:  "job-cron-103", LastSummary: "3/3 ok, avg 0.62ms",
			},
		},
		DailyStats: dailyStats,
	}
	return renderCatalogEntry("get_cron_status", categoryOpsAndControl, buildCronStatusExec(summary, nil, 18))
}

func buildJobReportCatalogEntry() (CatalogEntry, error) {
	passed := true
	httpRes := &http_ping.HTTPPingResponse{
		Target: "https://api.example.com/health", Method: "GET", RequestsSent: 3, SuccessCount: 3,
		AssertionPassed: &passed, Assertions: &http_ping.AssertionReport{Passed: true, Summary: "HTTP 200 & TLS >30d"},
		AvgDNSTime: 4.2, AvgConnTime: 11.5, AvgTLSTime: 18.4, AvgTTFBTime: 46.8, AvgTotalTime: 51.2,
		Results: []http_ping.HTTPPingResult{
			{Sequence: 1, StatusCode: 200, Status: "200 OK", TTFBTime: 48.1, TotalTime: 53.0, Success: true},
			{Sequence: 2, StatusCode: 200, Status: "200 OK", TTFBTime: 45.2, TotalTime: 49.8, Success: true},
			{Sequence: 3, StatusCode: 200, Status: "200 OK", TTFBTime: 47.1, TotalTime: 50.8, Success: true},
		},
	}
	httpExec := applyHTTPAssertionStatus(buildHTTPPingExec(httpRes, 295), httpRes)
	expiresAt := fixedSampleNow.Add(store.DefaultRetention)
	archivedOut, err := finalizeOutcome("http_ping", ascii.StyleDefault, httpExec, fixedSampleNow, 295, 295.0, "job-example-001", expiresAt)
	if err != nil {
		return CatalogEntry{}, fmt.Errorf("finalize get_job_report fixture: %w", err)
	}
	payloadJSON, err := encodePayloadEnvelope(archivedOut)
	if err != nil {
		return CatalogEntry{}, fmt.Errorf("encode get_job_report payload: %w", err)
	}
	rec := &store.JobRecord{
		JobID: "job-example-001", ToolName: archivedOut.Tool, Target: archivedOut.Target,
		Source: "mcp", Status: archivedOut.Status, Summary: archivedOut.Summary,
		PayloadJSON: payloadJSON, ASCIIDefault: archivedOut.ASCII[ascii.StyleDefault],
		DurationMS: archivedOut.DurationMS, CreatedAt: fixedSampleNow.Unix(), ExpiresAt: expiresAt.Unix(),
	}
	defOut, err := outcomeFromJobRecord(rec, ascii.StyleDefault)
	if err != nil {
		return CatalogEntry{}, fmt.Errorf("get_job_report default: %w", err)
	}
	quickOut, err := outcomeFromJobRecord(rec, ascii.StyleQuick)
	if err != nil {
		return CatalogEntry{}, fmt.Errorf("get_job_report quick: %w", err)
	}
	richOut, err := outcomeFromJobRecord(rec, ascii.StyleRich)
	if err != nil {
		return CatalogEntry{}, fmt.Errorf("get_job_report rich: %w", err)
	}
	if defOut.Output == "" || quickOut.Output == "" || richOut.Output == "" {
		return CatalogEntry{}, errors.New("get_job_report rendered empty style output")
	}
	return CatalogEntry{
		Tool:     "get_job_report",
		Category: categoryOpsAndControl,
		Default:  defOut.Output,
		Quick:    quickOut.Output,
		Rich:     richOut.Output,
	}, nil
}

func buildWatchlistCatalogEntry() (CatalogEntry, error) {
	res := &cronmon.ManageResult{
		Action: "list",
		Items: []cronmon.WatchItem{
			{Key: "gw-ping", Schedule: "*/5 * * * *", Tool: "ping", Target: "192.0.2.1", Enabled: true},
			{Key: "api-tls", Schedule: "0 * * * *", Tool: "tls_certificate_check", Target: "api.example.com", Enabled: true},
			{Key: "relay-path", Schedule: "*/15 * * * *", Tool: "recipe_diff_ping", Target: "198.51.100.10", Enabled: false},
		},
	}
	return renderCatalogEntry("manage_cron_watchlist", categoryOpsAndControl, buildManageWatchlistExec(res, 12))
}

func buildDestinationsCatalogEntry() (CatalogEntry, error) {
	res := &DestinationResult{
		Action: "list",
		Items: []store.SavedDestination{
			{
				ID: "dst-gw", Name: "Core Gateway", Target: "192.0.2.1",
				Category: "Core", DefaultCheck: "ping", Pinned: true,
				MonitorEnabled: true, MonitorSchedule: "*/5 * * * *",
			},
			{
				ID: "dst-api", Name: "API Health", Target: "https://api.example.com/health",
				Category: "Web", DefaultCheck: "recipe_diff_http", Pinned: true,
				MonitorEnabled: true, MonitorSchedule: "*/10 * * * *",
			},
			{
				ID: "dst-nas", Name: "Storage Host", Target: "nas.example.net",
				Category: "Infra", MAC: "00:00:5e:00:53:20", DefaultCheck: "recipe_host_card",
				Pinned: false, MonitorEnabled: false,
			},
		},
	}
	return renderCatalogEntry("manage_saved_destinations", categoryOpsAndControl, buildManageDestinationsExec(res, 8))
}

func buildDeadboltCatalogEntries() (CatalogEntry, CatalogEntry, error) {
	unlockedStatus := &security.DeadboltStatus{
		Enabled: true, Unlocked: true,
		ExpiresAt: fixedSampleNow.Add(15 * time.Minute), TTLSeconds: 900, RemainingSeconds: 899,
		AllowLockedCronSummary: true,
	}
	unlockSummary := fmt.Sprintf("Deadbolt unlocked (expires %s)", unlockedStatus.ExpiresAt.UTC().Format(time.RFC3339))
	unlockEntry, err := renderCatalogEntry(
		"unlock_netutils",
		categoryOpsAndControl,
		buildDeadboltExec("unlock_netutils", statusOK, unlockSummary, unlockedStatus, 2),
	)
	if err != nil {
		return CatalogEntry{}, CatalogEntry{}, err
	}
	lockedStatus := &security.DeadboltStatus{
		Enabled: true, Unlocked: false, TTLSeconds: 900, RemainingSeconds: 0,
		AllowLockedCronSummary: true,
	}
	lockEntry, err := renderCatalogEntry(
		"lock_netutils",
		categoryOpsAndControl,
		buildDeadboltExec("lock_netutils", statusOK, "deadbolt locked", lockedStatus, 1),
	)
	if err != nil {
		return CatalogEntry{}, CatalogEntry{}, err
	}
	return unlockEntry, lockEntry, nil
}
