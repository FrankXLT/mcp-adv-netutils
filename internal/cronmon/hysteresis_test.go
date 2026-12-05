package cronmon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/ascii"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWatchlistValidationAndFileErrors(t *testing.T) {
	t.Parallel()

	_, err := LoadWatchlist("")
	require.ErrorIs(t, err, ErrInvalidWatchlist)

	_, err = LoadWatchlist(filepath.Join(t.TempDir(), "missing.yaml"))
	require.Error(t, err)

	require.ErrorIs(t, SaveWatchlist("", &WatchlistFile{Version: 1}), ErrInvalidWatchlist)
	require.ErrorIs(t, ValidateWatchlist(nil), ErrInvalidWatchlist)

	for _, tc := range []struct {
		name string
		wl   *WatchlistFile
	}{
		{name: "bad webhook", wl: &WatchlistFile{WebhookURL: "ftp://example.com/hook"}},
		{name: "empty key", wl: &WatchlistFile{Items: []WatchItem{{Schedule: "* * * * *", Tool: "ping"}}}},
		{name: "empty schedule", wl: &WatchlistFile{Items: []WatchItem{{Key: "k1", Tool: "ping"}}}},
		{name: "empty tool", wl: &WatchlistFile{Items: []WatchItem{{Key: "k1", Schedule: "* * * * *"}}}},
		{name: "neg timeout", wl: &WatchlistFile{Items: []WatchItem{{Key: "k1", Schedule: "* * * * *", Tool: "ping", TimeoutSeconds: -1}}}},
		{name: "dup key", wl: &WatchlistFile{Items: []WatchItem{
			{Key: "k1", Schedule: "* * * * *", Tool: "ping"},
			{Key: "k1", Schedule: "* * * * *", Tool: "ping"},
		}}},
		{name: "bad cron", wl: &WatchlistFile{Items: []WatchItem{{Key: "k1", Schedule: "not-cron", Tool: "ping"}}}},
	} {
		require.ErrorIs(t, ValidateWatchlist(tc.wl), ErrInvalidWatchlist, tc.name)
	}

	assert.Equal(t, &WatchlistFile{Version: 1}, cloneWatchlist(nil))
	cloned := cloneAnyMap(map[string]any{
		"nested": map[string]any{"a": 1},
		"slice":  []any{"x", "y"},
	})
	cloned["nested"].(map[string]any)["a"] = 2
	assert.Equal(t, 2, cloned["nested"].(map[string]any)["a"])
}

func TestManageWatchlistAndSchedulerGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestJobStore(t)

	_, err := NewScheduler(nil)
	require.Error(t, err)

	runner := func(_ context.Context, item WatchItem) (*RunResult, error) {
		if item.Target == "fail.test" {
			return nil, errors.New("probe failed")
		}
		return &RunResult{Status: "HEALTHY", Summary: "", DurationMS: 5}, nil
	}

	sched := newTestScheduler(t, s, "", &WatchlistFile{
		Version: 1,
		Items:   []WatchItem{{Key: "k1", Schedule: "*/5 * * * *", Tool: "ping", Target: "1.1.1.1", Enabled: true}},
	}, runner, nil)

	require.Error(t, sched.Start(nil))
	require.NoError(t, sched.Start(ctx))
	require.NoError(t, sched.Start(ctx)) // idempotent start
	require.NoError(t, sched.Stop(nil))  // nil ctx defaults to Background

	// Start again after Stop recreates s.cron.
	require.NoError(t, sched.Start(ctx))
	require.NoError(t, sched.Stop(ctx))
	require.NoError(t, sched.Reload())

	_, err = sched.ManageWatchlist(nil, ManageParams{Action: "list"})
	require.Error(t, err)
	_, err = sched.ManageWatchlist(ctx, ManageParams{Action: "bogus"})
	require.Error(t, err)
	_, err = sched.ManageWatchlist(ctx, ManageParams{Action: "add", Key: "  "})
	require.ErrorIs(t, err, ErrInvalidWatchlist)
	_, err = sched.ManageWatchlist(ctx, ManageParams{Action: "add", Key: "k1", Schedule: "* * * * *", Tool: "ping"})
	require.ErrorIs(t, err, ErrInvalidWatchlist)
	_, err = sched.ManageWatchlist(ctx, ManageParams{Action: "remove", Key: "missing"})
	require.ErrorIs(t, err, ErrItemNotFound)

	// Update errors and valid partial updates (args, enabled, timeout).
	_, err = sched.ManageWatchlist(ctx, ManageParams{Action: "update", Key: "k1", Schedule: "bad"})
	require.ErrorIs(t, err, ErrInvalidWatchlist)
	_, err = sched.ManageWatchlist(ctx, ManageParams{Action: "update", Key: "k1", TimeoutSeconds: -5})
	require.ErrorIs(t, err, ErrInvalidWatchlist)

	disabled := false
	upd, err := sched.ManageWatchlist(ctx, ManageParams{
		Action: "update", Key: "k1", Tool: "http_ping", Target: "fail.test",
		Args: map[string]any{"count": 2}, Enabled: &disabled, TimeoutSeconds: 10,
	})
	require.NoError(t, err)
	assert.False(t, upd.Item.Enabled)
	assert.Equal(t, 10, upd.Item.TimeoutSeconds)

	// RunOnce & RunItemNow guards.
	require.Error(t, sched.RunOnce(nil))
	_, err = sched.RunItemNow(nil, "k1")
	require.Error(t, err)
	_, err = sched.RunItemNow(ctx, "  ")
	require.ErrorIs(t, err, ErrItemNotFound)
	_, err = sched.RunItemNow(ctx, "missing")
	require.ErrorIs(t, err, ErrItemNotFound)

	// Re-enable and verify RunOnce propagates runner error.
	_, err = sched.ManageWatchlist(ctx, ManageParams{Action: "resume", Key: "k1"})
	require.NoError(t, err)
	require.Error(t, sched.RunOnce(ctx))
}

func TestWebhookDispatchAndNormalizationAndStatusCard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestJobStore(t)

	// Webhook syntax validation and HTTP error status handling.
	_, err := validateWebhookSyntax("://bad")
	require.Error(t, err)
	_, err = validateWebhookSyntax("ftp://hooks.example.test/a")
	require.Error(t, err)
	_, err = validateWebhookSyntax("https:///no-host")
	require.Error(t, err)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect-loop" {
			http.Redirect(w, r, "/redirect-loop", http.StatusFound)
			return
		}
		if r.URL.Path == "/redirect-meta" {
			http.Redirect(w, r, "http://169.254.169.254/latest", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	guard, err := security.NewTargetGuard([]string{"127.0.0.1/32"}, nil)
	require.NoError(t, err)

	sched := &Scheduler{
		store:      s,
		guard:      guard,
		httpClient: &http.Client{Timeout: 2 * time.Second, CheckRedirect: newDefaultHTTPClient(guard).CheckRedirect},
		watchlist:  &WatchlistFile{Version: 1},
	}

	require.Error(t, sched.dispatchWebhook(ctx, srv.URL, nil))
	st := &store.CronStateRecord{JobKey: "k1", ToolName: "ping", Target: "1.1.1.1", LastStatus: "FAIL"}
	err = sched.dispatchWebhook(ctx, srv.URL+"/err", st)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 500")

	err = sched.dispatchWebhook(ctx, srv.URL+"/redirect-loop", st)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "redirects")

	err = sched.dispatchWebhook(ctx, srv.URL+"/redirect-meta", st)
	require.Error(t, err)

	// Normalization variants.
	assert.Equal(t, "OK", normalizeCronStatus("PASS"))
	assert.Equal(t, "WARN", normalizeCronStatus("DEGRADED"))
	assert.Equal(t, "FAIL", normalizeCronStatus("UNKNOWN"))

	stNorm, sumNorm, _, _, durNorm := normalizeRunResult(nil, nil, 15)
	assert.Equal(t, "FAIL", stNorm)
	assert.Equal(t, "execution failed", sumNorm)
	assert.Equal(t, int64(15), durNorm)

	stNorm2, sumNorm2, _, _, _ := normalizeRunResult(&RunResult{Status: "OK"}, errors.New("boom"), 10)
	assert.Equal(t, "FAIL", stNorm2)
	assert.Equal(t, "boom", sumNorm2)

	// BuildCronStatusCard nil ctx, empty summary, and WARN/OK fallback health states.
	_, _, err = sched.BuildCronStatusCard(nil, "24h")
	require.Error(t, err)

	hStates, spark, ticks := buildDailyTrendData(nil)
	assert.Nil(t, hStates)
	assert.Nil(t, spark)
	assert.Equal(t, int64(0), ticks)

	_, _, err = s.RecordCronTick(ctx, "ok-only", "ping", "1.1.1.1", "OK", "j-ok", "", 0, time.Now().UTC())
	require.NoError(t, err)
	_, cardOK, err := sched.BuildCronStatusCard(ctx, "24h")
	require.NoError(t, err)
	assert.Equal(t, "OK", cardOK.Status)

	_, _, err = s.RecordCronTick(ctx, "warn-one", "ping", "1.1.1.1", "WARN", "j-w", "jitter", 0, time.Now().UTC())
	require.NoError(t, err)
	_, cardWarn, err := sched.BuildCronStatusCard(ctx, "24h")
	require.NoError(t, err)
	assert.Equal(t, "WARN", cardWarn.Status)
}

func TestWatchItemPolicyOptInGuardAndValidation(t *testing.T) {
	t.Parallel()

	require.ErrorIs(t, ValidateWatchItemPolicy(nil), ErrInvalidWatchlist)

	for _, tool := range []string{"wan_speed_test", "iperf3_probe"} {
		item := WatchItem{Key: "bw-" + tool, Schedule: "0 * * * *", Tool: tool, Target: "10.0.0.1"}
		err := ValidateWatchlist(&WatchlistFile{Version: 1, Items: []WatchItem{item}})
		require.ErrorIs(t, err, ErrInvalidWatchlist)
		assert.Contains(t, err.Error(), "allow_cron: true")

		item.Args = map[string]any{"allow_cron": false}
		require.ErrorIs(t, ValidateWatchItemPolicy(&item), ErrInvalidWatchlist)

		item.Args = map[string]any{"allow_cron": "true"}
		require.ErrorIs(t, ValidateWatchItemPolicy(&item), ErrInvalidWatchlist)

		item.Args = map[string]any{"allow_cron": true}
		require.NoError(t, ValidateWatchlist(&WatchlistFile{Version: 1, Items: []WatchItem{item}}))
	}

	badMethod := WatchItem{
		Key: "m1", Schedule: "* * * * *", Tool: "http_ping", Target: "https://web.lan",
		Assertions: &store.MonitorAssertions{HTTPMethod: "TRACE"},
	}
	require.ErrorIs(t, ValidateWatchItemPolicy(&badMethod), ErrInvalidWatchlist)

	badStatus := WatchItem{
		Key: "s1", Schedule: "* * * * *", Tool: "http_ping", Target: "https://web.lan",
		Assertions: &store.MonitorAssertions{HTTPMethod: "head", ExpectedStatus: "999"},
	}
	require.ErrorIs(t, ValidateWatchItemPolicy(&badStatus), ErrInvalidWatchlist)
}

func TestWatchItemNodeAssertionsRoundTripAndManage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestJobStore(t)
	wlPath := filepath.Join(t.TempDir(), "watchlist.yaml")

	want := &WatchlistFile{
		Version: 1,
		Items: []WatchItem{{
			Key: "api-health", Schedule: "*/5 * * * *", Tool: "http_ping",
			Target: "https://api.lan:8443/health", Node: "edge-gw", Enabled: true,
			Assertions: &store.MonitorAssertions{
				Node: "edge-gw", HTTPMethod: "HEAD", ExpectedStatus: "200,204",
				MinTLSDays: 14, BodyContains: "ok", BodyRegex: `^ok$`,
			},
		}},
	}
	require.NoError(t, SaveWatchlist(wlPath, want))
	got, err := LoadWatchlist(wlPath)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	sched := newTestScheduler(t, s, wlPath, nil, func(_ context.Context, _ WatchItem) (*RunResult, error) {
		return &RunResult{Status: "OK", Summary: "ok"}, nil
	}, nil)
	_, err = sched.ManageWatchlist(ctx, ManageParams{
		Action: "add", Key: "web-2", Schedule: "*/5 * * * *", Tool: "http_ping",
		Target: "https://web2.lan/status", Node: "node-b",
		Assertions: &store.MonitorAssertions{HTTPMethod: "GET", ExpectedStatus: "200-299", BodyRegex: `status`},
	})
	require.NoError(t, err)

	_, err = sched.ManageWatchlist(ctx, ManageParams{
		Action: "update", Key: "web-2",
		Assertions: &store.MonitorAssertions{BodyRegex: "[unclosed"},
	})
	require.ErrorIs(t, err, ErrInvalidWatchlist)

	upd, err := sched.ManageWatchlist(ctx, ManageParams{
		Action: "update", Key: "web-2", Node: "node-b2",
		Assertions: &store.MonitorAssertions{HTTPMethod: "POST", ExpectedStatus: "201", MinTLSDays: 7},
	})
	require.NoError(t, err)
	require.NotNil(t, upd.Item)
	assert.Equal(t, "node-b2", upd.Item.Node)
	require.NotNil(t, upd.Item.Assertions)
	assert.Equal(t, "POST", upd.Item.Assertions.HTTPMethod)
	assert.Equal(t, 7, upd.Item.Assertions.MinTLSDays)

	reloaded, err := LoadWatchlist(wlPath)
	require.NoError(t, err)
	assert.Equal(t, "node-b2", reloaded.Items[1].Node)
	assert.Equal(t, "201", reloaded.Items[1].Assertions.ExpectedStatus)

	cleared, err := sched.ManageWatchlist(ctx, ManageParams{
		Action: "update", Key: "web-2", ClearNode: true, ClearAssertions: true,
	})
	require.NoError(t, err)
	require.NotNil(t, cleared.Item)
	assert.Empty(t, cleared.Item.Node)
	assert.Nil(t, cleared.Item.Assertions)

	reloadedCleared, err := LoadWatchlist(wlPath)
	require.NoError(t, err)
	assert.Empty(t, reloadedCleared.Items[1].Node)
	assert.Nil(t, reloadedCleared.Items[1].Assertions)

	// Passing whitespace-only assertions normalizes to nil rather than persisting empty rules.
	_, err = sched.ManageWatchlist(ctx, ManageParams{
		Action: "update", Key: "web-2", Assertions: &store.MonitorAssertions{ExpectedStatus: "  ", HTTPMethod: " "},
	})
	require.NoError(t, err)
	reloadedNorm, err := LoadWatchlist(wlPath)
	require.NoError(t, err)
	assert.Nil(t, reloadedNorm.Items[1].Assertions)
}

func TestExecuteAndRecordIncidentsAndStatusCardNotes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestJobStore(t)

	statuses := []string{"OK", "WARN", "FAIL", "OK"}
	var idx int
	now := time.Unix(1_700_000_000, 0).UTC()
	sched := newTestScheduler(t, s, "", &WatchlistFile{
		Version: 1,
		Items: []WatchItem{{
			Key: "edge-http", Schedule: "*/5 * * * *", Tool: "http_ping",
			Target: "https://web.lan:8443/health", Enabled: true,
		}},
	}, func(_ context.Context, _ WatchItem) (*RunResult, error) {
		st := statuses[idx]
		idx++
		return &RunResult{Status: st, Summary: "tick-" + st, DurationMS: 12}, nil
	}, func() time.Time {
		now = now.Add(time.Minute)
		return now
	})

	for range statuses {
		_, err := sched.RunItemNow(ctx, "edge-http")
		require.NoError(t, err)
	}

	summary, card, err := sched.BuildCronStatusCard(ctx, "24h")
	require.NoError(t, err)
	require.Len(t, summary.RecentIncidents, 3)

	transitions := make([]string, 0, len(summary.RecentIncidents))
	for _, inc := range summary.RecentIncidents {
		assert.Equal(t, "web.lan", inc.Node)
		transitions = append(transitions, inc.PrevState+"->"+inc.NextState)
	}
	assert.Equal(t, []string{"Failed->Recovered", "Warning->Failed", "Healthy->Warning"}, transitions)
	assert.Contains(t, card.Notes, "Incident: web.lan/https://web.lan:8443/health Failed->Recovered (tick-OK)")
	assert.Contains(t, card.Notes, "Incident: web.lan/https://web.lan:8443/health Warning->Failed (tick-FAIL)")
	assert.Contains(t, card.Notes, "Incident: web.lan/https://web.lan:8443/health Healthy->Warning (tick-WARN)")
}

func TestMergeAssertionArgsAndDeriveNodeGroup(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "rack-1", DeriveNodeGroup("  rack-1 ", "https://web.lan:8443/api"))
	assert.Equal(t, "web.lan", DeriveNodeGroup("", "https://web.lan:8443/api"))
	assert.Equal(t, "::1", DeriveNodeGroup("", "https://[::1]:8443/health"))
	assert.Equal(t, "10.0.0.5", DeriveNodeGroup("", "10.0.0.5:9100"))
	assert.Equal(t, "nas.lan", DeriveNodeGroup("", "nas.lan"))

	item := &WatchItem{
		Key: "k1",
		Args: map[string]any{
			"method":        "POST",
			"body_contains": "  ",
			"min_tls_days":  0,
		},
		Assertions: &store.MonitorAssertions{
			HTTPMethod: "head", ExpectedStatus: "200,204", MinTLSDays: 21,
			BodyContains: "healthy", BodyRegex: `^healthy$`,
		},
	}
	merged := MergeAssertionArgs(item, item.Args)
	assert.Equal(t, "POST", merged["method"])
	assert.Equal(t, "200,204", merged["expected_status"])
	assert.Equal(t, 21, merged["min_tls_days"])
	assert.Equal(t, "healthy", merged["body_contains"])
	assert.Equal(t, `^healthy$`, merged["body_regex"])

	// Verify item.Args was not mutated.
	assert.Equal(t, "POST", item.Args["method"])
	assert.Equal(t, 0, item.Args["min_tls_days"])
	assert.NotContains(t, item.Args, "expected_status")
	assert.NotContains(t, item.Args, "body_regex")
}

func TestBuildCronStatusCardSuppressesEmptyStrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestJobStore(t)

	sched := newTestScheduler(t, s, "", &WatchlistFile{Version: 1}, func(_ context.Context, _ WatchItem) (*RunResult, error) {
		return &RunResult{Status: "OK", Summary: "ok"}, nil
	}, nil)

	_, emptyCard, err := sched.BuildCronStatusCard(ctx, "24h")
	require.NoError(t, err)
	assert.True(t, emptyCard.SuppressVisuals)
	for _, m := range emptyCard.Metrics {
		assert.NotEqual(t, "Strip", m.Label)
	}
	for _, style := range []string{ascii.StyleDefault, ascii.StyleQuick, ascii.StyleRich} {
		rendered, rErr := ascii.Render(emptyCard, style)
		require.NoError(t, rErr)
		assert.NotContains(t, rendered, "Strip:")
		assert.NotContains(t, rendered, "···")
	}

	_, _, err = s.RecordCronTick(ctx, "gw-ping", "ping", "1.1.1.1", "OK", "j-1", "ok", 5, time.Now().UTC())
	require.NoError(t, err)
	_, populatedCard, err := sched.BuildCronStatusCard(ctx, "24h")
	require.NoError(t, err)
	assert.False(t, populatedCard.SuppressVisuals)

	var stripVal string
	for _, m := range populatedCard.Metrics {
		if m.Label == "Strip" {
			stripVal = m.Value
			break
		}
	}
	require.NotEmpty(t, stripVal)
	assert.NotEqual(t, strings.Repeat("·", defaultHealthStripWidth), stripVal)
}
