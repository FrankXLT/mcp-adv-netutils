package cronmon

import (
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/FrankXLT/mcp-adv-netutils/internal/http_ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
)

const maxIncidentNotes = 3

// ValidateWatchItemPolicy enforces cron tool opt-in rules and validates optional HTTP/TLS/body assertions.
func ValidateWatchItemPolicy(item *WatchItem) error {
	if item == nil {
		return fmt.Errorf("%w: watchlist item must not be nil", ErrInvalidWatchlist)
	}
	tool := strings.TrimSpace(item.Tool)
	if tool == "wan_speed_test" || tool == "iperf3_probe" {
		if allowCron, ok := item.Args["allow_cron"].(bool); !ok || !allowCron {
			return fmt.Errorf("%w: item %q uses %q; bandwidth/speed tests are explicit manual triggers unless allow_cron: true is explicitly configured",
				ErrInvalidWatchlist, item.Key, tool)
		}
	}
	if item.Assertions == nil {
		return nil
	}
	method := strings.ToUpper(strings.TrimSpace(item.Assertions.HTTPMethod))
	switch method {
	case "", http.MethodGet, http.MethodHead, http.MethodPost,
		http.MethodPut, http.MethodDelete, http.MethodOptions, http.MethodPatch:
	default:
		return fmt.Errorf("%w: item %q has unsupported assertion http_method %q", ErrInvalidWatchlist, item.Key, item.Assertions.HTTPMethod)
	}
	err := http_ping.ValidateAssertions(&http_ping.HTTPAssertions{
		ExpectedStatus: item.Assertions.ExpectedStatus, MinTLSDays: item.Assertions.MinTLSDays,
		BodyContains: item.Assertions.BodyContains, BodyRegex: item.Assertions.BodyRegex,
	})
	if err != nil {
		return fmt.Errorf("%w: item %q invalid assertions: %w", ErrInvalidWatchlist, item.Key, err)
	}
	return nil
}

// DeriveNodeGroup resolves a host-node grouping label from an explicit node or target address/URL.
func DeriveNodeGroup(explicitNode, target string) string {
	if node := strings.TrimSpace(explicitNode); node != "" {
		return node
	}
	cleanTarget := strings.TrimSpace(target)
	if cleanTarget == "" {
		return ""
	}
	if strings.Contains(cleanTarget, "://") {
		if parsed, err := url.Parse(cleanTarget); err == nil {
			if host := strings.TrimSpace(parsed.Hostname()); host != "" {
				return host
			}
		}
	}
	if host, _, err := net.SplitHostPort(cleanTarget); err == nil && strings.TrimSpace(host) != "" {
		return strings.TrimSpace(host)
	}
	return cleanTarget
}

// MergeAssertionArgs returns a cloned args map enriched with item assertion fields without mutating item.Args
// or overwriting explicit non-empty values already present in baseArgs.
func MergeAssertionArgs(item *WatchItem, baseArgs map[string]any) map[string]any {
	var out map[string]any
	switch {
	case baseArgs != nil:
		out = cloneAnyMap(baseArgs)
	case item != nil && item.Args != nil:
		out = cloneAnyMap(item.Args)
	default:
		out = make(map[string]any)
	}
	if item == nil || item.Assertions == nil {
		return out
	}
	a := item.Assertions
	if method := strings.ToUpper(strings.TrimSpace(a.HTTPMethod)); method != "" && !hasArgValue(out, "method") {
		out["method"] = method
	}
	if status := strings.TrimSpace(a.ExpectedStatus); status != "" && !hasArgValue(out, "expected_status") {
		out["expected_status"] = status
	}
	if a.MinTLSDays > 0 && !hasArgValue(out, "min_tls_days") {
		out["min_tls_days"] = a.MinTLSDays
	}
	if a.BodyContains != "" && !hasArgValue(out, "body_contains") {
		out["body_contains"] = a.BodyContains
	}
	if a.BodyRegex != "" && !hasArgValue(out, "body_regex") {
		out["body_regex"] = a.BodyRegex
	}
	return out
}

func hasArgValue(args map[string]any, key string) bool {
	val, ok := args[key]
	if !ok || val == nil {
		return false
	}
	switch v := val.(type) {
	case string:
		return strings.TrimSpace(v) != ""
	case int:
		return v > 0
	case int64:
		return v > 0
	case float64:
		return v > 0
	default:
		return true
	}
}

func writeFileAtomic(cleanPath string, data []byte) error {
	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, watchlistDirPerm); err != nil {
		return fmt.Errorf("create watchlist directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".watchlist-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp watchlist file: %w", err)
	}
	tmpName := tmp.Name()
	var writeErr error
	if writeErr = tmp.Chmod(watchlistFilePerm); writeErr == nil {
		if _, writeErr = tmp.Write(data); writeErr == nil {
			writeErr = tmp.Sync()
		}
	}
	if closeErr := tmp.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("write temp watchlist file: %w", writeErr)
	}
	if err := os.Rename(tmpName, cleanPath); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename temp watchlist file: %w", err)
	}
	return nil
}

func cloneWatchlist(wl *WatchlistFile) *WatchlistFile {
	if wl == nil {
		return &WatchlistFile{Version: 1}
	}
	return &WatchlistFile{Version: wl.Version, WebhookURL: wl.WebhookURL, Items: cloneWatchItems(wl.Items)}
}

func cloneWatchItems(items []WatchItem) []WatchItem {
	if len(items) == 0 {
		return nil
	}
	out := make([]WatchItem, len(items))
	for i := range items {
		out[i] = cloneWatchItem(&items[i])
	}
	return out
}

func cloneWatchItem(item *WatchItem) WatchItem {
	cp := *item
	cp.Args = cloneAnyMap(item.Args)
	cp.Assertions = cloneMonitorAssertions(item.Assertions)
	return cp
}

func cloneMonitorAssertions(a *store.MonitorAssertions) *store.MonitorAssertions {
	if a == nil {
		return nil
	}
	cp := *a
	return &cp
}

func cloneAnyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := maps.Clone(src)
	for k, v := range dst {
		switch val := v.(type) {
		case map[string]any:
			dst[k] = cloneAnyMap(val)
		case []any:
			dst[k] = append([]any(nil), val...)
		}
	}
	return dst
}

func cronStatusAndNotes(activeAlerts, pendingWarn int, summary *store.CronSummary) (string, []string) {
	var states []store.CronStateRecord
	var incidents []store.CronIncidentRecord
	if summary != nil {
		states, incidents = summary.States, summary.RecentIncidents
	}
	status := "OK"
	switch {
	case activeAlerts > 0:
		status = "FAIL"
	case pendingWarn > 0:
		status = "WARN"
	default:
		for i := range states {
			if normalizeCronStatus(states[i].LastStatus) != "OK" {
				status = "WARN"
				break
			}
		}
	}
	notes := []string{"Two-Tick Alert Hysteresis: alerts trigger only at >= 2 consecutive non-OK ticks."}
	for i := range states {
		st := &states[i]
		if st.ActiveAlert || st.ConsecutiveNonOK > 0 {
			notes = append(notes, fmt.Sprintf("%s last_job_id=%s status=%s (%d consecutive)",
				st.JobKey, st.LastJobID, st.LastStatus, st.ConsecutiveNonOK))
		}
	}
	for i := 0; i < len(incidents) && i < maxIncidentNotes; i++ {
		inc := &incidents[i]
		node := DeriveNodeGroup(inc.Node, inc.Target)
		detail := strings.TrimSpace(inc.Summary)
		if detail == "" {
			detail = inc.RawStatus
		}
		notes = append(notes, fmt.Sprintf("Incident: %s/%s %s->%s (%s)", node, inc.Target, inc.PrevState, inc.NextState, detail))
	}
	return status, notes
}
