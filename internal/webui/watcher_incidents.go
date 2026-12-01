package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/cronmon"
	"github.com/FrankXLT/mcp-adv-netutils/internal/http_ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
)

type incidentLogRow struct {
	ID        int64  `json:"id"`
	JobKey    string `json:"job_key"`
	Node      string `json:"node"`
	ToolName  string `json:"tool_name"`
	Target    string `json:"target"`
	PrevState string `json:"prev_state"`
	NextState string `json:"next_state"`
	RawStatus string `json:"raw_status"`
	Summary   string `json:"summary"`
	JobID     string `json:"job_id,omitempty"`
	CreatedAt string `json:"created_at"`
}

type watchlistAssertionView struct {
	Node           string `json:"node,omitempty"`
	HTTPMethod     string `json:"http_method,omitempty"`
	ExpectedStatus string `json:"expected_status,omitempty"`
	MinTLSDays     int    `json:"min_tls_days,omitempty"`
	BodyContains   string `json:"body_contains,omitempty"`
	BodyRegex      string `json:"body_regex,omitempty"`
	State          string `json:"state,omitempty"`
}

func toIncidentLogRows(incidents []store.CronIncidentRecord) []incidentLogRow {
	rows := make([]incidentLogRow, 0, len(incidents))
	for i := range incidents {
		inc := &incidents[i]
		createdAt := ""
		if inc.CreatedAt > 0 {
			createdAt = time.Unix(inc.CreatedAt, 0).UTC().Format(time.RFC3339)
		}
		rows = append(rows, incidentLogRow{
			ID:        inc.ID,
			JobKey:    inc.JobKey,
			Node:      cronmon.DeriveNodeGroup(inc.Node, inc.Target),
			ToolName:  inc.ToolName,
			Target:    inc.Target,
			PrevState: inc.PrevState,
			NextState: inc.NextState,
			RawStatus: inc.RawStatus,
			Summary:   inc.Summary,
			JobID:     inc.JobID,
			CreatedAt: createdAt,
		})
	}
	return rows
}

func normalizeAssertionsInput(in *store.MonitorAssertions) (*store.MonitorAssertions, bool, error) {
	if in == nil {
		return nil, false, nil
	}
	norm := store.MonitorAssertions{
		Node:           strings.TrimSpace(in.Node),
		HTTPMethod:     strings.ToUpper(strings.TrimSpace(in.HTTPMethod)),
		ExpectedStatus: strings.TrimSpace(in.ExpectedStatus),
		MinTLSDays:     in.MinTLSDays,
		BodyContains:   strings.TrimSpace(in.BodyContains),
		BodyRegex:      strings.TrimSpace(in.BodyRegex),
	}
	switch norm.HTTPMethod {
	case "", http.MethodGet, http.MethodHead, http.MethodPost,
		http.MethodPut, http.MethodDelete, http.MethodOptions, http.MethodPatch:
	default:
		return nil, false, fmt.Errorf("%w: unsupported assertion http_method %q", cronmon.ErrInvalidWatchlist, in.HTTPMethod)
	}
	if err := http_ping.ValidateAssertions(&http_ping.HTTPAssertions{
		ExpectedStatus: norm.ExpectedStatus,
		MinTLSDays:     norm.MinTLSDays,
		BodyContains:   norm.BodyContains,
		BodyRegex:      norm.BodyRegex,
	}); err != nil {
		return nil, false, fmt.Errorf("%w: invalid assertions: %w", cronmon.ErrInvalidWatchlist, err)
	}
	if norm == (store.MonitorAssertions{}) {
		return nil, false, nil
	}
	return &norm, true, nil
}

func parseAndValidateAssertions(
	w http.ResponseWriter, rawFields map[string]json.RawMessage, input *store.MonitorAssertions,
) (bool, *store.MonitorAssertions, bool) {
	rawAssertions, exists := rawFields["assertions"]
	if !exists {
		return false, nil, true
	}
	if string(bytes.TrimSpace(rawAssertions)) == "null" {
		return true, nil, true
	}
	validated, _, err := normalizeAssertionsInput(input)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return true, nil, false
	}
	return true, validated, true
}

func (h *studioHandler) syncDestinationWatchlistAssertions(ctx context.Context, dst *store.SavedDestination, cleared bool) error {
	if dst == nil || !dst.MonitorEnabled || h.scheduler == nil {
		return nil
	}
	cronKey := "dest_" + dst.ID
	var node string
	if dst.Assertions != nil {
		node = dst.Assertions.Node
	}
	node = cronmon.DeriveNodeGroup(node, dst.Target)
	if dst.Assertions != nil {
		if _, err := h.scheduler.ManageWatchlist(ctx, cronmon.ManageParams{
			Action: "update", Key: cronKey, Node: node, Assertions: dst.Assertions,
		}); err != nil {
			return fmt.Errorf("sync destination watchlist assertions: %w", err)
		}
		return nil
	}
	if !cleared {
		return nil
	}
	listRes, err := h.scheduler.ManageWatchlist(ctx, cronmon.ManageParams{Action: "list"})
	if err != nil {
		return fmt.Errorf("list watchlist for assertion clear: %w", err)
	}
	for i := range listRes.Items {
		it := &listRes.Items[i]
		if it.Key == cronKey && (it.Assertions != nil || it.Node != node) {
			if _, err := h.scheduler.ManageWatchlist(ctx, cronmon.ManageParams{Action: "remove", Key: cronKey}); err != nil {
				return fmt.Errorf("remove stale assertion watchlist item: %w", err)
			}
			enabled := it.Enabled
			if _, err := h.scheduler.ManageWatchlist(ctx, cronmon.ManageParams{
				Action: "add", Key: cronKey, Schedule: it.Schedule, Tool: it.Tool,
				Target: it.Target, Node: node, Args: it.Args, Enabled: &enabled,
				TimeoutSeconds: it.TimeoutSeconds,
			}); err != nil {
				return fmt.Errorf("re-add cleared assertion watchlist item: %w", err)
			}
			return nil
		}
	}
	return nil
}

func toWatchlistAssertionView(a *store.MonitorAssertions, hasTick bool, status string) *watchlistAssertionView {
	if a == nil || *a == (store.MonitorAssertions{}) {
		return nil
	}
	view := &watchlistAssertionView{
		Node:           strings.TrimSpace(a.Node),
		HTTPMethod:     strings.ToUpper(strings.TrimSpace(a.HTTPMethod)),
		ExpectedStatus: strings.TrimSpace(a.ExpectedStatus),
		MinTLSDays:     a.MinTLSDays,
		BodyContains:   a.BodyContains,
		BodyRegex:      a.BodyRegex,
	}
	if hasTick {
		view.State = assertionStateFromStatus(status)
	}
	return view
}

func assertionStateFromStatus(status string) string {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "OK", "PASS", "UP", "HEALTHY":
		return "pass"
	case "WARN", "WARNING", "DEGRADED":
		return "warn"
	case "FAIL", "ERROR", "ERR", "DOWN", "FAULT":
		return "fail"
	default:
		return ""
	}
}

func cloneMonitorAssertions(a *store.MonitorAssertions) *store.MonitorAssertions {
	if a == nil {
		return nil
	}
	cp := *a
	return &cp
}
