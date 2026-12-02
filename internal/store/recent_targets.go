package store

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"unicode"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
)

const (
	defaultRecentTargetsLimit = 15
	maxRecentTargetsLimit     = 50
	minRecentTargetsQueryRows = 150
	recentTargetsQueryFactor  = 6
	maxMACTargetLength        = 23

	listRecentTargetsSQL = `SELECT target, tool_name, MAX(created_at) AS last_used FROM jobs WHERE TRIM(target) != '' GROUP BY target ORDER BY last_used DESC LIMIT ?;`
)

// RecentTarget represents a normalized, deduplicated target recently used in job history.
type RecentTarget struct {
	Target   string `json:"target"`
	LastTool string `json:"last_tool,omitempty"`
	LastUsed int64  `json:"last_used"`
}

var syntheticRecentTargets = map[string]struct{}{
	"mdns":               {},
	"ssdp":               {},
	"both":               {},
	"default":            {},
	"local":              {},
	"auto":               {},
	"unknown":            {},
	"24h":                {},
	"7d":                 {},
	"30d":                {},
	"network_info":       {},
	"mdns_ssdp_discover": {},
	"render_run_digest":  {},
	"discover":           {},
}

// ListRecentTargets returns up to limit normalized, deduplicated targets from job history,
// ordered from most recently used to oldest.
func (s *JobStore) ListRecentTargets(ctx context.Context, limit int) ([]RecentTarget, error) {
	if ctx == nil {
		return nil, errors.New("context must not be nil")
	}
	if s == nil || s.roDB == nil {
		return nil, errors.New("job store is not initialized")
	}
	s.reaperMu.Lock()
	closed := s.closed
	s.reaperMu.Unlock()
	if closed {
		return nil, errors.New("job store is closed")
	}

	if limit <= 0 {
		limit = defaultRecentTargetsLimit
	}
	if limit > maxRecentTargetsLimit {
		limit = maxRecentTargetsLimit
	}
	queryLimit := max(limit*recentTargetsQueryFactor, minRecentTargetsQueryRows)

	rows, err := s.roDB.QueryContext(ctx, listRecentTargetsSQL, queryLimit)
	if err != nil {
		return nil, fmt.Errorf("list recent targets: %w", err)
	}
	defer rows.Close()

	results := []RecentTarget{}
	seen := make(map[string]struct{}, limit)
	for rows.Next() {
		var rawTarget, lastTool string
		var lastUsed int64
		if scanErr := rows.Scan(&rawTarget, &lastTool, &lastUsed); scanErr != nil {
			return nil, fmt.Errorf("scan recent target row: %w", scanErr)
		}
		norm, ok := normalizeRecentTarget(rawTarget)
		if !ok {
			continue
		}
		key := strings.ToLower(norm)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		results = append(results, RecentTarget{
			Target:   norm,
			LastTool: lastTool,
			LastUsed: lastUsed,
		})
		if len(results) >= limit {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate recent target rows: %w", err)
	}
	return results, nil
}

func normalizeRecentTarget(raw string) (string, bool) {
	t := strings.TrimSpace(raw)
	if t == "" || strings.ContainsRune(t, ',') || strings.ContainsAny(t, " \t\r\n") || strings.HasPrefix(t, "-") {
		return "", false
	}

	low := strings.ToLower(t)
	if _, synthetic := syntheticRecentTargets[low]; synthetic || strings.HasPrefix(low, "snap-") {
		return "", false
	}

	if len(t) <= maxMACTargetLength && !strings.Contains(t, "://") && !strings.ContainsRune(t, '/') {
		if _, err := net.ParseMAC(t); err == nil {
			return "", false
		}
	}

	if _, err := netip.ParsePrefix(t); err == nil {
		return t, true
	}

	norm := security.ExtractHostOrIP(t)
	if !isValidNormalizedTarget(norm) {
		return "", false
	}
	return norm, true
}

func isValidNormalizedTarget(norm string) bool {
	if norm == "" || strings.HasPrefix(norm, "-") {
		return false
	}
	if strings.Contains(norm, "://") || strings.ContainsAny(norm, `/\?#`) {
		return false
	}
	return strings.IndexFunc(norm, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) < 0
}
