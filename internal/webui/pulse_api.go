package webui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultPulseBaseURL      = "https://pulse.oaworkbench.org"
	pulseProjectSlug         = "mcp-adv-netutils"
	pulseCacheTTL            = 5 * time.Minute
	pulseHTTPTimeout         = 3500 * time.Millisecond
	pulseFeedLimit           = 8
	pulseMetricsLimit        = 64
	pulseMaxBodyBytes        = 1 << 20
	defaultPulseChangelogURL = "https://github.com/FrankXLT/mcp-adv-netutils/blob/main/CHANGELOG.md"
)

type pulseFeedCache struct {
	mu        sync.Mutex
	fetchedAt time.Time
	payload   pulseResponse
	client    *http.Client
}

type pulseFeedItem struct {
	ID          string `json:"id"`
	ProjectSlug string `json:"project_slug,omitempty"`
	Pillar      string `json:"pillar,omitempty"`
	Kind        string `json:"kind,omitempty"`
	Status      string `json:"status,omitempty"`
	Version     string `json:"version,omitempty"`
	Title       string `json:"title"`
	Summary     string `json:"summary,omitempty"`
	URL         string `json:"url,omitempty"`
	URLLabel    string `json:"url_label,omitempty"`
	Pinned      bool   `json:"pinned,omitempty"`
	PublishedAt string `json:"published_at,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
}

type pulseUpstreamFeed struct {
	Items []pulseFeedItem `json:"items"`
}

type pulseUpstreamPricing struct {
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version"`
	UpdateAvailable bool   `json:"update_available"`
	ReleasesBehind  int    `json:"releases_behind"`
	ChangelogURL    string `json:"changelog_url"`
	CheckedAt       string `json:"checked_at"`
}

type pulseMetricItem struct {
	ProjectSlug string  `json:"project_slug,omitempty"`
	Pillar      string  `json:"pillar,omitempty"`
	MetricKey   string  `json:"metric_key"`
	BucketDate  string  `json:"bucket_date,omitempty"`
	MetricValue float64 `json:"metric_value"`
	UpdatedAt   string  `json:"updated_at,omitempty"`
}

type pulsePipelineEnvironment struct {
	EnvironmentName string `json:"environment_name"`
	DriftStatus     string `json:"drift_status"`
	LastProbedAt    string `json:"last_probed_at,omitempty"`
}

type pulsePipelineNode struct {
	NodeID       string                     `json:"node_id"`
	ProjectSlug  string                     `json:"project_slug,omitempty"`
	Status       string                     `json:"status"`
	Version      string                     `json:"version,omitempty"`
	GitSHAShort  string                     `json:"git_sha_short,omitempty"`
	Environments []pulsePipelineEnvironment `json:"environments,omitempty"`
}

type pulsePipelineDAG struct {
	DAGID         string              `json:"dag_id"`
	OverallStatus string              `json:"overall_status"`
	Nodes         []pulsePipelineNode `json:"nodes,omitempty"`
}

type pulsePipelineCounts struct {
	TotalNodes   int `json:"total_nodes"`
	Passing      int `json:"passing"`
	Failed       int `json:"failed"`
	Running      int `json:"running"`
	VersionDrift int `json:"version_drift"`
	MirrorLag    int `json:"mirror_lag"`
	Unreported   int `json:"unreported"`
}

type pulseUpstreamPipeline struct {
	SchemaVersion string              `json:"schema_version,omitempty"`
	GeneratedAt   string              `json:"generated_at,omitempty"`
	Summary       pulsePipelineCounts `json:"summary"`
	DAGs          []pulsePipelineDAG  `json:"dags"`
}

type pulsePipelineSummary struct {
	SchemaVersion string `json:"schema_version,omitempty"`
	GeneratedAt   string `json:"generated_at,omitempty"`
	OverallStatus string `json:"overall_status,omitempty"`
	pulsePipelineCounts
	DAGs []pulsePipelineDAG `json:"dags,omitempty"`
}

type pulseDistributionChannel struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Target       string `json:"target"`
	URL          string `json:"url"`
	Status       string `json:"status"`
	Version      string `json:"version,omitempty"`
	LastProbedAt string `json:"last_probed_at,omitempty"`
}

type pulseResponse struct {
	ProjectSlug       string                     `json:"project_slug"`
	CurrentVersion    string                     `json:"current_version"`
	LatestVersion     string                     `json:"latest_version"`
	ReleasesBehind    int                        `json:"releases_behind"`
	UpdateAvailable   bool                       `json:"update_available"`
	ChangelogURL      string                     `json:"changelog_url,omitempty"`
	CheckedAt         string                     `json:"checked_at,omitempty"`
	Offline           bool                       `json:"offline"`
	Stale             bool                       `json:"stale"`
	TelemetryOptIn    bool                       `json:"telemetry_opt_in"`
	MetricsAvailable  bool                       `json:"metrics_available"`
	Metrics           []pulseMetricItem          `json:"metrics"`
	PipelineAvailable bool                       `json:"pipeline_available"`
	Pipeline          *pulsePipelineSummary      `json:"pipeline,omitempty"`
	Channels          []pulseDistributionChannel `json:"channels"`
	Items             []pulseFeedItem            `json:"items"`
}

func newPulseFeedCache() *pulseFeedCache {
	return &pulseFeedCache{client: &http.Client{Timeout: pulseHTTPTimeout}}
}

func (h *studioHandler) pulseUserAgent() string {
	return "mcp-adv-netutils/" + firstNonEmpty(h.version, "dev")
}

func (h *studioHandler) resolvedPulseBaseURL() string {
	return strings.TrimRight(firstNonEmpty(h.pulseBaseURL, defaultPulseBaseURL), "/")
}

func (h *studioHandler) handlePulse(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	// Public release notes stay readable even when Deadbolt is locked; zero local state is ever sent upstream.
	forceRefresh := r.URL.Query().Get("refresh") == "1"
	if forceRefresh && h.deadbolt != nil && h.deadbolt.IsEnabled() && !h.isUnlocked(w, r) {
		forceRefresh = false
	}
	writeJSON(w, http.StatusOK, h.resolvePulsePayload(r.Context(), forceRefresh))
}

func (h *studioHandler) resolvePulsePayload(ctx context.Context, forceRefresh bool) pulseResponse {
	ver, baseURL, userAgent, optIn := firstNonEmpty(h.version, "dev"), h.resolvedPulseBaseURL(), h.pulseUserAgent(), h.isTelemetryOptIn(ctx)
	cache := h.pulseCache
	if cache == nil {
		cache = newPulseFeedCache()
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()

	var resp pulseResponse
	switch {
	case !forceRefresh && !cache.fetchedAt.IsZero() && time.Since(cache.fetchedAt) < pulseCacheTTL:
		resp = clonePulseResponse(&cache.payload)
	default:
		if cache.client == nil {
			cache.client = &http.Client{Timeout: pulseHTTPTimeout}
		}
		fetchCtx, cancel := context.WithTimeout(ctx, pulseHTTPTimeout)
		defer cancel()
		if live, err := fetchPulseUpstream(fetchCtx, cache.client, baseURL, ver, userAgent); err == nil {
			cache.fetchedAt, cache.payload = time.Now(), live
			resp = clonePulseResponse(&live)
		} else if !cache.fetchedAt.IsZero() && len(cache.payload.Items) > 0 {
			resp = clonePulseResponse(&cache.payload)
			resp.Offline, resp.Stale, resp.ProjectSlug = true, true, pulseProjectSlug
			resp.CurrentVersion, resp.LatestVersion = firstNonEmpty(resp.CurrentVersion, ver), firstNonEmpty(resp.LatestVersion, ver)
		} else {
			resp = offlinePulseResponse(ver)
		}
	}
	resp.TelemetryOptIn = optIn
	return resp
}

func fetchPulseUpstream(ctx context.Context, client *http.Client, baseURL, ver, userAgent string) (pulseResponse, error) {
	parsedBase, err := url.Parse(baseURL)
	if err != nil || (parsedBase.Scheme != "http" && parsedBase.Scheme != "https") || parsedBase.Host == "" {
		return pulseResponse{}, errors.New("invalid pulse base URL")
	}
	pq := url.Values{"project": {pulseProjectSlug}}
	var (
		feed    pulseUpstreamFeed
		pricing pulseUpstreamPricing
		metrics struct {
			Metrics []pulseMetricItem `json:"metrics"`
		}
		pipeline                        pulseUpstreamPipeline
		feedErr, pricingErr, mErr, pErr error
		wg                              sync.WaitGroup
	)
	targets := []struct {
		endpoint string
		dst      any
		err      *error
	}{
		{buildPulseEndpoint(parsedBase, "/v1/feed", url.Values{"project": {pulseProjectSlug}, "limit": {strconv.Itoa(pulseFeedLimit)}}), &feed, &feedErr},
		{buildPulseEndpoint(parsedBase, "/v1/pricing", url.Values{"project": {pulseProjectSlug}, "v": {ver}}), &pricing, &pricingErr},
		{buildPulseEndpoint(parsedBase, "/v1/metrics/public", pq), &metrics, &mErr},
		{buildPulseEndpoint(parsedBase, "/v1/pipelines/status", pq), &pipeline, &pErr},
	}
	wg.Add(len(targets))
	for _, t := range targets {
		go func(endpoint string, dst any, outErr *error) {
			defer wg.Done()
			*outErr = fetchPulseJSON(ctx, client, endpoint, userAgent, dst)
		}(t.endpoint, t.dst, t.err)
	}
	wg.Wait()
	if err := errors.Join(feedErr, pricingErr); err != nil {
		return pulseResponse{}, err
	}

	currentVer := firstNonEmpty(pricing.CurrentVersion, ver)
	latestVer := firstNonEmpty(pricing.LatestVersion, currentVer)
	behind := max(0, pricing.ReleasesBehind)
	normMetrics := []pulseMetricItem{}
	if mErr == nil {
		normMetrics = normalizePulseMetrics(metrics.Metrics)
	}
	var normPipeline *pulsePipelineSummary
	if pErr == nil {
		normPipeline = normalizePulsePipeline(&pipeline)
	}
	return pulseResponse{
		ProjectSlug: pulseProjectSlug, CurrentVersion: currentVer, LatestVersion: latestVer, ReleasesBehind: behind,
		UpdateAvailable: pricing.UpdateAvailable || behind > 0, ChangelogURL: sanitizePulseURL(pricing.ChangelogURL),
		CheckedAt:        firstNonEmpty(pricing.CheckedAt, time.Now().UTC().Format(time.RFC3339)),
		MetricsAvailable: mErr == nil, Metrics: normMetrics,
		PipelineAvailable: pErr == nil, Pipeline: normPipeline,
		Channels: buildPulseChannels(normPipeline), Items: normalizePulseItems(feed.Items),
	}, nil
}

func fetchPulseJSON(ctx context.Context, client *http.Client, endpoint, userAgent string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, http.NoBody) //nolint:gosec // G107/G704: endpoint targets configured OAW Pulse base URL with fixed route paths.
	if err != nil {
		return fmt.Errorf("build pulse request: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req) //nolint:gosec // G704: outbound GET targets configured OAW Pulse host without auth headers or user-controlled paths.
	if err != nil {
		return fmt.Errorf("execute pulse request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("unexpected pulse status: %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, pulseMaxBodyBytes))
	if err != nil {
		return fmt.Errorf("read pulse response: %w", err)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("decode pulse response: %w", err)
	}
	return nil
}

func buildPulseEndpoint(base *url.URL, routePath string, query url.Values) string {
	u := *base
	u.Path, u.RawQuery, u.Fragment = strings.TrimRight(base.Path, "/")+routePath, query.Encode(), ""
	return u.String()
}

func trimStrings(fields ...*string) {
	for _, f := range fields {
		*f = strings.TrimSpace(*f)
	}
}

func normalizePulseItems(items []pulseFeedItem) []pulseFeedItem {
	out := make([]pulseFeedItem, 0, min(len(items), pulseFeedLimit))
	for i := 0; i < len(items) && len(out) < pulseFeedLimit; i++ {
		item := items[i]
		trimStrings(&item.ID, &item.ProjectSlug, &item.Pillar, &item.Kind, &item.Status, &item.Version, &item.Title, &item.Summary, &item.URLLabel, &item.PublishedAt, &item.UpdatedAt)
		item.ProjectSlug, item.URL = firstNonEmpty(item.ProjectSlug, pulseProjectSlug), sanitizePulseURL(item.URL)
		if item.Title != "" || item.Summary != "" {
			out = append(out, item)
		}
	}
	return out
}

func normalizePulseMetrics(items []pulseMetricItem) []pulseMetricItem {
	out := make([]pulseMetricItem, 0, min(len(items), pulseMetricsLimit))
	for i := 0; i < len(items) && len(out) < pulseMetricsLimit; i++ {
		m := items[i]
		trimStrings(&m.ProjectSlug, &m.Pillar, &m.MetricKey, &m.BucketDate, &m.UpdatedAt)
		if m.MetricKey != "" {
			m.ProjectSlug = firstNonEmpty(m.ProjectSlug, pulseProjectSlug)
			out = append(out, m)
		}
	}
	return out
}

func clonePulseDAGs(src []pulsePipelineDAG, trim bool) []pulsePipelineDAG {
	dags := slices.Clone(src)
	for i := range dags {
		dags[i].Nodes = slices.Clone(dags[i].Nodes)
		if trim {
			trimStrings(&dags[i].DAGID, &dags[i].OverallStatus)
		}
		for j := range dags[i].Nodes {
			n := &dags[i].Nodes[j]
			n.Environments = slices.Clone(n.Environments)
			if trim {
				trimStrings(&n.NodeID, &n.ProjectSlug, &n.Status, &n.Version, &n.GitSHAShort)
				n.ProjectSlug = firstNonEmpty(n.ProjectSlug, pulseProjectSlug)
				for k := range n.Environments {
					trimStrings(&n.Environments[k].EnvironmentName, &n.Environments[k].DriftStatus, &n.Environments[k].LastProbedAt)
				}
			}
		}
	}
	return dags
}

func normalizePulsePipeline(src *pulseUpstreamPipeline) *pulsePipelineSummary {
	if src == nil {
		return nil
	}
	c := pulsePipelineCounts{
		TotalNodes: max(0, src.Summary.TotalNodes), Passing: max(0, src.Summary.Passing), Failed: max(0, src.Summary.Failed),
		Running: max(0, src.Summary.Running), VersionDrift: max(0, src.Summary.VersionDrift),
		MirrorLag: max(0, src.Summary.MirrorLag), Unreported: max(0, src.Summary.Unreported),
	}
	dags := clonePulseDAGs(src.DAGs, true)
	overall := "unreported"
	if len(dags) > 0 && dags[0].OverallStatus != "" {
		overall = dags[0].OverallStatus
	}
	for _, r := range []struct {
		n int
		s string
	}{{c.Passing, "passing"}, {c.MirrorLag, "mirror_lag"}, {c.VersionDrift, "version_drift"}, {c.Running, "running"}, {c.Failed, "failed"}} {
		if r.n > 0 {
			overall = r.s
		}
	}
	return &pulsePipelineSummary{
		SchemaVersion: strings.TrimSpace(src.SchemaVersion), GeneratedAt: strings.TrimSpace(src.GeneratedAt),
		OverallStatus: overall, pulsePipelineCounts: c, DAGs: dags,
	}
}

type pulseChannelRule struct {
	channel          pulseDistributionChannel
	include, exclude []string
}

var pulseChannelRules = []pulseChannelRule{
	{pulseDistributionChannel{ID: "github_release", Name: "GitHub Release", Target: "FrankXLT/mcp-adv-netutils", URL: "https://github.com/FrankXLT/mcp-adv-netutils/releases", Status: "unknown"}, []string{"github", "release"}, []string{"ghcr", "registry", "io.github."}},
	{pulseDistributionChannel{ID: "ghcr", Name: "Multi-Arch GHCR", Target: "ghcr.io/frankxlt/mcp-adv-netutils", URL: "https://github.com/FrankXLT/mcp-adv-netutils/pkgs/container/mcp-adv-netutils", Status: "unknown"}, []string{"ghcr", "container", "docker"}, nil},
	{pulseDistributionChannel{ID: "mcp_registry", Name: "Official MCP Registry", Target: "io.github.FrankXLT/mcp-adv-netutils", URL: "https://registry.modelcontextprotocol.io", Status: "unknown"}, []string{"registry", "io.github."}, nil},
	{pulseDistributionChannel{ID: "oaw_pages", Name: "OAW Pages Showcase", Target: "projects.oaworkbench.org/mcp-adv-netutils", URL: "https://projects.oaworkbench.org/mcp-adv-netutils/", Status: "unknown"}, []string{"pages", "oaw", "showcase"}, nil},
}

func buildPulseChannels(pipeline *pulsePipelineSummary) []pulseDistributionChannel {
	out := make([]pulseDistributionChannel, len(pulseChannelRules))
	for i := range pulseChannelRules {
		rule := &pulseChannelRules[i]
		ch := rule.channel
		if pipeline != nil {
			if s, v, p, ok := matchChannelRule(rule, pipeline); ok {
				ch.Status, ch.Version, ch.LastProbedAt = firstNonEmpty(s, "unknown"), v, p
			}
		}
		out[i] = ch
	}
	return out
}

func matchChannelRule(rule *pulseChannelRule, pipeline *pulsePipelineSummary) (string, string, string, bool) {
	match := func(raw string) bool {
		n := strings.ToLower(strings.TrimSpace(raw))
		return !slices.ContainsFunc(rule.exclude, func(ex string) bool { return strings.Contains(n, ex) }) &&
			slices.ContainsFunc(rule.include, func(inc string) bool { return strings.Contains(n, inc) })
	}
	for di := range pipeline.DAGs {
		dag := &pipeline.DAGs[di]
		for ni := range dag.Nodes {
			node := &dag.Nodes[ni]
			for ei := range node.Environments {
				env := &node.Environments[ei]
				if match(env.EnvironmentName) {
					return firstNonEmpty(env.DriftStatus, node.Status), node.Version, env.LastProbedAt, true
				}
			}
			if match(node.NodeID) {
				return node.Status, node.Version, "", true
			}
		}
	}
	return "", "", "", false
}

func sanitizePulseURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || (strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//")) {
		return trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return u.String()
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func clonePulseResponse(src *pulseResponse) pulseResponse {
	out := *src
	if out.Items = slices.Clone(src.Items); out.Items == nil {
		out.Items = []pulseFeedItem{}
	}
	if out.Metrics = slices.Clone(src.Metrics); out.Metrics == nil {
		out.Metrics = []pulseMetricItem{}
	}
	if out.Channels = slices.Clone(src.Channels); len(out.Channels) == 0 {
		out.Channels = buildPulseChannels(nil)
	}
	if src.Pipeline != nil {
		cp := *src.Pipeline
		cp.DAGs = clonePulseDAGs(src.Pipeline.DAGs, false)
		out.Pipeline = &cp
	}
	return out
}

func offlinePulseResponse(ver string) pulseResponse {
	return pulseResponse{
		ProjectSlug: pulseProjectSlug, CurrentVersion: ver, LatestVersion: ver,
		ChangelogURL: defaultPulseChangelogURL, CheckedAt: time.Now().UTC().Format(time.RFC3339), Offline: true,
		Metrics: []pulseMetricItem{}, Channels: buildPulseChannels(nil),
		Items: []pulseFeedItem{
			{ID: "offline-v2.7.0", ProjectSlug: pulseProjectSlug, Pillar: "release", Kind: "release", Status: "shipped", Version: "2.7.0", Title: "v2.7.0 — Live Release Pulse & User Profile Updates", Summary: "Adds CSP-safe server-side OAW Pulse release feed caching and update detection inside Network Studio's User Profile Drawer.", URL: defaultPulseChangelogURL, URLLabel: "Changelog", Pinned: true},
			{ID: "offline-v2.6.0", ProjectSlug: pulseProjectSlug, Pillar: "release", Kind: "release", Status: "shipped", Version: "2.6.0", Title: "v2.6.0 — One-Tap Passkeys, Trusted IPs & User Profile Drawer", Summary: "Adds pure-Go WebAuthn passkeys, CIDR-validated Trusted Local IPs with Manual Deadbolt Hold, and the slide-over User Profile Drawer.", URL: defaultPulseChangelogURL, URLLabel: "Changelog"},
		},
	}
}
