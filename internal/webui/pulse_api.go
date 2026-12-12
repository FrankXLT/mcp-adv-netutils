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

type pulseResponse struct {
	ProjectSlug     string          `json:"project_slug"`
	CurrentVersion  string          `json:"current_version"`
	LatestVersion   string          `json:"latest_version"`
	ReleasesBehind  int             `json:"releases_behind"`
	UpdateAvailable bool            `json:"update_available"`
	ChangelogURL    string          `json:"changelog_url,omitempty"`
	CheckedAt       string          `json:"checked_at,omitempty"`
	Offline         bool            `json:"offline"`
	Stale           bool            `json:"stale"`
	Items           []pulseFeedItem `json:"items"`
}

func newPulseFeedCache() *pulseFeedCache {
	return &pulseFeedCache{
		client: &http.Client{Timeout: pulseHTTPTimeout},
	}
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
	ver := firstNonEmpty(h.version, "dev")
	baseURL := strings.TrimRight(firstNonEmpty(h.pulseBaseURL, defaultPulseBaseURL), "/")
	cache := h.pulseCache
	if cache == nil {
		cache = newPulseFeedCache()
	}

	cache.mu.Lock()
	defer cache.mu.Unlock()

	if !forceRefresh && !cache.fetchedAt.IsZero() && time.Since(cache.fetchedAt) < pulseCacheTTL {
		return clonePulseResponse(&cache.payload)
	}
	if cache.client == nil {
		cache.client = &http.Client{Timeout: pulseHTTPTimeout}
	}

	fetchCtx, cancel := context.WithTimeout(ctx, pulseHTTPTimeout)
	defer cancel()

	if live, err := fetchPulseUpstream(fetchCtx, cache.client, baseURL, ver); err == nil {
		cache.fetchedAt = time.Now()
		cache.payload = live
		return clonePulseResponse(&live)
	}

	if !cache.fetchedAt.IsZero() && len(cache.payload.Items) > 0 {
		stale := clonePulseResponse(&cache.payload)
		stale.Offline, stale.Stale, stale.ProjectSlug = true, true, pulseProjectSlug
		stale.CurrentVersion = firstNonEmpty(stale.CurrentVersion, ver)
		stale.LatestVersion = firstNonEmpty(stale.LatestVersion, ver)
		return stale
	}
	return offlinePulseResponse(ver)
}

func fetchPulseUpstream(ctx context.Context, client *http.Client, baseURL, ver string) (pulseResponse, error) {
	parsedBase, err := url.Parse(baseURL)
	if err != nil || (parsedBase.Scheme != "http" && parsedBase.Scheme != "https") || parsedBase.Host == "" {
		return pulseResponse{}, errors.New("invalid pulse base URL")
	}
	feedEndpoint := buildPulseEndpoint(parsedBase, "/v1/feed", url.Values{
		"project": {pulseProjectSlug},
		"limit":   {strconv.Itoa(pulseFeedLimit)},
	})
	pricingEndpoint := buildPulseEndpoint(parsedBase, "/v1/pricing", url.Values{
		"project": {pulseProjectSlug},
		"v":       {ver},
	})
	userAgent := "mcp-adv-netutils/" + ver

	var (
		feed       pulseUpstreamFeed
		pricing    pulseUpstreamPricing
		feedErr    error
		pricingErr error
		wg         sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		feedErr = fetchPulseJSON(ctx, client, feedEndpoint, userAgent, &feed)
	}()
	go func() {
		defer wg.Done()
		pricingErr = fetchPulseJSON(ctx, client, pricingEndpoint, userAgent, &pricing)
	}()
	wg.Wait()

	if err := errors.Join(feedErr, pricingErr); err != nil {
		return pulseResponse{}, err
	}

	currentVer := firstNonEmpty(pricing.CurrentVersion, ver)
	latestVer := firstNonEmpty(pricing.LatestVersion, currentVer)
	behind := max(0, pricing.ReleasesBehind)
	return pulseResponse{
		ProjectSlug:     pulseProjectSlug,
		CurrentVersion:  currentVer,
		LatestVersion:   latestVer,
		ReleasesBehind:  behind,
		UpdateAvailable: pricing.UpdateAvailable || behind > 0,
		ChangelogURL:    sanitizePulseURL(pricing.ChangelogURL),
		CheckedAt:       firstNonEmpty(pricing.CheckedAt, time.Now().UTC().Format(time.RFC3339)),
		Items:           normalizePulseItems(feed.Items),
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
	u.Path = strings.TrimRight(base.Path, "/") + routePath
	u.RawQuery = query.Encode()
	u.Fragment = ""
	return u.String()
}

func normalizePulseItems(items []pulseFeedItem) []pulseFeedItem {
	out := make([]pulseFeedItem, 0, min(len(items), pulseFeedLimit))
	for i := range items {
		if len(out) >= pulseFeedLimit {
			break
		}
		item := items[i]
		for _, field := range []*string{
			&item.ID, &item.ProjectSlug, &item.Pillar, &item.Kind, &item.Status,
			&item.Version, &item.Title, &item.Summary, &item.URLLabel, &item.PublishedAt, &item.UpdatedAt,
		} {
			*field = strings.TrimSpace(*field)
		}
		item.ProjectSlug = firstNonEmpty(item.ProjectSlug, pulseProjectSlug)
		item.URL = sanitizePulseURL(item.URL)
		if item.Title == "" && item.Summary == "" {
			continue
		}
		out = append(out, item)
	}
	return out
}

func sanitizePulseURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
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
	out.Items = slices.Clone(src.Items)
	if out.Items == nil {
		out.Items = []pulseFeedItem{}
	}
	return out
}

func offlinePulseResponse(ver string) pulseResponse {
	return pulseResponse{
		ProjectSlug:    pulseProjectSlug,
		CurrentVersion: ver,
		LatestVersion:  ver,
		ChangelogURL:   defaultPulseChangelogURL,
		CheckedAt:      time.Now().UTC().Format(time.RFC3339),
		Offline:        true,
		Items: []pulseFeedItem{
			{
				ID: "offline-v2.7.0", ProjectSlug: pulseProjectSlug, Pillar: "release", Kind: "release",
				Status: "shipped", Version: "2.7.0", Title: "v2.7.0 — Live Release Pulse & User Profile Updates",
				Summary: "Adds CSP-safe server-side OAW Pulse release feed caching and update detection inside Network Studio's User Profile Drawer.",
				URL:     defaultPulseChangelogURL, URLLabel: "Changelog", Pinned: true,
			},
			{
				ID: "offline-v2.6.0", ProjectSlug: pulseProjectSlug, Pillar: "release", Kind: "release",
				Status: "shipped", Version: "2.6.0", Title: "v2.6.0 — One-Tap Passkeys, Trusted IPs & User Profile Drawer",
				Summary: "Adds pure-Go WebAuthn passkeys, CIDR-validated Trusted Local IPs with Manual Deadbolt Hold, and the slide-over User Profile Drawer.",
				URL:     defaultPulseChangelogURL, URLLabel: "Changelog",
			},
		},
	}
}
