package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
)

const (
	maxTelemetryBodySize  = 4 << 10
	pulseTelemetryPillar  = "projects"
	telemetryMaxRespBytes = 4 << 10
)

var (
	telemetryAllowedEvents = map[string]bool{
		"page_view":       true,
		"search_query":    true,
		"scroll_depth":    true,
		"lesson_complete": true,
	}
	telemetryTargetPattern = regexp.MustCompile(`\Astudio:(boot|(?:view|drawer|action):[a-z0-9_]{1,36})\z`)
)

type telemetryRequest struct {
	EventType string   `json:"event_type"`
	TargetID  string   `json:"target_id"`
	Value     *float64 `json:"value,omitempty"`
}

type pulseWebEventPayload struct {
	ProjectSlug string   `json:"project_slug"`
	Pillar      string   `json:"pillar"`
	EventType   string   `json:"event_type"`
	TargetID    string   `json:"target_id"`
	Value       *float64 `json:"value,omitempty"`
}

type telemetryResponse struct {
	OK             bool   `json:"ok"`
	Accepted       bool   `json:"accepted"`
	Reason         string `json:"reason,omitempty"`
	UpstreamStatus int    `json:"upstream_status,omitempty"`
}

func (h *studioHandler) pulseHTTPClient() *http.Client {
	if h.pulseCache != nil {
		h.pulseCache.mu.Lock()
		if h.pulseCache.client == nil {
			h.pulseCache.client = &http.Client{Timeout: pulseHTTPTimeout}
		}
		client := h.pulseCache.client
		h.pulseCache.mu.Unlock()
		return client
	}
	return &http.Client{Timeout: pulseHTTPTimeout}
}

func (h *studioHandler) handleTelemetry(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if !h.isTelemetryOptIn(r.Context()) {
		writeJSON(w, http.StatusAccepted, telemetryResponse{OK: true, Accepted: false, Reason: "opt_out"})
		return
	}

	var req telemetryRequest
	if status, msg := decodeLimitedJSON(w, r.Body, maxTelemetryBodySize, &req); status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	if errMsg := validateTelemetryRequest(req); errMsg != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": errMsg})
		return
	}

	upstreamStatus, ok := h.forwardTelemetryEvent(r.Context(), pulseWebEventPayload{
		ProjectSlug: pulseProjectSlug,
		Pillar:      pulseTelemetryPillar,
		EventType:   req.EventType,
		TargetID:    req.TargetID,
		Value:       req.Value,
	})
	if !ok {
		writeJSON(w, http.StatusAccepted, telemetryResponse{
			OK:             true,
			Accepted:       false,
			Reason:         "upstream_unavailable",
			UpstreamStatus: upstreamStatus,
		})
		return
	}
	writeJSON(w, http.StatusAccepted, telemetryResponse{
		OK:             true,
		Accepted:       true,
		UpstreamStatus: upstreamStatus,
	})
}

func validateTelemetryRequest(req telemetryRequest) string {
	if !telemetryAllowedEvents[req.EventType] {
		return "unsupported event_type"
	}
	if !telemetryTargetPattern.MatchString(req.TargetID) {
		return "invalid target_id"
	}
	if req.Value != nil {
		if math.IsNaN(*req.Value) || math.IsInf(*req.Value, 0) {
			return "invalid numeric value"
		}
		if req.EventType == "scroll_depth" && (*req.Value < 0 || *req.Value > 100) {
			return "scroll_depth value must be between 0 and 100"
		}
	}
	return ""
}

func (h *studioHandler) forwardTelemetryEvent(ctx context.Context, payload pulseWebEventPayload) (int, bool) {
	parsedBase, err := url.Parse(h.resolvedPulseBaseURL())
	if err != nil || (parsedBase.Scheme != "http" && parsedBase.Scheme != "https") || parsedBase.Host == "" {
		return 0, false
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, false
	}

	sendCtx, cancel := context.WithTimeout(ctx, pulseHTTPTimeout)
	defer cancel()

	endpoint := buildPulseEndpoint(parsedBase, "/v1/web-event", nil)
	req, err := http.NewRequestWithContext(sendCtx, http.MethodPost, endpoint, bytes.NewReader(body)) //nolint:gosec // G107/G704: endpoint targets configured OAW Pulse base URL with fixed /v1/web-event path.
	if err != nil {
		return 0, false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", h.pulseUserAgent())

	resp, err := h.pulseHTTPClient().Do(req) //nolint:gosec // G704: outbound POST sends only anonymous feature tokens to configured OAW Pulse host with zero user/network identifiers.
	if err != nil {
		return 0, false
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, telemetryMaxRespBytes))

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return resp.StatusCode, false
	}
	return resp.StatusCode, true
}
