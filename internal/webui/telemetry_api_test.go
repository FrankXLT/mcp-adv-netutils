package webui_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
	"github.com/FrankXLT/mcp-adv-netutils/internal/webui"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type capturedWebEvent struct {
	Method      string
	Path        string
	UserAgent   string
	ContentType string
	Accept      string
	Cookie      string
	Auth        string
	XFF         string
	RawBody     string
	Payload     map[string]any
}

func newTelemetryTestStudio(t *testing.T, pulseURL string, optIn bool) (http.Handler, *store.JobStore) {
	t.Helper()
	st, err := store.Open(t.Context(), ":memory:", 8)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	if optIn {
		require.NoError(t, st.SetSetting(t.Context(), "telemetry_opt_in", "true"))
	}
	db := security.NewDeadbolt(security.DeadboltConfig{
		PassHash: security.NormalizePhrase("alpha bravo charlie"),
		TTL:      5 * time.Minute,
	})
	h, err := webui.NewHandler(webui.Config{
		Version:      "1.2.3-test",
		Store:        st,
		Deadbolt:     db,
		PulseBaseURL: pulseURL,
	})
	require.NoError(t, err)
	return h, st
}

func TestHandleTelemetryMethodNotAllowedAndOptOutDefault(t *testing.T) {
	t.Parallel()
	var upstreamCalls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	h, _ := newTelemetryTestStudio(t, ts.URL, false)

	getRec := doReq(t, h, http.MethodGet, "/api/telemetry", "")
	assert.Equal(t, http.StatusMethodNotAllowed, getRec.Code)
	assert.Equal(t, http.MethodPost, getRec.Header().Get("Allow"))

	rec := doReq(t, h, http.MethodPost, "/api/telemetry", `{"event_type":"page_view","target_id":"studio:view:info"}`)
	require.Equal(t, http.StatusAccepted, rec.Code)
	body := decodeMap(t, rec)
	assert.Equal(t, true, body["ok"])
	assert.Equal(t, false, body["accepted"])
	assert.Equal(t, "opt_out", body["reason"])
	assert.Equal(t, int32(0), upstreamCalls.Load())
}

func TestHandleTelemetryOptInForwardingAndPrivacy(t *testing.T) {
	t.Parallel()
	var (
		mu       sync.Mutex
		captured []capturedWebEvent
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		var payload map[string]any
		require.NoError(t, json.Unmarshal(raw, &payload))
		mu.Lock()
		captured = append(captured, capturedWebEvent{
			Method:      r.Method,
			Path:        r.URL.Path,
			UserAgent:   r.Header.Get("User-Agent"),
			ContentType: r.Header.Get("Content-Type"),
			Accept:      r.Header.Get("Accept"),
			Cookie:      r.Header.Get("Cookie"),
			Auth:        r.Header.Get("Authorization"),
			XFF:         r.Header.Get("X-Forwarded-For"),
			RawBody:     string(raw),
			Payload:     payload,
		})
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	h, _ := newTelemetryTestStudio(t, ts.URL, true)

	cases := []struct {
		body      string
		eventType string
		targetID  string
	}{
		{`{"event_type":"page_view","target_id":"studio:view:info"}`, "page_view", "studio:view:info"},
		{`{"event_type":"page_view","target_id":"studio:boot"}`, "page_view", "studio:boot"},
		{`{"event_type":"page_view","target_id":"studio:drawer:newsfeed"}`, "page_view", "studio:drawer:newsfeed"},
		{`{"event_type":"scroll_depth","target_id":"studio:view:info","value":75}`, "scroll_depth", "studio:view:info"},
	}

	for _, tc := range cases {
		rec := doReqFull(t, h, http.MethodPost, "/api/telemetry", tc.body, "203.0.113.42:54321", "studio.internal.example", nil,
			[2]string{"Cookie", "netutils_session=secret"},
			[2]string{"Authorization", "Bearer top-secret"},
			[2]string{"X-Forwarded-For", "198.51.100.77"},
		)
		require.Equal(t, http.StatusAccepted, rec.Code)
		resp := decodeMap(t, rec)
		assert.Equal(t, true, resp["ok"])
		assert.Equal(t, true, resp["accepted"])
	}

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, captured, len(cases))
	for i, ev := range captured {
		assert.Equal(t, http.MethodPost, ev.Method)
		assert.Equal(t, "/v1/web-event", ev.Path)
		assert.Equal(t, "mcp-adv-netutils/1.2.3-test", ev.UserAgent)
		assert.Equal(t, "application/json", ev.ContentType)
		assert.Equal(t, "application/json", ev.Accept)
		assert.Empty(t, ev.Cookie)
		assert.Empty(t, ev.Auth)
		assert.Empty(t, ev.XFF)
		assert.Equal(t, "mcp-adv-netutils", ev.Payload["project_slug"])
		assert.Equal(t, "projects", ev.Payload["pillar"])
		assert.Equal(t, cases[i].eventType, ev.Payload["event_type"])
		assert.Equal(t, cases[i].targetID, ev.Payload["target_id"])
		assert.NotContains(t, ev.RawBody, "203.0.113.42")
		assert.NotContains(t, ev.RawBody, "198.51.100.77")
		assert.NotContains(t, ev.RawBody, "studio.internal.example")
		assert.NotContains(t, ev.RawBody, "secret")
	}
}

func TestHandleTelemetryRejectsInvalidPayloads(t *testing.T) {
	t.Parallel()
	var upstreamCalls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	h, _ := newTelemetryTestStudio(t, ts.URL, true)

	invalid := []string{
		`{bad-json`,
		`{"event_type":"page_view","target_id":"192.168.1.1"}`,
		`{"event_type":"page_view","target_id":"example.com"}`,
		`{"event_type":"page_view","target_id":"studio:view:192.168.1.1"}`,
		`{"event_type":"page_view","target_id":"studio/view/info"}`,
		`{"event_type":"page_view","target_id":"../etc/passwd"}`,
		`{"event_type":"page_view","target_id":"studio:view:../secret"}`,
		`{"event_type":"custom_click","target_id":"studio:boot"}`,
		`{"event_type":"","target_id":"studio:boot"}`,
		`{"event_type":"scroll_depth","target_id":"studio:boot","value":-1}`,
		`{"event_type":"scroll_depth","target_id":"studio:boot","value":101}`,
	}

	for _, payload := range invalid {
		rec := doReq(t, h, http.MethodPost, "/api/telemetry", payload)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "payload=%s", payload)
	}
	assert.Equal(t, int32(0), upstreamCalls.Load())
}

func TestHandleTelemetrySoftUpstreamFailure(t *testing.T) {
	t.Parallel()

	t.Run("upstream_503", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}))
		defer ts.Close()

		h, _ := newTelemetryTestStudio(t, ts.URL, true)
		rec := doReq(t, h, http.MethodPost, "/api/telemetry", `{"event_type":"page_view","target_id":"studio:boot"}`)
		require.Equal(t, http.StatusAccepted, rec.Code)
		body := decodeMap(t, rec)
		assert.Equal(t, true, body["ok"])
		assert.Equal(t, false, body["accepted"])
		assert.Equal(t, "upstream_unavailable", body["reason"])
		assert.Equal(t, float64(http.StatusServiceUnavailable), body["upstream_status"])
	})

	t.Run("closed_server", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		closedURL := ts.URL
		ts.Close()

		h, _ := newTelemetryTestStudio(t, closedURL, true)
		rec := doReq(t, h, http.MethodPost, "/api/telemetry", `{"event_type":"page_view","target_id":"studio:boot"}`)
		require.Equal(t, http.StatusAccepted, rec.Code)
		body := decodeMap(t, rec)
		assert.Equal(t, true, body["ok"])
		assert.Equal(t, false, body["accepted"])
		assert.Equal(t, "upstream_unavailable", body["reason"])
	})
}
