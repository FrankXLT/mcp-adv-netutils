package webui_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/cronmon"
	"github.com/FrankXLT/mcp-adv-netutils/internal/dispatch"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
	"github.com/FrankXLT/mcp-adv-netutils/internal/webui"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type studioDeps struct {
	handler    http.Handler
	store      *store.JobStore
	scheduler  *cronmon.Scheduler
	dispatcher *dispatch.Dispatcher
	deadbolt   *security.Deadbolt
}

func newTestStudio(t *testing.T, passphrase string) studioDeps {
	t.Helper()
	return newTestStudioWithKey(t, passphrase, nil)
}

func newTestStudioWithKey(t *testing.T, passphrase string, sessionKey []byte) studioDeps {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, ":memory:", 8)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)

	var db *security.Deadbolt
	if passphrase != "" {
		db = security.NewDeadbolt(security.DeadboltConfig{
			PassHash: security.NormalizePhrase(passphrase),
			TTL:      5 * time.Minute,
		})
	}

	wl := &cronmon.WatchlistFile{
		Version: 1,
		Items: []cronmon.WatchItem{
			{Key: "gw-ping", Schedule: "*/5 * * * *", Tool: "ping", Target: "192.0.2.1", Enabled: true},
			{Key: "edge-http", Schedule: "*/5 * * * *", Tool: "http_ping", Target: "https://api.example.com", Enabled: true},
		},
	}
	sched, err := cronmon.NewScheduler(&cronmon.SchedulerConfig{
		Store:     st,
		Watchlist: wl,
		Guard:     guard,
		Runner: func(_ context.Context, item cronmon.WatchItem) (*cronmon.RunResult, error) {
			return &cronmon.RunResult{
				Status:     "OK",
				Summary:    "stub ok for " + item.Target,
				DurationMS: 12,
			}, nil
		},
	})
	require.NoError(t, err)

	disp, err := dispatch.New(dispatch.Config{
		Version:   "1.2.3-test",
		Deadbolt:  db,
		Guard:     guard,
		Store:     st,
		Scheduler: sched,
	})
	require.NoError(t, err)

	h, err := webui.NewHandler(webui.Config{
		Version:    "1.2.3-test",
		Dispatcher: disp,
		Store:      st,
		Scheduler:  sched,
		Deadbolt:   db,
		SessionKey: sessionKey,
	})
	require.NoError(t, err)

	return studioDeps{handler: h, store: st, scheduler: sched, dispatcher: disp, deadbolt: db}
}

func doReq(t *testing.T, h http.Handler, method, target, body string, headers ...[2]string) *httptest.ResponseRecorder {
	return doReqWithCookies(t, h, method, target, body, nil, headers...)
}

func doReqWithCookies(t *testing.T, h http.Handler, method, target, body string, cookies []*http.Cookie, headers ...[2]string) *httptest.ResponseRecorder {
	t.Helper()
	return doTLSReqWithCookies(t, h, method, target, body, false, cookies, headers...)
}

func doTLSReqWithCookies(t *testing.T, h http.Handler, method, target, body string, withTLS bool, cookies []*http.Cookie, headers ...[2]string) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
	} else {
		req = httptest.NewRequest(method, target, http.NoBody)
	}
	if withTLS {
		req.TLS = &tls.ConnectionState{}
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	for _, kv := range headers {
		req.Header.Set(kv[0], kv[1])
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func findCookie(t *testing.T, rr *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range rr.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func decodeMap(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &out), "body=%s", rr.Body.String())
	return out
}

func TestDeadboltStatusUnlockLockAndLockout(t *testing.T) {
	t.Parallel()

	openDeps := newTestStudio(t, "")
	openStatus := doReq(t, openDeps.handler, http.MethodGet, "/api/status", "")
	assert.Equal(t, http.StatusOK, openStatus.Code)
	assert.Equal(t, map[string]any{
		"locked":            false,
		"enabled":           false,
		"deadbolt_enabled":  false,
		"unlock_method":     "open",
		"passkey_count":     float64(0),
		"passkeys_eligible": false,
		"passkeys_reason":   "Passkeys require HTTPS (only localhost permits HTTP passkeys). Trusted Local IPs and Passphrase still work.",
		"version":           "1.2.3-test",
	}, decodeMap(t, openStatus))
	openLock := doReq(t, openDeps.handler, http.MethodPost, "/api/lock", "")
	assert.Equal(t, http.StatusOK, openLock.Code)
	assert.Equal(t, map[string]any{"locked": true, "enabled": false, "deadbolt_enabled": false}, decodeMap(t, openLock))

	deps := newTestStudio(t, "alpha bravo charlie")

	lockedStatus := doReq(t, deps.handler, http.MethodGet, "/api/status", "")
	assert.Equal(t, http.StatusOK, lockedStatus.Code)
	stBody := decodeMap(t, lockedStatus)
	assert.Equal(t, true, stBody["locked"])
	assert.Equal(t, true, stBody["enabled"])
	assert.Equal(t, true, stBody["deadbolt_enabled"])
	assert.Equal(t, "locked", stBody["unlock_method"])
	assert.Equal(t, float64(0), stBody["passkey_count"])
	assert.Equal(t, false, stBody["passkeys_eligible"])
	assert.NotEmpty(t, stBody["passkeys_reason"])
	assert.NotContains(t, stBody, "manual_hold")

	// GET /api/status must stay strictly read-only and never unlock even with valid header.
	getWithValidHdr := doReq(t, deps.handler, http.MethodGet, "/api/status", "", [2]string{"X-Netutils-Passphrase", "alpha bravo charlie"})
	assert.Equal(t, http.StatusOK, getWithValidHdr.Code)
	assert.Equal(t, true, decodeMap(t, getWithValidHdr)["locked"])
	assert.Nil(t, findCookie(t, getWithValidHdr, "netutils_session"))
	assert.False(t, deps.deadbolt.IsUnlocked())

	getWithWrongHdr := doReq(t, deps.handler, http.MethodGet, "/api/status", "", [2]string{"X-Netutils-Passphrase", "wrong"})
	assert.Equal(t, http.StatusOK, getWithWrongHdr.Code)
	assert.Equal(t, true, decodeMap(t, getWithWrongHdr)["locked"])

	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodPost, "/api/run"},
		{http.MethodGet, "/api/cron"},
		{http.MethodGet, "/api/jobs"},
		{http.MethodGet, "/api/jobs/job-1"},
		{http.MethodGet, "/api/watchlist"},
		{http.MethodPost, "/api/watchlist"},
	} {
		rr := doReq(t, deps.handler, tc.method, tc.path, "{}")
		assert.Equal(t, http.StatusUnauthorized, rr.Code, "%s %s", tc.method, tc.path)
		assert.Equal(t, map[string]any{"locked": true, "error": "network studio locked"}, decodeMap(t, rr))
	}

	// Protected routes must NOT unlock via header when Deadbolt is locked.
	lockedCronWithHdr := doReq(t, deps.handler, http.MethodGet, "/api/cron", "", [2]string{"X-Netutils-Passphrase", "alpha bravo charlie"})
	assert.Equal(t, http.StatusUnauthorized, lockedCronWithHdr.Code)
	assert.False(t, deps.deadbolt.IsUnlocked())

	bigBody := `{"passphrase":"` + strings.Repeat("a", 5000) + `"}`
	tooBig := doReq(t, deps.handler, http.MethodPost, "/api/unlock", bigBody)
	assert.Equal(t, http.StatusRequestEntityTooLarge, tooBig.Code)

	badUnlock := doReq(t, deps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"secret-wrong-phrase"}`)
	assert.Equal(t, http.StatusUnauthorized, badUnlock.Code)
	assert.NotContains(t, badUnlock.Body.String(), "secret-wrong-phrase")
	assert.Nil(t, findCookie(t, badUnlock, "netutils_session"))

	unlockOK := doReq(t, deps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"Alpha Bravo Charlie!"}`)
	assert.Equal(t, http.StatusOK, unlockOK.Code)
	uBody := decodeMap(t, unlockOK)
	assert.Equal(t, false, uBody["locked"])
	assert.Equal(t, true, uBody["enabled"])
	assert.Equal(t, true, uBody["deadbolt_enabled"])
	assert.Equal(t, "passphrase", uBody["unlock_method"])
	assert.NotEmpty(t, uBody["expires_at"])

	sessionCookie := findCookie(t, unlockOK, "netutils_session")
	require.NotNil(t, sessionCookie)
	assert.True(t, sessionCookie.HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, sessionCookie.SameSite)
	assert.Equal(t, "/", sessionCookie.Path)
	assert.Greater(t, sessionCookie.MaxAge, 0)
	assert.False(t, sessionCookie.Secure)
	assert.Contains(t, sessionCookie.Value, ".")

	// Spoofed X-Forwarded-Proto from an untrusted peer does NOT set Secure on the minted cookie.
	spoofedHTTPS := doReq(t, deps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"Alpha Bravo Charlie!"}`, [2]string{"X-Forwarded-Proto", "https"})
	assert.Equal(t, http.StatusOK, spoofedHTTPS.Code)
	spoofedCookie := findCookie(t, spoofedHTTPS, "netutils_session")
	require.NotNil(t, spoofedCookie)
	assert.False(t, spoofedCookie.Secure)

	// Direct TLS requests set Secure on the minted cookie.
	unlockHTTPS := doTLSReqWithCookies(t, deps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"Alpha Bravo Charlie!"}`, true, nil)
	assert.Equal(t, http.StatusOK, unlockHTTPS.Code)
	httpsCookie := findCookie(t, unlockHTTPS, "netutils_session")
	require.NotNil(t, httpsCookie)
	assert.True(t, httpsCookie.Secure)

	statusWithCookie := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/status", "", []*http.Cookie{sessionCookie})
	assert.Equal(t, http.StatusOK, statusWithCookie.Code)
	stCookieBody := decodeMap(t, statusWithCookie)
	assert.Equal(t, false, stCookieBody["locked"])
	assert.Equal(t, "passphrase", stCookieBody["unlock_method"])
	assert.Equal(t, float64(0), stCookieBody["passkey_count"])
	assert.Equal(t, false, stCookieBody["passkeys_eligible"])
	assert.NotEmpty(t, stCookieBody["passkeys_reason"])

	cronWithCookie := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/cron", "", []*http.Cookie{sessionCookie})
	assert.Equal(t, http.StatusOK, cronWithCookie.Code)

	// Tampered cookie must be rejected and cleared even while Deadbolt is unlocked.
	tampered := &http.Cookie{Name: "netutils_session", Value: sessionCookie.Value + "deadbeef"}
	cronTampered := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/cron", "", []*http.Cookie{tampered})
	assert.Equal(t, http.StatusUnauthorized, cronTampered.Code)
	clearedTampered := findCookie(t, cronTampered, "netutils_session")
	require.NotNil(t, clearedTampered)
	assert.Equal(t, -1, clearedTampered.MaxAge)

	statusTampered := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/status", "", []*http.Cookie{tampered})
	assert.Equal(t, http.StatusOK, statusTampered.Code)
	assert.Equal(t, true, decodeMap(t, statusTampered)["locked"])
	clearedStatus := findCookie(t, statusTampered, "netutils_session")
	require.NotNil(t, clearedStatus)
	assert.Equal(t, -1, clearedStatus.MaxAge)

	// Without a cookie, an unlocked Deadbolt does not authorize an unauthenticated browser session.
	cronNoCookie := doReq(t, deps.handler, http.MethodGet, "/api/cron", "")
	assert.Equal(t, http.StatusUnauthorized, cronNoCookie.Code)
	statusNoCookie := doReq(t, deps.handler, http.MethodGet, "/api/status", "")
	assert.Equal(t, http.StatusOK, statusNoCookie.Code)
	assert.Equal(t, true, decodeMap(t, statusNoCookie)["locked"])
	assert.Empty(t, decodeMap(t, statusNoCookie)["expires_at"])

	lockResp := doReqWithCookies(t, deps.handler, http.MethodPost, "/api/lock", "", []*http.Cookie{sessionCookie})
	assert.Equal(t, http.StatusOK, lockResp.Code)
	assert.Equal(t, map[string]any{"locked": true, "enabled": true, "deadbolt_enabled": true}, decodeMap(t, lockResp))
	clearedLock := findCookie(t, lockResp, "netutils_session")
	require.NotNil(t, clearedLock)
	assert.Equal(t, -1, clearedLock.MaxAge)
	assert.True(t, clearedLock.HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, clearedLock.SameSite)
	assert.Equal(t, "/", clearedLock.Path)

	statusAfterLock := doReq(t, deps.handler, http.MethodGet, "/api/status", "")
	assert.Equal(t, http.StatusOK, statusAfterLock.Code)
	stLockBody := decodeMap(t, statusAfterLock)
	assert.Equal(t, true, stLockBody["locked"])
	assert.Equal(t, true, stLockBody["manual_hold"])
	assert.Equal(t, "locked", stLockBody["unlock_method"])
	assert.Equal(t, float64(0), stLockBody["passkey_count"])
	assert.Equal(t, false, stLockBody["passkeys_eligible"])
	assert.NotEmpty(t, stLockBody["passkeys_reason"])

	afterLock := doReq(t, deps.handler, http.MethodGet, "/api/jobs", "")
	assert.Equal(t, http.StatusUnauthorized, afterLock.Code)

	// Replaying the prior cookie after lock fails 401 and clears the cookie.
	replayAfterLock := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/jobs", "", []*http.Cookie{sessionCookie})
	assert.Equal(t, http.StatusUnauthorized, replayAfterLock.Code)
	assert.NotNil(t, findCookie(t, replayAfterLock, "netutils_session"))

	// POST /api/unlock also accepts X-Netutils-Passphrase header fallback.
	headerUnlock := doReq(t, deps.handler, http.MethodPost, "/api/unlock", "", [2]string{"X-Netutils-Passphrase", "alpha bravo charlie"})
	assert.Equal(t, http.StatusOK, headerUnlock.Code)
	hdrCookie := findCookie(t, headerUnlock, "netutils_session")
	require.NotNil(t, hdrCookie)
	cronAfterHdrUnlock := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/cron", "", []*http.Cookie{hdrCookie})
	assert.Equal(t, http.StatusOK, cronAfterHdrUnlock.Code)

	// Trigger lockout after MaxDeadboltFailedAttempts (5).
	lockDeps := newTestStudio(t, "sierra tango")
	for i := 0; i < security.MaxDeadboltFailedAttempts-1; i++ {
		rr := doReq(t, lockDeps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"bad"}`)
		assert.Equal(t, http.StatusUnauthorized, rr.Code)
	}
	rateLimited := doReq(t, lockDeps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"bad"}`)
	assert.Equal(t, http.StatusTooManyRequests, rateLimited.Code)
	rlBody := decodeMap(t, rateLimited)
	assert.Equal(t, true, rlBody["locked_out"])
	assert.Equal(t, "locked", rlBody["unlock_method"])
	assert.Equal(t, "rate limited", rlBody["error"])
}

func signTestSessionCookie(key []byte, expiresAt time.Time, epoch uint64) *http.Cookie {
	payload := fmt.Sprintf("%d:%d", expiresAt.Unix(), epoch)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(payload))
	return &http.Cookie{
		Name:  "netutils_session",
		Value: payload + "." + hex.EncodeToString(mac.Sum(nil)),
	}
}

func parseTestSessionCookie(t *testing.T, raw string) (int64, uint64) {
	t.Helper()
	payload, _, ok := strings.Cut(raw, ".")
	require.True(t, ok)
	expStr, epochStr, ok := strings.Cut(payload, ":")
	require.True(t, ok)
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	require.NoError(t, err)
	epoch, err := strconv.ParseUint(epochStr, 10, 64)
	require.NoError(t, err)
	return expUnix, epoch
}

func TestStatusProfilePulseAndRemovedStatsRoutes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := store.Open(ctx, ":memory:", 8)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	now := time.Now().UTC()
	require.NoError(t, st.SaveJob(ctx, &store.JobRecord{
		ToolName:   "ping",
		Target:     "secret-edge.internal",
		Source:     "mcp",
		Status:     "OK",
		Summary:    "ok",
		DurationMS: 19,
		CreatedAt:  now.Add(-time.Minute).Unix(),
	}))

	db := security.NewDeadbolt(security.DeadboltConfig{
		PassHash: security.NormalizePhrase("correct horse battery staple"),
		TTL:      5 * time.Minute,
	})

	closedPulse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "offline", http.StatusServiceUnavailable)
	}))
	closedPulseURL := closedPulse.URL
	closedPulse.Close()

	h, err := webui.NewHandler(webui.Config{
		Version:      "2.7.0",
		Store:        st,
		Deadbolt:     db,
		PulseBaseURL: closedPulseURL,
	})
	require.NoError(t, err)

	// /api/stats has been removed and returns 404 while /api/status and /api/profile work as before.
	lockedStatsRR := doReq(t, h, http.MethodGet, "/api/stats", "")
	assert.Equal(t, http.StatusNotFound, lockedStatsRR.Code)

	lockedStatusRR := doReq(t, h, http.MethodGet, "/api/status", "")
	require.Equal(t, http.StatusOK, lockedStatusRR.Code)
	assert.Equal(t, true, decodeMap(t, lockedStatusRR)["locked"])

	lockedProfileRR := doReq(t, h, http.MethodGet, "/api/profile", "")
	require.Equal(t, http.StatusOK, lockedProfileRR.Code)
	assert.Equal(t, true, decodeMap(t, lockedProfileRR)["locked"])
	assert.NotContains(t, lockedProfileRR.Body.String(), "secret-edge.internal")

	// Locked /api/pulse still serves the offline embedded fallback cleanly.
	pulseRR := doReq(t, h, http.MethodGet, "/api/pulse", "")
	require.Equal(t, http.StatusOK, pulseRR.Code)
	pulseBody := decodeMap(t, pulseRR)
	assert.Equal(t, "mcp-adv-netutils", pulseBody["project_slug"])
	assert.Equal(t, "2.7.0", pulseBody["current_version"])
	assert.Equal(t, "2.7.0", pulseBody["latest_version"])
	assert.Equal(t, true, pulseBody["offline"])
	assert.Equal(t, false, pulseBody["stale"])
	pulseItems, ok := pulseBody["items"].([]any)
	require.True(t, ok)
	assert.GreaterOrEqual(t, len(pulseItems), 2)

	// Unlock via /api/unlock; /api/stats remains 404 while /api/status and /api/profile report unlocked.
	unlockRR := doReq(t, h, http.MethodPost, "/api/unlock", `{"passphrase":"correct horse battery staple"}`)
	require.Equal(t, http.StatusOK, unlockRR.Code)
	sessionCookie := findCookie(t, unlockRR, "netutils_session")
	require.NotNil(t, sessionCookie)

	unlockedStatsRR := doReqWithCookies(t, h, http.MethodGet, "/api/stats", "", []*http.Cookie{sessionCookie})
	assert.Equal(t, http.StatusNotFound, unlockedStatsRR.Code)

	unlockedStatusRR := doReqWithCookies(t, h, http.MethodGet, "/api/status", "", []*http.Cookie{sessionCookie})
	require.Equal(t, http.StatusOK, unlockedStatusRR.Code)
	assert.Equal(t, false, decodeMap(t, unlockedStatusRR)["locked"])

	unlockedProfileRR := doReqWithCookies(t, h, http.MethodGet, "/api/profile", "", []*http.Cookie{sessionCookie})
	require.Equal(t, http.StatusOK, unlockedProfileRR.Code)
	unlockedProfile := decodeMap(t, unlockedProfileRR)
	assert.Equal(t, false, unlockedProfile["locked"])
	assert.Equal(t, float64(1), unlockedProfile["retained_jobs"])
}
