package webui_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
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

func newTestStudioWithTrust(t *testing.T, passphrase string, trustedIPs []security.TrustedIPEntry, trustedProxies []netip.Prefix) studioDeps {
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
	sched, err := cronmon.NewScheduler(&cronmon.SchedulerConfig{
		Store: st,
		Guard: guard,
		Runner: func(context.Context, cronmon.WatchItem) (*cronmon.RunResult, error) {
			return &cronmon.RunResult{Status: "OK"}, nil
		},
	})
	require.NoError(t, err)

	disp, err := dispatch.New(dispatch.Config{Version: "1.2.3-test", Deadbolt: db, Guard: guard, Store: st, Scheduler: sched})
	require.NoError(t, err)

	h, err := webui.NewHandler(webui.Config{
		Version: "1.2.3-test", Dispatcher: disp, Store: st, Scheduler: sched,
		Deadbolt: db, TrustedIPs: trustedIPs, TrustedProxies: trustedProxies,
	})
	require.NoError(t, err)
	return studioDeps{handler: h, store: st, scheduler: sched, dispatcher: disp, deadbolt: db}
}

func doReqFull(t *testing.T, h http.Handler, method, target, body, remoteAddr, host string, cookies []*http.Cookie, headers ...[2]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, http.NoBody)
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
	}
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	if host != "" {
		req.Host = host
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	for _, kv := range headers {
		req.Header.Add(kv[0], kv[1])
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func unlockSessionCookies(t *testing.T, h http.Handler, host string) []*http.Cookie {
	t.Helper()
	rr := doReqFull(t, h, http.MethodPost, "/api/unlock", `{"passphrase":"alpha bravo charlie"}`, "", host, nil)
	require.Equal(t, http.StatusOK, rr.Code)
	c := findCookie(t, rr, "netutils_session")
	require.NotNil(t, c)
	return []*http.Cookie{c}
}

func TestProfileGetRedactedAndUnlockedPatchTTL(t *testing.T) {
	t.Parallel()
	deps := newTestStudio(t, "alpha bravo charlie")

	lockedProf := doReq(t, deps.handler, http.MethodGet, "/api/profile", "")
	require.Equal(t, http.StatusOK, lockedProf.Code)
	lpBody := decodeMap(t, lockedProf)
	assert.Equal(t, true, lpBody["locked"])
	assert.Equal(t, "locked", lpBody["unlock_method"])
	assert.Equal(t, float64(300), lpBody["ttl_seconds"])
	assert.NotEmpty(t, lpBody["version"])
	for _, k := range []string{"client_ip", "via_trusted_proxy", "retained_jobs", "archive_mb", "remaining_seconds", "expires_at"} {
		assert.NotContains(t, lpBody, k, "locked profile leaked %s", k)
	}
	assert.Equal(t, http.StatusUnauthorized, doReq(t, deps.handler, http.MethodPatch, "/api/profile", `{"unlock_timeout_seconds":900}`).Code)

	cookies := unlockSessionCookies(t, deps.handler, "")
	initialExp, _ := parseTestSessionCookie(t, cookies[0].Value)

	upBody := decodeMap(t, doReqWithCookies(t, deps.handler, http.MethodGet, "/api/profile", "", cookies))
	assert.Equal(t, false, upBody["locked"])
	assert.Equal(t, "passphrase", upBody["unlock_method"])
	for _, k := range []string{"client_ip", "via_trusted_proxy", "retained_jobs", "archive_mb", "remaining_seconds", "expires_at", "retention_days"} {
		assert.Contains(t, upBody, k)
	}
	for _, bad := range []string{`{}`, `{"unlock_timeout_seconds":0}`, `{"unlock_timeout_seconds":1200}`, `{"unlock_timeout_seconds":86400}`} {
		assert.Equal(t, http.StatusBadRequest, doReqWithCookies(t, deps.handler, http.MethodPatch, "/api/profile", bad, cookies).Code)
	}
	for _, preset := range []int64{900, 1800, 3600, 14400, 28800} {
		rr := doReqWithCookies(t, deps.handler, http.MethodPatch, "/api/profile", `{"unlock_timeout_seconds":`+strconv.FormatInt(preset, 10)+`}`, cookies)
		require.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, float64(preset), decodeMap(t, rr)["ttl_seconds"])
		assert.Equal(t, time.Duration(preset)*time.Second, deps.deadbolt.TTL())
		refreshed := findCookie(t, rr, "netutils_session")
		require.NotNil(t, refreshed)
		require.NotNil(t, findCookie(t, rr, "netutils_auth_method"))
		newExp, _ := parseTestSessionCookie(t, refreshed.Value)
		assert.Greater(t, newExp, initialExp)
		cookies = []*http.Cookie{refreshed}
	}
}

func TestProfileTelemetryOptIn(t *testing.T) {
	t.Parallel()
	deps := newTestStudio(t, "alpha bravo charlie")

	// Default GET /api/profile returns telemetry_opt_in: false when locked.
	lockedBody := decodeMap(t, doReq(t, deps.handler, http.MethodGet, "/api/profile", ""))
	assert.Equal(t, false, lockedBody["telemetry_opt_in"])

	// Locked PATCH /api/profile {"telemetry_opt_in":true} returns 401 and leaves SQLite setting false/unset.
	unauthPatch := doReq(t, deps.handler, http.MethodPatch, "/api/profile", `{"telemetry_opt_in":true}`)
	assert.Equal(t, http.StatusUnauthorized, unauthPatch.Code)
	rawVal, ok, err := deps.store.GetSetting(t.Context(), "telemetry_opt_in")
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Empty(t, rawVal)

	// Default GET /api/profile returns telemetry_opt_in: false when unlocked.
	cookies := unlockSessionCookies(t, deps.handler, "")
	unlockedBody := decodeMap(t, doReqWithCookies(t, deps.handler, http.MethodGet, "/api/profile", "", cookies))
	assert.Equal(t, false, unlockedBody["telemetry_opt_in"])

	// Unlocked PATCH /api/profile {"telemetry_opt_in":true} persists "true" independently of unlock_timeout_seconds.
	enableResp := doReqWithCookies(t, deps.handler, http.MethodPatch, "/api/profile", `{"telemetry_opt_in":true}`, cookies)
	require.Equal(t, http.StatusOK, enableResp.Code)
	enableBody := decodeMap(t, enableResp)
	assert.Equal(t, true, enableBody["telemetry_opt_in"])
	assert.Equal(t, float64(300), enableBody["ttl_seconds"])
	assert.Equal(t, 5*time.Minute, deps.deadbolt.TTL())

	rawVal, ok, err = deps.store.GetSetting(t.Context(), "telemetry_opt_in")
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "true", rawVal)

	// Changing unlock_timeout_seconds leaves telemetry_opt_in intact, and locked GET reflects persisted value.
	ttlResp := doReqWithCookies(t, deps.handler, http.MethodPatch, "/api/profile", `{"unlock_timeout_seconds":900}`, cookies)
	require.Equal(t, http.StatusOK, ttlResp.Code)
	assert.Equal(t, true, decodeMap(t, ttlResp)["telemetry_opt_in"])
	assert.Equal(t, float64(900), decodeMap(t, ttlResp)["ttl_seconds"])
	if refreshed := findCookie(t, ttlResp, "netutils_session"); refreshed != nil {
		cookies = []*http.Cookie{refreshed}
	}

	require.Equal(t, http.StatusOK, doReqWithCookies(t, deps.handler, http.MethodPost, "/api/lock", "", cookies).Code)
	assert.Equal(t, true, decodeMap(t, doReq(t, deps.handler, http.MethodGet, "/api/profile", ""))["telemetry_opt_in"])

	// Re-unlock and toggle telemetry_opt_in back to false.
	cookies = unlockSessionCookies(t, deps.handler, "")
	disableResp := doReqWithCookies(t, deps.handler, http.MethodPatch, "/api/profile", `{"telemetry_opt_in":false}`, cookies)
	require.Equal(t, http.StatusOK, disableResp.Code)
	disableBody := decodeMap(t, disableResp)
	assert.Equal(t, false, disableBody["telemetry_opt_in"])
	assert.Equal(t, float64(900), disableBody["ttl_seconds"])

	rawVal, ok, err = deps.store.GetSetting(t.Context(), "telemetry_opt_in")
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "false", rawVal)
}

func TestTrustedIPsCRUDAndValidation(t *testing.T) {
	t.Parallel()
	envIPs, err := security.ParseEnvTrustedIPs([]string{"192.0.2.50"})
	require.NoError(t, err)
	proxies, err := security.ParseTrustedProxyCIDRs([]string{"10.0.0.0/8"})
	require.NoError(t, err)
	deps := newTestStudioWithTrust(t, "alpha bravo charlie", envIPs, proxies)

	for _, tc := range [][3]string{
		{http.MethodGet, "/api/trusted-ips", ""}, {http.MethodPost, "/api/trusted-ips", `{"cidr":"198.51.100.1"}`},
		{http.MethodPost, "/api/trusted-ips/current", ""}, {http.MethodDelete, "/api/trusted-ips/env-0", ""},
	} {
		assert.Equal(t, http.StatusUnauthorized, doReq(t, deps.handler, tc[0], tc[1], tc[2]).Code)
	}
	cookies := unlockSessionCookies(t, deps.handler, "")

	listResp := doReqFull(t, deps.handler, http.MethodGet, "/api/trusted-ips", "", "198.51.100.42:5555", "", cookies)
	require.Equal(t, http.StatusOK, listResp.Code)
	listBody := decodeMap(t, listResp)
	assert.Equal(t, "198.51.100.42", listBody["current_ip"])
	assert.Equal(t, false, listBody["via_trusted_proxy"])
	assert.Equal(t, false, listBody["manual_hold"])
	require.Len(t, listBody["trusted_ips"].([]any), 1)

	for _, bad := range []string{`{"cidr":"0.0.0.0/0"}`, `{"cidr":"::/0"}`, `{"cidr":"not-an-ip"}`} {
		assert.Equal(t, http.StatusBadRequest, doReqWithCookies(t, deps.handler, http.MethodPost, "/api/trusted-ips", bad, cookies).Code)
	}
	addResp := doReqWithCookies(t, deps.handler, http.MethodPost, "/api/trusted-ips", `{"cidr":"10.20.30.40/24","label":"LAN"}`, cookies)
	require.Equal(t, http.StatusOK, addResp.Code)
	added := decodeMap(t, addResp)["trusted_ip"].(map[string]any)
	assert.Equal(t, "10.20.30.0/24", added["cidr"])
	savedID := added["id"].(string)

	assert.Equal(t, http.StatusConflict, doReqWithCookies(t, deps.handler, http.MethodPost, "/api/trusted-ips", `{"cidr":"10.20.30.99/24"}`, cookies).Code)
	curResp := doReqFull(t, deps.handler, http.MethodPost, "/api/trusted-ips/current", `{"label":"Desk"}`, "198.51.100.42:5555", "", cookies)
	require.Equal(t, http.StatusOK, curResp.Code)
	assert.Equal(t, "198.51.100.42/32", decodeMap(t, curResp)["trusted_ip"].(map[string]any)["cidr"])
	assert.Equal(t, http.StatusConflict, doReqFull(t, deps.handler, http.MethodPost, "/api/trusted-ips/current", "", "198.51.100.42:5555", "", cookies).Code)

	assert.Equal(t, http.StatusForbidden, doReqWithCookies(t, deps.handler, http.MethodDelete, "/api/trusted-ips/env-0", "", cookies).Code)
	assert.Equal(t, http.StatusNotFound, doReqWithCookies(t, deps.handler, http.MethodDelete, "/api/trusted-ips/missing-id", "", cookies).Code)
	delResp := doReqWithCookies(t, deps.handler, http.MethodDelete, "/api/trusted-ips/"+savedID, "", cookies)
	require.Equal(t, http.StatusOK, delResp.Code)
	assert.Equal(t, savedID, decodeMap(t, delResp)["deleted"])
	assert.Len(t, decodeMap(t, delResp)["trusted_ips"].([]any), 2)
}

func TestTrustedIPAntiSpoofingAndManualHold(t *testing.T) {
	t.Parallel()
	trustedIPs, err := security.ParseEnvTrustedIPs([]string{"192.168.10.50"})
	require.NoError(t, err)
	trustedProxies, err := security.ParseTrustedProxyCIDRs([]string{"10.0.0.0/8"})
	require.NoError(t, err)
	deps := newTestStudioWithTrust(t, "alpha bravo charlie", trustedIPs, trustedProxies)

	// Direct peer matching TrustedIPs unlocks without cookie; untrusted peer remains locked.
	directOK := decodeMap(t, doReqFull(t, deps.handler, http.MethodGet, "/api/status", "", "192.168.10.50:1234", "", nil))
	assert.Equal(t, false, directOK["locked"])
	assert.Equal(t, "trusted_ip", directOK["unlock_method"])
	assert.Equal(t, http.StatusOK, doReqFull(t, deps.handler, http.MethodGet, "/api/jobs", "", "192.168.10.50:1234", "", nil).Code)

	untrusted := decodeMap(t, doReqFull(t, deps.handler, http.MethodGet, "/api/status", "", "203.0.113.9:1234", "", nil))
	assert.Equal(t, true, untrusted["locked"])
	assert.Equal(t, http.StatusUnauthorized, doReqFull(t, deps.handler, http.MethodGet, "/api/jobs", "", "203.0.113.9:1234", "", nil).Code)

	// Spoofed X-Forwarded-For from untrusted peer is ignored.
	spoofed := decodeMap(t, doReqFull(t, deps.handler, http.MethodGet, "/api/status", "", "203.0.113.9:1234", "", nil, [2]string{"X-Forwarded-For", "192.168.10.50"}))
	assert.Equal(t, true, spoofed["locked"])
	assert.Equal(t, "locked", spoofed["unlock_method"])

	// Right-to-left X-Forwarded-For from TrustedProxies resolves real client IP.
	pBody := decodeMap(t, doReqFull(t, deps.handler, http.MethodGet, "/api/profile", "", "10.0.0.5:443", "", nil, [2]string{"X-Forwarded-For", "198.51.100.7, 192.168.10.50, 10.0.0.2"}))
	assert.Equal(t, false, pBody["locked"])
	assert.Equal(t, "trusted_ip", pBody["unlock_method"])
	assert.Equal(t, "192.168.10.50", pBody["client_ip"])
	assert.Equal(t, true, pBody["via_trusted_proxy"])

	proxiedUntrusted := decodeMap(t, doReqFull(t, deps.handler, http.MethodGet, "/api/status", "", "10.0.0.5:443", "", nil, [2]string{"X-Forwarded-For", "192.168.10.50, 198.51.100.7, 10.0.0.2"}))
	assert.Equal(t, true, proxiedUntrusted["locked"])

	// Unauthenticated POST /api/lock returns 401 Unauthorized and does NOT trigger ManualHold.
	unauthLock := doReqFull(t, deps.handler, http.MethodPost, "/api/lock", "", "203.0.113.9:1234", "", nil)
	assert.Equal(t, http.StatusUnauthorized, unauthLock.Code)
	assert.False(t, deps.deadbolt.IsManualHold())
	assert.Equal(t, false, decodeMap(t, doReqFull(t, deps.handler, http.MethodGet, "/api/status", "", "192.168.10.50:1234", "", nil))["locked"])

	// Explicit POST /api/lock from trusted peer engages ManualHold, blocking even trusted peers until passphrase/passkey unlock.
	require.Equal(t, http.StatusOK, doReqFull(t, deps.handler, http.MethodPost, "/api/lock", "", "192.168.10.50:1234", "", nil).Code)
	hBody := decodeMap(t, doReqFull(t, deps.handler, http.MethodGet, "/api/status", "", "192.168.10.50:1234", "", nil))
	assert.Equal(t, true, hBody["locked"])
	assert.Equal(t, true, hBody["manual_hold"])
	assert.Equal(t, "locked", hBody["unlock_method"])
	assert.Equal(t, http.StatusUnauthorized, doReqFull(t, deps.handler, http.MethodGet, "/api/jobs", "", "192.168.10.50:1234", "", nil).Code)

	require.Equal(t, http.StatusOK, doReqFull(t, deps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"alpha bravo charlie"}`, "192.168.10.50:1234", "", nil).Code)
	assert.False(t, deps.deadbolt.IsManualHold())
	assert.Equal(t, false, decodeMap(t, doReqFull(t, deps.handler, http.MethodGet, "/api/status", "", "192.168.10.50:1234", "", nil))["locked"])

	// Unauthenticated POST /api/lock also cannot rotate epoch or engage ManualHold while passphrase-unlocked.
	epochBefore := deps.deadbolt.UnlockEpoch()
	assert.Equal(t, http.StatusUnauthorized, doReqFull(t, deps.handler, http.MethodPost, "/api/lock", "", "203.0.113.9:1234", "", nil).Code)
	assert.Equal(t, epochBefore, deps.deadbolt.UnlockEpoch())
	assert.False(t, deps.deadbolt.IsManualHold())
}
