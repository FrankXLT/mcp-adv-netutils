// Package webui serves the embedded Quiet UI Network Studio assets and HTTP JSON API.
package webui

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/cronmon"
	"github.com/FrankXLT/mcp-adv-netutils/internal/dispatch"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
)

// Config configures the Network Studio HTTP handler.
type Config struct {
	Version                string
	Dispatcher             *dispatch.Dispatcher
	Store                  *store.JobStore
	Scheduler              *cronmon.Scheduler
	Deadbolt               *security.Deadbolt
	AllowLockedCronSummary bool
	SessionKey             []byte
	TrustedIPs             []security.TrustedIPEntry
	TrustedProxies         []netip.Prefix
	WebAuthn               *security.WebAuthnManager
	// PulseBaseURL overrides the upstream URL used for /api/pulse feed lookups (primarily for tests).
	PulseBaseURL string
}

type studioHandler struct {
	version                string
	dispatcher             *dispatch.Dispatcher
	store                  *store.JobStore
	scheduler              *cronmon.Scheduler
	deadbolt               *security.Deadbolt
	allowLockedCronSummary bool
	assets                 fs.FS
	sessionKey             []byte
	envTrustedIPs          []security.TrustedIPEntry
	trustedProxies         []netip.Prefix
	webAuthn               *security.WebAuthnManager
	pulseBaseURL           string
	pulseCache             *pulseFeedCache
}

type webAuthnContext struct {
	Eligible bool
	RPID     string
	Origin   string
	Reason   string
}

type statusPayload struct {
	Locked           bool   `json:"locked"`
	Enabled          bool   `json:"enabled"`
	DeadboltEnabled  bool   `json:"deadbolt_enabled"`
	LockedOut        bool   `json:"locked_out,omitempty"`
	ManualHold       bool   `json:"manual_hold,omitempty"`
	UnlockMethod     string `json:"unlock_method,omitempty"`
	ExpiresAt        string `json:"expires_at,omitempty"`
	PasskeyCount     int    `json:"passkey_count"`
	RPID             string `json:"rp_id,omitempty"`
	PasskeysEligible bool   `json:"passkeys_eligible"`
	PasskeysReason   string `json:"passkeys_reason,omitempty"`
	Version          string `json:"version,omitempty"`
	Error            string `json:"error,omitempty"`
}

const (
	passphraseHeader        = "X-Netutils-Passphrase"
	sessionCookieName       = "netutils_session"
	authMethodCookieName    = "netutils_auth_method"
	sessionKeyBytes         = 32
	sessionRefreshThreshold = 30
	defaultCronPeriod       = "30d"
	defaultJobsLimit        = 50
	maxJobsLimit            = 500
	maxUnlockBodySize       = 4 << 10
	maxRunBodySize          = 64 << 10
	bytesPerMiB             = 1024 * 1024
)

//go:embed all:assets
var assetsFS embed.FS

// NewHandler constructs the Network Studio HTTP handler serving embedded static
// assets and the /api/* JSON endpoints (with /web prefix already stripped).
//
//nolint:gocritic // hugeParam: Config value signature preserves public webui.NewHandler contract.
func NewHandler(cfg Config) (http.Handler, error) {
	sub, err := fs.Sub(assetsFS, "assets")
	if err != nil {
		return nil, fmt.Errorf("open embedded webui assets: %w", err)
	}
	sessionKey := append([]byte(nil), cfg.SessionKey...)
	if len(sessionKey) == 0 {
		sessionKey = make([]byte, sessionKeyBytes)
		if _, err := rand.Read(sessionKey); err != nil {
			return nil, fmt.Errorf("init webui session key: %w", err)
		}
	} else if len(sessionKey) < sessionKeyBytes || isAllZeroKey(sessionKey) {
		return nil, fmt.Errorf("invalid webui session key: must be at least %d non-zero bytes", sessionKeyBytes)
	}
	ver := strings.TrimSpace(cfg.Version)
	if ver == "" {
		ver = "dev"
	}
	sched := cfg.Scheduler
	if sched == nil && cfg.Dispatcher != nil {
		sched = cfg.Dispatcher.Scheduler()
	}
	wa := cfg.WebAuthn
	if wa == nil {
		wa = security.NewWebAuthnManager()
	}
	return &studioHandler{
		version: ver, dispatcher: cfg.Dispatcher, store: cfg.Store, scheduler: sched, deadbolt: cfg.Deadbolt,
		allowLockedCronSummary: cfg.AllowLockedCronSummary, assets: sub, sessionKey: sessionKey,
		envTrustedIPs: slices.Clone(cfg.TrustedIPs), trustedProxies: slices.Clone(cfg.TrustedProxies), webAuthn: wa,
		pulseBaseURL: strings.TrimSpace(cfg.PulseBaseURL), pulseCache: newPulseFeedCache(),
	}, nil
}

func isAllZeroKey(key []byte) bool {
	var nonZero byte
	for _, b := range key {
		nonZero |= b
	}
	return nonZero == 0
}

func (h *studioHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if strings.Contains(r.URL.Path, "..") || strings.Contains(r.URL.RawPath, "..") || strings.ContainsRune(r.URL.Path, '\\') {
		http.NotFound(w, r)
		return
	}
	p := path.Clean("/" + r.URL.Path)
	switch {
	case p == "/api/demo_snapshot":
		h.handleDemoSnapshot(w, r)
	case p == "/api/status":
		h.handleStatus(w, r)
	case p == "/api/profile":
		h.handleProfile(w, r)
	case p == "/api/stats":
		h.handleStats(w, r)
	case p == "/api/pulse":
		h.handlePulse(w, r)
	case p == "/api/trusted-ips":
		h.handleTrustedIPs(w, r)
	case p == "/api/trusted-ips/current":
		h.handleTrustedIPCurrent(w, r)
	case strings.HasPrefix(p, "/api/trusted-ips/"):
		h.handleTrustedIPByID(w, r, strings.TrimPrefix(p, "/api/trusted-ips/"))
	case p == "/api/passkeys" || strings.HasPrefix(p, "/api/passkeys/"):
		h.handlePasskeysRoute(w, r, p)
	case p == "/api/info":
		h.handleInfo(w, r)
	case p == "/api/unlock":
		h.handleUnlock(w, r)
	case p == "/api/lock":
		h.handleLock(w, r)
	case p == "/api/run":
		h.handleRun(w, r)
	case p == "/api/cron":
		h.handleCron(w, r)
	case p == "/api/jobs":
		h.handleJobs(w, r)
	case strings.HasPrefix(p, "/api/jobs/"):
		h.handleJobByID(w, r, strings.TrimPrefix(p, "/api/jobs/"))
	case p == "/api/watchlist":
		h.handleWatchlist(w, r)
	case p == "/api/destinations":
		h.handleDestinations(w, r)
	case strings.HasPrefix(p, "/api/destinations/"):
		h.handleDestinationByID(w, r, strings.TrimPrefix(p, "/api/destinations/"))
	case p == "/api/scan-pinned":
		h.handleScanPinned(w, r)
	case strings.HasPrefix(p, "/api/"):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	default:
		h.handleAsset(w, r, p)
	}
}

var assetContentTypes = map[string]string{
	".woff2": "font/woff2", ".woff": "font/woff", ".css": "text/css; charset=utf-8",
	".js": "application/javascript; charset=utf-8", ".svg": "image/svg+xml",
	".png": "image/png", ".json": "application/json", ".txt": "text/plain; charset=utf-8",
}

func (h *studioHandler) handleAsset(w http.ResponseWriter, r *http.Request, cleanPath string) {
	if !requireMethod(w, r, http.MethodGet, http.MethodHead) {
		return
	}
	rel := strings.TrimPrefix(cleanPath, "/")
	if rel == "" {
		rel = "index.html"
	}
	file, err := h.assets.Open(rel)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	rs, ok := file.(io.ReadSeeker)
	if err != nil || info.IsDir() || !ok {
		http.NotFound(w, r)
		return
	}
	if rel == "index.html" {
		w.Header().Set("Cache-Control", "no-store")
	}
	ct := assetContentTypes[strings.ToLower(path.Ext(rel))]
	if ct == "" {
		ct = mime.TypeByExtension(path.Ext(rel))
	}
	if ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	http.ServeContent(w, r, rel, info.ModTime(), rs)
}

func (h *studioHandler) handleDemoSnapshot(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet, http.MethodHead) {
		return
	}
	raw, err := fs.ReadFile(h.assets, "demo_snapshots/demo_snapshot.json")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "demo snapshot unavailable"})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(raw)
	}
}

func (h *studioHandler) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet, http.MethodHead) {
		return
	}
	waCtx := h.resolveWebAuthnContext(r)
	passkeyCount := h.countPasskeys(r.Context(), waCtx.RPID)
	if h.deadbolt == nil || !h.deadbolt.IsEnabled() {
		writeJSON(w, http.StatusOK, statusPayload{
			UnlockMethod: "open", PasskeyCount: passkeyCount,
			RPID: waCtx.RPID, PasskeysEligible: waCtx.Eligible, PasskeysReason: waCtx.Reason, Version: h.version,
		})
		return
	}
	st := h.deadbolt.Status()
	cookieOK, cookieMethod, expUnix, hasCookie := h.resolveCookieAuth(r, &st)
	if hasCookie && !cookieOK {
		h.clearSessionCookie(w, r)
	}
	if cookieOK && !st.ExpiresAt.IsZero() && st.ExpiresAt.Unix() > expUnix+sessionRefreshThreshold {
		h.issueUnlockSession(w, r, cookieMethod, st.ExpiresAt, st.UnlockEpoch)
	}
	unlocked, method, expStr := h.resolveRequestAuth(r)
	writeJSON(w, http.StatusOK, statusPayload{
		Locked: !unlocked, Enabled: true, DeadboltEnabled: true, LockedOut: st.LockedOut, ManualHold: st.ManualHold,
		UnlockMethod: method, ExpiresAt: expStr, PasskeyCount: passkeyCount,
		RPID: waCtx.RPID, PasskeysEligible: waCtx.Eligible, PasskeysReason: waCtx.Reason, Version: h.version,
	})
}

func (h *studioHandler) handleUnlock(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if h.deadbolt == nil || !h.deadbolt.IsEnabled() {
		writeJSON(w, http.StatusOK, statusPayload{UnlockMethod: "open", Version: h.version})
		return
	}
	pass := r.Header.Get(passphraseHeader)
	var body struct {
		Passphrase string `json:"passphrase"`
	}
	if status, msg := decodeOptionalJSON(w, r.Body, maxUnlockBodySize, &body); status != 0 {
		if msg == "invalid JSON payload" {
			msg = "invalid JSON unlock request"
		}
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	if body.Passphrase != "" {
		pass = body.Passphrase
	}
	if ok, exp := h.tryDeadboltUnlock(w, pass); ok {
		st := h.deadbolt.Status()
		if !st.Unlocked || st.UnlockEpoch == 0 {
			writeJSON(w, http.StatusUnauthorized, statusPayload{Locked: true, Enabled: true, DeadboltEnabled: true, UnlockMethod: "locked", Error: "session locked"})
			return
		}
		waCtx := h.resolveWebAuthnContext(r)
		h.issueUnlockSession(w, r, "passphrase", exp, st.UnlockEpoch)
		writeJSON(w, http.StatusOK, statusPayload{
			Enabled: true, DeadboltEnabled: true, UnlockMethod: "passphrase",
			PasskeyCount: h.countPasskeys(r.Context(), waCtx.RPID), RPID: waCtx.RPID,
			PasskeysEligible: waCtx.Eligible, PasskeysReason: waCtx.Reason,
			ExpiresAt: exp.UTC().Format(time.RFC3339), Version: h.version,
		})
	}
}

func (h *studioHandler) handleLock(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	enabled := h.deadbolt != nil && h.deadbolt.IsEnabled()
	if enabled && !h.requireUnlocked(w, r) {
		return
	}
	if h.deadbolt != nil {
		h.deadbolt.Lock()
	}
	h.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, struct {
		Locked          bool `json:"locked"`
		Enabled         bool `json:"enabled"`
		DeadboltEnabled bool `json:"deadbolt_enabled"`
	}{Locked: true, Enabled: enabled, DeadboltEnabled: enabled})
}

func (h *studioHandler) tryDeadboltUnlock(w http.ResponseWriter, pass string) (bool, time.Time) {
	ok, expiresAt, reason := h.deadbolt.Unlock(pass)
	if ok {
		return true, expiresAt
	}
	if h.deadbolt.Status().LockedOut || strings.Contains(reason, "locked") {
		writeJSON(w, http.StatusTooManyRequests, statusPayload{Locked: true, Enabled: true, DeadboltEnabled: true, LockedOut: true, UnlockMethod: "locked", Error: "rate limited"})
		return false, time.Time{}
	}
	writeJSON(w, http.StatusUnauthorized, statusPayload{Locked: true, Enabled: true, DeadboltEnabled: true, UnlockMethod: "locked", Error: "invalid passphrase"})
	return false, time.Time{}
}

func (h *studioHandler) resolveRequestAuth(r *http.Request) (bool, string, string) {
	if h.deadbolt == nil || !h.deadbolt.IsEnabled() {
		return true, "open", ""
	}
	st := h.deadbolt.Status()
	if ok, method, expUnix, _ := h.resolveCookieAuth(r, &st); ok {
		return true, method, formatAuthExpiry(st.ExpiresAt, expUnix)
	}
	if !h.deadbolt.IsManualHold() && h.isTrustedClientIP(r) {
		return true, "trusted_ip", ""
	}
	return false, "locked", ""
}

func formatAuthExpiry(t time.Time, fallbackUnix int64) string {
	if !t.IsZero() {
		return t.UTC().Format(time.RFC3339)
	}
	if fallbackUnix > 0 {
		return time.Unix(fallbackUnix, 0).UTC().Format(time.RFC3339)
	}
	return ""
}

func (h *studioHandler) isUnlocked(w http.ResponseWriter, r *http.Request) bool {
	if h.deadbolt == nil || !h.deadbolt.IsEnabled() {
		return true
	}
	st := h.deadbolt.Status()
	cookieOK, cookieMethod, expUnix, hasCookie := h.resolveCookieAuth(r, &st)
	if hasCookie && !cookieOK {
		h.clearSessionCookie(w, r)
	}
	if cookieOK {
		if !h.deadbolt.IsUnlocked() {
			h.clearSessionCookie(w, r)
			return false
		}
		stAfter := h.deadbolt.Status()
		if !stAfter.Unlocked || stAfter.UnlockEpoch != st.UnlockEpoch {
			h.clearSessionCookie(w, r)
			return false
		}
		if !stAfter.ExpiresAt.IsZero() && stAfter.ExpiresAt.Unix() > expUnix+sessionRefreshThreshold {
			h.issueUnlockSession(w, r, cookieMethod, stAfter.ExpiresAt, stAfter.UnlockEpoch)
		}
		return true
	}
	unlocked, method, _ := h.resolveRequestAuth(r)
	if unlocked && method != "trusted_ip" {
		return h.deadbolt.IsUnlocked()
	}
	return unlocked
}

func (h *studioHandler) allowLockedSummary() bool {
	return h.allowLockedCronSummary || (h.deadbolt != nil && h.deadbolt.AllowLockedCronSummary())
}

func (h *studioHandler) requireUnlocked(w http.ResponseWriter, r *http.Request) bool {
	if h.isUnlocked(w, r) {
		return true
	}
	writeJSON(w, http.StatusUnauthorized, map[string]any{"locked": true, "error": "network studio locked"})
	return false
}

func (h *studioHandler) resolveCookieAuth(r *http.Request, st *security.DeadboltStatus) (bool, string, int64, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false, "", 0, false
	}
	if st == nil || !st.Unlocked || st.UnlockEpoch == 0 {
		return false, "", 0, true
	}
	now := time.Now()
	_, expUnix, ok := h.verifySignedToken(c.Value, false, now, st.UnlockEpoch)
	if !ok {
		return false, "", 0, true
	}
	method := "passphrase"
	if mc, merr := r.Cookie(authMethodCookieName); merr == nil {
		if m, _, mOK := h.verifySignedToken(mc.Value, true, now, st.UnlockEpoch); mOK {
			method = m
		}
	}
	return true, method, expUnix, true
}

func (h *studioHandler) issueUnlockSession(w http.ResponseWriter, r *http.Request, method string, expiresAt time.Time, epoch uint64) {
	if method != "passkey" && method != "passphrase" {
		method = "passphrase"
	}
	maxAge := max(int(time.Until(expiresAt).Round(time.Second).Seconds()), 1)
	secure := h.requestIsHTTPS(r)
	expUnix, epochStr := strconv.FormatInt(expiresAt.Unix(), 10), strconv.FormatUint(epoch, 10)
	writeSessionCookie(w, sessionCookieName, "/", h.signCookiePayload(expUnix+":"+epochStr), maxAge, expiresAt.UTC(), secure)
	writeSessionCookie(w, authMethodCookieName, "/web", h.signCookiePayload("method:"+method+":"+expUnix+":"+epochStr), maxAge, expiresAt.UTC(), secure)
}

func (h *studioHandler) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	secure, expired := h.requestIsHTTPS(r), time.Unix(0, 0).UTC()
	writeSessionCookie(w, sessionCookieName, "/", "", -1, expired, secure)
	writeSessionCookie(w, authMethodCookieName, "/web", "", -1, expired, secure)
}

func readLimitedBody(w http.ResponseWriter, body io.ReadCloser, limit int64) ([]byte, int, string) {
	if body == nil {
		return nil, http.StatusBadRequest, "request body is required"
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, body, limit))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, http.StatusRequestEntityTooLarge, "request body too large"
		}
		return nil, http.StatusBadRequest, "unable to read request body"
	}
	return raw, 0, ""
}

func decodeLimitedJSON(w http.ResponseWriter, body io.ReadCloser, limit int64, dst any) (int, string) {
	return decodeJSONBody(w, body, limit, dst, false)
}

func decodeOptionalJSON(w http.ResponseWriter, body io.ReadCloser, limit int64, dst any) (int, string) {
	return decodeJSONBody(w, body, limit, dst, true)
}

func decodeJSONBody(w http.ResponseWriter, body io.ReadCloser, limit int64, dst any, optional bool) (int, string) {
	if optional && body == nil {
		return 0, ""
	}
	raw, status, msg := readLimitedBody(w, body, limit)
	if status != 0 {
		return status, msg
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		if optional {
			return 0, ""
		}
		return http.StatusBadRequest, "request body must not be empty"
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return http.StatusBadRequest, "invalid JSON payload"
	}
	return 0, ""
}

func requireMethod(w http.ResponseWriter, r *http.Request, allowed ...string) bool {
	for _, m := range allowed {
		if r.Method == m {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(allowed, ", "))
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	return false
}

func writeJSON(w http.ResponseWriter, statusCode int, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		data, statusCode = []byte(`{"error":"failed to encode JSON response"}`), http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(statusCode)
	_, _ = w.Write(append(data, '\n'))
}
