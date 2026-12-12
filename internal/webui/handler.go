// Package webui serves the embedded Quiet UI Network Studio assets and HTTP JSON API.
package webui

import (
	"crypto/rand"
	"embed"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/netip"
	"path"
	"slices"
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
	case p == "/api/telemetry":
		h.handleTelemetry(w, r)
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
