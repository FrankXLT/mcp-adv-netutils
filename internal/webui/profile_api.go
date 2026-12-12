package webui

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
)

const (
	unlockTimeoutSettingKey  = "unlock_timeout_seconds"
	telemetryOptInSettingKey = "telemetry_opt_in"
)

type profileDoorways struct {
	Passphrase bool `json:"passphrase"`
	Passkeys   bool `json:"passkeys"`
	TrustedIPs bool `json:"trusted_ips"`
	MCP        bool `json:"mcp"`
}

type profilePayload struct {
	Locked           bool            `json:"locked"`
	ManualHold       bool            `json:"manual_hold"`
	UnlockMethod     string          `json:"unlock_method"`
	TTLSeconds       int64           `json:"ttl_seconds"`
	Version          string          `json:"version"`
	RPID             string          `json:"rp_id,omitempty"`
	PasskeysEligible bool            `json:"passkeys_eligible"`
	PasskeysReason   string          `json:"passkeys_reason,omitempty"`
	PasskeyCount     int             `json:"passkey_count"`
	Doorways         profileDoorways `json:"doorways"`
	ArchiveMaxMB     float64         `json:"archive_max_mb"`
	TelemetryOptIn   bool            `json:"telemetry_opt_in"`
	ClientIP         *string         `json:"client_ip,omitempty"`
	ViaTrustedProxy  *bool           `json:"via_trusted_proxy,omitempty"`
	ExpiresAt        string          `json:"expires_at,omitempty"`
	RemainingSeconds *int64          `json:"remaining_seconds,omitempty"`
	ArchiveMB        *float64        `json:"archive_mb,omitempty"`
	RetainedJobs     *int64          `json:"retained_jobs,omitempty"`
	RetentionDays    int             `json:"retention_days,omitempty"`
}

func (h *studioHandler) handleProfile(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet, http.MethodPatch) {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, h.buildProfilePayload(r))
		return
	}
	if !h.requireUnlocked(w, r) {
		return
	}
	var req struct {
		UnlockTimeoutSeconds *int64 `json:"unlock_timeout_seconds"`
		TelemetryOptIn       *bool  `json:"telemetry_opt_in"`
	}
	if status, msg := decodeLimitedJSON(w, r.Body, maxUnlockBodySize, &req); status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	if req.UnlockTimeoutSeconds == nil && req.TelemetryOptIn == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unlock_timeout_seconds or telemetry_opt_in is required"})
		return
	}
	if req.UnlockTimeoutSeconds != nil && !isValidUnlockTimeout(*req.UnlockTimeoutSeconds) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unlock_timeout_seconds must be one of 900, 1800, 3600, 14400, 28800"})
		return
	}
	if req.TelemetryOptIn != nil && !h.requireAuthStore(w) {
		return
	}
	if req.UnlockTimeoutSeconds != nil {
		ttlSec := *req.UnlockTimeoutSeconds
		if h.store != nil {
			if err := h.store.SetSetting(r.Context(), unlockTimeoutSettingKey, strconv.FormatInt(ttlSec, 10)); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
		}
		if h.deadbolt != nil {
			h.deadbolt.SetTTL(time.Duration(ttlSec) * time.Second)
			st := h.deadbolt.Status()
			if ok, method, _, _ := h.resolveCookieAuth(r, &st); ok && st.Unlocked && !st.ExpiresAt.IsZero() {
				h.issueUnlockSession(w, r, method, st.ExpiresAt, st.UnlockEpoch)
			}
		}
	}
	if req.TelemetryOptIn != nil {
		val := "false"
		if *req.TelemetryOptIn {
			val = "true"
		}
		if err := h.store.SetSetting(r.Context(), telemetryOptInSettingKey, val); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}
	writeJSON(w, http.StatusOK, h.buildProfilePayload(r))
}

func (h *studioHandler) buildProfilePayload(r *http.Request) profilePayload {
	waCtx := h.resolveWebAuthnContext(r)
	unlocked, method, expiresAt := h.resolveRequestAuth(r)
	resp := profilePayload{
		Locked: !unlocked, ManualHold: h.deadbolt != nil && h.deadbolt.IsManualHold(),
		UnlockMethod: method, TTLSeconds: h.resolveProfileTTLSeconds(r.Context()),
		Version: h.version, RPID: waCtx.RPID, PasskeysEligible: waCtx.Eligible, PasskeysReason: waCtx.Reason,
		PasskeyCount: h.countPasskeys(r.Context(), waCtx.RPID), ArchiveMaxMB: float64(store.DefaultMaxStoreMB),
		TelemetryOptIn: h.isTelemetryOptIn(r.Context()),
		Doorways: profileDoorways{
			Passphrase: h.deadbolt != nil && h.deadbolt.IsEnabled(), Passkeys: waCtx.Eligible,
			TrustedIPs: len(h.envTrustedIPs) > 0, MCP: h.dispatcher != nil,
		},
	}
	if !unlocked {
		resp.UnlockMethod = "locked"
		return resp
	}
	if !resp.Doorways.TrustedIPs {
		if saved, err := h.savedTrustedIPs(r.Context()); err == nil && len(saved) > 0 {
			resp.Doorways.TrustedIPs = true
		}
	}
	ipInfo := h.resolveClientIP(r)
	clientIP, viaProxy, remSec := ipInfo.ClientIP, ipInfo.ViaTrustedProxy, int64(0)
	if h.deadbolt != nil && h.deadbolt.IsEnabled() && expiresAt != "" {
		if st := h.deadbolt.Status(); st.RemainingSeconds > 0 {
			remSec = st.RemainingSeconds
		}
	}
	archiveMB, retainedJobs := 0.0, int64(0)
	if h.store != nil {
		if stats, err := h.store.Stats(r.Context()); err == nil {
			retainedJobs = stats.JobCount
			archiveMB = roundTo(float64(stats.DBSizeBytes)/bytesPerMiB, 2)
			if stats.MaxStoreBytes > 0 {
				resp.ArchiveMaxMB = roundTo(float64(stats.MaxStoreBytes)/bytesPerMiB, 2)
			}
		}
	}
	resp.ClientIP, resp.ViaTrustedProxy, resp.ExpiresAt = &clientIP, &viaProxy, expiresAt
	resp.RemainingSeconds, resp.ArchiveMB, resp.RetainedJobs = &remSec, &archiveMB, &retainedJobs
	resp.RetentionDays = int(store.DefaultRetention / (24 * time.Hour))
	return resp
}

func (h *studioHandler) resolveProfileTTLSeconds(ctx context.Context) int64 {
	if h.deadbolt != nil {
		return int64(h.deadbolt.TTL().Seconds())
	}
	if h.store != nil {
		if raw, ok, err := h.store.GetSetting(ctx, unlockTimeoutSettingKey); err == nil && ok {
			if parsed, convErr := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); convErr == nil && isValidUnlockTimeout(parsed) {
				return parsed
			}
		}
	}
	return int64(security.DefaultDeadboltTTL.Seconds())
}

func (h *studioHandler) isTelemetryOptIn(ctx context.Context) bool {
	if h == nil || h.store == nil {
		return false
	}
	raw, ok, err := h.store.GetSetting(ctx, telemetryOptInSettingKey)
	if err != nil || !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1":
		return true
	default:
		return false
	}
}

func isValidUnlockTimeout(seconds int64) bool {
	return seconds == 900 || seconds == 1800 || seconds == 3600 || seconds == 14400 || seconds == 28800
}

func (h *studioHandler) requireAuthStore(w http.ResponseWriter) bool {
	if h.store != nil {
		return true
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "job store not configured"})
	return false
}

func (h *studioHandler) handleTrustedIPs(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet, http.MethodPost) || !h.requireUnlocked(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		entries, err := h.mergedTrustedIPs(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		ipInfo := h.resolveClientIP(r)
		writeJSON(w, http.StatusOK, map[string]any{
			"trusted_ips": entries, "current_ip": ipInfo.ClientIP,
			"via_trusted_proxy": ipInfo.ViaTrustedProxy, "manual_hold": h.deadbolt != nil && h.deadbolt.IsManualHold(),
		})
		return
	}
	if !h.requireAuthStore(w) {
		return
	}
	var req struct {
		CIDR  string `json:"cidr"`
		Label string `json:"label"`
	}
	if status, msg := decodeLimitedJSON(w, r.Body, maxUnlockBodySize, &req); status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	h.saveAndWriteTrustedIP(w, r, req.CIDR, req.Label)
}

func (h *studioHandler) handleTrustedIPCurrent(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) || !h.requireUnlocked(w, r) || !h.requireAuthStore(w) {
		return
	}
	var req struct {
		Label string `json:"label"`
	}
	if status, msg := decodeOptionalJSON(w, r.Body, maxUnlockBodySize, &req); status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	ipInfo := h.resolveClientIP(r)
	if strings.TrimSpace(ipInfo.ClientIP) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unable to determine client IP"})
		return
	}
	h.saveAndWriteTrustedIP(w, r, ipInfo.ClientIP, req.Label)
}

func (h *studioHandler) saveAndWriteTrustedIP(w http.ResponseWriter, r *http.Request, cidr, label string) {
	rec, err := h.store.SaveTrustedIP(r.Context(), cidr, label)
	if err != nil {
		writeAuthStoreError(w, err)
		return
	}
	item := security.TrustedIPEntry{ID: rec.ID, CIDR: rec.CIDR, Label: rec.Label, Source: "saved", CreatedAt: rec.CreatedAt}
	h.writeTrustedIPMutation(r.Context(), w, "trusted_ip", item)
}

func (h *studioHandler) handleTrustedIPByID(w http.ResponseWriter, r *http.Request, id string) {
	if id == "" || strings.Contains(id, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "trusted IP not found"})
		return
	}
	if !requireMethod(w, r, http.MethodDelete) || !h.requireUnlocked(w, r) {
		return
	}
	if h.isEnvTrustedIPID(id) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "environment trusted IP entries cannot be deleted"})
		return
	}
	if !h.requireAuthStore(w) {
		return
	}
	if err := h.store.DeleteTrustedIP(r.Context(), id); err != nil {
		writeAuthStoreError(w, err)
		return
	}
	h.writeTrustedIPMutation(r.Context(), w, "deleted", id)
}

func (h *studioHandler) writeTrustedIPMutation(ctx context.Context, w http.ResponseWriter, key string, val any) {
	entries, err := h.mergedTrustedIPs(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{key: val, "trusted_ips": entries})
}

func writeAuthStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	case errors.Is(err, store.ErrInvalidAuthArg):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case errors.Is(err, store.ErrConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
}

func (h *studioHandler) savedTrustedIPs(ctx context.Context) ([]security.TrustedIPEntry, error) {
	if h.store == nil {
		return nil, nil
	}
	saved, err := h.store.ListTrustedIPs(ctx)
	if err != nil {
		return nil, fmt.Errorf("list trusted IPs: %w", err)
	}
	entries := make([]security.TrustedIPEntry, 0, len(saved))
	for i := range saved {
		entries = append(entries, security.TrustedIPEntry{ID: saved[i].ID, CIDR: saved[i].CIDR, Label: saved[i].Label, Source: "saved", CreatedAt: saved[i].CreatedAt})
	}
	return entries, nil
}

func (h *studioHandler) mergedTrustedIPs(ctx context.Context) ([]security.TrustedIPEntry, error) {
	entries := make([]security.TrustedIPEntry, 0, len(h.envTrustedIPs))
	for i := range h.envTrustedIPs {
		entry := h.envTrustedIPs[i]
		if entry.Source == "" {
			entry.Source = "env"
		}
		entries = append(entries, entry)
	}
	saved, err := h.savedTrustedIPs(ctx)
	if err != nil {
		return nil, err
	}
	return append(entries, saved...), nil
}

func (h *studioHandler) isEnvTrustedIPID(id string) bool {
	if strings.HasPrefix(id, "env-") {
		return true
	}
	for i := range h.envTrustedIPs {
		if h.envTrustedIPs[i].ID == id {
			return true
		}
	}
	return false
}

func (h *studioHandler) resolveClientIP(r *http.Request) security.ClientIPInfo {
	return security.ResolveClientIP(r, h.trustedProxies)
}

func (h *studioHandler) peerIsTrustedProxy(r *http.Request) bool {
	if r == nil || len(h.trustedProxies) == 0 {
		return false
	}
	addr := parseRemotePeerAddr(r.RemoteAddr)
	if !addr.IsValid() {
		return false
	}
	for _, prefix := range h.trustedProxies {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func parseRemotePeerAddr(raw string) netip.Addr {
	trimmed := strings.TrimSpace(raw)
	if ap, err := netip.ParseAddrPort(trimmed); err == nil && ap.Addr().Zone() == "" {
		return ap.Addr().Unmap()
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		trimmed = host
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(trimmed))
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}
	}
	return addr.Unmap()
}

func (h *studioHandler) isTrustedClientIP(r *http.Request) bool {
	ipInfo := h.resolveClientIP(r)
	if ipInfo.ClientIP == "" {
		return false
	}
	if _, matched := security.MatchTrustedIP(ipInfo.ClientIP, h.envTrustedIPs); matched {
		return true
	}
	saved, err := h.savedTrustedIPs(r.Context())
	if err != nil || len(saved) == 0 {
		return false
	}
	_, matched := security.MatchTrustedIP(ipInfo.ClientIP, saved)
	return matched
}

func (h *studioHandler) countPasskeys(ctx context.Context, rpID string) int {
	if h.store == nil {
		return 0
	}
	n, err := h.store.CountPasskeys(ctx, rpID)
	if err != nil {
		return 0
	}
	return n
}

func writeSessionCookie(w http.ResponseWriter, name, cookiePath, value string, maxAge int, expires time.Time, secure bool) {
	// #nosec G124 -- HttpOnly and SameSiteStrictMode are enforced; Secure adapts to TLS/HTTPS so LAN HTTP works.
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: cookiePath, MaxAge: maxAge, Expires: expires,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: secure,
	})
}

func (h *studioHandler) signCookiePayload(payload string) string {
	mac := hmac.New(sha256.New, h.sessionKey)
	_, _ = mac.Write([]byte(payload))
	return payload + "." + hex.EncodeToString(mac.Sum(nil))
}

func (h *studioHandler) verifySignedToken(raw string, withMethod bool, now time.Time, expectedEpoch uint64) (string, int64, bool) {
	payload, sigHex, ok := strings.Cut(raw, ".")
	if !ok || payload == "" || sigHex == "" {
		return "", 0, false
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != sha256.Size {
		return "", 0, false
	}
	mac := hmac.New(sha256.New, h.sessionKey)
	_, _ = mac.Write([]byte(payload))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return "", 0, false
	}
	var method string
	if withMethod {
		rest, hasPrefix := strings.CutPrefix(payload, "method:")
		if !hasPrefix {
			return "", 0, false
		}
		var tail string
		if method, tail, ok = strings.Cut(rest, ":"); !ok || (method != "passphrase" && method != "passkey") {
			return "", 0, false
		}
		payload = tail
	}
	expStr, epochStr, ok := strings.Cut(payload, ":")
	if !ok || expStr == "" || epochStr == "" {
		return "", 0, false
	}
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || expUnix <= now.Unix() {
		return "", 0, false
	}
	epoch, err := strconv.ParseUint(epochStr, 10, 64)
	if err != nil || epoch != expectedEpoch || (h.deadbolt != nil && epoch == 0) {
		return "", 0, false
	}
	return method, expUnix, true
}
