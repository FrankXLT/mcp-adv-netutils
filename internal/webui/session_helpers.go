package webui

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
)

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
