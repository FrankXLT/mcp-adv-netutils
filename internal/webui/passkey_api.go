package webui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
)

const maxPasskeyNameLen = 64

var webAuthnInitMu sync.Mutex

type passkeyItem struct {
	ID         string   `json:"id"`
	RPID       string   `json:"rp_id"`
	UserID     string   `json:"user_id"`
	Name       string   `json:"name"`
	Algorithm  int      `json:"algorithm"`
	AAGUID     string   `json:"aaguid"`
	DeviceType string   `json:"device_type"`
	BackedUp   bool     `json:"backed_up"`
	Transports []string `json:"transports"`
	SignCount  uint32   `json:"sign_count"`
	CreatedAt  int64    `json:"created_at"`
	LastUsedAt int64    `json:"last_used_at"`
}

type passkeyNameRequest struct {
	Name  string `json:"name"`
	Label string `json:"label"`
}

type registerVerifyPayload struct {
	ChallengeID string                              `json:"challenge_id"`
	Credential  *security.RegistrationVerifyRequest `json:"credential"`
	passkeyNameRequest
	security.RegistrationVerifyRequest
}

type loginVerifyPayload struct {
	ChallengeID string                                `json:"challenge_id"`
	Credential  *security.AuthenticationVerifyRequest `json:"credential"`
	security.AuthenticationVerifyRequest
}

func (h *studioHandler) webAuthnManager() *security.WebAuthnManager {
	webAuthnInitMu.Lock()
	defer webAuthnInitMu.Unlock()
	if h.webAuthn == nil {
		h.webAuthn = security.NewWebAuthnManager()
	}
	return h.webAuthn
}

func (h *studioHandler) resolveWebAuthnContext(r *http.Request) webAuthnContext {
	if r == nil {
		return webAuthnContext{Reason: "Passkeys require a valid hostname."}
	}
	scheme := "http"
	if h.requestIsHTTPS(r) {
		scheme = "https"
	}
	rawHost := r.Host
	if h.peerIsTrustedProxy(r) {
		if xfhVals := r.Header.Values("X-Forwarded-Host"); len(xfhVals) > 1 || (len(xfhVals) == 1 && strings.Contains(xfhVals[0], ",")) {
			return webAuthnContext{Reason: "Passkeys require a valid hostname."}
		} else if len(xfhVals) == 1 {
			if xfh := strings.TrimSpace(xfhVals[0]); xfh != "" {
				rawHost = xfh
			}
		}
	}
	hostname, port := splitHostPortForWebAuthn(rawHost)
	if hostname == "" {
		return webAuthnContext{Reason: "Passkeys require a valid hostname."}
	}
	if _, err := netip.ParseAddr(hostname); err == nil {
		return webAuthnContext{Reason: "Passkeys require a DNS hostname (localhost or HTTPS domain) rather than an IP address."}
	}
	hostForOrigin := hostname
	if port != "" && (scheme != "http" || port != "80") && (scheme != "https" || port != "443") {
		hostForOrigin = net.JoinHostPort(hostname, port)
	}
	if scheme != "https" && hostname != "localhost" && !strings.HasSuffix(hostname, ".localhost") {
		return webAuthnContext{Reason: "Passkeys require HTTPS (only localhost permits HTTP passkeys). Trusted Local IPs and Passphrase still work."}
	}
	return webAuthnContext{Eligible: true, RPID: hostname, Origin: scheme + "://" + hostForOrigin}
}

func (h *studioHandler) requestIsHTTPS(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil || (r.URL != nil && strings.EqualFold(r.URL.Scheme, "https")) {
		return true
	}
	if !h.peerIsTrustedProxy(r) {
		return false
	}
	vals := r.Header.Values("X-Forwarded-Proto")
	if len(vals) != 1 {
		return false
	}
	var proto string
	for _, part := range strings.Split(vals[0], ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			if proto != "" {
				return false
			}
			proto = trimmed
		}
	}
	return strings.EqualFold(proto, "https")
}

func splitHostPortForWebAuthn(rawHost string) (string, string) {
	trimmed := strings.TrimSpace(rawHost)
	if trimmed == "" {
		return "", ""
	}
	if host, port, err := net.SplitHostPort(trimmed); err == nil {
		return strings.ToLower(strings.TrimSpace(host)), strings.TrimSpace(port)
	}
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	return strings.ToLower(strings.TrimSpace(trimmed)), ""
}

func (h *studioHandler) requireEligibleWebAuthn(w http.ResponseWriter, r *http.Request) (webAuthnContext, bool) {
	waCtx := h.resolveWebAuthnContext(r)
	if !waCtx.Eligible {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": waCtx.Reason})
		return waCtx, false
	}
	return waCtx, true
}

func (h *studioHandler) handlePasskeysRoute(w http.ResponseWriter, r *http.Request, cleanPath string) {
	_ = h.webAuthnManager()
	switch cleanPath {
	case "/api/passkeys":
		h.handlePasskeysList(w, r)
	case "/api/passkeys/register/options":
		h.handlePasskeyRegisterOptions(w, r)
	case "/api/passkeys/register/verify":
		h.handlePasskeyRegisterVerify(w, r)
	case "/api/passkeys/login/options":
		h.handlePasskeyLoginOptions(w, r)
	case "/api/passkeys/login/verify":
		h.handlePasskeyLoginVerify(w, r)
	default:
		id := strings.TrimPrefix(cleanPath, "/api/passkeys/")
		if id == "" || strings.Contains(id, "/") || id == "register" || id == "login" {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "passkey not found"})
			return
		}
		h.handlePasskeyByID(w, r, id)
	}
}

func decodePasskeyJSON(w http.ResponseWriter, r *http.Request, limit int64, optional bool, dst any) bool {
	fn := decodeLimitedJSON
	if optional {
		fn = decodeOptionalJSON
	}
	if status, msg := fn(w, r.Body, limit, dst); status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return false
	}
	return true
}

func (h *studioHandler) handlePasskeysList(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) || !h.requireUnlocked(w, r) || !h.requireAuthStore(w) {
		return
	}
	waCtx := h.resolveWebAuthnContext(r)
	userID, items, err := h.loadPasskeyListState(r.Context(), waCtx.RPID)
	if err != nil {
		writeAuthStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rp_id": waCtx.RPID, "user_id": userID, "passkeys_eligible": waCtx.Eligible, "passkeys_reason": waCtx.Reason, "passkeys": items})
}

func (h *studioHandler) handlePasskeyRegisterOptions(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) || !h.requireUnlocked(w, r) || !h.requireAuthStore(w) {
		return
	}
	waCtx, ok := h.requireEligibleWebAuthn(w, r)
	if !ok {
		return
	}
	var req passkeyNameRequest
	if !decodePasskeyJSON(w, r, maxUnlockBodySize, true, &req) {
		return
	}
	userID, err := h.store.EnsurePasskeyUserID(r.Context())
	if err != nil {
		writeAuthStoreError(w, err)
		return
	}
	existing, err := h.loadSecurityCredentials(r.Context(), waCtx.RPID)
	if err != nil {
		writeAuthStoreError(w, err)
		return
	}
	opts, challengeID, err := h.webAuthnManager().BeginRegistration(waCtx.RPID, waCtx.Origin, userID, "user", "Network Studio User", existing)
	if err != nil {
		writeWebAuthnError(w, err, http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"challenge_id": challengeID, "rp_id": waCtx.RPID, "user_id": userID, "publicKey": opts})
}

func (h *studioHandler) handlePasskeyRegisterVerify(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) || !h.requireUnlocked(w, r) || !h.requireAuthStore(w) {
		return
	}
	waCtx, ok := h.requireEligibleWebAuthn(w, r)
	if !ok {
		return
	}
	var req registerVerifyPayload
	if !decodePasskeyJSON(w, r, maxRunBodySize, false, &req) {
		return
	}
	friendlyName, nameErr := normalizePasskeyName(req.Name, req.Label, "Passkey")
	if nameErr != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": nameErr})
		return
	}
	credReq := req.RegistrationVerifyRequest
	if req.Credential != nil {
		credReq = *req.Credential
	}
	cred, err := h.webAuthnManager().FinishRegistration(strings.TrimSpace(req.ChallengeID), waCtx.RPID, waCtx.Origin, friendlyName, &credReq)
	if err != nil {
		writeWebAuthnError(w, err, http.StatusBadRequest)
		return
	}
	rec := toStorePasskeyRecord(cred)
	if err := h.store.SavePasskey(r.Context(), rec); err != nil {
		writeAuthStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"passkey": toPasskeyItem(rec)})
}

func (h *studioHandler) handlePasskeyLoginOptions(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	waCtx, ok := h.requireEligibleWebAuthn(w, r)
	if !ok {
		return
	}
	allowCreds, err := h.loadSecurityCredentials(r.Context(), waCtx.RPID)
	if err != nil {
		writeAuthStoreError(w, err)
		return
	}
	opts, challengeID, err := h.webAuthnManager().BeginAuthentication(waCtx.RPID, waCtx.Origin, allowCreds)
	if err != nil {
		writeWebAuthnError(w, err, http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"challenge_id": challengeID, "rp_id": waCtx.RPID, "publicKey": opts})
}

func (h *studioHandler) handlePasskeyLoginVerify(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	waCtx, ok := h.requireEligibleWebAuthn(w, r)
	if !ok || !h.requireAuthStore(w) {
		return
	}
	var req loginVerifyPayload
	if !decodePasskeyJSON(w, r, maxRunBodySize, false, &req) {
		return
	}
	credReq := req.AuthenticationVerifyRequest
	if req.Credential != nil {
		credReq = *req.Credential
	}
	lookup := func(ctx context.Context, credID string) (*security.PasskeyCredential, error) {
		rec, err := h.store.GetPasskey(ctx, waCtx.RPID, credID)
		if err != nil {
			return nil, fmt.Errorf("get passkey: %w", err)
		}
		return toSecurityCredential(rec), nil
	}
	cred, newCount, err := h.webAuthnManager().FinishAuthentication(r.Context(), strings.TrimSpace(req.ChallengeID), waCtx.RPID, waCtx.Origin, &credReq, lookup)
	if err != nil {
		writeWebAuthnError(w, err, http.StatusUnauthorized)
		return
	}
	if err := h.store.TouchPasskeyUsage(r.Context(), cred.ID, newCount, time.Now().UTC().Unix()); err != nil {
		writeAuthStoreError(w, err)
		return
	}
	var expRFC3339 string
	if h.deadbolt != nil && h.deadbolt.IsEnabled() {
		if exp, epoch := h.deadbolt.UnlockByPasskey(); !exp.IsZero() && epoch != 0 {
			h.issueUnlockSession(w, r, "passkey", exp, epoch)
			expRFC3339 = exp.UTC().Format(time.RFC3339)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"unlocked": true, "unlock_method": "passkey", "expires_at": expRFC3339, "passkey_id": cred.ID})
}

func (h *studioHandler) handlePasskeyByID(w http.ResponseWriter, r *http.Request, id string) {
	if !requireMethod(w, r, http.MethodPatch, http.MethodDelete) || !h.requireUnlocked(w, r) || !h.requireAuthStore(w) {
		return
	}
	if r.Method == http.MethodPatch {
		var req passkeyNameRequest
		if !decodePasskeyJSON(w, r, maxUnlockBodySize, false, &req) {
			return
		}
		name, nameErr := normalizePasskeyName(req.Name, req.Label, "")
		if nameErr != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": nameErr})
			return
		}
		if err := h.store.UpdatePasskeyName(r.Context(), id, name); err != nil {
			writeAuthStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "name": name})
		return
	}
	if err := h.store.DeletePasskey(r.Context(), id); err != nil {
		writeAuthStoreError(w, err)
		return
	}
	waCtx := h.resolveWebAuthnContext(r)
	userID, remaining, err := h.loadPasskeyListState(r.Context(), waCtx.RPID)
	if err != nil {
		writeAuthStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": id, "rp_id": waCtx.RPID, "user_id": userID, "passkeys": remaining})
}

func (h *studioHandler) loadPasskeyListState(ctx context.Context, rpID string) (string, []passkeyItem, error) {
	userID, err := h.store.EnsurePasskeyUserID(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("ensure passkey user id: %w", err)
	}
	records, err := h.store.ListPasskeys(ctx, rpID)
	if err != nil {
		return "", nil, fmt.Errorf("list passkeys: %w", err)
	}
	items := make([]passkeyItem, 0, len(records))
	for i := range records {
		items = append(items, toPasskeyItem(&records[i]))
	}
	return userID, items, nil
}

func (h *studioHandler) loadSecurityCredentials(ctx context.Context, rpID string) ([]security.PasskeyCredential, error) {
	if h.store == nil {
		return nil, nil
	}
	records, err := h.store.ListPasskeys(ctx, rpID)
	if err != nil {
		return nil, fmt.Errorf("list passkeys: %w", err)
	}
	creds := make([]security.PasskeyCredential, 0, len(records))
	for i := range records {
		creds = append(creds, *toSecurityCredential(&records[i]))
	}
	return creds, nil
}

func writeWebAuthnError(w http.ResponseWriter, err error, defaultStatus int) {
	switch {
	case errors.Is(err, store.ErrNotFound), errors.Is(err, security.ErrCredentialNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "passkey credential not found"})
	case errors.Is(err, security.ErrWebAuthnInvalid):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, defaultStatus, map[string]string{"error": err.Error()})
	}
}

func toPasskeyItem(rec *store.PasskeyRecord) passkeyItem {
	return passkeyItem{
		ID: rec.ID, RPID: rec.RPID, UserID: rec.UserID, Name: rec.Name, Algorithm: rec.Algorithm,
		AAGUID: rec.AAGUID, DeviceType: rec.DeviceType, BackedUp: rec.BackedUp, Transports: nonNilStrings(rec.Transports),
		SignCount: rec.SignCount, CreatedAt: rec.CreatedAt, LastUsedAt: rec.LastUsedAt,
	}
}

func toSecurityCredential(rec *store.PasskeyRecord) *security.PasskeyCredential {
	return &security.PasskeyCredential{
		ID: rec.ID, RPID: rec.RPID, UserID: rec.UserID, Name: rec.Name, Algorithm: rec.Algorithm,
		PublicKeyB64: rec.PublicKeyB64, AAGUID: rec.AAGUID, DeviceType: rec.DeviceType, BackedUp: rec.BackedUp,
		Transports: slices.Clone(rec.Transports), SignCount: rec.SignCount, CreatedAt: rec.CreatedAt, LastUsedAt: rec.LastUsedAt,
	}
}

func toStorePasskeyRecord(cred *security.PasskeyCredential) *store.PasskeyRecord {
	return &store.PasskeyRecord{
		ID: cred.ID, RPID: cred.RPID, UserID: cred.UserID, Name: cred.Name, Algorithm: cred.Algorithm,
		PublicKeyB64: cred.PublicKeyB64, AAGUID: cred.AAGUID, DeviceType: cred.DeviceType, BackedUp: cred.BackedUp,
		Transports: nonNilStrings(cred.Transports), SignCount: cred.SignCount, CreatedAt: cred.CreatedAt, LastUsedAt: cred.LastUsedAt,
	}
}

func nonNilStrings(in []string) []string {
	if out := slices.Clone(in); out != nil {
		return out
	}
	return []string{}
}

func normalizePasskeyName(name, label, fallback string) (string, string) {
	chosen := cmp.Or(strings.TrimSpace(name), strings.TrimSpace(label), fallback)
	if chosen == "" || utf8.RuneCountInString(chosen) > maxPasskeyNameLen {
		return "", "passkey name must be 1 to 64 characters"
	}
	return chosen, ""
}
