package webui_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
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

const (
	testFlagUP byte = 0x01
	testFlagBE byte = 0x08
	testFlagBS byte = 0x10
	testFlagAT byte = 0x40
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

func encodeTestCBOR(v any) []byte {
	var out []byte
	hdr := func(major byte, n uint64) {
		p := major << 5
		switch {
		case n < 24:
			out = append(out, p|byte(n))
		case n <= 0xff:
			out = append(out, p|24, byte(n))
		case n <= 0xffff:
			out = append(out, p|25, byte(n>>8), byte(n))
		default:
			out = binary.BigEndian.AppendUint32(append(out, p|26), uint32(n))
		}
	}
	var enc func(any)
	enc = func(x any) {
		switch val := x.(type) {
		case int:
			if val >= 0 {
				hdr(0, uint64(val))
			} else {
				hdr(1, uint64(-1-val))
			}
		case []byte:
			hdr(2, uint64(len(val)))
			out = append(out, val...)
		case string:
			hdr(3, uint64(len(val)))
			out = append(out, val...)
		case map[any]any:
			hdr(5, uint64(len(val)))
			for k, mv := range val {
				enc(k)
				enc(mv)
			}
		}
	}
	enc(v)
	return out
}

func makeClientDataB64(typ, challenge, origin string) string {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin})
	return base64.RawURLEncoding.EncodeToString(b)
}

func makeTestAuthData(rpID string, flags byte, count uint32, aaguid, credID []byte, cose map[any]any) []byte {
	rpHash := sha256.Sum256([]byte(rpID))
	buf := make([]byte, 0, 128)
	buf = append(buf, rpHash[:]...)
	buf = append(buf, flags)
	buf = binary.BigEndian.AppendUint32(buf, count)
	if len(credID) > 0 {
		buf = append(buf, aaguid...)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(credID)))
		buf = append(buf, credID...)
		buf = append(buf, encodeTestCBOR(cose)...)
	}
	return buf
}

type testWebAuthnSigner struct {
	alg  int
	name string
	cose map[any]any
	sign func([]byte) []byte
}

func newTestWebAuthnSigners(t *testing.T) []testWebAuthnSigner {
	t.Helper()
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	xBytes, yBytes := make([]byte, 32), make([]byte, 32)
	ecKey.X.FillBytes(xBytes)
	ecKey.Y.FillBytes(yBytes)

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	return []testWebAuthnSigner{
		{
			alg: security.AlgES256, name: "ES256 Key",
			cose: map[any]any{1: 2, 3: security.AlgES256, -1: 1, -2: xBytes, -3: yBytes},
			sign: func(msg []byte) []byte {
				d := sha256.Sum256(msg)
				s, _ := ecdsa.SignASN1(rand.Reader, ecKey, d[:])
				return s
			},
		},
		{
			alg: security.AlgEdDSA, name: "EdDSA Key",
			cose: map[any]any{1: 1, 3: security.AlgEdDSA, -1: 6, -2: []byte(edPub)},
			sign: func(msg []byte) []byte { return ed25519.Sign(edPriv, msg) },
		},
		{
			alg: security.AlgRS256, name: "RS256 Key",
			cose: map[any]any{1: 3, 3: security.AlgRS256, -1: rsaKey.N.Bytes(), -2: []byte{0x01, 0x00, 0x01}},
			sign: func(msg []byte) []byte {
				d := sha256.Sum256(msg)
				s, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, d[:])
				return s
			},
		},
	}
}

func registerPasskeyViaHTTP(t *testing.T, h http.Handler, host string, cookies []*http.Cookie, s testWebAuthnSigner) string {
	t.Helper()
	optResp := doReqFull(t, h, http.MethodPost, "/api/passkeys/register/options", `{"name":"`+s.name+`"}`, "", host, cookies)
	require.Equal(t, http.StatusOK, optResp.Code, "body=%s", optResp.Body.String())
	optBody := decodeMap(t, optResp)
	chID := optBody["challenge_id"].(string)
	rpID := optBody["rp_id"].(string)
	pubKey := optBody["publicKey"].(map[string]any)
	challenge := pubKey["challenge"].(string)

	credID := make([]byte, 16)
	_, _ = rand.Read(credID)
	credIDB64 := base64.RawURLEncoding.EncodeToString(credID)
	aaguid := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	authData := makeTestAuthData(rpID, testFlagUP|testFlagAT|testFlagBE|testFlagBS, 1, aaguid, credID, s.cose)
	attObj := encodeTestCBOR(map[any]any{"fmt": "none", "attStmt": map[any]any{}, "authData": authData})

	var credReq security.RegistrationVerifyRequest
	credReq.ID, credReq.RawID, credReq.Type = credIDB64, credIDB64, "public-key"
	credReq.Response.ClientDataJSON = makeClientDataB64("webauthn.create", challenge, "http://"+host)
	credReq.Response.AttestationObject = base64.RawURLEncoding.EncodeToString(attObj)
	credReq.Response.Transports = []string{"internal"}

	payload, err := json.Marshal(map[string]any{"challenge_id": chID, "name": s.name, "credential": credReq})
	require.NoError(t, err)
	verResp := doReqFull(t, h, http.MethodPost, "/api/passkeys/register/verify", string(payload), "", host, cookies)
	require.Equal(t, http.StatusCreated, verResp.Code, "body=%s", verResp.Body.String())
	verBody := decodeMap(t, verResp)
	pk := verBody["passkey"].(map[string]any)
	assert.Equal(t, credIDB64, pk["id"])
	assert.Equal(t, float64(s.alg), pk["algorithm"])
	return credIDB64
}

func loginPasskeyViaHTTP(t *testing.T, h http.Handler, host, credID, rpID string, count uint32, signFn func([]byte) []byte) *httptest.ResponseRecorder {
	t.Helper()
	optResp := doReqFull(t, h, http.MethodPost, "/api/passkeys/login/options", "", "", host, nil)
	require.Equal(t, http.StatusOK, optResp.Code, "body=%s", optResp.Body.String())
	optBody := decodeMap(t, optResp)
	chID := optBody["challenge_id"].(string)
	challenge := optBody["publicKey"].(map[string]any)["challenge"].(string)

	authData := makeTestAuthData(rpID, testFlagUP, count, nil, nil, nil)
	cdB64 := makeClientDataB64("webauthn.get", challenge, "http://"+host)
	cdRaw, _ := base64.RawURLEncoding.DecodeString(cdB64)
	cdHash := sha256.Sum256(cdRaw)
	sig := signFn(append(append([]byte(nil), authData...), cdHash[:]...))

	var req security.AuthenticationVerifyRequest
	req.ID, req.RawID, req.Type = credID, credID, "public-key"
	req.Response.ClientDataJSON = cdB64
	req.Response.AuthenticatorData = base64.RawURLEncoding.EncodeToString(authData)
	req.Response.Signature = base64.RawURLEncoding.EncodeToString(sig)

	payload, err := json.Marshal(map[string]any{"challenge_id": chID, "credential": req})
	require.NoError(t, err)
	return doReqFull(t, h, http.MethodPost, "/api/passkeys/login/verify", string(payload), "", host, nil)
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

func TestPasskeyEligibilityAndFullHTTPCeremonies(t *testing.T) {
	t.Parallel()
	proxies, err := security.ParseTrustedProxyCIDRs([]string{"10.0.0.0/8"})
	require.NoError(t, err)
	deps := newTestStudioWithTrust(t, "alpha bravo charlie", nil, proxies)

	// Eligibility matrix: localhost & trusted HTTPS proxy (including X-Forwarded-Host) eligible;
	// IP, plain LAN host, spoofed/ambiguous/duplicate proxy headers fail closed.
	for _, tc := range []struct {
		name, remote, host string
		hdrs               [][2]string
		eligible           bool
		rpID               string
	}{
		{"localhost", "203.0.113.9:1234", "localhost:8080", nil, true, "localhost"},
		{"https_proxy", "10.0.0.5:443", "studio.example.com", [][2]string{{"X-Forwarded-Proto", "https"}}, true, "studio.example.com"},
		{"xfh_trusted_proxy", "10.0.0.5:443", "127.0.0.1:8080", [][2]string{{"X-Forwarded-Proto", "https"}, {"X-Forwarded-Host", "proxy.example.com"}}, true, "proxy.example.com"},
		{"xfh_spoofed_untrusted", "203.0.113.9:1234", "127.0.0.1:8080", [][2]string{{"X-Forwarded-Proto", "https"}, {"X-Forwarded-Host", "proxy.example.com"}}, false, ""},
		{"xfh_comma_ambiguous", "10.0.0.5:443", "127.0.0.1:8080", [][2]string{{"X-Forwarded-Proto", "https"}, {"X-Forwarded-Host", "proxy.example.com, evil.example.com"}}, false, ""},
		{"xfh_duplicate", "10.0.0.5:443", "127.0.0.1:8080", [][2]string{{"X-Forwarded-Proto", "https"}, {"X-Forwarded-Host", "proxy.example.com"}, {"X-Forwarded-Host", "evil.example.com"}}, false, ""},
		{"xfp_duplicate_conflict", "10.0.0.5:443", "studio.example.com", [][2]string{{"X-Forwarded-Proto", "https"}, {"X-Forwarded-Proto", "http"}}, false, ""},
		{"xfp_duplicate_same", "10.0.0.5:443", "studio.example.com", [][2]string{{"X-Forwarded-Proto", "https"}, {"X-Forwarded-Proto", "https"}}, false, ""},
		{"xfp_comma_conflict", "10.0.0.5:443", "studio.example.com", [][2]string{{"X-Forwarded-Proto", "https, http"}}, false, ""},
		{"loopback_ip", "127.0.0.1:1234", "127.0.0.1:8080", nil, false, ""},
		{"lan_http", "203.0.113.9:1234", "expanse.lan:8080", nil, false, ""},
		{"spoofed_https", "203.0.113.9:1234", "expanse.lan:8080", [][2]string{{"X-Forwarded-Proto", "https"}}, false, ""},
	} {
		st := decodeMap(t, doReqFull(t, deps.handler, http.MethodGet, "/api/status", "", tc.remote, tc.host, nil, tc.hdrs...))
		assert.Equal(t, tc.eligible, st["passkeys_eligible"], tc.name)
		if tc.rpID != "" {
			assert.Equal(t, tc.rpID, st["rp_id"], tc.name)
		}
		if tc.name == "xfh_spoofed_untrusted" {
			assert.NotEqual(t, "proxy.example.com", st["rp_id"])
		}
	}

	// Trusted proxy with X-Forwarded-Proto: https sets Secure cookie, while duplicate X-Forwarded-Proto fails closed.
	trustedUnlock := doReqFull(t, deps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"alpha bravo charlie"}`, "10.0.0.5:443", "127.0.0.1:8080", nil,
		[2]string{"X-Forwarded-Proto", "https"}, [2]string{"X-Forwarded-Host", "proxy.example.com"})
	require.Equal(t, http.StatusOK, trustedUnlock.Code)
	trustedCookie := findCookie(t, trustedUnlock, "netutils_session")
	require.NotNil(t, trustedCookie)
	assert.True(t, trustedCookie.Secure)

	dupProtoUnlock := doReqFull(t, deps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"alpha bravo charlie"}`, "10.0.0.5:443", "127.0.0.1:8080", nil,
		[2]string{"X-Forwarded-Proto", "https"}, [2]string{"X-Forwarded-Proto", "http"})
	require.Equal(t, http.StatusOK, dupProtoUnlock.Code)
	dupProtoCookie := findCookie(t, dupProtoUnlock, "netutils_session")
	require.NotNil(t, dupProtoCookie)
	assert.False(t, dupProtoCookie.Secure)

	// Registration options via X-Forwarded-Host behind TrustedProxies uses public RP ID (proxy.example.com).
	proxyOptsResp := doReqFull(t, deps.handler, http.MethodPost, "/api/passkeys/register/options", "", "10.0.0.5:443", "127.0.0.1:8080",
		[]*http.Cookie{trustedCookie}, [2]string{"X-Forwarded-Proto", "https"}, [2]string{"X-Forwarded-Host", "proxy.example.com"})
	require.Equal(t, http.StatusOK, proxyOptsResp.Code)
	proxyOpts := decodeMap(t, proxyOptsResp)
	pkOpts := proxyOpts["publicKey"].(map[string]any)
	assert.Equal(t, "proxy.example.com", pkOpts["rp"].(map[string]any)["id"])

	cookies := unlockSessionCookies(t, deps.handler, "localhost:8080")
	assert.Equal(t, http.StatusBadRequest, doReqFull(t, deps.handler, http.MethodPost, "/api/passkeys/register/options", "", "", "127.0.0.1:8080", cookies).Code)

	signers := newTestWebAuthnSigners(t)
	credIDs := make([]string, 0, len(signers))
	for _, s := range signers {
		credIDs = append(credIDs, registerPasskeyViaHTTP(t, deps.handler, "localhost:8080", cookies, s))
	}

	listResp := doReqFull(t, deps.handler, http.MethodGet, "/api/passkeys", "", "", "localhost:8080", cookies)
	require.Equal(t, http.StatusOK, listResp.Code)
	assert.NotContains(t, listResp.Body.String(), "public_key")
	assert.Len(t, decodeMap(t, listResp)["passkeys"].([]any), 3)

	renameResp := doReqFull(t, deps.handler, http.MethodPatch, "/api/passkeys/"+credIDs[0], `{"name":"Hardware Key"}`, "", "localhost:8080", cookies)
	require.Equal(t, http.StatusOK, renameResp.Code)
	assert.Equal(t, "Hardware Key", decodeMap(t, renameResp)["name"])

	for i, s := range signers {
		require.Equal(t, http.StatusOK, doReqFull(t, deps.handler, http.MethodPost, "/api/lock", "", "", "localhost:8080", cookies).Code)
		assert.True(t, deps.deadbolt.IsManualHold())

		loginResp := loginPasskeyViaHTTP(t, deps.handler, "localhost:8080", credIDs[i], "localhost", 2, s.sign)
		require.Equal(t, http.StatusOK, loginResp.Code, "alg=%d body=%s", s.alg, loginResp.Body.String())
		lBody := decodeMap(t, loginResp)
		assert.Equal(t, true, lBody["unlocked"])
		assert.Equal(t, "passkey", lBody["unlock_method"])
		assert.False(t, deps.deadbolt.IsManualHold())

		sess, methodCookie := findCookie(t, loginResp, "netutils_session"), findCookie(t, loginResp, "netutils_auth_method")
		require.NotNil(t, sess)
		require.NotNil(t, methodCookie)
		assert.Equal(t, "/web", methodCookie.Path)
		cookies = []*http.Cookie{sess, methodCookie}

		st := decodeMap(t, doReqFull(t, deps.handler, http.MethodGet, "/api/status", "", "", "localhost:8080", cookies))
		assert.Equal(t, false, st["locked"])
		assert.Equal(t, "passkey", st["unlock_method"])
		assert.NotContains(t, st, "manual_hold")
	}

	assert.Equal(t, http.StatusNotFound, loginPasskeyViaHTTP(t, deps.handler, "localhost:8080", "dW5rbm93bg", "localhost", 3, signers[0].sign).Code)
	for i, id := range credIDs {
		delResp := doReqFull(t, deps.handler, http.MethodDelete, "/api/passkeys/"+id, "", "", "localhost:8080", cookies)
		require.Equal(t, http.StatusOK, delResp.Code)
		assert.Len(t, decodeMap(t, delResp)["passkeys"].([]any), len(credIDs)-1-i)
	}
}
