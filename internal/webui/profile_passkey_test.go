package webui_test

import (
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
	"testing"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testFlagUP byte = 0x01
	testFlagBE byte = 0x08
	testFlagBS byte = 0x10
	testFlagAT byte = 0x40
)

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
