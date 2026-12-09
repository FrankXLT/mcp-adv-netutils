package security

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
	"errors"
	"testing"
)

func encodeTestCBOR(v any) []byte {
	var out []byte
	encodeHeader := func(major byte, n uint64) {
		prefix := major << 5
		switch {
		case n < 24:
			out = append(out, prefix|byte(n))
		case n <= 0xff:
			out = append(out, prefix|24, byte(n))
		case n <= 0xffff:
			out = append(out, prefix|25, byte(n>>8), byte(n))
		default:
			out = binary.BigEndian.AppendUint32(append(out, prefix|26), uint32(n))
		}
	}
	var enc func(any)
	enc = func(x any) {
		switch val := x.(type) {
		case int:
			if val >= 0 {
				encodeHeader(0, uint64(val))
			} else {
				encodeHeader(1, uint64(-1-val))
			}
		case []byte:
			encodeHeader(2, uint64(len(val)))
			out = append(out, val...)
		case string:
			encodeHeader(3, uint64(len(val)))
			out = append(out, val...)
		case map[any]any:
			encodeHeader(5, uint64(len(val)))
			for k, mv := range val {
				enc(k)
				enc(mv)
			}
		case bool:
			if val {
				out = append(out, 0xf5)
			} else {
				out = append(out, 0xf4)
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

func makeAuthData(rpID string, flags byte, count uint32, aaguid, credID []byte, cose map[any]any) []byte {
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

type testSigner struct {
	alg  int
	cose map[any]any
	sign func([]byte) []byte
}

func newTestSigners(t *testing.T) []testSigner {
	t.Helper()
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa keygen: %v", err)
	}
	xBytes, yBytes := make([]byte, 32), make([]byte, 32)
	ecKey.X.FillBytes(xBytes)
	ecKey.Y.FillBytes(yBytes)

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 keygen: %v", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa keygen: %v", err)
	}

	return []testSigner{
		{
			alg:  AlgES256,
			cose: map[any]any{1: 2, 3: AlgES256, -1: 1, -2: xBytes, -3: yBytes},
			sign: func(msg []byte) []byte {
				d := sha256.Sum256(msg)
				s, _ := ecdsa.SignASN1(rand.Reader, ecKey, d[:])
				return s
			},
		},
		{
			alg:  AlgEdDSA,
			cose: map[any]any{1: 1, 3: AlgEdDSA, -1: 6, -2: []byte(edPub)},
			sign: func(msg []byte) []byte { return ed25519.Sign(edPriv, msg) },
		},
		{
			alg:  AlgRS256,
			cose: map[any]any{1: 3, 3: AlgRS256, -1: rsaKey.N.Bytes(), -2: []byte{0x01, 0x00, 0x01}},
			sign: func(msg []byte) []byte {
				d := sha256.Sum256(msg)
				s, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, d[:])
				return s
			},
		},
	}
}

func registerTestPasskey(t *testing.T, mgr *WebAuthnManager, s testSigner, rpID, origin string) *PasskeyCredential {
	t.Helper()
	userID := base64.RawURLEncoding.EncodeToString([]byte("user-1"))
	opts, chID, err := mgr.BeginRegistration(rpID, origin, userID, "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("BeginRegistration(%d): %v", s.alg, err)
	}
	credID := make([]byte, 16)
	_, _ = rand.Read(credID)
	credIDB64 := base64.RawURLEncoding.EncodeToString(credID)
	aaguid := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	authData := makeAuthData(rpID, flagUP|flagAT|flagBE|flagBS, 1, aaguid, credID, s.cose)
	attObj := encodeTestCBOR(map[any]any{"fmt": "none", "attStmt": map[any]any{}, "authData": authData})

	var req RegistrationVerifyRequest
	req.ID, req.RawID, req.Type = credIDB64, credIDB64, "public-key"
	req.Response.ClientDataJSON = makeClientDataB64("webauthn.create", opts["challenge"].(string), origin)
	req.Response.AttestationObject = base64.RawURLEncoding.EncodeToString(attObj)
	req.Response.Transports = []string{"internal", "hybrid"}

	cred, err := mgr.FinishRegistration(chID, rpID, origin, "My Key", &req)
	if err != nil {
		t.Fatalf("FinishRegistration(%d): %v", s.alg, err)
	}
	if cred.Algorithm != s.alg || cred.DeviceType != "multiDevice" || !cred.BackedUp || cred.SignCount != 1 {
		t.Fatalf("unexpected credential metadata: %+v", cred)
	}
	if cred.AAGUID != "00010203-0405-0607-0809-0a0b0c0d0e0f" {
		t.Fatalf("unexpected AAGUID: %s", cred.AAGUID)
	}
	return cred
}

func makeAuthRequest(credID, rpID, challenge, origin string, count uint32, signFn func([]byte) []byte) AuthenticationVerifyRequest {
	authData := makeAuthData(rpID, flagUP, count, nil, nil, nil)
	cdB64 := makeClientDataB64("webauthn.get", challenge, origin)
	cdRaw, _ := base64.RawURLEncoding.DecodeString(cdB64)
	cdHash := sha256.Sum256(cdRaw)
	sig := signFn(append(append([]byte(nil), authData...), cdHash[:]...))

	var req AuthenticationVerifyRequest
	req.ID, req.RawID, req.Type = credID, credID, "public-key"
	req.Response.ClientDataJSON = cdB64
	req.Response.AuthenticatorData = base64.RawURLEncoding.EncodeToString(authData)
	req.Response.Signature = base64.RawURLEncoding.EncodeToString(sig)
	return req
}

func TestWebAuthnAlgorithmsRoundTrip(t *testing.T) {
	mgr := NewWebAuthnManager()
	rpID, origin := "localhost", "https://localhost:8443"
	for _, s := range newTestSigners(t) {
		cred := registerTestPasskey(t, mgr, s, rpID, origin)
		opts, chID, err := mgr.BeginAuthentication(rpID, origin, []PasskeyCredential{*cred})
		if err != nil {
			t.Fatalf("BeginAuthentication(%d): %v", s.alg, err)
		}
		req := makeAuthRequest(cred.ID, rpID, opts["challenge"].(string), origin, 2, s.sign)
		got, newCount, err := mgr.FinishAuthentication(t.Context(), chID, rpID, origin, &req, func(_ context.Context, id string) (*PasskeyCredential, error) {
			if id == cred.ID {
				return cred, nil
			}
			return nil, ErrCredentialNotFound
		})
		if err != nil || got.ID != cred.ID || newCount != 2 {
			t.Fatalf("FinishAuthentication(%d) failed: err=%v count=%d", s.alg, err, newCount)
		}
		// Replay same consumed challenge must fail with ErrChallengeNotFound.
		if _, _, err := mgr.FinishAuthentication(t.Context(), chID, rpID, origin, &req, nil); !errors.Is(err, ErrChallengeNotFound) {
			t.Fatalf("expected ErrChallengeNotFound on replay, got %v", err)
		}
	}
}

func TestWebAuthnSecurityRejections(t *testing.T) {
	mgr := NewWebAuthnManager()
	rpID, origin := "studio.local", "https://studio.local"
	s := newTestSigners(t)[0]
	cred := registerTestPasskey(t, mgr, s, rpID, origin)
	cred.SignCount = 5

	lookup := func(_ context.Context, id string) (*PasskeyCredential, error) {
		if id == cred.ID {
			return cred, nil
		}
		return nil, ErrCredentialNotFound
	}

	// Wrong origin.
	opts, chID, _ := mgr.BeginAuthentication(rpID, origin, nil)
	req := makeAuthRequest(cred.ID, rpID, opts["challenge"].(string), "https://evil.local", 6, s.sign)
	if _, _, err := mgr.FinishAuthentication(t.Context(), chID, rpID, origin, &req, lookup); !errors.Is(err, ErrOriginMismatch) {
		t.Fatalf("expected ErrOriginMismatch, got %v", err)
	}

	// Wrong RP ID hash.
	opts, chID, _ = mgr.BeginAuthentication(rpID, origin, nil)
	req = makeAuthRequest(cred.ID, "evil.local", opts["challenge"].(string), origin, 6, s.sign)
	if _, _, err := mgr.FinishAuthentication(t.Context(), chID, rpID, origin, &req, lookup); !errors.Is(err, ErrRPIDMismatch) {
		t.Fatalf("expected ErrRPIDMismatch, got %v", err)
	}

	// Unknown credential ID -> ErrCredentialNotFound.
	opts, chID, _ = mgr.BeginAuthentication(rpID, origin, nil)
	req = makeAuthRequest("dW5rbm93bg", rpID, opts["challenge"].(string), origin, 6, s.sign)
	if _, _, err := mgr.FinishAuthentication(t.Context(), chID, rpID, origin, &req, lookup); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("expected ErrCredentialNotFound, got %v", err)
	}

	// Invalid signature -> ErrSignatureInvalid.
	opts, chID, _ = mgr.BeginAuthentication(rpID, origin, nil)
	req = makeAuthRequest(cred.ID, rpID, opts["challenge"].(string), origin, 6, func([]byte) []byte { return []byte("bad-sig") })
	if _, _, err := mgr.FinishAuthentication(t.Context(), chID, rpID, origin, &req, lookup); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid, got %v", err)
	}

	// Cloned signCount (5 -> 5).
	opts, chID, _ = mgr.BeginAuthentication(rpID, origin, nil)
	req = makeAuthRequest(cred.ID, rpID, opts["challenge"].(string), origin, 5, s.sign)
	if _, _, err := mgr.FinishAuthentication(t.Context(), chID, rpID, origin, &req, lookup); !errors.Is(err, ErrWebAuthnInvalid) {
		t.Fatalf("expected ErrWebAuthnInvalid on cloned signCount, got %v", err)
	}

	// Mismatched UserHandle -> ErrWebAuthnInvalid.
	opts, chID, _ = mgr.BeginAuthentication(rpID, origin, nil)
	req = makeAuthRequest(cred.ID, rpID, opts["challenge"].(string), origin, 6, s.sign)
	req.Response.UserHandle = base64.RawURLEncoding.EncodeToString([]byte("other-user"))
	if _, _, err := mgr.FinishAuthentication(t.Context(), chID, rpID, origin, &req, lookup); !errors.Is(err, ErrWebAuthnInvalid) {
		t.Fatalf("expected ErrWebAuthnInvalid on userHandle mismatch, got %v", err)
	}

	// Matching UserHandle succeeds.
	opts, chID, _ = mgr.BeginAuthentication(rpID, origin, nil)
	req = makeAuthRequest(cred.ID, rpID, opts["challenge"].(string), origin, 6, s.sign)
	req.Response.UserHandle = cred.UserID
	if got, count, err := mgr.FinishAuthentication(t.Context(), chID, rpID, origin, &req, lookup); err != nil || got.ID != cred.ID || count != 6 {
		t.Fatalf("expected valid UserHandle to succeed, got err=%v count=%d", err, count)
	}
}

func TestWebAuthnChallengeEvictionIsolatedByKind(t *testing.T) {
	mgr := NewWebAuthnManager()
	rpID, origin := "studio.local", "https://studio.local"
	userID := base64.RawURLEncoding.EncodeToString([]byte("user-1"))
	s := newTestSigners(t)[0]

	// Start an authenticated registration ("create") challenge.
	regOpts, regChID, err := mgr.BeginRegistration(rpID, origin, userID, "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}

	// Flood unauthenticated authentication ("get") challenges past maxPendingChallengesPerKind.
	var firstGetChID string
	for i := range maxPendingChallengesPerKind + 10 {
		_, getChID, getErr := mgr.BeginAuthentication(rpID, origin, nil)
		if getErr != nil {
			t.Fatalf("BeginAuthentication(%d): %v", i, getErr)
		}
		if i == 0 {
			firstGetChID = getChID
		}
	}

	// Oldest "get" challenge must be evicted, while the "create" challenge stays intact.
	mgr.mu.Lock()
	_, firstGetExists := mgr.challenges[firstGetChID]
	_, regExists := mgr.challenges[regChID]
	var createCount, getCount int
	for _, ch := range mgr.challenges {
		switch ch.kind {
		case "create":
			createCount++
		case "get":
			getCount++
		}
	}
	mgr.mu.Unlock()

	if firstGetExists {
		t.Fatal("expected oldest get challenge to be evicted after exceeding per-kind cap")
	}
	if !regExists || createCount != 1 || getCount != maxPendingChallengesPerKind {
		t.Fatalf("unexpected challenge counts: regExists=%v create=%d get=%d", regExists, createCount, getCount)
	}

	// Registration challenge still completes cleanly.
	credID := make([]byte, 16)
	_, _ = rand.Read(credID)
	credIDB64 := base64.RawURLEncoding.EncodeToString(credID)
	authData := makeAuthData(rpID, flagUP|flagAT, 1, make([]byte, 16), credID, s.cose)
	attObj := encodeTestCBOR(map[any]any{"fmt": "none", "attStmt": map[any]any{}, "authData": authData})
	var regReq RegistrationVerifyRequest
	regReq.ID, regReq.RawID, regReq.Type = credIDB64, credIDB64, "public-key"
	regReq.Response.ClientDataJSON = makeClientDataB64("webauthn.create", regOpts["challenge"].(string), origin)
	regReq.Response.AttestationObject = base64.RawURLEncoding.EncodeToString(attObj)
	if _, err := mgr.FinishRegistration(regChID, rpID, origin, "Key", &regReq); err != nil {
		t.Fatalf("FinishRegistration after get flood: %v", err)
	}

	// Flooding "create" challenges must not evict an active "get" challenge.
	_, keepGetID, err := mgr.BeginAuthentication(rpID, origin, nil)
	if err != nil {
		t.Fatalf("BeginAuthentication: %v", err)
	}
	var firstCreateID string
	for i := range maxPendingChallengesPerKind + 5 {
		_, cid, createErr := mgr.BeginRegistration(rpID, origin, userID, "alice", "Alice", nil)
		if createErr != nil {
			t.Fatalf("BeginRegistration(%d): %v", i, createErr)
		}
		if i == 0 {
			firstCreateID = cid
		}
	}
	mgr.mu.Lock()
	_, firstCreateExists := mgr.challenges[firstCreateID]
	_, keepGetExists := mgr.challenges[keepGetID]
	mgr.mu.Unlock()
	if firstCreateExists || !keepGetExists {
		t.Fatalf("expected create eviction isolated from get: firstCreateExists=%v keepGetExists=%v", firstCreateExists, keepGetExists)
	}
}

func TestCBORAndHelpers(t *testing.T) {
	badCBOR := [][]byte{
		{},
		{0x9f, 0xff},                   // indefinite array
		{0x18, 0x05},                   // non-canonical uint8
		{0xa2, 0x01, 0x01, 0x01, 0x02}, // duplicate map key
		{0x01, 0x02},                   // trailing byte
		{0x62, 0xff, 0xfe},             // invalid UTF-8
	}
	for i, raw := range badCBOR {
		if _, err := decodeCBOR(raw); !errors.Is(err, ErrWebAuthnInvalid) {
			t.Fatalf("case %d: expected ErrWebAuthnInvalid, got %v", i, err)
		}
	}
	deep := make([]byte, 18)
	for i := range deep {
		deep[i] = 0x81
	}
	if _, err := decodeCBOR(deep); !errors.Is(err, ErrWebAuthnInvalid) {
		t.Fatalf("expected depth error, got %v", err)
	}
	if !IsValidBase64URL("AQID") || IsValidBase64URL("AQID=") || IsValidBase64URL("") || IsValidBase64URL("bad+char") {
		t.Fatal("IsValidBase64URL failed")
	}
	rnd, err := GenerateRandomBase64URL(32)
	if err != nil || !IsValidBase64URL(rnd) {
		t.Fatalf("GenerateRandomBase64URL failed: %v", err)
	}
	if FormatAAGUID(make([]byte, 16)) != "00000000-0000-0000-0000-000000000000" || FormatAAGUID([]byte{1, 2}) != "" {
		t.Fatal("FormatAAGUID failed")
	}
}
