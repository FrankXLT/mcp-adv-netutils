package security

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"
)

// PasskeyCredential represents a registered WebAuthn passkey credential.
type PasskeyCredential struct {
	ID           string   `json:"id"`
	RPID         string   `json:"rp_id"`
	UserID       string   `json:"user_id"`
	Name         string   `json:"name"`
	Algorithm    int      `json:"algorithm"`
	PublicKeyB64 string   `json:"-"`
	AAGUID       string   `json:"aaguid"`
	DeviceType   string   `json:"device_type"`
	BackedUp     bool     `json:"backed_up"`
	Transports   []string `json:"transports"`
	SignCount    uint32   `json:"sign_count"`
	CreatedAt    int64    `json:"created_at"`
	LastUsedAt   int64    `json:"last_used_at,omitempty"`
}

// RegistrationVerifyRequest models the browser credential.toJSON() payload for attestation.
type RegistrationVerifyRequest struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string   `json:"clientDataJSON"`
		AttestationObject string   `json:"attestationObject"`
		Transports        []string `json:"transports,omitempty"`
	} `json:"response"`
}

// AuthenticationVerifyRequest models the browser credential.toJSON() payload for assertion.
type AuthenticationVerifyRequest struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"userHandle,omitempty"`
	} `json:"response"`
}

type webAuthnChallenge struct {
	kind, challenge, rpID, origin, userID, userName string
	requireUV                                       bool
	createdAt, expiresAt                            time.Time
}

// WebAuthnManager manages single-use WebAuthn registration and authentication ceremonies.
type WebAuthnManager struct {
	mu         sync.Mutex
	ttl        time.Duration
	challenges map[string]*webAuthnChallenge
}

const (
	// AlgES256 is COSE algorithm -7 (ECDSA w/ SHA-256 on P-256).
	AlgES256 = -7
	// AlgEdDSA is COSE algorithm -8 (Ed25519).
	AlgEdDSA = -8
	// AlgRS256 is COSE algorithm -257 (RSASSA-PKCS1-v1_5 w/ SHA-256).
	AlgRS256 = -257
	// DefaultWebAuthnChallengeTTL is the default validity window for pending challenges.
	DefaultWebAuthnChallengeTTL                    = 5 * time.Minute
	maxPendingChallengesPerKind, webAuthnTimeoutMS = 128, 60000
	flagUP, flagUV, flagBE, flagBS, flagAT, flagED = 0x01, 0x04, 0x08, 0x10, 0x40, 0x80
)

var (
	// ErrWebAuthnInvalid indicates malformed or invalid WebAuthn payload data.
	ErrWebAuthnInvalid = errors.New("webauthn: invalid payload")
	// ErrChallengeNotFound indicates a missing, consumed, or expired WebAuthn challenge.
	ErrChallengeNotFound = errors.New("webauthn: challenge not found")
	// ErrCredentialNotFound indicates no matching passkey credential was found.
	ErrCredentialNotFound = errors.New("webauthn: credential not found")
	// ErrOriginMismatch indicates the clientDataJSON origin does not match the expected origin.
	ErrOriginMismatch = errors.New("webauthn: origin mismatch")
	// ErrRPIDMismatch indicates the RP ID or rpIdHash does not match the expected RP ID.
	ErrRPIDMismatch = errors.New("webauthn: rp id mismatch")
	// ErrSignatureInvalid indicates cryptographic signature verification failed.
	ErrSignatureInvalid = errors.New("webauthn: signature invalid")
)

// NewWebAuthnManager creates a new thread-safe WebAuthn ceremony manager.
func NewWebAuthnManager() *WebAuthnManager {
	return &WebAuthnManager{ttl: DefaultWebAuthnChallengeTTL, challenges: make(map[string]*webAuthnChallenge)}
}

// BeginRegistration initiates a WebAuthn passkey registration ceremony.
func (m *WebAuthnManager) BeginRegistration(rpID, origin, userID, userName, displayName string, exclude []PasskeyCredential) (map[string]any, string, error) {
	if rpID == "" || origin == "" || !IsValidBase64URL(userID) || userName == "" {
		return nil, "", fmt.Errorf("%w: missing registration parameters", ErrWebAuthnInvalid)
	}
	if displayName == "" {
		displayName = userName
	}
	challenge, challengeID, err := m.issueChallenge(&webAuthnChallenge{kind: "create", rpID: rpID, origin: origin, userID: userID, userName: userName})
	if err != nil {
		return nil, "", err
	}
	return map[string]any{
		"challenge":              challenge,
		"rp":                     map[string]any{"id": rpID, "name": "Network Studio"},
		"user":                   map[string]any{"id": userID, "name": userName, "displayName": displayName},
		"pubKeyCredParams":       []map[string]any{{"type": "public-key", "alg": AlgES256}, {"type": "public-key", "alg": AlgEdDSA}, {"type": "public-key", "alg": AlgRS256}},
		"attestation":            "none",
		"excludeCredentials":     buildCredentialDescriptors(exclude),
		"authenticatorSelection": map[string]any{"residentKey": "required", "requireResidentKey": true, "userVerification": "preferred"},
		"timeout":                webAuthnTimeoutMS,
	}, challengeID, nil
}

// FinishRegistration verifies a WebAuthn registration response and returns the new PasskeyCredential.
func (m *WebAuthnManager) FinishRegistration(challengeID, rpID, expectedOrigin, label string, req *RegistrationVerifyRequest) (*PasskeyCredential, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: nil registration request", ErrWebAuthnInvalid)
	}
	ch, _, err := m.verifyCeremony(challengeID, "create", rpID, expectedOrigin, req.Type, "webauthn.create", req.Response.ClientDataJSON)
	if err != nil {
		return nil, err
	}
	attBytes, err := decodeB64URL(req.Response.AttestationObject, "attestationObject")
	if err != nil {
		return nil, err
	}
	attObj, err := decodeCBOR(attBytes)
	if err != nil {
		return nil, err
	}
	authRaw, ok := cborMapString(attObj, "authData")
	authData, bytesOK := authRaw.bytes()
	if !ok || !bytesOK || len(authData) < 55 {
		return nil, fmt.Errorf("%w: invalid registration authData", ErrWebAuthnInvalid)
	}
	flags, signCount, err := verifyAuthData(authData, rpID, true, ch.requireUV)
	if err != nil {
		return nil, err
	}
	credIDLen := int(binary.BigEndian.Uint16(authData[53:55]))
	if credIDLen == 0 || len(authData) < 55+credIDLen {
		return nil, fmt.Errorf("%w: invalid credential ID length", ErrWebAuthnInvalid)
	}
	credIDB64 := base64.RawURLEncoding.EncodeToString(authData[55 : 55+credIDLen])
	if (req.ID != "" && req.ID != credIDB64) || (req.RawID != "" && req.RawID != credIDB64) {
		return nil, fmt.Errorf("%w: credential ID mismatch", ErrWebAuthnInvalid)
	}
	rest := authData[55+credIDLen:]
	coseMap, consumed, err := decodeCBORPrefix(rest)
	if err != nil || (flags&flagED == 0 && consumed != len(rest)) {
		return nil, fmt.Errorf("%w: invalid credential public key", ErrWebAuthnInvalid)
	}
	alg, pubB64, err := parseCOSEKey(coseMap)
	if err != nil {
		return nil, err
	}
	deviceType := "singleDevice"
	if flags&flagBE != 0 {
		deviceType = "multiDevice"
	}
	if label = strings.TrimSpace(label); label == "" {
		label = ch.userName
	}
	transports := slices.DeleteFunc(slices.Clone(req.Response.Transports), func(s string) bool { return strings.TrimSpace(s) == "" })
	return &PasskeyCredential{
		ID: credIDB64, RPID: rpID, UserID: ch.userID, Name: label, Algorithm: alg, PublicKeyB64: pubB64,
		AAGUID: FormatAAGUID(authData[37:53]), DeviceType: deviceType, BackedUp: flags&flagBS != 0,
		Transports: transports, SignCount: signCount, CreatedAt: time.Now().Unix(),
	}, nil
}

// BeginAuthentication initiates a WebAuthn passkey authentication ceremony.
func (m *WebAuthnManager) BeginAuthentication(rpID, origin string, allow []PasskeyCredential) (map[string]any, string, error) {
	if rpID == "" || origin == "" {
		return nil, "", fmt.Errorf("%w: missing authentication parameters", ErrWebAuthnInvalid)
	}
	challenge, challengeID, err := m.issueChallenge(&webAuthnChallenge{kind: "get", rpID: rpID, origin: origin})
	if err != nil {
		return nil, "", err
	}
	return map[string]any{
		"challenge": challenge, "rpId": rpID, "allowCredentials": buildCredentialDescriptors(allow),
		"userVerification": "preferred", "timeout": webAuthnTimeoutMS,
	}, challengeID, nil
}

// FinishAuthentication verifies a WebAuthn assertion response and returns the credential and new signCount.
func (m *WebAuthnManager) FinishAuthentication(ctx context.Context, challengeID, rpID, expectedOrigin string, req *AuthenticationVerifyRequest, lookup func(context.Context, string) (*PasskeyCredential, error)) (*PasskeyCredential, uint32, error) {
	if req == nil {
		return nil, 0, fmt.Errorf("%w: nil authentication request", ErrWebAuthnInvalid)
	}
	ch, clientBytes, err := m.verifyCeremony(challengeID, "get", rpID, expectedOrigin, req.Type, "webauthn.get", req.Response.ClientDataJSON)
	if err != nil {
		return nil, 0, err
	}
	credID := req.ID
	if credID == "" {
		credID = req.RawID
	}
	if !IsValidBase64URL(credID) || (req.ID != "" && req.RawID != "" && req.ID != req.RawID) {
		return nil, 0, fmt.Errorf("%w: invalid credential ID", ErrWebAuthnInvalid)
	}
	if lookup == nil {
		return nil, 0, ErrCredentialNotFound
	}
	cred, err := lookup(ctx, credID)
	if err != nil {
		return nil, 0, fmt.Errorf("lookup credential: %w", err)
	}
	if cred == nil {
		return nil, 0, ErrCredentialNotFound
	}
	if cred.RPID != "" && cred.RPID != rpID {
		return nil, 0, ErrRPIDMismatch
	}
	authData, err := decodeB64URL(req.Response.AuthenticatorData, "authenticatorData")
	if err != nil || len(authData) < 37 {
		return nil, 0, fmt.Errorf("%w: invalid authenticatorData", ErrWebAuthnInvalid)
	}
	if _, _, err := verifyAuthData(authData, rpID, false, ch.requireUV); err != nil {
		return nil, 0, err
	}
	newCount := binary.BigEndian.Uint32(authData[33:37])
	sig, err := decodeB64URL(req.Response.Signature, "signature")
	if err != nil || len(sig) == 0 {
		return nil, 0, fmt.Errorf("%w: invalid signature", ErrWebAuthnInvalid)
	}
	clientHash := sha256.Sum256(clientBytes)
	signed := append(append(make([]byte, 0, len(authData)+len(clientHash)), authData...), clientHash[:]...)
	if err := verifyWebAuthnSignature(cred.Algorithm, cred.PublicKeyB64, signed, sig); err != nil {
		return nil, 0, err
	}
	if userHandle := strings.TrimSpace(req.Response.UserHandle); userHandle != "" && cred.UserID != "" {
		if subtle.ConstantTimeCompare([]byte(userHandle), []byte(cred.UserID)) != 1 {
			return nil, 0, fmt.Errorf("%w: userHandle mismatch", ErrWebAuthnInvalid)
		}
	}
	if (cred.SignCount > 0 || newCount > 0) && newCount <= cred.SignCount {
		return nil, 0, fmt.Errorf("%w: non-monotonic sign count", ErrWebAuthnInvalid)
	}
	return cred, newCount, nil
}

func (m *WebAuthnManager) issueChallenge(ch *webAuthnChallenge) (string, string, error) {
	if ch == nil {
		return "", "", fmt.Errorf("%w: nil challenge", ErrWebAuthnInvalid)
	}
	var buf [56]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", "", fmt.Errorf("generate challenge: %w", err)
	}
	challenge, challengeID := base64.RawURLEncoding.EncodeToString(buf[:32]), base64.RawURLEncoding.EncodeToString(buf[32:])
	now := time.Now()
	ch.challenge, ch.createdAt, ch.expiresAt = challenge, now, now.Add(m.ttl)
	m.mu.Lock()
	defer m.mu.Unlock()
	var kindCount int
	var oldestKey string
	var oldestTime time.Time
	for k, ex := range m.challenges {
		if now.After(ex.expiresAt) {
			delete(m.challenges, k)
			continue
		}
		if ex.kind != ch.kind {
			continue
		}
		kindCount++
		if oldestKey == "" || ex.createdAt.Before(oldestTime) {
			oldestKey, oldestTime = k, ex.createdAt
		}
	}
	if kindCount >= maxPendingChallengesPerKind && oldestKey != "" {
		delete(m.challenges, oldestKey)
	}
	m.challenges[challengeID] = ch
	return challenge, challengeID, nil
}

func (m *WebAuthnManager) verifyCeremony(id, kind, rpID, origin, credType, clientType, clientDataB64 string) (*webAuthnChallenge, []byte, error) {
	if id == "" {
		return nil, nil, ErrChallengeNotFound
	}
	m.mu.Lock()
	ch, ok := m.challenges[id]
	delete(m.challenges, id)
	m.mu.Unlock()
	if !ok || ch == nil || time.Now().After(ch.expiresAt) {
		return nil, nil, ErrChallengeNotFound
	}
	if ch.kind != kind || (credType != "" && credType != "public-key") {
		return nil, nil, fmt.Errorf("%w: invalid ceremony or credential type", ErrWebAuthnInvalid)
	}
	if ch.rpID != rpID {
		return nil, nil, ErrRPIDMismatch
	}
	if ch.origin != origin {
		return nil, nil, ErrOriginMismatch
	}
	raw, err := decodeB64URL(clientDataB64, "clientDataJSON")
	if err != nil {
		return nil, nil, err
	}
	var cd struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if err := json.Unmarshal(raw, &cd); err != nil || cd.Type != clientType || subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(ch.challenge)) != 1 {
		return nil, nil, fmt.Errorf("%w: invalid clientDataJSON", ErrWebAuthnInvalid)
	}
	if cd.Origin != origin || cd.CrossOrigin {
		return nil, nil, ErrOriginMismatch
	}
	return ch, raw, nil
}

func verifyAuthData(authData []byte, rpID string, requireAT, requireUV bool) (byte, uint32, error) {
	expectedHash := sha256.Sum256([]byte(rpID))
	if subtle.ConstantTimeCompare(authData[:32], expectedHash[:]) != 1 {
		return 0, 0, ErrRPIDMismatch
	}
	flags := authData[32]
	if flags&flagUP == 0 || (requireUV && flags&flagUV == 0) || (requireAT && flags&flagAT == 0) {
		return 0, 0, fmt.Errorf("%w: invalid authenticator flags", ErrWebAuthnInvalid)
	}
	return flags, binary.BigEndian.Uint32(authData[33:37]), nil
}

func parseCOSEKey(coseMap cborValue) (int, string, error) {
	kty, ktyOK := cborInt(coseMap, 1)
	alg, algOK := cborInt(coseMap, 3)
	if !ktyOK || !algOK {
		return 0, "", fmt.Errorf("%w: COSE key missing kty/alg", ErrWebAuthnInvalid)
	}
	var pub any
	switch {
	case kty == 2 && alg == AlgES256:
		crv, ok := cborInt(coseMap, -1)
		x, xOK := cborBytes(coseMap, -2)
		y, yOK := cborBytes(coseMap, -3)
		if !ok || crv != 1 || !xOK || !yOK || len(x) != 32 || len(y) != 32 {
			return 0, "", fmt.Errorf("%w: invalid EC2 COSE key", ErrWebAuthnInvalid)
		}
		if _, err := ecdh.P256().NewPublicKey(append(append([]byte{0x04}, x...), y...)); err != nil {
			return 0, "", fmt.Errorf("%w: invalid P-256 public key", ErrWebAuthnInvalid)
		}
		pub = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	case kty == 1 && alg == AlgEdDSA:
		crv, ok := cborInt(coseMap, -1)
		x, xOK := cborBytes(coseMap, -2)
		if !ok || crv != 6 || !xOK || len(x) != ed25519.PublicKeySize {
			return 0, "", fmt.Errorf("%w: invalid EdDSA COSE key", ErrWebAuthnInvalid)
		}
		pub = ed25519.PublicKey(x)
	case kty == 3 && alg == AlgRS256:
		nB, nOK := cborBytes(coseMap, -1)
		eB, eOK := cborBytes(coseMap, -2)
		if !nOK || !eOK || len(nB) < 256 || len(eB) == 0 || len(eB) > 4 {
			return 0, "", fmt.Errorf("%w: invalid RSA COSE key", ErrWebAuthnInvalid)
		}
		n, eVal := new(big.Int).SetBytes(nB), int64(0)
		for _, b := range eB {
			eVal = (eVal << 8) | int64(b)
		}
		if n.BitLen() < 2048 || eVal <= 1 || eVal%2 == 0 || eVal > 1<<31-1 {
			return 0, "", fmt.Errorf("%w: invalid RSA key parameters", ErrWebAuthnInvalid)
		}
		pub = &rsa.PublicKey{N: n, E: int(eVal)}
	default:
		return 0, "", fmt.Errorf("%w: unsupported COSE kty/alg (%d/%d)", ErrWebAuthnInvalid, kty, alg)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return 0, "", fmt.Errorf("%w: marshal public key: %w", ErrWebAuthnInvalid, err)
	}
	return int(alg), base64.RawURLEncoding.EncodeToString(der), nil
}

func verifyWebAuthnSignature(alg int, pubB64 string, signedData, sig []byte) error {
	der, err := decodeB64URL(pubB64, "stored public key")
	if err != nil {
		return err
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return fmt.Errorf("%w: parse stored public key", ErrWebAuthnInvalid)
	}
	digest := sha256.Sum256(signedData)
	var okSig bool
	switch pub := parsed.(type) {
	case *ecdsa.PublicKey:
		if alg != AlgES256 || pub.Curve != elliptic.P256() {
			return fmt.Errorf("%w: mismatched ECDSA key", ErrWebAuthnInvalid)
		}
		okSig = ecdsa.VerifyASN1(pub, digest[:], sig)
	case ed25519.PublicKey:
		if alg != AlgEdDSA || len(pub) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: mismatched Ed25519 key", ErrWebAuthnInvalid)
		}
		okSig = ed25519.Verify(pub, signedData, sig)
	case *rsa.PublicKey:
		if alg != AlgRS256 {
			return fmt.Errorf("%w: mismatched RSA key", ErrWebAuthnInvalid)
		}
		okSig = rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) == nil
	default:
		return fmt.Errorf("%w: unsupported public key type", ErrWebAuthnInvalid)
	}
	if !okSig {
		return ErrSignatureInvalid
	}
	return nil
}

func buildCredentialDescriptors(creds []PasskeyCredential) []map[string]any {
	out := make([]map[string]any, 0, len(creds))
	for i := range creds {
		if !IsValidBase64URL(creds[i].ID) {
			continue
		}
		desc := map[string]any{"type": "public-key", "id": creds[i].ID}
		if len(creds[i].Transports) > 0 {
			desc["transports"] = slices.Clone(creds[i].Transports)
		}
		out = append(out, desc)
	}
	return out
}

func decodeB64URL(s, label string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid %s", ErrWebAuthnInvalid, label)
	}
	return b, nil
}

// IsValidBase64URL reports whether s is a non-empty unpadded Base64URL string.
func IsValidBase64URL(s string) bool {
	if s == "" || strings.ContainsRune(s, '=') {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil
}

// GenerateRandomBase64URL returns numBytes of cryptographically random data encoded as unpadded Base64URL.
func GenerateRandomBase64URL(numBytes int) (string, error) {
	if numBytes <= 0 {
		return "", fmt.Errorf("%w: random byte count must be positive", ErrWebAuthnInvalid)
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// FormatAAGUID formats a 16-byte authenticator AAGUID as a canonical hyphenated UUID string.
func FormatAAGUID(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
