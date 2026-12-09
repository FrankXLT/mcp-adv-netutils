package security

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
)

const (
	maxCandidateTokens   = 24
	maxSpanTokenLength   = 10
	maxWrapperSeekOffset = 6
	sha256HexLength      = 64
)

// NormalizePhrase lowercases phrase, strips all characters outside [a-z0-9],
// and returns the lowercase SHA-256 hex digest.
func NormalizePhrase(phrase string) string {
	sum := sha256.Sum256([]byte(keepASCIIAlnumLower(phrase)))
	return hex.EncodeToString(sum[:])
}

// VerifyPassphrase compares spoken against a 64-character SHA-256 hex digest
// using constant-time digest comparison. It accepts punctuation/case variance,
// strips optional spoken wrappers, and checks contiguous spans of 1..10 tokens.
func VerifyPassphrase(spoken, expectedHash string) bool {
	expectedBytes, ok := parseSHA256Hex(expectedHash)
	if !ok {
		return false
	}
	candidates := buildPassphraseCandidates(spoken)
	if len(candidates) == 0 {
		return false
	}

	matched := 0
	for _, candidate := range candidates {
		sum := sha256.Sum256([]byte(candidate))
		matched |= subtle.ConstantTimeCompare(sum[:], expectedBytes)
	}
	return matched == 1
}

func parseSHA256Hex(raw string) ([]byte, bool) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if len(clean) != sha256HexLength {
		return nil, false
	}

	decoded, err := hex.DecodeString(clean)
	if err != nil || len(decoded) != sha256.Size {
		return nil, false
	}

	return decoded, true
}

func keepASCIIAlnumLower(s string) string {
	lower := strings.ToLower(s)
	var b strings.Builder
	b.Grow(len(lower))
	for _, r := range lower {
		if isASCIIAlnum(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isASCIIAlnum(r rune) bool {
	return ('a' <= r && r <= 'z') || ('0' <= r && r <= '9')
}

func tokenizeAlnum(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !isASCIIAlnum(r)
	})
}

func tokenizeFieldsAlnum(s string) []string {
	fields := strings.Fields(s)
	tokens := make([]string, 0, len(fields))
	for _, field := range fields {
		if cleaned := keepASCIIAlnumLower(field); cleaned != "" {
			tokens = append(tokens, cleaned)
		}
	}
	return tokens
}

func buildPassphraseCandidates(spoken string) []string {
	alnumTokens := tokenizeAlnum(spoken)
	fieldTokens := tokenizeFieldsAlnum(spoken)
	if len(alnumTokens) == 0 && len(fieldTokens) == 0 {
		return nil
	}

	seen := make(map[string]struct{})
	candidates := make([]string, 0, 16)
	addCandidate := func(c string) {
		if c == "" {
			return
		}
		if _, exists := seen[c]; !exists {
			seen[c] = struct{}{}
			candidates = append(candidates, c)
		}
	}

	addTokenSetCandidates(alnumTokens, addCandidate)
	addTokenSetCandidates(fieldTokens, addCandidate)
	return candidates
}

func addTokenSetCandidates(tokens []string, addCandidate func(string)) {
	if len(tokens) == 0 {
		return
	}
	addCandidate(strings.Join(tokens, ""))

	maxOffset := min(len(tokens), maxWrapperSeekOffset)
	for offset := range maxOffset {
		if stripped := stripLeadingSpokenWrappers(tokens[offset:]); len(stripped) > 0 {
			addCandidate(strings.Join(stripped, ""))
		}
	}

	scanLimit := min(len(tokens), maxCandidateTokens)
	limited := tokens[:scanLimit]
	for start := range scanLimit {
		maxSpan := min(maxSpanTokenLength, scanLimit-start)
		var joined strings.Builder
		for spanLen := range maxSpan {
			joined.WriteString(limited[start+spanLen])
			addCandidate(joined.String())
		}
	}
}

func stripLeadingSpokenWrappers(tokens []string) []string {
	idx := 0
	if idx < len(tokens) && (tokens[idx] == "my" || tokens[idx] == "the") {
		idx++
	}
	if idx < len(tokens) && (tokens[idx] == "spoken" || tokens[idx] == "voice") {
		idx++
	}

	nounIdx := idx
	for idx < len(tokens) && isWrapperNoun(tokens[idx]) {
		idx++
	}
	if idx == nounIdx {
		return nil
	}
	if idx < len(tokens) && tokens[idx] == "is" {
		idx++
	}
	if idx >= len(tokens) {
		return nil
	}
	return tokens[idx:]
}

func isWrapperNoun(token string) bool {
	return token == "passphrase" || token == "password" || token == "passcode" ||
		token == "code" || token == "secret" || token == "key"
}
