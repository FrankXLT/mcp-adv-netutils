package security

import (
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// ExtractHostOrIP extracts the bare hostname or IP address from URLs, host:port
// pairs, and bracketed IPv6 literals while passing through unsafe or invalid
// inputs unchanged so SanitizeTarget can reject them cleanly.
func ExtractHostOrIP(raw string) string {
	host, _ := ExtractHostAndPort(raw)
	return host
}

// ExtractHostAndPort extracts the bare hostname or IP address and any valid
// explicit port (1..65535) from URLs, host:port pairs, and bracketed IPv6
// literals, returning port 0 when absent or out of range while passing through
// unsafe or invalid inputs unchanged so SanitizeTarget can reject them cleanly.
func ExtractHostAndPort(raw string) (string, int) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0
	}

	if hasDisallowedInput(s) {
		return s, 0
	}

	if _, err := netip.ParseAddr(s); err == nil {
		return s, 0
	}

	if _, err := netip.ParsePrefix(s); err == nil {
		return s, 0
	}

	rest := stripHTTPScheme(s)
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}

	if at := strings.LastIndex(rest, "@"); at >= 0 {
		rest = rest[at+1:]
	}

	if strings.HasPrefix(rest, "[") {
		if host, port, ok := extractBracketedIPv6(rest); ok {
			return host, port
		}
		return s, 0
	}

	port := 0
	if strings.Count(rest, ":") == 1 {
		if colon := strings.IndexByte(rest, ':'); colon >= 0 {
			if parsedPort, ok := parsePort(rest[colon+1:]); ok {
				rest = rest[:colon]
				port = parsedPort
			}
		}
	}

	if rest == "" {
		return s, 0
	}
	return rest, port
}

func hasDisallowedInput(s string) bool {
	if strings.HasPrefix(s, "-") {
		return true
	}

	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '\\' {
			return true
		}
	}

	if idx := strings.Index(s, "://"); idx >= 0 && !strings.ContainsAny(s[:idx], "/?#") {
		scheme := s[:idx]
		if !strings.EqualFold(scheme, "http") && !strings.EqualFold(scheme, "https") {
			return true
		}
	}

	return false
}

func stripHTTPScheme(s string) string {
	if len(s) >= len("https://") && strings.EqualFold(s[:len("https://")], "https://") {
		return s[len("https://"):]
	}
	if len(s) >= len("http://") && strings.EqualFold(s[:len("http://")], "http://") {
		return s[len("http://"):]
	}
	return s
}

func extractBracketedIPv6(authority string) (string, int, bool) {
	closeIdx := strings.IndexByte(authority, ']')
	if closeIdx <= 1 {
		return "", 0, false
	}

	inner := authority[1:closeIdx]
	if _, err := netip.ParseAddr(inner); err != nil {
		return "", 0, false
	}

	after := authority[closeIdx+1:]
	if after == "" {
		return inner, 0, true
	}
	if strings.HasPrefix(after, ":") {
		if port, ok := parsePort(after[1:]); ok {
			return inner, port, true
		}
	}
	return "", 0, false
}

func parsePort(port string) (int, bool) {
	if len(port) < 1 || len(port) > 5 {
		return 0, false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return 0, false
		}
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}
