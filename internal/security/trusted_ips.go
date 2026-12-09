package security

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// TrustedIPEntry represents an IP or CIDR allowlist entry from configuration or storage.
type TrustedIPEntry struct {
	ID        string `json:"id"`
	CIDR      string `json:"cidr"`
	Label     string `json:"label"`
	Source    string `json:"source"`
	CreatedAt int64  `json:"created_at,omitempty"`
}

// ClientIPInfo describes the resolved client IP, direct peer IP, and whether
// the client IP was derived from a trusted proxy forwarding header.
type ClientIPInfo struct {
	ClientIP        string `json:"client_ip"`
	PeerIP          string `json:"peer_ip"`
	ViaTrustedProxy bool   `json:"via_trusted_proxy"`
}

// ErrInvalidTrustedIP indicates that a trusted IP or CIDR value is malformed,
// contains an IPv6 zone ID, or specifies a catch-all zero-bit prefix.
var ErrInvalidTrustedIP = errors.New("invalid trusted ip or cidr")

// NormalizeTrustedCIDR validates and canonicalizes a single IP or CIDR string.
// IPv4-mapped IPv6 addresses are unmapped to IPv4, IPv6 zones and catch-all
// prefixes (0.0.0.0/0, ::/0) are rejected, and host bits are masked.
func NormalizeTrustedCIDR(raw string) (netip.Prefix, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Prefix{}, "", ErrInvalidTrustedIP
	}

	if strings.Contains(trimmed, "/") {
		prefix, err := netip.ParsePrefix(trimmed)
		if err != nil {
			return netip.Prefix{}, "", fmt.Errorf("%w: %w", ErrInvalidTrustedIP, err)
		}
		if prefix.Addr().Zone() != "" || prefix.Bits() == 0 || (prefix.Addr().Is4In6() && prefix.Bits() < 96) {
			return netip.Prefix{}, "", ErrInvalidTrustedIP
		}

		prefix = unmapPrefix(prefix).Masked()
		if !prefix.IsValid() || prefix.Bits() == 0 {
			return netip.Prefix{}, "", ErrInvalidTrustedIP
		}
		return prefix, prefix.String(), nil
	}

	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Prefix{}, "", fmt.Errorf("%w: %w", ErrInvalidTrustedIP, err)
	}
	if addr.Zone() != "" {
		return netip.Prefix{}, "", ErrInvalidTrustedIP
	}

	addr = addr.Unmap()
	prefix := netip.PrefixFrom(addr, addr.BitLen()).Masked()
	return prefix, prefix.String(), nil
}

// ParseTrustedProxyCIDRs parses slice or comma-separated IP/CIDR entries into
// normalized prefixes suitable for proxy validation.
func ParseTrustedProxyCIDRs(raw []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(raw))
	if err := forEachNormalizedCIDR(raw, func(prefix netip.Prefix, _ string) {
		prefixes = append(prefixes, prefix)
	}); err != nil {
		return nil, err
	}
	return prefixes, nil
}

// ParseEnvTrustedIPs converts --trusted-ips or NETUTILS_TRUSTED_IPS entries
// into normalized TrustedIPEntry records sourced from the environment.
func ParseEnvTrustedIPs(raw []string) ([]TrustedIPEntry, error) {
	entries := make([]TrustedIPEntry, 0, len(raw))
	if err := forEachNormalizedCIDR(raw, func(_ netip.Prefix, canonical string) {
		entries = append(entries, TrustedIPEntry{
			ID:     "env-" + strconv.Itoa(len(entries)),
			CIDR:   canonical,
			Label:  "Environment",
			Source: "env",
		})
	}); err != nil {
		return nil, err
	}
	return entries, nil
}

// ResolveClientIP extracts the client IP from r while defending against
// header spoofing. Forwarding headers are consulted only when RemoteAddr
// matches trustedProxies; X-Forwarded-For is walked right-to-left and
// malformed forwarding values fail closed with an empty ClientIP.
func ResolveClientIP(r *http.Request, trustedProxies []netip.Prefix) ClientIPInfo {
	if r == nil {
		return ClientIPInfo{}
	}

	peer := parsePeerAddr(r.RemoteAddr)
	if !peer.IsValid() {
		return ClientIPInfo{}
	}

	peerStr := peer.String()
	if !prefixListContains(trustedProxies, peer) {
		return ClientIPInfo{ClientIP: peerStr, PeerIP: peerStr, ViaTrustedProxy: false}
	}

	xffTokens := collectXFFTokens(r.Header.Values("X-Forwarded-For"))
	if len(xffTokens) > 0 {
		client, ok := resolveXFFClient(xffTokens, trustedProxies)
		if !ok {
			return ClientIPInfo{PeerIP: peerStr, ViaTrustedProxy: true}
		}
		if client.IsValid() {
			return ClientIPInfo{ClientIP: client.String(), PeerIP: peerStr, ViaTrustedProxy: true}
		}
	}

	xRealVals := r.Header.Values("X-Real-IP")
	if len(xRealVals) > 1 {
		return ClientIPInfo{PeerIP: peerStr, ViaTrustedProxy: true}
	}
	if len(xRealVals) == 1 {
		if xRealIP := strings.TrimSpace(xRealVals[0]); xRealIP != "" {
			addr := parseHeaderAddr(xRealIP)
			if !addr.IsValid() || prefixListContains(trustedProxies, addr) {
				return ClientIPInfo{PeerIP: peerStr, ViaTrustedProxy: true}
			}
			return ClientIPInfo{ClientIP: addr.String(), PeerIP: peerStr, ViaTrustedProxy: true}
		}
	}

	if len(xffTokens) > 0 {
		return ClientIPInfo{PeerIP: peerStr, ViaTrustedProxy: true}
	}
	return ClientIPInfo{ClientIP: peerStr, PeerIP: peerStr, ViaTrustedProxy: false}
}

// MatchTrustedIP checks whether clientIP matches any entry in entries and
// returns the first matching entry.
func MatchTrustedIP(clientIP string, entries []TrustedIPEntry) (TrustedIPEntry, bool) {
	addr := parseHeaderAddr(clientIP)
	if !addr.IsValid() {
		return TrustedIPEntry{}, false
	}

	for _, entry := range entries {
		prefix, _, err := NormalizeTrustedCIDR(entry.CIDR)
		if err == nil && prefix.Contains(addr) {
			return entry, true
		}
	}
	return TrustedIPEntry{}, false
}

func forEachNormalizedCIDR(raw []string, visit func(netip.Prefix, string)) error {
	for _, item := range raw {
		for part := range strings.SplitSeq(item, ",") {
			if strings.TrimSpace(part) == "" {
				continue
			}
			prefix, canonical, err := NormalizeTrustedCIDR(part)
			if err != nil {
				return err
			}
			visit(prefix, canonical)
		}
	}
	return nil
}

func unmapPrefix(prefix netip.Prefix) netip.Prefix {
	addr := prefix.Addr()
	if addr.Is4In6() && prefix.Bits() >= 96 {
		return netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96)
	}
	return prefix
}

func parsePeerAddr(raw string) netip.Addr {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}
	}

	if ap, err := netip.ParseAddrPort(trimmed); err == nil {
		if ap.Addr().Zone() != "" {
			return netip.Addr{}
		}
		return ap.Addr().Unmap()
	}

	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		trimmed = host
	}
	return parseHeaderAddr(trimmed)
}

func parseHeaderAddr(raw string) netip.Addr {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}
	}
	return addr.Unmap()
}

func prefixListContains(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func collectXFFTokens(values []string) []string {
	tokens := make([]string, 0, len(values))
	for _, val := range values {
		for part := range strings.SplitSeq(val, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				tokens = append(tokens, trimmed)
			}
		}
	}
	return tokens
}

// resolveXFFClient walks X-Forwarded-For tokens right-to-left.
// It returns (clientAddr, true) if a non-proxy client IP is found,
// (netip.Addr{}, true) if all hops are valid trusted proxies, or
// (netip.Addr{}, false) if any inspected hop is malformed.
func resolveXFFClient(tokens []string, trustedProxies []netip.Prefix) (netip.Addr, bool) {
	for i := len(tokens) - 1; i >= 0; i-- {
		addr := parseHeaderAddr(tokens[i])
		if !addr.IsValid() {
			return netip.Addr{}, false
		}
		if !prefixListContains(trustedProxies, addr) {
			return addr, true
		}
	}
	return netip.Addr{}, true
}
