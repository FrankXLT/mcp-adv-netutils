package security

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeTrustedCIDR(t *testing.T) {
	t.Parallel()

	valid := []struct {
		name string
		raw  string
		want string
	}{
		{name: "single ipv4", raw: "192.168.1.1", want: "192.168.1.1/32"},
		{name: "trimmed masked ipv4 cidr", raw: " 10.8.0.5/24 ", want: "10.8.0.0/24"},
		{name: "single ipv6", raw: "2001:db8::1", want: "2001:db8::1/128"},
		{name: "masked ipv6 cidr", raw: "2001:db8::1/64", want: "2001:db8::/64"},
		{name: "ipv4 mapped ipv6 single", raw: "::ffff:192.168.1.1", want: "192.168.1.1/32"},
		{name: "ipv4 mapped ipv6 cidr", raw: "::ffff:192.168.1.5/120", want: "192.168.1.0/24"},
	}

	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			prefix, canonical, err := NormalizeTrustedCIDR(tc.raw)
			require.NoError(t, err)
			assert.Equal(t, tc.want, canonical)
			assert.Equal(t, tc.want, prefix.String())
		})
	}

	invalid := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: ""},
		{name: "whitespace", raw: "   "},
		{name: "invalid syntax", raw: "not-an-ip"},
		{name: "ipv6 zone", raw: "fe80::1%eth0"},
		{name: "ipv6 zone cidr", raw: "fe80::1%eth0/64"},
		{name: "catch-all ipv4", raw: "0.0.0.0/0"},
		{name: "catch-all ipv6", raw: "::/0"},
		{name: "catch-all mapped ipv4", raw: "::ffff:0.0.0.0/96"},
		{name: "bad prefix len", raw: "192.168.1.1/33"},
		{name: "ambiguous mapped ipv4 <96", raw: "::ffff:10.8.0.5/24"},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := NormalizeTrustedCIDR(tc.raw)
			require.ErrorIs(t, err, ErrInvalidTrustedIP)
		})
	}
}

func TestParseTrustedProxyCIDRsAndEnvTrustedIPs(t *testing.T) {
	t.Parallel()

	prefixes, err := ParseTrustedProxyCIDRs([]string{"127.0.0.1, 10.0.0.0/8", " ", "::1"})
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
	}, prefixes)

	_, err = ParseTrustedProxyCIDRs([]string{"127.0.0.1,0.0.0.0/0"})
	require.ErrorIs(t, err, ErrInvalidTrustedIP)

	entries, err := ParseEnvTrustedIPs([]string{"192.168.1.10, ::ffff:10.8.0.5/120", ""})
	require.NoError(t, err)
	assert.Equal(t, []TrustedIPEntry{
		{ID: "env-0", CIDR: "192.168.1.10/32", Label: "Environment", Source: "env"},
		{ID: "env-1", CIDR: "10.8.0.0/24", Label: "Environment", Source: "env"},
	}, entries)

	_, err = ParseEnvTrustedIPs([]string{"fe80::1%lo"})
	require.ErrorIs(t, err, ErrInvalidTrustedIP)
}

func TestResolveClientIP(t *testing.T) {
	t.Parallel()

	proxies := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("10.0.0.0/8"),
	}

	tests := []struct {
		name       string
		remoteAddr string
		headers    http.Header
		want       ClientIPInfo
	}{
		{
			name:       "invalid remote addr",
			remoteAddr: "invalid",
			want:       ClientIPInfo{},
		},
		{
			name:       "remote addr with ipv6 zone rejected",
			remoteAddr: "[fe80::1%eth0]:443",
			want:       ClientIPInfo{},
		},
		{
			name:       "untrusted peer ignores forwarding headers",
			remoteAddr: "198.51.100.10:5000",
			headers:    http.Header{"X-Forwarded-For": {"127.0.0.1"}, "X-Real-Ip": {"127.0.0.1"}},
			want:       ClientIPInfo{ClientIP: "198.51.100.10", PeerIP: "198.51.100.10", ViaTrustedProxy: false},
		},
		{
			name:       "trusted proxy without forwarding headers",
			remoteAddr: "[::ffff:127.0.0.1]:8080",
			want:       ClientIPInfo{ClientIP: "127.0.0.1", PeerIP: "127.0.0.1", ViaTrustedProxy: false},
		},
		{
			name:       "trusted proxy walks xff right-to-left defeating spoofing",
			remoteAddr: "10.0.0.1:4321",
			headers:    http.Header{"X-Forwarded-For": {"127.0.0.1, 203.0.113.5", "10.0.0.2"}},
			want:       ClientIPInfo{ClientIP: "203.0.113.5", PeerIP: "10.0.0.1", ViaTrustedProxy: true},
		},
		{
			name:       "trusted proxy unmaps ipv4-mapped xff",
			remoteAddr: "127.0.0.1:4321",
			headers:    http.Header{"X-Forwarded-For": {"::ffff:203.0.113.9"}},
			want:       ClientIPInfo{ClientIP: "203.0.113.9", PeerIP: "127.0.0.1", ViaTrustedProxy: true},
		},
		{
			name:       "malformed rightmost xff fails closed",
			remoteAddr: "127.0.0.1:4321",
			headers:    http.Header{"X-Forwarded-For": {"203.0.113.5, garbage"}, "X-Real-Ip": {"203.0.113.5"}},
			want:       ClientIPInfo{ClientIP: "", PeerIP: "127.0.0.1", ViaTrustedProxy: true},
		},
		{
			name:       "xff zone id fails closed",
			remoteAddr: "127.0.0.1:4321",
			headers:    http.Header{"X-Forwarded-For": {"fe80::1%eth0"}},
			want:       ClientIPInfo{ClientIP: "", PeerIP: "127.0.0.1", ViaTrustedProxy: true},
		},
		{
			name:       "all xff hops are proxies falls back to x-real-ip",
			remoteAddr: "10.0.0.1:4321",
			headers:    http.Header{"X-Forwarded-For": {"10.0.0.2, 10.0.0.3"}, "X-Real-Ip": {"198.51.100.77"}},
			want:       ClientIPInfo{ClientIP: "198.51.100.77", PeerIP: "10.0.0.1", ViaTrustedProxy: true},
		},
		{
			name:       "invalid x-real-ip fails closed",
			remoteAddr: "10.0.0.1:4321",
			headers:    http.Header{"X-Real-Ip": {"bad-ip"}},
			want:       ClientIPInfo{ClientIP: "", PeerIP: "10.0.0.1", ViaTrustedProxy: true},
		},
		{
			name:       "duplicate x-real-ip fails closed",
			remoteAddr: "10.0.0.1:4321",
			headers:    http.Header{"X-Real-Ip": {"198.51.100.77", "203.0.113.88"}},
			want:       ClientIPInfo{ClientIP: "", PeerIP: "10.0.0.1", ViaTrustedProxy: true},
		},
		{
			name:       "all xff hops are proxies without x-real-ip fails closed",
			remoteAddr: "10.0.0.1:4321",
			headers:    http.Header{"X-Forwarded-For": {"10.0.0.2"}},
			want:       ClientIPInfo{ClientIP: "", PeerIP: "10.0.0.1", ViaTrustedProxy: true},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remoteAddr
			for k, vals := range tc.headers {
				for _, v := range vals {
					req.Header.Add(k, v)
				}
			}
			assert.Equal(t, tc.want, ResolveClientIP(req, proxies))
		})
	}

	assert.Equal(t, ClientIPInfo{}, ResolveClientIP(nil, proxies))
}

func TestMatchTrustedIP(t *testing.T) {
	t.Parallel()

	entries := []TrustedIPEntry{
		{ID: "env-0", CIDR: "127.0.0.1/32", Source: "env"},
		{ID: "saved-1", CIDR: "10.8.0.0/24", Source: "saved"},
		{ID: "saved-2", CIDR: "2001:db8::/32", Source: "saved"},
	}

	matched, ok := MatchTrustedIP("::ffff:10.8.0.42", entries)
	require.True(t, ok)
	assert.Equal(t, "saved-1", matched.ID)

	matched, ok = MatchTrustedIP("2001:db8::99", entries)
	require.True(t, ok)
	assert.Equal(t, "saved-2", matched.ID)

	_, ok = MatchTrustedIP("198.51.100.1", entries)
	assert.False(t, ok)

	_, ok = MatchTrustedIP("fe80::1%eth0", entries)
	assert.False(t, ok)

	_, ok = MatchTrustedIP("not-an-ip", entries)
	assert.False(t, ok)
}
