package security

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtractHostOrIP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "bare ipv4", raw: "1.1.1.1", want: "1.1.1.1"},
		{name: "trimmed ipv4 with port and path", raw: " 192.0.2.10:8080/healthz ", want: "192.0.2.10"},
		{name: "bare ipv6", raw: "2606:4700:4700::1111", want: "2606:4700:4700::1111"},
		{name: "ipv6 with zone", raw: "fe80::1%eth0", want: "fe80::1%eth0"},
		{name: "bracketed ipv6", raw: "[2606:4700:4700::1111]", want: "2606:4700:4700::1111"},
		{name: "bracketed ipv6 with port", raw: "[2606:4700:4700::1111]:443", want: "2606:4700:4700::1111"},
		{name: "http bracketed ipv6 with port path query fragment", raw: "http://[2606:4700:4700::1111]:8080/docs?a=1#h", want: "2606:4700:4700::1111"},
		{name: "http url", raw: "http://oaworkbench.org", want: "oaworkbench.org"},
		{name: "https url with port path query fragment", raw: "https://oaworkbench.org:8443/docs?x=1#top", want: "oaworkbench.org"},
		{name: "https url with userinfo", raw: "https://user:pass@oaworkbench.org:8443/docs", want: "oaworkbench.org"},
		{name: "uppercase scheme and mixed case host", raw: "HTTPS://OAW.Example.Com/Api", want: "OAW.Example.Com"},
		{name: "schemeless host port path query fragment", raw: "oaworkbench.org:8443/docs?x=1#top", want: "oaworkbench.org"},
		{name: "schemeless host and path", raw: "oaworkbench.org/docs", want: "oaworkbench.org"},
		{name: "leading dash passthrough", raw: "-c", want: "-c"},
		{name: "whitespace then dashes passthrough", raw: "  --help", want: "--help"},
		{name: "internal whitespace passthrough", raw: "example.com -p 80", want: "example.com -p 80"},
		{name: "backslash passthrough", raw: `example.com\path`, want: `example.com\path`},
		{name: "non-http scheme passthrough", raw: "ftp://example.com/a", want: "ftp://example.com/a"},
		{name: "scheme with empty host passthrough", raw: "http://", want: "http://"},
		{name: "scheme with empty host and port passthrough", raw: "https://:8080/path", want: "https://:8080/path"},
		{name: "mac address intact", raw: "00:00:5E:00:53:42", want: "00:00:5E:00:53:42"},
		{name: "empty string", raw: "", want: ""},
		{name: "whitespace only", raw: "   \t\n ", want: ""},
		{name: "bare ipv4 cidr", raw: "192.0.2.0/24", want: "192.0.2.0/24"},
		{name: "bare ipv6 cidr", raw: "2001:db8::/32", want: "2001:db8::/32"},
		{name: "http url with cidr-like path", raw: "http://192.0.2.0/24", want: "192.0.2.0"},
		{name: "bracketed ipv6 with trailing garbage passthrough", raw: "[2606:4700:4700::1111]:abc", want: "[2606:4700:4700::1111]:abc"},
		{name: "control char passthrough", raw: "example.com\x00/path", want: "example.com\x00/path"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := ExtractHostOrIP(tc.raw)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestExtractHostAndPort(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		raw      string
		wantHost string
		wantPort int
	}{
		{
			name:     "https url with port and query",
			raw:      "https://example.com:8443/docs?x=1",
			wantHost: "example.com",
			wantPort: 8443,
		},
		{
			name:     "bracketed ipv6 with port",
			raw:      "[2606:4700:4700::1111]:443",
			wantHost: "2606:4700:4700::1111",
			wantPort: 443,
		},
		{
			name:     "bare ipv6 without port",
			raw:      "2606:4700:4700::1111",
			wantHost: "2606:4700:4700::1111",
			wantPort: 0,
		},
		{
			name:     "out of range port on host",
			raw:      "example.com:70000",
			wantHost: "example.com:70000",
			wantPort: 0,
		},
		{
			name:     "zero port on host",
			raw:      "example.com:0",
			wantHost: "example.com:0",
			wantPort: 0,
		},
		{
			name:     "max valid port on host",
			raw:      "example.com:65535",
			wantHost: "example.com",
			wantPort: 65535,
		},
		{
			name:     "out of range port on bracketed ipv6",
			raw:      "[2606:4700:4700::1111]:70000",
			wantHost: "[2606:4700:4700::1111]:70000",
			wantPort: 0,
		},
		{
			name:     "bare ipv4 cidr",
			raw:      "192.0.2.0/24",
			wantHost: "192.0.2.0/24",
			wantPort: 0,
		},
		{
			name:     "bare ipv6 cidr",
			raw:      "2001:db8::/32",
			wantHost: "2001:db8::/32",
			wantPort: 0,
		},
		{
			name:     "http url with cidr-like path",
			raw:      "http://192.0.2.0/24",
			wantHost: "192.0.2.0",
			wantPort: 0,
		},
		{
			name:     "scheme with empty host and port passthrough",
			raw:      "https://:8080/path",
			wantHost: "https://:8080/path",
			wantPort: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gotHost, gotPort := ExtractHostAndPort(tc.raw)
			assert.Equal(t, tc.wantHost, gotHost)
			assert.Equal(t, tc.wantPort, gotPort)
		})
	}
}

func TestExtractHostOrIP_SanitizeTargetPassthroughs(t *testing.T) {
	t.Parallel()

	invalidInputs := []string{
		"-c",
		"  --help",
		"example.com -p 80",
		`example.com\path`,
		"ftp://example.com/a",
		"http://",
		"https://:8080/path",
		"192.0.2.0/24",
		"2001:db8::/32",
		"",
	}

	for _, raw := range invalidInputs {
		t.Run(raw, func(t *testing.T) {
			t.Parallel()
			extracted := ExtractHostOrIP(raw)
			_, err := SanitizeTarget(extracted)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrTargetInvalid)
		})
	}
}
