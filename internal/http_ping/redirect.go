package http_ping

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
)

// newHTTPClient builds an HTTP client and dedicated single-use transport with SSRF redirect guards
// or optional first-hop redirect capture when noFollowRedirects is true.
func newHTTPClient(
	timeout time.Duration,
	guard *security.TargetGuard,
	tlsConfig *tls.Config,
	noFollowRedirects bool,
) (*http.Client, *http.Transport) {
	transport := &http.Transport{
		DisableKeepAlives: true, // Ensure fresh connections for accurate timing
		Proxy:             nil,
		DialContext:       guard.DialContext,
		TLSClientConfig:   tlsConfig,
	}
	checkRedirect := func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		redirectHost := req.URL.Hostname()
		if redirectHost == "" {
			return errors.New("redirect URL missing host")
		}
		if _, err := guard.ValidateHostOrIP(req.Context(), redirectHost); err != nil {
			return fmt.Errorf("redirect target blocked by security policy: %w", err)
		}
		return nil
	}
	if noFollowRedirects {
		checkRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: checkRedirect,
	}, transport
}

// resolveRedirectLocation extracts and resolves the Location header for 3xx responses.
func resolveRedirectLocation(baseURL *url.URL, httpResp *http.Response) string {
	if httpResp == nil || httpResp.StatusCode < 300 || httpResp.StatusCode >= 400 {
		return ""
	}
	loc := strings.TrimSpace(httpResp.Header.Get("Location"))
	if loc == "" {
		return ""
	}
	locURL, err := url.Parse(loc)
	if err != nil {
		return loc
	}
	if baseURL != nil {
		return baseURL.ResolveReference(locURL).String()
	}
	return locURL.String()
}
