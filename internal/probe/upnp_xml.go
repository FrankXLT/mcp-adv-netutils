package probe

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"golang.org/x/sync/errgroup"
)

const (
	upnpFetchTimeout      = 1200 * time.Millisecond
	maxUPnPBodyBytes      = 64 * 1024
	upnpEnrichConcurrency = 6
)

var (
	errUPnPInvalidURL      = errors.New("invalid UPnP location URL")
	errUPnPRedirectBlocked = errors.New("UPnP HTTP redirects are disabled")
	errUPnPBlockedIP       = errors.New("UPnP target IP is not an allowed private LAN address")
)

// UPnPDeviceInfo holds sanitized metadata parsed from a UPnP device description XML.
type UPnPDeviceInfo struct {
	FriendlyName    string `json:"friendly_name,omitempty"`
	Manufacturer    string `json:"manufacturer,omitempty"`
	ModelName       string `json:"model_name,omitempty"`
	PresentationURL string `json:"presentation_url,omitempty"`
}

type upnpRootDoc struct {
	XMLName xml.Name `xml:"root"`
	Device  struct {
		FriendlyName    string `xml:"friendlyName"`
		Manufacturer    string `xml:"manufacturer"`
		ModelName       string `xml:"modelName"`
		PresentationURL string `xml:"presentationURL"`
	} `xml:"device"`
}

// FetchUPnPDeviceInfo fetches and parses a UPnP LOCATION XML document with strict
// SSRF protections: http/https only, private RFC1918/ULA LAN IPs only, guard check,
// pinned DialContext, no redirects, 1.2s timeout, and a 64 KiB body cap.
func FetchUPnPDeviceInfo(ctx context.Context, rawURL string, guard *security.TargetGuard) (*UPnPDeviceInfo, error) {
	return fetchUPnPDeviceInfo(ctx, rawURL, guard, nil)
}

func fetchUPnPDeviceInfo(ctx context.Context, rawURL string, guard *security.TargetGuard, dialFn func(context.Context, string, string) (net.Conn, error)) (*UPnPDeviceInfo, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: context must not be nil", errUPnPInvalidURL)
	}
	parsedURL, validatedAddr, port, err := validateUPnPLocationURL(ctx, rawURL, guard)
	if err != nil {
		return nil, err
	}
	fetchCtx, cancel := context.WithTimeout(ctx, upnpFetchTimeout)
	defer cancel()

	pinnedAddr := net.JoinHostPort(validatedAddr.String(), port)
	transport := &http.Transport{
		DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			if dialFn != nil {
				return dialFn(dialCtx, network, pinnedAddr)
			}
			return (&net.Dialer{Timeout: upnpFetchTimeout}).DialContext(dialCtx, network, pinnedAddr)
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport:     transport,
		Timeout:       upnpFetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errUPnPRedirectBlocked },
	}
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, parsedURL.String(), http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("create UPnP request: %w", err)
	}
	req.Header.Set("Accept", "application/xml, text/xml")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch UPnP description: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("unexpected UPnP HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUPnPBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("read UPnP description: %w", err)
	}
	return parseUPnPDeviceXML(body)
}

func validateUPnPLocationURL(ctx context.Context, rawURL string, guard *security.TargetGuard) (*url.URL, netip.Addr, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, netip.Addr{}, "", fmt.Errorf("%w: %w", errUPnPInvalidURL, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https") || parsed.User != nil || parsed.Hostname() == "" {
		return nil, netip.Addr{}, "", fmt.Errorf("%w: must be http or https with host and no userinfo", errUPnPInvalidURL)
	}
	port := parsed.Port()
	if port == "" {
		port = "80"
		if scheme == "https" {
			port = "443"
		}
	} else if pNum, pErr := strconv.Atoi(port); pErr != nil || pNum < 1 || pNum > 65535 {
		return nil, netip.Addr{}, "", fmt.Errorf("%w: invalid port %q", errUPnPInvalidURL, port)
	}
	parsed.Scheme = scheme
	addr, err := resolveAndValidatePrivateIP(ctx, parsed.Hostname(), guard)
	if err != nil {
		return nil, netip.Addr{}, "", err
	}
	return parsed, addr, port, nil
}

func resolveAndValidatePrivateIP(ctx context.Context, host string, guard *security.TargetGuard) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return validatePrivateLANAddr(addr, guard)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolve UPnP host %q: %w", host, err)
	}
	var chosen netip.Addr
	for _, ipAddr := range addrs {
		if addr, ok := netip.AddrFromSlice(ipAddr.IP); ok {
			validated, valErr := validatePrivateLANAddr(addr, guard)
			if valErr != nil {
				return netip.Addr{}, valErr
			}
			if !chosen.IsValid() || (chosen.Is6() && validated.Is4()) {
				chosen = validated
			}
		}
	}
	if !chosen.IsValid() {
		return netip.Addr{}, fmt.Errorf("%w: no valid IP addresses for host %q", errUPnPBlockedIP, host)
	}
	return chosen, nil
}

func validatePrivateLANAddr(addr netip.Addr, guard *security.TargetGuard) (netip.Addr, error) {
	u := addr.Unmap()
	if !u.IsValid() || u.Zone() != "" || u.IsLoopback() || u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() || u.IsMulticast() || u.IsUnspecified() || (u.Is4() && u.As4()[0] == 169 && u.As4()[1] == 254) || !u.IsPrivate() {
		return netip.Addr{}, fmt.Errorf("%w: %s", errUPnPBlockedIP, addr.String())
	}
	if err := guard.ValidateIP(net.IP(u.AsSlice())); err != nil {
		return netip.Addr{}, fmt.Errorf("guard rejected UPnP IP %s: %w", u.String(), err)
	}
	return u, nil
}

func parseUPnPDeviceXML(raw []byte) (*UPnPDeviceInfo, error) {
	var doc upnpRootDoc
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse UPnP XML: %w", err)
	}
	return &UPnPDeviceInfo{
		FriendlyName:    strings.TrimSpace(doc.Device.FriendlyName),
		Manufacturer:    strings.TrimSpace(doc.Device.Manufacturer),
		ModelName:       strings.TrimSpace(doc.Device.ModelName),
		PresentationURL: sanitizePresentationURL(doc.Device.PresentationURL),
	}, nil
}

func sanitizePresentationURL(raw string) string {
	clean := strings.TrimSpace(raw)
	if clean == "" || strings.IndexFunc(clean, unicode.IsControl) >= 0 {
		return ""
	}
	parsed, err := url.Parse(clean)
	if err != nil || parsed.User != nil || parsed.Hostname() == "" {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	parsed.Scheme = scheme
	return parsed.String()
}

func enrichSSDPServices(ctx context.Context, services []DiscoveredService, guard *security.TargetGuard) {
	enrichSSDPServicesWithFetcher(ctx, services, guard, FetchUPnPDeviceInfo)
}

func enrichSSDPServicesWithFetcher(ctx context.Context, services []DiscoveredService, guard *security.TargetGuard, fetchFn func(context.Context, string, *security.TargetGuard) (*UPnPDeviceInfo, error)) {
	locs := make(map[string]struct{})
	for i := range services {
		if services[i].Protocol == protocolSSDP && services[i].Location != "" {
			locs[services[i].Location] = struct{}{}
		}
	}
	if len(locs) == 0 {
		return
	}
	var mu sync.Mutex
	var g errgroup.Group
	results := make(map[string]*UPnPDeviceInfo, len(locs))
	g.SetLimit(upnpEnrichConcurrency)
	for loc := range locs {
		targetLoc := loc
		g.Go(func() error {
			if ctx.Err() == nil {
				if devInfo, err := fetchFn(ctx, targetLoc, guard); err == nil && devInfo != nil {
					mu.Lock()
					results[targetLoc] = devInfo
					mu.Unlock()
				}
			}
			return nil
		})
	}
	_ = g.Wait()
	for i := range services {
		if devInfo := results[services[i].Location]; services[i].Protocol == protocolSSDP && devInfo != nil {
			services[i].FriendlyName, services[i].Manufacturer, services[i].ModelName, services[i].PresentationURL = devInfo.FriendlyName, devInfo.Manufacturer, devInfo.ModelName, devInfo.PresentationURL
		}
	}
}
