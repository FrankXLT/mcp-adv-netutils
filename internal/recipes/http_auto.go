package recipes

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/ascii"
	"github.com/FrankXLT/mcp-adv-netutils/internal/http_ping"
	"golang.org/x/sync/errgroup"
)

const (
	autoModeName       = "auto_http_https"
	defaultTLSWarnDays = 14
)

func shouldRunAutoScheme(params *DiffHTTPParams) bool {
	if params == nil || len(params.CompareURLs) > 0 || hasNonTLSAssertions(params.Assertions) {
		return false
	}
	if params.AutoScheme {
		return true
	}
	raw := strings.TrimSpace(params.URL)
	if raw == "" || strings.Contains(raw, "://") {
		return false
	}
	_, port, err := parseAutoBaseURL(raw)
	if err != nil {
		return false
	}
	return port == "" || port == "80" || port == "443"
}

func hasNonTLSAssertions(a *http_ping.HTTPAssertions) bool {
	if a == nil {
		return false
	}
	return strings.TrimSpace(a.ExpectedStatus) != "" || a.BodyContains != "" || a.BodyRegex != ""
}

func minTLSDaysFromParams(params *DiffHTTPParams) int {
	if params != nil && params.Assertions != nil && params.Assertions.MinTLSDays > 0 {
		return params.Assertions.MinTLSDays
	}
	return 0
}

func parseAutoBaseURL(raw string) (*url.URL, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", errors.New("parameter \"url\" is required")
	}
	if !strings.Contains(trimmed, "://") {
		if addr, err := netip.ParseAddr(trimmed); err == nil && addr.Is6() {
			trimmed = "[" + trimmed + "]"
		}
		trimmed = "https://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, "", fmt.Errorf("invalid URL: %w", err)
	}
	if u.Hostname() == "" {
		return nil, "", errors.New("invalid URL: missing host")
	}
	port := u.Port()
	return u, port, nil
}

func deriveAutoHTTPURLs(rawTarget string) (string, string, string, string, error) {
	u, port, err := parseAutoBaseURL(rawTarget)
	if err != nil {
		return "", "", "", "", err
	}
	host := u.Hostname()
	hostPart := host
	if strings.Contains(host, ":") {
		hostPart = "[" + host + "]"
	}
	var customPort string
	if port != "" && port != "80" && port != "443" {
		customPort = port
		hostPart = hostPart + ":" + port
	}
	httpURL := (&url.URL{Scheme: "http", Host: hostPart, Path: u.Path, RawPath: u.RawPath, RawQuery: u.RawQuery}).String()
	httpsURL := (&url.URL{Scheme: "https", Host: hostPart, Path: u.Path, RawPath: u.RawPath, RawQuery: u.RawQuery}).String()
	displayTarget := hostPart + u.Path
	if u.RawQuery != "" {
		displayTarget += "?" + u.RawQuery
	}
	return httpURL, httpsURL, displayTarget, customPort, nil
}

func executeAutoHTTP(ctx context.Context, deps Dependencies, params *DiffHTTPParams, started time.Time) (*RecipeResult, error) {
	httpURL, httpsURL, displayTarget, customPort, err := deriveAutoHTTPURLs(params.URL)
	if err != nil {
		return nil, err
	}
	return executeAutoHTTPPair(ctx, deps, displayTarget, customPort, httpURL, httpsURL, params, started), nil
}

func executeAutoHTTPPair(
	ctx context.Context, deps Dependencies, target, customPort, httpURL, httpsURL string,
	params *DiffHTTPParams, started time.Time,
) *RecipeResult {
	var method string
	var count int
	if params != nil {
		method, count = params.Method, params.Count
	}
	minTLSDays := minTLSDaysFromParams(params)
	var httpEp, httpsEp DiffHTTPEndpoint
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		httpEp = probeHTTPNoFollow(gctx, httpURL, method, count, customPort, deps)
		return nil
	})
	g.Go(func() error {
		httpsEp = probeHTTPSAutoEndpoint(gctx, httpsURL, method, count, customPort, minTLSDays, deps)
		return nil
	})
	_ = g.Wait()

	overall, verdict, protoSummary, summary := finalizeAutoHTTPPair(&httpEp, &httpsEp, target, customPort, minTLSDays)
	endpoints := []DiffHTTPEndpoint{httpEp, httpsEp}
	rows, spark, health, _ := buildDiffHTTPRows(endpoints, minTLSDays)
	return makeStaticRecipeResult(&cardSpec{
		ToolName: "diff_http", Title: "WEBSITE & TLS", Subtitle: verdict, Target: target,
		Status: overall, Summary: summary, DurationMS: time.Since(started).Milliseconds(),
		Metrics: []ascii.MetricKV{
			{Label: "Protocol", Value: protoSummary},
			{Label: "Verdict", Value: verdict},
			{Label: "Status", Value: overall},
		},
		Headers:     diffHTTPHeaders(),
		Rows:        rows,
		SparkValues: spark, HealthStates: health,
		RawData: DiffHTTPData{
			Mode: autoModeName, Verdict: verdict, ProtocolSummary: protoSummary, MinTLSDays: minTLSDays, Endpoints: endpoints,
		},
	})
}

func probeHTTPNoFollow(ctx context.Context, rawURL, method string, count int, customPort string, deps Dependencies) DiffHTTPEndpoint {
	ep := DiffHTTPEndpoint{URL: rawURL, Status: StatusOK}
	var cntPtr *int
	if count > 0 {
		c := count
		cntPtr = &c
	}
	httpRes, httpErr := http_ping.Execute(ctx, http_ping.HTTPPingParams{
		URL: rawURL, Method: method, Count: cntPtr, NoFollowRedirects: true,
	}, deps.httpCfg())
	if httpErr != nil {
		ep.Status, ep.Detail, ep.StatusText = StatusFAIL, httpErr.Error(), "Invalid Request"
		return ep
	}
	ep.DNSMs, ep.TCPMs, ep.TLSMs, ep.TTFBMs, ep.TotalMs = httpRes.AvgDNSTime, httpRes.AvgConnTime, httpRes.AvgTLSTime, httpRes.AvgTTFBTime, httpRes.AvgTotalTime
	if len(httpRes.Results) == 0 {
		ep.Status, ep.StatusText = StatusFAIL, "No Response"
		return ep
	}
	r0 := httpRes.Results[0]
	ep.StatusCode, ep.RedirectURL, ep.Detail = r0.StatusCode, r0.RedirectURL, r0.Error
	if ep.TotalMs == 0 && r0.TotalTime > 0 {
		ep.TotalMs = r0.TotalTime
	}
	if r0.StatusCode == 0 {
		if isConnRefused(ep.Detail) {
			ep.PortClosed, ep.Status = true, StatusINFO
			ep.StatusText = fmt.Sprintf("Port %s closed", firstNonEmpty(customPort, "80"))
			return ep
		}
		ep.Status, ep.StatusText = StatusFAIL, classifyProbeFailure(ep.Detail)
		return ep
	}
	ep.StatusText = formatHTTPStatusCode(r0.StatusCode, r0.Status)
	if r0.StatusCode >= 500 {
		ep.Status = StatusFAIL
	}
	return ep
}

func probeHTTPSAutoEndpoint(ctx context.Context, rawURL, method string, count int, customPort string, minTLSDays int, deps Dependencies) DiffHTTPEndpoint {
	ep := probeDiffHTTPEndpoint(ctx, rawURL, method, count, nil, deps)
	hasTLSListener := ep.ChainValid != nil || ep.TLSVersion != ""
	if ep.StatusCode == 0 && !hasTLSListener {
		if isConnRefused(ep.Detail) {
			ep.PortClosed, ep.Status = true, StatusINFO
			ep.StatusText = fmt.Sprintf("Port %s closed", firstNonEmpty(customPort, "443"))
			return ep
		}
		if customPort != "" && isNonTLSHandshakeError(ep.Detail) {
			ep.PortClosed, ep.Status = true, StatusINFO
			ep.StatusText = "No HTTPS on port " + customPort
			return ep
		}
		ep.Status, ep.StatusText = StatusFAIL, classifyProbeFailure(ep.Detail)
		return ep
	}
	if isTLSExpiringSoon(&ep, minTLSDays) {
		ep.Status = worstStatus(ep.Status, StatusWARN)
		if !strings.Contains(ep.Detail, "TLS certificate expires in") {
			ep.Detail = joinDetail(ep.Detail, formatTLSExpiringDetail(*ep.ExpiresDays, minTLSDays))
		}
	}
	ep.StatusText = formatHTTPSStatusText(&ep, minTLSDays)
	if ep.ChainValid != nil && !*ep.ChainValid && ep.Status == StatusOK {
		ep.Status = StatusWARN
	}
	return ep
}

func finalizeAutoHTTPPair(httpEp, httpsEp *DiffHTTPEndpoint, target, customPort string, minTLSDays int) (string, string, string, string) {
	httpReachable := httpEp.StatusCode > 0 && !httpEp.PortClosed
	httpsReachable := (httpsEp.StatusCode > 0 || httpsEp.ChainValid != nil) && !httpsEp.PortClosed
	redirectsToHTTPS := httpEp.StatusCode >= 300 && httpEp.StatusCode < 400 && isHTTPSRedirect(httpEp.StatusCode, httpEp.RedirectURL)

	if !httpReachable && !httpsReachable {
		if httpEp.PortClosed {
			httpEp.Status = StatusFAIL
		}
		if httpsEp.PortClosed {
			httpsEp.Status = StatusFAIL
		}
		return StatusFAIL, "Both Failed", "Unreachable", fmt.Sprintf("Both HTTP and HTTPS probes failed for %s", target)
	}
	if httpEp.PortClosed && httpsReachable {
		var verdict, summary string
		if httpsEp.Status == StatusOK {
			verdict = "HTTPS Only"
			summary = fmt.Sprintf("HTTPS %d healthy (%s); port %s closed", httpsEp.StatusCode, firstNonEmpty(httpsEp.TLSVersion, "TLS"), firstNonEmpty(customPort, "80"))
		} else {
			verdict = classifyHTTPSErrorVerdict(httpsEp, minTLSDays)
			summary = firstNonEmpty(httpsEp.Detail, fmt.Sprintf("HTTPS check flagged %s; port %s closed", httpsEp.StatusText, firstNonEmpty(customPort, "80")))
		}
		return httpsEp.Status, verdict, "HTTPS Only", summary
	}
	if httpsEp.PortClosed && httpReachable {
		if redirectsToHTTPS {
			httpEp.Status = StatusWARN
			httpEp.StatusText = fmt.Sprintf("%d → HTTPS", httpEp.StatusCode)
			httpsEp.Status = StatusFAIL
			return StatusFAIL, "Broken HTTPS Redirect", "HTTP + HTTPS", fmt.Sprintf("HTTP %d redirects to HTTPS, but %s", httpEp.StatusCode, httpsEp.StatusText)
		}
		if httpEp.StatusCode >= 200 && httpEp.StatusCode < 400 {
			httpEp.Status = StatusOK
			return StatusOK, "HTTP Only", "HTTP Only", fmt.Sprintf("HTTP %d healthy (%s)", httpEp.StatusCode, httpsEp.StatusText)
		}
		httpEp.Status = StatusFAIL
		return StatusFAIL, "HTTP Issue", "HTTP Only", fmt.Sprintf("HTTP returned %s (%s)", httpEp.StatusText, httpsEp.StatusText)
	}
	return evaluateDualReachable(httpEp, httpsEp, redirectsToHTTPS, httpReachable, httpsReachable, minTLSDays)
}

func evaluateDualReachable(httpEp, httpsEp *DiffHTTPEndpoint, redirectsToHTTPS, httpReachable, httpsReachable bool, minTLSDays int) (string, string, string, string) {
	if redirectsToHTTPS {
		httpEp.Status = StatusOK
		httpEp.StatusText = fmt.Sprintf("%d → HTTPS", httpEp.StatusCode)
		if httpsEp.Status == StatusOK {
			tlsLabel := firstNonEmpty(httpsEp.TLSVersion, "TLS")
			return StatusOK, "Redirect Verified", "HTTP + HTTPS", fmt.Sprintf("HTTP %d redirects to HTTPS · HTTPS %d (%s)", httpEp.StatusCode, httpsEp.StatusCode, tlsLabel)
		}
		return httpsEp.Status, classifyHTTPSErrorVerdict(httpsEp, minTLSDays), "HTTP + HTTPS", firstNonEmpty(httpsEp.Detail, fmt.Sprintf("HTTP redirects to HTTPS, but HTTPS check reported %s", httpsEp.StatusText))
	}
	if httpsReachable && httpReachable {
		if httpEp.StatusCode < 500 {
			httpEp.Status = StatusWARN
		}
		msg := fmt.Sprintf("Unencrypted HTTP (%d) does not redirect to HTTPS", httpEp.StatusCode)
		httpEp.Detail = joinDetail(httpEp.Detail, msg)
		if httpsEp.Status == StatusFAIL {
			return StatusFAIL, classifyHTTPSErrorVerdict(httpsEp, minTLSDays), "HTTP + HTTPS", firstNonEmpty(httpsEp.Detail, fmt.Sprintf("HTTPS check reported %s; %s", httpsEp.StatusText, msg))
		}
		if httpsEp.Status == StatusWARN {
			return StatusWARN, classifyHTTPSErrorVerdict(httpsEp, minTLSDays), "HTTP + HTTPS", firstNonEmpty(joinDetail(httpsEp.Detail, msg), fmt.Sprintf("HTTPS check reported %s; %s", httpsEp.StatusText, msg))
		}
		return StatusWARN, "No HTTPS Redirect", "HTTP + HTTPS", fmt.Sprintf("HTTPS %d healthy, but HTTP %d does not redirect to HTTPS", httpsEp.StatusCode, httpEp.StatusCode)
	}
	overall := worstStatus(httpEp.Status, httpsEp.Status)
	return overall, "Partial Connectivity", "HTTP + HTTPS", firstNonEmpty(joinDetail(httpEp.Detail, httpsEp.Detail), "One protocol probe failed")
}

func diffHTTPHeaders() []string {
	return []string{"Endpoint", "Verdict", "Phases", "Total", "Cert"}
}

func buildDiffHTTPRows(endpoints []DiffHTTPEndpoint, minTLSDays int) ([]ascii.TableRow, []float64, []string, []string) {
	rows := make([]ascii.TableRow, 0, len(endpoints))
	spark := make([]float64, 0, len(endpoints))
	health := make([]string, 0, len(endpoints))
	statuses := make([]string, 0, len(endpoints))
	for i := range endpoints {
		ep := &endpoints[i]
		verdict := firstNonEmpty(ep.StatusText, formatHTTPSStatusText(ep, minTLSDays), strconv.Itoa(ep.StatusCode))
		rows = append(rows, ascii.TableRow{
			Status: ep.Status,
			Cells: []string{
				ep.URL,
				verdict,
				formatHTTPPhases(ep),
				formatHTTPTotal(ep),
				formatCertCell(ep, minTLSDays),
			},
		})
		spark = append(spark, ep.TotalMs)
		health = append(health, ep.Status)
		statuses = append(statuses, ep.Status)
	}
	return rows, spark, health, statuses
}

func formatHTTPPhases(ep *DiffHTTPEndpoint) string {
	if ep == nil || ep.PortClosed {
		return "-/-/-/-"
	}
	if ep.StatusCode == 0 && ep.DNSMs == 0 && ep.TCPMs == 0 && ep.TLSMs == 0 && ep.TTFBMs == 0 {
		return "-/-/-/-"
	}
	dns := strconv.Itoa(int(math.Round(ep.DNSMs)))
	tcp := strconv.Itoa(int(math.Round(ep.TCPMs)))
	tlsPhase := "-"
	if ep.TLSMs > 0 || (ep.TLSVersion != "" && ep.StatusCode > 0) {
		tlsPhase = strconv.Itoa(int(math.Round(ep.TLSMs)))
	}
	ttfb := strconv.Itoa(int(math.Round(ep.TTFBMs)))
	return dns + "/" + tcp + "/" + tlsPhase + "/" + ttfb
}

func formatHTTPTotal(ep *DiffHTTPEndpoint) string {
	if ep == nil || ep.PortClosed || (ep.StatusCode == 0 && ep.TotalMs <= 0) {
		return "-"
	}
	return strconv.Itoa(int(math.Round(ep.TotalMs))) + "ms"
}

func isCertExpired(ep *DiffHTTPEndpoint) bool {
	if ep == nil {
		return false
	}
	return ep.IsExpired || (ep.ExpiresDays != nil && *ep.ExpiresDays < 0)
}

func formatCertCell(ep *DiffHTTPEndpoint, minTLSDays int) string {
	if ep == nil || ep.ChainValid == nil {
		return "n/a"
	}
	if isCertExpired(ep) {
		return "expired"
	}
	if !*ep.ChainValid {
		if ep.ExpiresDays != nil {
			return fmt.Sprintf("invalid (%dd)", *ep.ExpiresDays)
		}
		return "invalid"
	}
	if isTLSExpiringSoon(ep, minTLSDays) {
		return fmt.Sprintf("expiring (%dd)", *ep.ExpiresDays)
	}
	if ep.ExpiresDays != nil {
		return fmt.Sprintf("valid (%dd)", *ep.ExpiresDays)
	}
	return "valid"
}

func isTLSExpiringSoon(ep *DiffHTTPEndpoint, minTLSDays int) bool {
	if ep == nil || isCertExpired(ep) || ep.ExpiresDays == nil {
		return false
	}
	days := *ep.ExpiresDays
	return days <= defaultTLSWarnDays || (minTLSDays > 0 && days < minTLSDays)
}

func formatTLSExpiringDetail(days, minTLSDays int) string {
	if minTLSDays > 0 && days < minTLSDays {
		return fmt.Sprintf("TLS certificate expires in %dd (minimum %dd)", days, minTLSDays)
	}
	return fmt.Sprintf("TLS certificate expires in %dd", days)
}

func isHTTPSRedirect(code int, redirectURL string) bool {
	if code != http.StatusMovedPermanently && code != http.StatusFound && code != http.StatusTemporaryRedirect && code != http.StatusPermanentRedirect {
		return false
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(redirectURL)), "https://")
}

func isConnRefused(detail string) bool {
	low := strings.ToLower(detail)
	return strings.Contains(low, "connection refused") || strings.Contains(low, "actively refused")
}

func isNonTLSHandshakeError(detail string) bool {
	low := strings.ToLower(detail)
	if strings.Contains(low, "x509:") || strings.Contains(low, "certificate") {
		return false
	}
	return strings.Contains(low, "first record does not look like a tls handshake") ||
		strings.Contains(low, "oversized record") ||
		strings.Contains(low, "unexpected message") ||
		strings.Contains(low, "record layer") ||
		strings.HasSuffix(strings.TrimSpace(low), ": eof") ||
		strings.TrimSpace(low) == "eof"
}

func classifyProbeFailure(detail string) string {
	low := strings.ToLower(detail)
	switch {
	case strings.Contains(low, "no such host") || strings.Contains(low, "lookup "):
		return "DNS Failed"
	case strings.Contains(low, "deadline exceeded") || strings.Contains(low, "i/o timeout") || strings.Contains(low, "timed out"):
		return "Timed Out"
	case strings.Contains(low, "blocked by security policy"):
		return "Blocked"
	default:
		return "Failed"
	}
}

func formatHTTPStatusCode(code int, fullStatus string) string {
	if txt := http.StatusText(code); txt != "" {
		return fmt.Sprintf("%d %s", code, txt)
	}
	return firstNonEmpty(strings.TrimSpace(fullStatus), strconv.Itoa(code))
}

func formatHTTPSStatusText(ep *DiffHTTPEndpoint, minTLSDays int) string {
	if ep == nil {
		return ""
	}
	if isCertExpired(ep) {
		return "Certificate Expired"
	}
	if ep.ChainValid != nil && !*ep.ChainValid {
		return "TLS Untrusted"
	}
	if ep.StatusCode == 0 {
		return classifyProbeFailure(ep.Detail)
	}
	if isTLSExpiringSoon(ep, minTLSDays) {
		return "Cert Expiring Soon"
	}
	base := formatHTTPStatusCode(ep.StatusCode, "")
	if ep.TLSVersion != "" {
		return base + " · " + ep.TLSVersion
	}
	return base
}

func classifyHTTPSErrorVerdict(ep *DiffHTTPEndpoint, minTLSDays int) string {
	if isCertExpired(ep) {
		return "Certificate Expired"
	}
	if ep != nil && ep.ChainValid != nil && !*ep.ChainValid {
		return "TLS Untrusted"
	}
	if isTLSExpiringSoon(ep, minTLSDays) {
		return "Cert Expiring Soon"
	}
	return "HTTPS Issue"
}
