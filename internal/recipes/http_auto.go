package recipes

import (
	"context"
	"errors"
	"fmt"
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

const autoModeName = "auto_http_https"

func shouldRunAutoScheme(params *DiffHTTPParams) bool {
	if params == nil || len(params.CompareURLs) > 0 || params.Assertions != nil {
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
	var httpEp, httpsEp DiffHTTPEndpoint
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		httpEp = probeHTTPNoFollow(gctx, httpURL, params.Method, params.Count, customPort, deps)
		return nil
	})
	g.Go(func() error {
		httpsEp = probeHTTPSAutoEndpoint(gctx, httpsURL, params.Method, params.Count, customPort, deps)
		return nil
	})
	_ = g.Wait()

	overall, verdict, protoSummary, summary := finalizeAutoHTTPPair(&httpEp, &httpsEp, target, customPort)
	endpoints := []DiffHTTPEndpoint{httpEp, httpsEp}
	rows, spark, health := buildAutoHTTPRows(endpoints)
	return makeRecipeResult(&cardSpec{
		ToolName: "diff_http", Title: "WEBSITE & TLS", Subtitle: verdict, Target: target,
		Status: overall, Summary: summary, DurationMS: time.Since(started).Milliseconds(),
		Metrics: []ascii.MetricKV{
			{Label: "Protocol", Value: protoSummary},
			{Label: "Verdict", Value: verdict},
			{Label: "Status", Value: overall},
		},
		Headers:     []string{"URL", "Code", "DNS", "TCP", "TLS", "TTFB", "Total", "Cert"},
		Rows:        rows,
		SparkValues: spark, HealthStates: health,
		RawData: DiffHTTPData{
			Mode: autoModeName, Verdict: verdict, ProtocolSummary: protoSummary, Endpoints: endpoints,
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

func probeHTTPSAutoEndpoint(ctx context.Context, rawURL, method string, count int, customPort string, deps Dependencies) DiffHTTPEndpoint {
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
	ep.StatusText = formatHTTPSStatusText(&ep)
	if ep.ChainValid != nil && !*ep.ChainValid && ep.Status == StatusOK {
		ep.Status = StatusWARN
	}
	return ep
}

func finalizeAutoHTTPPair(httpEp, httpsEp *DiffHTTPEndpoint, target, customPort string) (string, string, string, string) {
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
			verdict = classifyHTTPSErrorVerdict(httpsEp)
			summary = firstNonEmpty(httpsEp.Detail, fmt.Sprintf("HTTPS check flagged %s; port %s closed", httpsEp.StatusText, firstNonEmpty(customPort, "80")))
		}
		return httpsEp.Status, verdict, "HTTPS Only", summary
	}
	if httpsEp.PortClosed && httpReachable {
		if redirectsToHTTPS {
			httpEp.Status = StatusWARN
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
	return evaluateDualReachable(httpEp, httpsEp, redirectsToHTTPS, httpReachable, httpsReachable)
}

func evaluateDualReachable(httpEp, httpsEp *DiffHTTPEndpoint, redirectsToHTTPS, httpReachable, httpsReachable bool) (string, string, string, string) {
	if redirectsToHTTPS {
		httpEp.Status = StatusOK
		httpEp.StatusText = fmt.Sprintf("%d → HTTPS", httpEp.StatusCode)
		if httpsEp.Status == StatusOK {
			tlsLabel := firstNonEmpty(httpsEp.TLSVersion, "TLS")
			return StatusOK, "Redirect Verified", "HTTP + HTTPS", fmt.Sprintf("HTTP %d redirects to HTTPS · HTTPS %d (%s)", httpEp.StatusCode, httpsEp.StatusCode, tlsLabel)
		}
		return httpsEp.Status, classifyHTTPSErrorVerdict(httpsEp), "HTTP + HTTPS", firstNonEmpty(httpsEp.Detail, fmt.Sprintf("HTTP redirects to HTTPS, but HTTPS check reported %s", httpsEp.StatusText))
	}
	if httpsReachable && httpReachable {
		if httpEp.StatusCode < 500 {
			httpEp.Status = StatusWARN
		}
		msg := fmt.Sprintf("Unencrypted HTTP (%d) does not redirect to HTTPS", httpEp.StatusCode)
		httpEp.Detail = joinDetail(httpEp.Detail, msg)
		if httpsEp.Status == StatusFAIL {
			return StatusFAIL, classifyHTTPSErrorVerdict(httpsEp), "HTTP + HTTPS", firstNonEmpty(httpsEp.Detail, fmt.Sprintf("HTTPS check reported %s; %s", httpsEp.StatusText, msg))
		}
		if httpsEp.Status == StatusWARN {
			return StatusWARN, classifyHTTPSErrorVerdict(httpsEp), "HTTP + HTTPS", firstNonEmpty(joinDetail(httpsEp.Detail, msg), fmt.Sprintf("HTTPS check reported %s; %s", httpsEp.StatusText, msg))
		}
		return StatusWARN, "No HTTPS Redirect", "HTTP + HTTPS", fmt.Sprintf("HTTPS %d healthy, but HTTP %d does not redirect to HTTPS", httpsEp.StatusCode, httpEp.StatusCode)
	}
	overall := worstStatus(httpEp.Status, httpsEp.Status)
	return overall, "Partial Connectivity", "HTTP + HTTPS", firstNonEmpty(joinDetail(httpEp.Detail, httpsEp.Detail), "One protocol probe failed")
}

func buildAutoHTTPRows(endpoints []DiffHTTPEndpoint) ([]ascii.TableRow, []float64, []string) {
	rows := make([]ascii.TableRow, 0, len(endpoints))
	spark := make([]float64, 0, len(endpoints))
	health := make([]string, 0, len(endpoints))
	for i := range endpoints {
		ep := &endpoints[i]
		codeText := firstNonEmpty(ep.StatusText, strconv.Itoa(ep.StatusCode))
		certText := "n/a"
		if ep.ChainValid != nil {
			days := 0
			if ep.ExpiresDays != nil {
				days = *ep.ExpiresDays
			}
			certText = fmt.Sprintf("valid=%v(%dd)", *ep.ChainValid, days)
		}
		rows = append(rows, ascii.TableRow{
			Status: ep.Status,
			Cells: []string{
				ep.URL, codeText, fmt.Sprintf("%.1f", ep.DNSMs), fmt.Sprintf("%.1f", ep.TCPMs),
				fmt.Sprintf("%.1f", ep.TLSMs), fmt.Sprintf("%.1f", ep.TTFBMs), fmt.Sprintf("%.1f", ep.TotalMs), certText,
			},
		})
		spark, health = append(spark, ep.TotalMs), append(health, ep.Status)
	}
	return rows, spark, health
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

func formatHTTPSStatusText(ep *DiffHTTPEndpoint) string {
	if ep.StatusCode == 0 {
		if ep.ChainValid != nil && !*ep.ChainValid {
			return "TLS Cert Invalid"
		}
		return classifyProbeFailure(ep.Detail)
	}
	base := formatHTTPStatusCode(ep.StatusCode, "")
	if ep.ExpiresDays != nil && *ep.ExpiresDays < 0 {
		return fmt.Sprintf("%s · Cert Expired", base)
	}
	if ep.ChainValid != nil && !*ep.ChainValid {
		return fmt.Sprintf("%s · Untrusted Cert", base)
	}
	if ep.TLSVersion != "" {
		return base + " · " + ep.TLSVersion
	}
	return base
}

func classifyHTTPSErrorVerdict(ep *DiffHTTPEndpoint) string {
	if ep.ExpiresDays != nil && *ep.ExpiresDays < 0 {
		return "Certificate Expired"
	}
	if ep.ChainValid != nil && !*ep.ChainValid {
		return "TLS Untrusted"
	}
	return "HTTPS Issue"
}
