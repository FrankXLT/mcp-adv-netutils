package http_ping

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	resp "github.com/FrankXLT/mcp-adv-netutils/internal/response"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/utils"
	"github.com/mark3labs/mcp-go/mcp"
)

// Config holds HTTP ping configuration.
type Config struct {
	Timeout   time.Duration
	Count     int
	Guard     *security.TargetGuard
	TLSConfig *tls.Config
}

// HTTPPingParams represents the parameters for HTTP ping operations.
type HTTPPingParams struct {
	URL        string          `json:"url"`
	Method     string          `json:"method"`
	Count      *int            `json:"count"`
	Assertions *HTTPAssertions `json:"assertions,omitempty"`
}

// HTTPPingResult represents the result of a single HTTP ping.
type HTTPPingResult struct {
	Sequence        int              `json:"sequence"`
	Method          string           `json:"method"`
	URL             string           `json:"url"`
	StatusCode      int              `json:"status_code"`
	Status          string           `json:"status"`
	DNSTime         float64          `json:"dns_time_ms"`
	ConnTime        float64          `json:"connect_time_ms"`
	TLSTime         float64          `json:"tls_time_ms"`
	TTFBTime        float64          `json:"ttfb_time_ms"`
	TotalTime       float64          `json:"total_time_ms"`
	TLSExpiryDays   *int             `json:"tls_expiry_days,omitempty"`
	AssertionPassed *bool            `json:"assertion_passed,omitempty"`
	Assertions      *AssertionReport `json:"assertions,omitempty"`
	Success         bool             `json:"success"`
	FailureReason   string           `json:"failure_reason,omitempty"`
	Error           string           `json:"error,omitempty"`
	OneLiner        string           `json:"one_liner"`
}

// HTTPPingResponse represents the complete HTTP ping response.
type HTTPPingResponse struct {
	Target          string           `json:"target"`
	Method          string           `json:"method"`
	RequestsSent    int              `json:"requests_sent"`
	SuccessCount    int              `json:"success_count"`
	FailureCount    int              `json:"failure_count"`
	TLSExpiryDays   *int             `json:"tls_expiry_days,omitempty"`
	AssertionPassed *bool            `json:"assertion_passed,omitempty"`
	Assertions      *AssertionReport `json:"assertions,omitempty"`
	FailureReason   string           `json:"failure_reason,omitempty"`
	Results         []HTTPPingResult `json:"results"`
	AvgDNSTime      float64          `json:"avg_dns_time_ms"`
	AvgConnTime     float64          `json:"avg_connect_time_ms"`
	AvgTLSTime      float64          `json:"avg_tls_time_ms"`
	AvgTTFBTime     float64          `json:"avg_ttfb_time_ms"`
	AvgTotalTime    float64          `json:"avg_total_time_ms"`
	Timestamp       string           `json:"timestamp"`
}

type timingStats struct {
	totalDNS, totalConn, totalTLS, totalTTFB, totalTotal float64
	count                                                int
}

type traceTimings struct {
	mu                                    sync.Mutex
	dnsStart, dnsEnd, connStart, connEnd  time.Time
	tlsStart, tlsEnd, reqStart, respStart time.Time
}

const (
	defaultTimeout    = 10 * time.Second
	defaultCount      = 1
	maxRedirects      = 10
	maxBodyDrainBytes = 1 << 20
	interRequestDelay = time.Second
	httpPingUserAgent = "mcp-netutils/http_ping"
)

// HandleHTTPPing performs HTTP ping operations to test connectivity to a HTTP endpoint.
//
//nolint:gocritic // Exported handler mirrors mcp-go ToolHandlerFunc value parameter.
func HandleHTTPPing(ctx context.Context, request mcp.CallToolRequest, config *Config) (*mcp.CallToolResult, error) {
	var params HTTPPingParams
	if err := request.BindArguments(&params); err != nil {
		return nil, fmt.Errorf("failed to parse tool input: %w", utils.ParseJSONUnmarshalError(err))
	}

	httpResponse, err := Execute(ctx, params, config)
	if err != nil {
		return nil, fmt.Errorf("HTTP ping failed: %w", err)
	}

	// Use the response package to handle JSON encoding and MCP tool result creation
	toolResult, err := resp.JSON(httpResponse)
	if err != nil {
		return nil, fmt.Errorf("encode HTTP ping response: %w", err)
	}
	return toolResult, nil
}

// Execute validates parameters and performs the HTTP ping operation.
func Execute(ctx context.Context, params HTTPPingParams, cfg *Config) (*HTTPPingResponse, error) {
	if ctx == nil {
		return nil, errors.New("context must not be nil")
	}

	parsedURL, err := parseAndValidateURL(params.URL)
	if err != nil {
		return nil, err
	}

	method, err := normalizeAndValidateMethod(params.Method)
	if err != nil {
		return nil, err
	}

	var assertions *HTTPAssertions
	if params.Assertions != nil {
		if assertions, err = prepareAssertions(params.Assertions); err != nil {
			return nil, fmt.Errorf("invalid assertions: %w", err)
		}
	}

	timeout, count, guard, tlsConfig := resolveConfig(cfg, params.Count)
	if guard == nil {
		if guard, err = security.NewTargetGuard(nil, nil); err != nil {
			return nil, fmt.Errorf("failed to initialize target guard: %w", err)
		}
	}

	// Create context with timeout
	ctxWithTimeout, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if _, err := guard.ValidateHostOrIP(ctxWithTimeout, parsedURL.Hostname()); err != nil {
		return nil, fmt.Errorf("target blocked by security policy: %w", err)
	}

	return performHTTPPing(ctxWithTimeout, method, parsedURL, count, timeout, guard, tlsConfig, assertions), nil
}

func parseAndValidateURL(rawURL string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("parameter \"url\" is required")
	}

	if !strings.Contains(trimmed, "://") {
		if addr, err := netip.ParseAddr(trimmed); err == nil && addr.Is6() {
			trimmed = "[" + trimmed + "]"
		}
		trimmed = "https://" + trimmed
	}
	parsedURL, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}

	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme: %s", parsedURL.Scheme)
	}

	if parsedURL.Hostname() == "" {
		return nil, errors.New("invalid URL: missing host")
	}

	return parsedURL, nil
}

func normalizeAndValidateMethod(rawMethod string) (string, error) {
	method := strings.ToUpper(strings.TrimSpace(rawMethod))
	if method == "" {
		return http.MethodGet, nil
	}

	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete,
		http.MethodHead, http.MethodOptions, http.MethodPatch:
		return method, nil
	default:
		return "", fmt.Errorf("unsupported HTTP method: %s", method)
	}
}

func resolveConfig(cfg *Config, paramCount *int) (time.Duration, int, *security.TargetGuard, *tls.Config) {
	timeout, count := defaultTimeout, defaultCount
	var guard *security.TargetGuard
	var tlsConfig *tls.Config

	if cfg != nil {
		if cfg.Timeout > 0 {
			timeout = cfg.Timeout
		}
		if cfg.Count > 0 {
			count = cfg.Count
		}
		guard = cfg.Guard
		tlsConfig = cfg.TLSConfig
	}

	if paramCount != nil && *paramCount > 0 {
		count = *paramCount
	}

	return timeout, count, guard, tlsConfig
}

// performHTTPPing executes the actual HTTP ping operation.
func performHTTPPing(
	ctx context.Context, method string, parsedURL *url.URL, count int, timeout time.Duration,
	guard *security.TargetGuard, tlsConfig *tls.Config, assertions *HTTPAssertions,
) *HTTPPingResponse {
	cleanTarget := cleanURLString(parsedURL)

	response := &HTTPPingResponse{
		Target:    cleanTarget,
		Method:    method,
		Results:   make([]HTTPPingResult, 0, count),
		Timestamp: time.Now().Format(time.RFC3339),
	}

	transport := &http.Transport{
		DisableKeepAlives: true, // Ensure fresh connections for accurate timing
		Proxy:             nil,
		DialContext:       guard.DialContext,
		TLSClientConfig:   tlsConfig,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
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
		},
	}

	var stats timingStats

pingLoop:
	for i := 0; i < count; i++ {
		select {
		case <-ctx.Done():
			break pingLoop
		default:
		}

		result := performSingleHTTPPing(ctx, client, method, parsedURL, cleanTarget, i+1, assertions)
		response.Results = append(response.Results, result)
		recordResultSummary(response, &stats, &result)

		// Wait between requests (except for the last one)
		if i < count-1 {
			timer := time.NewTimer(interRequestDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				break pingLoop
			case <-timer.C:
			}
		}
	}

	response.RequestsSent = len(response.Results)
	finalizeResponseAssertions(response, assertions)
	calculateAverages(response, &stats)

	return response
}

func recordResultSummary(response *HTTPPingResponse, stats *timingStats, result *HTTPPingResult) {
	if result.Success {
		response.SuccessCount++
		updateTimingStats(stats, result)
	} else {
		response.FailureCount++
		if response.FailureReason == "" {
			response.FailureReason = result.FailureReason
		}
	}
	if result.TLSExpiryDays != nil {
		response.TLSExpiryDays = result.TLSExpiryDays
	}
	if result.Assertions != nil {
		response.Assertions = result.Assertions
	}
}

func finalizeResponseAssertions(response *HTTPPingResponse, assertions *HTTPAssertions) {
	if assertions == nil || response.RequestsSent == 0 {
		return
	}
	allPassed := true
	for i := range response.Results {
		r := &response.Results[i]
		if r.AssertionPassed == nil || !*r.AssertionPassed {
			allPassed = false
			break
		}
	}
	response.AssertionPassed = &allPassed
}

func cleanURLString(u *url.URL) string {
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

// performSingleHTTPPing performs a single HTTP ping request.
func performSingleHTTPPing(
	ctx context.Context,
	client *http.Client,
	method string,
	parsedURL *url.URL,
	cleanTarget string,
	sequence int,
	assertions *HTTPAssertions,
) HTTPPingResult {
	result := HTTPPingResult{Sequence: sequence, Method: method, URL: cleanTarget}

	timings, trace := newTraceTimings()
	reqCtx := httptrace.WithClientTrace(ctx, trace)
	req, err := http.NewRequestWithContext(reqCtx, method, parsedURL.String(), http.NoBody)
	if err != nil {
		result.Error = fmt.Sprintf("failed to create request: %v", err)
		result.FailureReason = result.Error
		result.OneLiner = fmt.Sprintf("%s %s ERROR | %s", method, cleanTarget, result.Error)
		return result
	}

	req.Header.Set("User-Agent", httpPingUserAgent)
	startTime := time.Now()

	httpResp, err := client.Do(req)
	if err != nil {
		result.TotalTime = durationToMillis(time.Since(startTime))
		result.Error = fmt.Sprintf("request failed: %v", err)
		result.FailureReason = result.Error
		result.OneLiner = fmt.Sprintf("%s %s ERROR | total=%.2fms | %s", method, cleanTarget, result.TotalTime, result.Error)
		return result
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(httpResp.Body, maxBodyDrainBytes))
		_ = httpResp.Body.Close()
	}()

	endTime := time.Now()
	result.TotalTime = durationToMillis(endTime.Sub(startTime))
	result.StatusCode = httpResp.StatusCode
	result.Status = httpResp.Status
	timings.applyToResult(&result)

	var bodyPrefix []byte
	if assertions.needsBody() {
		bodyPrefix, err = io.ReadAll(io.LimitReader(httpResp.Body, maxAssertionBodyBytes))
		if err != nil {
			result.Error = fmt.Sprintf("failed to read response body: %v", err)
			result.FailureReason = result.Error
			result.OneLiner = fmt.Sprintf("%s %s ERROR | total=%.2fms | %s", method, cleanTarget, result.TotalTime, result.Error)
			return result
		}
	}

	applyProbeOutcome(&result, httpResp, bodyPrefix, assertions)

	var tlsInfo string
	if parsedURL.Scheme == "https" {
		tlsInfo = fmt.Sprintf("tls=%.2fms ", result.TLSTime)
	}
	result.OneLiner = fmt.Sprintf("%s %s %d %s | dns=%.2fms conn=%.2fms %sttfb=%.2fms total=%.2fms",
		method, cleanTarget, result.StatusCode, http.StatusText(result.StatusCode),
		result.DNSTime, result.ConnTime, tlsInfo, result.TTFBTime, result.TotalTime)

	return result
}

func applyProbeOutcome(result *HTTPPingResult, httpResp *http.Response, bodyPrefix []byte, assertions *HTTPAssertions) {
	now := time.Now().UTC()
	result.TLSExpiryDays = extractTLSExpiryDays(httpResp.TLS, now)
	statusOK := httpResp.StatusCode >= 200 && httpResp.StatusCode < 400
	if assertions == nil {
		result.Success = statusOK
		if !result.Success {
			result.FailureReason = fmt.Sprintf("unexpected HTTP status %d", httpResp.StatusCode)
		}
		return
	}

	report := EvaluateAssertions(assertions, httpResp.StatusCode, bodyPrefix, httpResp.TLS, now)
	result.Assertions = report
	passed := report.Passed
	result.AssertionPassed = &passed
	if strings.TrimSpace(assertions.ExpectedStatus) != "" {
		result.Success = report.Passed
	} else {
		result.Success = statusOK && report.Passed
	}
	if !report.Passed {
		result.Error = report.Summary
		result.FailureReason = report.Summary
	} else if !result.Success {
		result.FailureReason = fmt.Sprintf("unexpected HTTP status %d", httpResp.StatusCode)
	}
}

func newTraceTimings() (*traceTimings, *httptrace.ClientTrace) {
	t := &traceTimings{}
	set := func(dst *time.Time) {
		t.mu.Lock()
		*dst = time.Now()
		t.mu.Unlock()
	}
	trace := &httptrace.ClientTrace{
		DNSStart:             func(_ httptrace.DNSStartInfo) { set(&t.dnsStart) },
		DNSDone:              func(_ httptrace.DNSDoneInfo) { set(&t.dnsEnd) },
		ConnectStart:         func(_, _ string) { set(&t.connStart) },
		ConnectDone:          func(_, _ string, _ error) { set(&t.connEnd) },
		TLSHandshakeStart:    func() { set(&t.tlsStart) },
		TLSHandshakeDone:     func(_ tls.ConnectionState, _ error) { set(&t.tlsEnd) },
		WroteRequest:         func(_ httptrace.WroteRequestInfo) { set(&t.reqStart) },
		GotFirstResponseByte: func() { set(&t.respStart) },
	}
	return t, trace
}

func (t *traceTimings) applyToResult(result *HTTPPingResult) {
	ms := func(start, end time.Time) float64 {
		if start.IsZero() || end.IsZero() || end.Before(start) {
			return 0
		}
		return durationToMillis(end.Sub(start))
	}
	t.mu.Lock()
	result.DNSTime = ms(t.dnsStart, t.dnsEnd)
	result.ConnTime = ms(t.connStart, t.connEnd)
	result.TLSTime = ms(t.tlsStart, t.tlsEnd)
	result.TTFBTime = ms(t.reqStart, t.respStart)
	t.mu.Unlock()
}

func durationToMillis(d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(d.Microseconds()) / 1000.0
}

func updateTimingStats(stats *timingStats, result *HTTPPingResult) {
	stats.totalDNS += result.DNSTime
	stats.totalConn += result.ConnTime
	stats.totalTLS += result.TLSTime
	stats.totalTTFB += result.TTFBTime
	stats.totalTotal += result.TotalTime
	stats.count++
}

func calculateAverages(response *HTTPPingResponse, stats *timingStats) {
	if stats.count == 0 {
		return
	}
	n := float64(stats.count)
	response.AvgDNSTime = stats.totalDNS / n
	response.AvgConnTime = stats.totalConn / n
	response.AvgTLSTime = stats.totalTLS / n
	response.AvgTTFBTime = stats.totalTTFB / n
	response.AvgTotalTime = stats.totalTotal / n
}
