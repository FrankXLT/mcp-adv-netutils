package http_ping

import (
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxAssertionBodyBytes = 256 * 1024
	maxBodyRegexLen       = 256
)

// HTTPAssertions defines optional response assertions for HTTP ping probes.
type HTTPAssertions struct {
	ExpectedStatus string `json:"expected_status,omitempty"`
	MinTLSDays     int    `json:"min_tls_days,omitempty"`
	BodyContains   string `json:"body_contains,omitempty"`
	BodyRegex      string `json:"body_regex,omitempty"`

	compiledBodyRe *regexp.Regexp
}

// AssertionCheck represents the evaluation outcome of one assertion rule.
type AssertionCheck struct {
	Name     string `json:"name"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	Passed   bool   `json:"passed"`
	Detail   string `json:"detail,omitempty"`
}

// AssertionReport summarizes evaluated assertions for a single HTTP ping probe.
type AssertionReport struct {
	Passed        bool             `json:"passed"`
	FailedCount   int              `json:"failed_count"`
	TLSExpiryDays *int             `json:"tls_expiry_days,omitempty"`
	Checks        []AssertionCheck `json:"checks"`
	Summary       string           `json:"summary,omitempty"`
}

type statusRange struct {
	low, high int
}

func (a *HTTPAssertions) needsBody() bool {
	return a != nil && (a.BodyContains != "" || a.BodyRegex != "")
}

// ValidateAssertions validates assertion parameters before executing probes.
func ValidateAssertions(a *HTTPAssertions) error {
	if a == nil {
		return nil
	}
	_, err := prepareAssertions(a)
	return err
}

func prepareAssertions(a *HTTPAssertions) (*HTTPAssertions, error) {
	if a == nil {
		return nil, errors.New("assertions must not be nil")
	}
	if strings.TrimSpace(a.ExpectedStatus) != "" {
		if _, err := parseStatusRanges(a.ExpectedStatus); err != nil {
			return nil, err
		}
	}
	if a.MinTLSDays < 0 {
		return nil, fmt.Errorf("min_tls_days must be >= 0, got %d", a.MinTLSDays)
	}
	cp := *a
	if cp.BodyRegex != "" {
		re, err := compileBodyRegex(cp.BodyRegex)
		if err != nil {
			return nil, err
		}
		cp.compiledBodyRe = re
	}
	return &cp, nil
}

// EvaluateAssertions checks HTTP status, TLS certificate days remaining, and bounded body content.
func EvaluateAssertions(
	a *HTTPAssertions, statusCode int, bodyPrefix []byte, tlsState *tls.ConnectionState, now time.Time,
) *AssertionReport {
	if a == nil {
		return nil
	}

	tlsDays := extractTLSExpiryDays(tlsState, now)
	report := &AssertionReport{Passed: true, TLSExpiryDays: tlsDays, Checks: make([]AssertionCheck, 0, 4)}

	if expected := strings.TrimSpace(a.ExpectedStatus); expected != "" {
		report.Checks = append(report.Checks, evalStatusCheck(expected, statusCode))
	}
	if a.MinTLSDays > 0 {
		report.Checks = append(report.Checks, evalTLSCheck(a.MinTLSDays, tlsDays))
	}
	if a.BodyContains != "" {
		passed := strings.Contains(string(bodyPrefix), a.BodyContains)
		report.Checks = append(report.Checks, bodyCheckResult("body_contains", a.BodyContains, passed, len(bodyPrefix),
			fmt.Sprintf("response body prefix (%d bytes) missing %q", len(bodyPrefix), a.BodyContains)))
	}
	if a.BodyRegex != "" {
		report.Checks = append(report.Checks, evalBodyRegexCheck(a.BodyRegex, a.compiledBodyRe, bodyPrefix))
	}

	summarizeReport(report)
	return report
}

func compileBodyRegex(pattern string) (*regexp.Regexp, error) {
	if len(pattern) > maxBodyRegexLen {
		return nil, fmt.Errorf("body_regex exceeds maximum length of %d bytes", maxBodyRegexLen)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("invalid body_regex: %w", err)
	}
	return re, nil
}

func evalStatusCheck(expected string, statusCode int) AssertionCheck {
	actual := strconv.Itoa(statusCode)
	ranges, err := parseStatusRanges(expected)
	if err != nil {
		return AssertionCheck{Name: "expected_status", Expected: expected, Actual: actual, Detail: err.Error()}
	}
	for _, r := range ranges {
		if statusCode >= r.low && statusCode <= r.high {
			return AssertionCheck{Name: "expected_status", Expected: expected, Actual: actual, Passed: true}
		}
	}
	return AssertionCheck{
		Name: "expected_status", Expected: expected, Actual: actual,
		Detail: fmt.Sprintf("status %d did not match %s", statusCode, expected),
	}
}

func evalTLSCheck(minDays int, tlsDays *int) AssertionCheck {
	expected := fmt.Sprintf(">= %d", minDays)
	if tlsDays == nil {
		return AssertionCheck{Name: "min_tls_days", Expected: expected, Actual: "none", Detail: "no TLS peer certificate available"}
	}
	passed := *tlsDays >= minDays
	detail := ""
	if !passed {
		detail = fmt.Sprintf("TLS certificate expires in %d days (minimum %d)", *tlsDays, minDays)
	}
	return AssertionCheck{Name: "min_tls_days", Expected: expected, Actual: strconv.Itoa(*tlsDays), Passed: passed, Detail: detail}
}

func evalBodyRegexCheck(pattern string, compiled *regexp.Regexp, bodyPrefix []byte) AssertionCheck {
	re := compiled
	if re == nil {
		var err error
		re, err = compileBodyRegex(pattern)
		if err != nil {
			return AssertionCheck{Name: "body_regex", Expected: pattern, Actual: "invalid", Detail: err.Error()}
		}
	}
	return bodyCheckResult("body_regex", pattern, re.Match(bodyPrefix), len(bodyPrefix),
		fmt.Sprintf("response body prefix (%d bytes) did not match /%s/", len(bodyPrefix), pattern))
}

func bodyCheckResult(name, expected string, passed bool, bodyLen int, failDetail string) AssertionCheck {
	if passed {
		return AssertionCheck{Name: name, Expected: expected, Actual: "matched", Passed: true}
	}
	return AssertionCheck{
		Name: name, Expected: expected,
		Actual: fmt.Sprintf("no match in %d bytes", bodyLen), Detail: failDetail,
	}
}

func summarizeReport(report *AssertionReport) {
	var failed []string
	for _, c := range report.Checks {
		if !c.Passed {
			report.FailedCount++
			failed = append(failed, c.Detail)
		}
	}
	report.Passed = report.FailedCount == 0
	if report.Passed {
		report.Summary = fmt.Sprintf("all %d assertion(s) passed", len(report.Checks))
		return
	}
	report.Summary = fmt.Sprintf("%d of %d assertion(s) failed: %s",
		report.FailedCount, len(report.Checks), strings.Join(failed, "; "))
}

func parseStatusRanges(raw string) ([]statusRange, error) {
	parts := strings.Split(raw, ",")
	ranges := make([]statusRange, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			return nil, fmt.Errorf("invalid expected_status %q: empty token", raw)
		}
		if lowStr, highStr, isRange := strings.Cut(token, "-"); isRange {
			low, err := parseStatusCode(lowStr)
			if err != nil {
				return nil, fmt.Errorf("invalid expected_status range %q: %w", token, err)
			}
			high, err := parseStatusCode(highStr)
			if err != nil {
				return nil, fmt.Errorf("invalid expected_status range %q: %w", token, err)
			}
			if low > high {
				return nil, fmt.Errorf("invalid expected_status range %q: start > end", token)
			}
			ranges = append(ranges, statusRange{low: low, high: high})
			continue
		}
		code, err := parseStatusCode(token)
		if err != nil {
			return nil, fmt.Errorf("invalid expected_status %q: %w", token, err)
		}
		ranges = append(ranges, statusRange{low: code, high: code})
	}
	return ranges, nil
}

func parseStatusCode(raw string) (int, error) {
	code, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || code < 100 || code > 599 {
		return 0, fmt.Errorf("status code %q must be between 100 and 599", raw)
	}
	return code, nil
}

func extractTLSExpiryDays(tlsState *tls.ConnectionState, now time.Time) *int {
	if tlsState == nil || len(tlsState.PeerCertificates) == 0 || tlsState.PeerCertificates[0] == nil {
		return nil
	}
	days := int(math.Floor(tlsState.PeerCertificates[0].NotAfter.Sub(now).Hours() / 24.0))
	return &days
}
