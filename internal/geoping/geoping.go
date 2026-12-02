package geoping

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
)

// Config holds Globalping client, timeout, and security guard configuration.
type Config struct {
	BaseURL, Token        string
	Timeout, PollInterval time.Duration
	Guard                 *security.TargetGuard
	HTTPClient            *http.Client
}

// Params defines input parameters for a regional Globalping measurement.
type Params struct {
	Target     string   `json:"target"`
	Type       string   `json:"type,omitempty"`
	Region     string   `json:"region,omitempty"`
	Locations  []string `json:"locations,omitempty"`
	Limit      int      `json:"limit,omitempty"`
	Protocol   string   `json:"protocol,omitempty"`
	Port       int      `json:"port,omitempty"`
	RecordType string   `json:"record_type,omitempty"`
	Path       string   `json:"path,omitempty"`
}

// TraceHopSummary summarizes a single traceroute hop from a remote probe.
type TraceHopSummary struct {
	Hop      int     `json:"hop"`
	Host     string  `json:"host,omitempty"`
	Address  string  `json:"address,omitempty"`
	AvgRTTMS float64 `json:"avg_rtt_ms,omitempty"`
	LossPct  float64 `json:"loss_pct,omitempty"`
}

// ProbeResult captures measurement metrics from a single Globalping probe.
type ProbeResult struct {
	Region     string            `json:"region"`
	Country    string            `json:"country"`
	City       string            `json:"city,omitempty"`
	ASN        int               `json:"asn,omitempty"`
	Network    string            `json:"network,omitempty"`
	Status     string            `json:"status"`
	AvgRTTMS   float64           `json:"avg_rtt_ms,omitempty"`
	MinRTTMS   float64           `json:"min_rtt_ms,omitempty"`
	MaxRTTMS   float64           `json:"max_rtt_ms,omitempty"`
	LossPct    float64           `json:"loss_pct,omitempty"`
	HTTPStatus int               `json:"http_status,omitempty"`
	TTFBMS     float64           `json:"ttfb_ms,omitempty"`
	DNSAnswers []string          `json:"dns_answers,omitempty"`
	Hops       []TraceHopSummary `json:"hops,omitempty"`
	Summary    string            `json:"summary"`
	Error      string            `json:"error,omitempty"`
}

// Result aggregates Globalping probe measurements across regions.
type Result struct {
	Target         string        `json:"target"`
	Type           string        `json:"type"`
	Region         string        `json:"region"`
	ProbeCount     int           `json:"probe_count"`
	ReachableCount int           `json:"reachable_count"`
	AvgRTTMS       float64       `json:"avg_rtt_ms,omitempty"`
	MinRTTMS       float64       `json:"min_rtt_ms,omitempty"`
	MaxRTTMS       float64       `json:"max_rtt_ms,omitempty"`
	Status         string        `json:"status"`
	MeasurementID  string        `json:"measurement_id"`
	Authenticated  bool          `json:"authenticated"`
	Probes         []ProbeResult `json:"probes"`
	Notes          []string      `json:"notes,omitempty"`
	DurationMS     int64         `json:"duration_ms"`
}

type measResp struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Results []struct {
		Probe  map[string]any `json:"probe"`
		Result probeOut       `json:"result"`
	} `json:"results"`
}

type probeOut struct {
	Status         string             `json:"status"`
	RawOutput      string             `json:"rawOutput"`
	StatusCode     int                `json:"statusCode"`
	StatusCodeName string             `json:"statusCodeName"`
	Timings        json.RawMessage    `json:"timings"`
	Stats          map[string]float64 `json:"stats"`
	Answers        []map[string]any   `json:"answers"`
	Hops           []struct {
		ResolvedHostname string               `json:"resolvedHostname"`
		ResolvedAddress  string               `json:"resolvedAddress"`
		Timings          []map[string]float64 `json:"timings"`
	} `json:"hops"`
}

var (
	// ErrRateLimited indicates the Globalping API returned HTTP 429.
	ErrRateLimited = errors.New("globalping API rate limit exceeded")
	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	asnTokenRe     = regexp.MustCompile(`(?i)^AS(\d+)$`)
	worldLocs      = []map[string]any{{"magic": "North America"}, {"magic": "Europe"}, {"magic": "Asia"}, {"magic": "South America"}, {"magic": "Oceania"}}
)

// Execute validates target safety, dispatches a Globalping measurement, polls for completion,
// and returns an aggregated regional Result.
//
//nolint:gocritic // Exported API signature passes Params by value for ergonomic callers.
func Execute(ctx context.Context, params Params, cfg *Config) (*Result, error) {
	if ctx == nil {
		return nil, errors.New("context must not be nil")
	}
	if cfg == nil {
		cfg = &Config{}
	}
	baseURL := strings.TrimRight(cmp.Or(strings.TrimSpace(cfg.BaseURL), "https://api.globalping.io/v1"), "/")
	if u, err := url.Parse(baseURL); err != nil || u.Scheme == "" || u.Host == "" {
		return nil, errors.New("invalid BaseURL")
	}
	token, timeout, poll, guard, client := strings.TrimSpace(cfg.Token), cmp.Or(cfg.Timeout, 20*time.Second), cmp.Or(cfg.PollInterval, 350*time.Millisecond), cfg.Guard, cfg.HTTPClient
	if guard == nil {
		var err error
		if guard, err = security.NewTargetGuard(nil, nil); err != nil {
			return nil, fmt.Errorf("failed to initialize target guard: %w", err)
		}
	}
	if client == nil {
		tr := &http.Transport{DialContext: guard.DialContext}
		defer tr.CloseIdleConnections()
		client = &http.Client{Timeout: timeout, Transport: tr}
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	mType, target, payload, regionLabel, err := prepareMeasurement(execCtx, guard, &params)
	if err != nil {
		return nil, err
	}
	start, created := time.Now(), measResp{}
	if err := doJSON(execCtx, client, token, http.MethodPost, baseURL+"/measurements", payload, &created); err != nil {
		return nil, err
	}
	if strings.TrimSpace(created.ID) == "" {
		return nil, errors.New("globalping API error: missing measurement ID in response")
	}
	var raw measResp
	for ep := baseURL + "/measurements/" + url.PathEscape(created.ID); ; {
		if err := doJSON(execCtx, client, token, http.MethodGet, ep, nil, &raw); err != nil {
			return nil, err
		}
		if !strings.EqualFold(raw.Status, "in-progress") {
			break
		}
		timer := time.NewTimer(poll)
		select {
		case <-execCtx.Done():
			timer.Stop()
			return nil, fmt.Errorf("globalping measurement %s cancelled: %w", created.ID, execCtx.Err())
		case <-timer.C:
		}
	}
	str := func(m map[string]any, k string) string { v, _ := m[k].(string); return v }
	probes, reachable, rttCount, warnOrFail, rttSum, minRTT, maxRTT := make([]ProbeResult, 0, len(raw.Results)), 0, 0, false, 0.0, 0.0, 0.0
	for i := range raw.Results {
		pm := &raw.Results[i]
		asn, _ := pm.Probe["asn"].(float64)
		pr := ProbeResult{Region: cmp.Or(str(pm.Probe, "region"), str(pm.Probe, "continent")), Country: str(pm.Probe, "country"), City: str(pm.Probe, "city"), ASN: int(asn), Network: str(pm.Probe, "network"), Status: "FAIL"}
		populateProbe(mType, &pr, &pm.Result)
		probes = append(probes, pr)
		if pr.Status != "FAIL" {
			reachable++
		}
		warnOrFail = warnOrFail || pr.Status != "OK"
		if pr.AvgRTTMS > 0 {
			rttSum, rttCount = rttSum+pr.AvgRTTMS, rttCount+1
		}
		if pr.MinRTTMS > 0 && (minRTT == 0 || pr.MinRTTMS < minRTT) {
			minRTT = pr.MinRTTMS
		}
		maxRTT = max(maxRTT, pr.MaxRTTMS)
	}
	var notes []string
	if len(probes) == 0 {
		notes = []string{"no probes returned results"}
	}
	return &Result{
		Target: target, Type: mType, Region: regionLabel, ProbeCount: len(probes), ReachableCount: reachable,
		AvgRTTMS: roundMS(rttSum / float64(max(rttCount, 1))), MinRTTMS: roundMS(minRTT), MaxRTTMS: roundMS(maxRTT),
		Status:        status3(len(probes) == 0 || reachable == 0, reachable < len(probes) || warnOrFail),
		MeasurementID: created.ID, Authenticated: token != "", Probes: probes, Notes: notes, DurationMS: time.Since(start).Milliseconds(),
	}, nil
}

func prepareMeasurement(ctx context.Context, guard *security.TargetGuard, p *Params) (string, string, map[string]any, string, error) {
	mType := cmp.Or(strings.ToLower(strings.TrimSpace(p.Type)), "ping")
	if mType != "ping" && mType != "http" && mType != "dns" && mType != "traceroute" {
		return "", "", nil, "", fmt.Errorf("unsupported measurement type %q", p.Type)
	}
	proto, path, port, rawTarget := strings.TrimSpace(p.Protocol), strings.TrimSpace(p.Path), p.Port, strings.TrimSpace(p.Target)
	opts := map[string]any{}
	if mType == "http" {
		if rawTarget != "" && !strings.Contains(rawTarget, "://") {
			if addr, err := netip.ParseAddr(rawTarget); err == nil && addr.Is6() {
				rawTarget = "[" + rawTarget + "]"
			}
			rawTarget = "https://" + rawTarget
		}
		u, uErr := url.Parse(rawTarget)
		if uErr != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return "", "", nil, "", errors.New("invalid HTTP/HTTPS target URL")
		}
		rawTarget, proto = u.Hostname(), cmp.Or(proto, strings.ToUpper(u.Scheme))
		if port <= 0 && u.Port() != "" {
			if port, uErr = strconv.Atoi(u.Port()); uErr != nil || port <= 0 || port > 65535 {
				return "", "", nil, "", fmt.Errorf("invalid URL port %q", u.Port())
			}
		}
		if path = cmp.Or(path, u.RequestURI()); path != "" && (path != "/" || u.Path != "" || u.RawQuery != "") {
			opts["request"] = map[string]string{"method": http.MethodGet, "path": "/" + strings.TrimPrefix(path, "/")}
		}
	}
	target, err := security.SanitizeTarget(rawTarget)
	if err != nil {
		return "", "", nil, "", fmt.Errorf("invalid target: %w", err)
	}
	lower := "." + strings.ToLower(strings.TrimSuffix(target, "."))
	for _, sfx := range []string{".localhost", ".local", ".lan", ".internal", ".home.arpa"} {
		if strings.HasSuffix(lower, sfx) {
			return "", "", nil, "", fmt.Errorf("%w: geo_ping targets public internet endpoints only (%q)", security.ErrTargetDenied, target)
		}
	}
	nonPublic := func(ip net.IP) bool {
		addr, ok := netip.AddrFromSlice(ip)
		return ip == nil || (ip.To4() != nil && ip.To4()[0] == 0) || (ok && cgnatPrefix.Contains(addr.Unmap())) ||
			ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
	}
	if addr, addrErr := netip.ParseAddr(target); addrErr == nil {
		if ip := net.IP(addr.Unmap().AsSlice()); guard.ValidateIP(ip) != nil || nonPublic(ip) {
			return "", "", nil, "", fmt.Errorf("%w: geo_ping targets public internet endpoints only (%s)", security.ErrTargetDenied, ip.String())
		}
	} else if ips, hostErr := guard.ValidateHostOrIP(ctx, target); hostErr != nil {
		if dnsErr := new(net.DNSError); guard.HasAllowlist() || !errors.As(hostErr, &dnsErr) || errors.Is(hostErr, security.ErrTargetDenied) ||
			errors.Is(hostErr, security.ErrTargetNotAllowed) || errors.Is(hostErr, security.ErrTargetInvalid) || ctx.Err() != nil {
			return "", "", nil, "", fmt.Errorf("geo_ping targets public internet endpoints only: %w", hostErr)
		}
	} else {
		for _, ip := range ips {
			if nonPublic(ip) {
				return "", "", nil, "", fmt.Errorf("%w: geo_ping targets public internet endpoints only (%s resolved to %s)", security.ErrTargetDenied, target, ip.String())
			}
		}
	}
	if proto != "" {
		opts["protocol"] = strings.ToUpper(proto)
	}
	if port > 0 {
		opts["port"] = port
	}
	if mType == "dns" && strings.TrimSpace(p.RecordType) != "" {
		opts["query"] = map[string]string{"type": strings.ToUpper(strings.TrimSpace(p.RecordType))}
	}
	locs, regionLabel := buildLocations(p.Region, p.Locations)
	payload := map[string]any{"type": mType, "target": target, "limit": cmp.Or(min(max(p.Limit, 0), 16), 6), "locations": locs}
	if len(opts) > 0 {
		payload["measurementOptions"] = opts
	}
	return mType, target, payload, regionLabel, nil
}

func buildLocations(region string, rawLocations []string) ([]map[string]any, string) {
	inputs, label := rawLocations, ""
	if len(inputs) == 0 {
		clean := cmp.Or(strings.TrimSpace(region), "world")
		inputs, label = []string{clean}, clean
	}
	locs, labels := make([]map[string]any, 0, len(inputs)), make([]string, 0, len(inputs))
	for _, item := range inputs {
		for _, tok := range strings.FieldsFunc(item, func(r rune) bool { return r == ',' || r == '+' }) {
			if t := strings.TrimSpace(tok); t != "" {
				labels = append(labels, t)
				switch {
				case strings.EqualFold(t, "world"):
					locs = append(locs, worldLocs...)
				case strings.EqualFold(t, "asia-pacific"), strings.EqualFold(t, "apac"):
					locs = append(locs, map[string]any{"magic": "Asia"}, map[string]any{"magic": "Oceania"})
				case asnTokenRe.MatchString(t):
					if asn, err := strconv.Atoi(t[2:]); err == nil && asn > 0 {
						locs = append(locs, map[string]any{"asn": asn})
					}
				case strings.EqualFold(t, "EU"):
					locs = append(locs, map[string]any{"continent": "EU"})
				case len(t) == 2 && (t[0]|32) >= 'a' && (t[0]|32) <= 'z' && (t[1]|32) >= 'a' && (t[1]|32) <= 'z':
					locs = append(locs, map[string]any{"country": strings.ToUpper(t)})
				default:
					locs = append(locs, map[string]any{"magic": t})
				}
			}
		}
	}
	if len(locs) == 0 {
		return worldLocs, "world"
	}
	return locs, cmp.Or(label, strings.Join(labels, ", "))
}

func doJSON(ctx context.Context, client *http.Client, token, method, endpoint string, body, out any) error {
	wrap := func(prefix string, err error) error {
		if token != "" && strings.Contains(err.Error(), token) {
			return fmt.Errorf("%s: %s", prefix, strings.ReplaceAll(err.Error(), token, "[REDACTED]"))
		}
		return fmt.Errorf("%s: %w", prefix, err)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, http.NoBody)
	if err != nil {
		return wrap("build globalping request", err)
	}
	if body != nil {
		raw, mErr := json.Marshal(body)
		if mErr != nil {
			return fmt.Errorf("encode globalping request: %w", mErr)
		}
		req.Body, req.ContentLength = io.NopCloser(bytes.NewReader(raw)), int64(len(raw))
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return wrap("globalping API unreachable (check internet connectivity)", err)
	}
	defer func() { _ = resp.Body.Close() }()
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return wrap("read globalping response", err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		detail, env := "", map[string]map[string]string{}
		if json.Unmarshal(rawBody, &env) == nil && env["error"]["message"] != "" {
			detail = ": " + strings.ReplaceAll(env["error"]["message"], cmp.Or(token, "\x00"), "[REDACTED]")
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			return fmt.Errorf("%w (HTTP 429): set optional GLOBALPING_TOKEN env var for higher limits%s", ErrRateLimited, detail)
		}
		return fmt.Errorf("globalping API error (HTTP %d)%s", resp.StatusCode, detail)
	}
	if out != nil && len(rawBody) > 0 {
		if err := json.Unmarshal(rawBody, out); err != nil {
			return wrap("decode globalping response", err)
		}
	}
	return nil
}

func populateProbe(mType string, pr *ProbeResult, out *probeOut) {
	if out.Status != "" && !strings.EqualFold(out.Status, "finished") {
		pr.Error = cmp.Or(strings.TrimSpace(out.RawOutput), "probe status: "+out.Status)
		pr.Summary = pr.Error
		return
	}
	t := map[string]float64{}
	if trimmed := bytes.TrimSpace(out.Timings); len(trimmed) > 0 && trimmed[0] == '{' {
		_ = json.Unmarshal(trimmed, &t)
	}
	switch mType {
	case "ping":
		pr.AvgRTTMS, pr.MinRTTMS, pr.MaxRTTMS, pr.LossPct = roundMS(out.Stats["avg"]), roundMS(out.Stats["min"]), roundMS(out.Stats["max"]), roundMS(out.Stats["loss"])
		pr.Status = status3((out.Stats["total"] > 0 && out.Stats["rcv"] == 0) || pr.LossPct >= 100, pr.LossPct > 0)
		pr.Summary = fmt.Sprintf("avg %.1fms, loss %.0f%%", pr.AvgRTTMS, pr.LossPct)
	case "http":
		total := roundMS(cmp.Or(t["total"], t["firstByte"]))
		pr.HTTPStatus, pr.TTFBMS, pr.AvgRTTMS, pr.MinRTTMS, pr.MaxRTTMS = out.StatusCode, roundMS(t["firstByte"]), total, total, total
		pr.Status = status3(pr.HTTPStatus == 0 || pr.HTTPStatus >= 500, pr.HTTPStatus >= 400)
		if pr.Status == "FAIL" {
			pr.Error = out.StatusCodeName
		}
		pr.Summary = fmt.Sprintf("HTTP %d (ttfb %.1fms, total %.1fms)", pr.HTTPStatus, pr.TTFBMS, pr.AvgRTTMS)
	case "dns":
		pr.AvgRTTMS, pr.MinRTTMS, pr.MaxRTTMS = roundMS(t["total"]), roundMS(t["total"]), roundMS(t["total"])
		pr.DNSAnswers = make([]string, 0, len(out.Answers))
		for _, a := range out.Answers {
			if val, _ := a["value"].(string); val != "" {
				typ, _ := a["type"].(string)
				pr.DNSAnswers = append(pr.DNSAnswers, strings.TrimSpace(typ+" "+val))
			}
		}
		rcode := cmp.Or(out.StatusCodeName, "RCODE "+strconv.Itoa(out.StatusCode))
		pr.Status = status3(out.StatusCode != 0, len(pr.DNSAnswers) == 0)
		if pr.Status == "FAIL" {
			pr.Error = rcode
		}
		pr.Summary = fmt.Sprintf("%s (%d answers, %.1fms)", rcode, len(pr.DNSAnswers), pr.AvgRTTMS)
	case "traceroute":
		hops, last := make([]TraceHopSummary, 0, len(out.Hops)), (*TraceHopSummary)(nil)
		for i := range out.Hops {
			h, sum, valid := &out.Hops[i], 0.0, 0
			for _, tm := range h.Timings {
				if rtt, ok := tm["rtt"]; ok {
					sum, valid = sum+rtt, valid+1
				}
			}
			loss := 100.0
			if len(h.Timings) > 0 {
				loss = roundMS(float64(len(h.Timings)-valid) * 100 / float64(len(h.Timings)))
			} else if h.ResolvedAddress != "" {
				loss = 0
			}
			hops = append(hops, TraceHopSummary{Hop: i + 1, Host: h.ResolvedHostname, Address: h.ResolvedAddress, AvgRTTMS: roundMS(sum / float64(max(valid, 1))), LossPct: loss})
			if h.ResolvedAddress != "" && valid > 0 {
				last = &hops[len(hops)-1]
			}
		}
		pr.Hops, pr.Summary = hops, "no responding hops"
		if last != nil {
			pr.AvgRTTMS, pr.MinRTTMS, pr.MaxRTTMS, pr.LossPct = last.AvgRTTMS, last.AvgRTTMS, last.AvgRTTMS, last.LossPct
			pr.Status = status3(false, last.LossPct > 0 || last.Hop != len(hops))
			pr.Summary = fmt.Sprintf("%d hops (end %.1fms)", len(hops), pr.AvgRTTMS)
		}
	}
}

func status3(fail, warn bool) string {
	if fail {
		return "FAIL"
	}
	if warn {
		return "WARN"
	}
	return "OK"
}

func roundMS(v float64) float64 { return math.Round(v*100) / 100 }
