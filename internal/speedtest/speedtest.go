package speedtest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
)

// Config holds optional overrides and security policy for speedtest execution.
type Config struct {
	Guard       *security.TargetGuard
	DownloadURL string
	UploadURL   string
	ProbeURL    string
	HTTPClient  *http.Client
}

// Params configures a WAN speed and simultaneous loaded bufferbloat test.
type Params struct {
	Target          string `json:"target,omitempty"`
	DownloadURL     string `json:"download_url,omitempty"`
	UploadURL       string `json:"upload_url,omitempty"`
	ProbeURL        string `json:"probe_url,omitempty"`
	DurationSeconds int    `json:"duration_seconds,omitempty"`
	Parallel        int    `json:"parallel,omitempty"`
	ProbeIntervalMS int    `json:"probe_interval_ms,omitempty"`
}

// LatencyStats summarizes RTT distribution and consecutive-sample jitter in milliseconds.
type LatencyStats struct {
	Samples  int     `json:"samples"`
	MinMS    float64 `json:"min_ms"`
	MedianMS float64 `json:"median_ms"`
	AvgMS    float64 `json:"avg_ms"`
	P95MS    float64 `json:"p95_ms"`
	MaxMS    float64 `json:"max_ms"`
	JitterMS float64 `json:"jitter_ms"`
}

// SpeedSample captures periodic throughput and simultaneous RTT measurements during a phase.
type SpeedSample struct {
	ElapsedMS  int64   `json:"elapsed_ms"`
	Phase      string  `json:"phase"`
	Mbps       float64 `json:"mbps"`
	RTTMS      float64 `json:"rtt_ms"`
	UnloadedMS float64 `json:"unloaded_ms"`
}

// Result contains throughput, unloaded/loaded latency distributions, and bufferbloat grading.
type Result struct {
	Target            string        `json:"target"`
	DownloadMbps      float64       `json:"download_mbps"`
	UploadMbps        float64       `json:"upload_mbps"`
	DownloadBytes     int64         `json:"download_bytes"`
	UploadBytes       int64         `json:"upload_bytes"`
	UnloadedRTT       LatencyStats  `json:"unloaded_rtt"`
	DownloadLoadedRTT LatencyStats  `json:"download_loaded_rtt"`
	UploadLoadedRTT   LatencyStats  `json:"upload_loaded_rtt"`
	DownloadBloatMS   float64       `json:"download_bloat_ms"`
	UploadBloatMS     float64       `json:"upload_bloat_ms"`
	BufferbloatGrade  string        `json:"bufferbloat_grade"`
	Status            string        `json:"status"`
	Samples           []SpeedSample `json:"samples"`
	Notes             []string      `json:"notes,omitempty"`
	DurationMS        int64         `json:"duration_ms"`
}

type countingIO struct {
	payload      []byte
	counter, req *atomic.Int64
}

type phaseStats struct {
	bytes   int64
	errs    int64
	mbps    float64
	rtt     LatencyStats
	samples []SpeedSample
}

// Execute runs an idle RTT baseline, simultaneous download + RTT probe phase, and
// simultaneous upload + RTT probe phase, returning throughput and bufferbloat metrics.
//
//nolint:gocritic // Exported API accepts Params by value as specified.
func Execute(ctx context.Context, params Params, cfg *Config) (*Result, error) {
	if ctx == nil {
		return nil, errors.New("context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("speedtest cancelled: %w", err)
	}
	if cfg == nil {
		cfg = &Config{}
	}
	if cfg.Guard == nil {
		var err error
		if cfg.Guard, err = security.NewTargetGuard(nil, nil); err != nil {
			return nil, fmt.Errorf("initialize target guard: %w", err)
		}
	}
	clamp := func(v, d, lo, hi int) int {
		if v <= 0 {
			return d
		}
		return min(hi, max(lo, v))
	}
	phaseDur := time.Duration(clamp(params.DurationSeconds, 4, 2, 12)) * time.Second
	parallel, probeInt := clamp(params.Parallel, 3, 1, 6), time.Duration(clamp(params.ProbeIntervalMS, 100, 50, 500))*time.Millisecond
	urls, label, err := resolveURLs(ctx, &params, cfg, cfg.Guard)
	if err != nil {
		return nil, err
	}
	txClient, txTr := wrapClient(cfg.HTTPClient, cfg.Guard, parallel, phaseDur+5*time.Second)
	prClient, prTr := wrapClient(cfg.HTTPClient, cfg.Guard, 2, 3*time.Second)
	if txTr != nil {
		defer txTr.CloseIdleConnections()
	}
	if prTr != nil {
		defer prTr.CloseIdleConnections()
	}
	start := time.Now()
	idle := runPhase(ctx, start, "idle", min(2*time.Second, phaseDur/2), 0, probeInt, 0, txClient, prClient, "", urls[2])
	dl := runPhase(ctx, start, "download", phaseDur, parallel, probeInt, baseRTT(idle.rtt), txClient, prClient, urls[0], urls[2])
	ul := runPhase(ctx, start, "upload", phaseDur, parallel, probeInt, baseRTT(idle.rtt), txClient, prClient, urls[1], urls[2])
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("speedtest cancelled: %w", err)
	}
	res := &Result{
		Target: label, DownloadMbps: dl.mbps, UploadMbps: ul.mbps,
		DownloadBytes: dl.bytes, UploadBytes: ul.bytes, UnloadedRTT: idle.rtt, DownloadLoadedRTT: dl.rtt, UploadLoadedRTT: ul.rtt,
		Samples:    append(append(append(make([]SpeedSample, 0, len(idle.samples)+len(dl.samples)+len(ul.samples)), idle.samples...), dl.samples...), ul.samples...),
		DurationMS: time.Since(start).Milliseconds(),
	}
	finalizeResult(res, dl.errs, ul.errs)
	return res, nil
}

func resolveURLs(ctx context.Context, params *Params, cfg *Config, guard *security.TargetGuard) ([3]string, string, error) {
	var base *url.URL
	if cand := strings.TrimSpace(params.Target); cand != "" {
		if !strings.Contains(cand, "://") {
			if addr, err := netip.ParseAddr(cand); err == nil && addr.Is6() {
				cand = "[" + cand + "]"
			}
			cand = "https://" + cand
		}
		var err error
		if base, err = validateURL(ctx, cand, guard, "target"); err != nil {
			return [3]string{}, "", err
		}
	}
	specs := [3][6]string{
		{"download", params.DownloadURL, "/__down", "bytes=25000000", cfg.DownloadURL, "https://speed.cloudflare.com/__down?bytes=25000000"},
		{"upload", params.UploadURL, "/__up", "", cfg.UploadURL, "https://speed.cloudflare.com/__up"},
		{"probe", params.ProbeURL, "/__down", "bytes=0", cfg.ProbeURL, "https://speed.cloudflare.com/__down?bytes=0"},
	}
	var out [3]string
	for i, s := range specs {
		raw := strings.TrimSpace(s[1])
		if raw == "" && base != nil {
			u := *base
			u.Path, u.RawQuery = strings.TrimRight(base.Path, "/")+s[2], s[3]
			raw = u.String()
		} else if raw == "" {
			if raw = strings.TrimSpace(s[4]); raw == "" {
				raw = s[5]
			}
		}
		parsed, err := validateURL(ctx, raw, guard, s[0])
		if err != nil {
			return [3]string{}, "", err
		}
		out[i] = parsed.String()
		if i == 0 && strings.TrimSpace(params.Target) == "" {
			params.Target = parsed.Scheme + "://" + parsed.Host
		}
	}
	return out, strings.TrimSpace(params.Target), nil
}

func validateURL(ctx context.Context, raw string, guard *security.TargetGuard, label string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid %s URL %q: %w", label, raw, err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return nil, fmt.Errorf("invalid %s URL %q", label, raw)
	}
	if _, err := guard.ValidateHostOrIP(ctx, parsed.Hostname()); err != nil {
		return nil, fmt.Errorf("%s target blocked by security policy: %w", label, err)
	}
	return parsed, nil
}

func wrapClient(base *http.Client, guard *security.TargetGuard, maxConns int, timeout time.Duration) (*http.Client, *http.Transport) {
	var origRedir func(*http.Request, []*http.Request) error
	var rt http.RoundTripper
	var tr *http.Transport
	if base != nil {
		origRedir, rt = base.CheckRedirect, base.Transport
	}
	if ex, ok := rt.(*http.Transport); ok && ex != nil {
		tr = ex.Clone()
	} else if rt == nil {
		tr = &http.Transport{ForceAttemptHTTP2: true, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 5 * time.Second}
	}
	if tr != nil {
		tr.Proxy, tr.DialContext = nil, guard.DialContext
		tr.MaxIdleConns, tr.MaxIdleConnsPerHost = max(tr.MaxIdleConns, maxConns+2), max(tr.MaxIdleConnsPerHost, maxConns)
		rt = tr
	}
	return &http.Client{
		Timeout: timeout, Transport: rt,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 || req.URL.Hostname() == "" {
				return errors.New("redirect rejected")
			}
			if _, err := guard.ValidateHostOrIP(req.Context(), req.URL.Hostname()); err != nil {
				return fmt.Errorf("redirect target blocked by security policy: %w", err)
			}
			if origRedir != nil {
				return origRedir(req, via)
			}
			return nil
		},
	}, tr
}

func runPhase(
	ctx context.Context, testStart time.Time, phase string, dur time.Duration, parallel int,
	probeInt time.Duration, unloadedMS float64, txClient, prClient *http.Client, targetURL, probeURL string,
) phaseStats {
	phaseStart := time.Now()
	pCtx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()
	var totalBytes, ackBytes, okCount, errCount atomic.Int64
	var latestBits atomic.Uint64
	var rtts []float64
	var samples []SpeedSample
	var wg sync.WaitGroup
	wg.Add(parallel + 2)
	for range parallel {
		go func() {
			defer wg.Done()
			transferWorker(pCtx, txClient, phase, targetURL, &totalBytes, &ackBytes, &okCount, &errCount)
		}()
	}
	go func() {
		defer wg.Done()
		tk := time.NewTicker(probeInt)
		defer tk.Stop()
		for first := parallel == 0; ; first = false {
			if !first {
				select {
				case <-pCtx.Done():
					return
				case <-tk.C:
				}
			}
			if rtt, err := measureProbeRTT(pCtx, prClient, probeURL); err == nil {
				latestBits.Store(math.Float64bits(rtt))
				rtts = append(rtts, rtt)
			}
		}
	}()
	go func() {
		defer wg.Done()
		tk := time.NewTicker(250 * time.Millisecond)
		defer tk.Stop()
		prevTime, prevBytes := time.Now(), int64(0)
		for {
			select {
			case <-pCtx.Done():
				return
			case now := <-tk.C:
				cur := totalBytes.Load()
				rtt := math.Float64frombits(latestBits.Load())
				baseMS := unloadedMS
				if phase == "idle" {
					baseMS = rtt
				}
				samples = append(samples, SpeedSample{ElapsedMS: now.Sub(testStart).Milliseconds(), Phase: phase, Mbps: bytesToMbps(cur-prevBytes, now.Sub(prevTime)), RTTMS: rtt, UnloadedMS: baseMS})
				prevTime, prevBytes = now, cur
			}
		}
	}()
	wg.Wait()
	b := totalBytes.Load()
	if phase == "upload" {
		b = ackBytes.Load()
	} else if errCount.Load() > 0 && okCount.Load() == 0 {
		b = 0
	}
	return phaseStats{bytes: b, errs: errCount.Load(), mbps: bytesToMbps(b, time.Since(phaseStart)), rtt: computeLatencyStats(rtts), samples: samples}
}

func transferWorker(ctx context.Context, client *http.Client, phase, targetURL string, totalBytes, ackBytes, okCount, errCount *atomic.Int64) {
	buf, method := make([]byte, 64*1024), http.MethodGet
	if phase == "upload" {
		method = http.MethodPost
		for i := range buf {
			buf[i] = byte(i)
		}
	}
	for ctx.Err() == nil {
		var body io.Reader = http.NoBody
		var reqBytes atomic.Int64
		if phase == "upload" {
			body = io.LimitReader(&countingIO{payload: buf, counter: totalBytes, req: &reqBytes}, 4*1024*1024)
		}
		req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
		if err != nil {
			errCount.Add(1)
			return
		}
		req.Header.Set("Cache-Control", "no-store")
		req.Header.Set("User-Agent", "mcp-netutils/speedtest")
		if phase == "upload" {
			req.Header.Set("Content-Type", "application/octet-stream")
		}
		resp, err := client.Do(req)
		if err == nil {
			ok := resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices
			if ok {
				okCount.Add(1)
			}
			if ok && phase == "download" {
				_, cErr := io.CopyBuffer(&countingIO{counter: totalBytes}, resp.Body, buf)
				ok = cErr == nil
			} else {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
			}
			_ = resp.Body.Close()
			if ok {
				if phase == "upload" {
					ackBytes.Add(reqBytes.Load())
				}
				continue
			}
		}
		if phase == "upload" {
			totalBytes.Add(-reqBytes.Load())
		}
		if ctx.Err() != nil {
			if okCount.Load() == 0 {
				errCount.Add(1)
			}
			return
		}
		errCount.Add(1)
		select {
		case <-ctx.Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (c *countingIO) Read(p []byte) (int, error) {
	n := copy(p, c.payload)
	c.counter.Add(int64(n))
	c.req.Add(int64(n))
	return n, nil
}

func (c *countingIO) Write(p []byte) (int, error) {
	c.counter.Add(int64(len(p)))
	return len(p), nil
}

func measureProbeRTT(ctx context.Context, client *http.Client, probeURL string) (float64, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, probeURL, http.NoBody)
	if err != nil {
		return 0, fmt.Errorf("create probe request: %w", err)
	}
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("User-Agent", "mcp-netutils/speedtest")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("execute probe request: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return 0, fmt.Errorf("probe returned HTTP %d", resp.StatusCode)
	}
	return float64(time.Since(start).Nanoseconds()) / 1_000_000.0, nil
}

func computeLatencyStats(samples []float64) LatencyStats {
	n := len(samples)
	if n == 0 {
		return LatencyStats{}
	}
	var sum, jitterSum float64
	for i, v := range samples {
		sum += v
		if i > 0 {
			jitterSum += math.Abs(v - samples[i-1])
		}
	}
	sorted := make([]float64, n)
	copy(sorted, samples)
	sort.Float64s(sorted)
	median := (sorted[(n-1)/2] + sorted[n/2]) / 2.0
	p95Idx := min(max(int(math.Ceil(0.95*float64(n)))-1, 0), n-1)
	if n > 1 {
		jitterSum /= float64(n - 1)
	}
	return LatencyStats{Samples: n, MinMS: sorted[0], MedianMS: median, AvgMS: sum / float64(n), P95MS: sorted[p95Idx], MaxMS: sorted[n-1], JitterMS: jitterSum}
}

func baseRTT(s LatencyStats) float64 {
	if s.MedianMS > 0 {
		return s.MedianMS
	}
	return s.AvgMS
}

func bytesToMbps(bytes int64, dur time.Duration) float64 {
	if bytes <= 0 || dur <= 0 {
		return 0
	}
	return (float64(bytes) * 8.0) / (dur.Seconds() * 1_000_000.0)
}

func finalizeResult(res *Result, dlErrs, ulErrs int64) {
	if res.UnloadedRTT.Samples > 0 {
		base := baseRTT(res.UnloadedRTT)
		if res.DownloadLoadedRTT.Samples > 0 {
			res.DownloadBloatMS = max(0, baseRTT(res.DownloadLoadedRTT)-base)
		}
		if res.UploadLoadedRTT.Samples > 0 {
			res.UploadBloatMS = max(0, baseRTT(res.UploadLoadedRTT)-base)
		}
	}
	maxDelta, grade := max(res.DownloadBloatMS, res.UploadBloatMS), "F"
	for i, lim := range [5]float64{5, 30, 60, 200, 400} {
		if maxDelta < lim {
			grade = [5]string{"A+", "A", "B", "C", "D"}[i]
			break
		}
	}
	res.BufferbloatGrade, res.Status = grade, "OK"
	addNote := func(ok bool, msg string) {
		if ok {
			res.Notes = append(res.Notes, msg)
		}
	}
	addNote(res.UnloadedRTT.Samples == 0, "unloaded RTT baseline produced 0 samples")
	addNote(res.DownloadBytes == 0, "download transfer produced 0 bytes")
	addNote(res.UploadBytes == 0, "upload transfer produced 0 bytes")
	addNote(dlErrs > 0, fmt.Sprintf("download phase encountered %d request errors", dlErrs))
	addNote(ulErrs > 0, fmt.Sprintf("upload phase encountered %d request errors", ulErrs))
	if res.UnloadedRTT.Samples == 0 || res.DownloadBytes == 0 || res.UploadBytes == 0 || grade == "F" {
		res.Status = "FAIL"
	} else if grade == "C" || grade == "D" {
		res.Status = "WARN"
	}
}
