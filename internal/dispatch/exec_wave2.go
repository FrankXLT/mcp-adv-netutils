package dispatch

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/ascii"
	"github.com/FrankXLT/mcp-adv-netutils/internal/geoping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/iperf3"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/speedtest"
)

func (d *Dispatcher) runWave2Tool(ctx context.Context, tool string, r *argReader, started time.Time) (*toolExec, error) {
	switch tool {
	case "geo_ping":
		geoType := r.str("type")
		rawTarget := r.str("target")
		if !strings.EqualFold(strings.TrimSpace(geoType), "http") {
			rawTarget = security.ExtractHostOrIP(rawTarget)
		}
		p := geoping.Params{
			Target:     rawTarget,
			Type:       geoType,
			Region:     r.str("region"),
			Locations:  r.strs("locations"),
			Limit:      r.i("limit"),
			Protocol:   r.str("protocol"),
			Port:       r.i("port"),
			RecordType: r.str("record_type"),
			Path:       r.str("path"),
		}
		if r.err != nil {
			return nil, r.err
		}
		res, err := geoping.Execute(ctx, p, d.geoCfg)
		return wrapExec(tool, err, func() *toolExec { return buildGeoPingExec(res, msSince(started)) })
	case "iperf3_probe":
		p := iperf3.Params{
			Target:          security.ExtractHostOrIP(r.str("target")),
			Port:            r.i("port"),
			Protocol:        r.str("protocol"),
			DurationSeconds: r.i("duration_seconds"),
			Parallel:        r.i("parallel"),
			Reverse:         r.b("reverse"),
			BandwidthMbps:   readFloat(r, "bandwidth_mbps"),
		}
		if r.err != nil {
			return nil, r.err
		}
		res, err := iperf3.Execute(ctx, p, d.iperfCfg)
		return wrapExec(tool, err, func() *toolExec { return buildIPerf3Exec(res, msSince(started)) })
	default:
		p := speedtest.Params{
			Target:          r.str("target"),
			DownloadURL:     r.str("download_url"),
			UploadURL:       r.str("upload_url"),
			ProbeURL:        r.str("probe_url"),
			DurationSeconds: r.i("duration_seconds"),
			Parallel:        r.i("parallel"),
			ProbeIntervalMS: r.i("probe_interval_ms"),
		}
		if r.err != nil {
			return nil, r.err
		}
		res, err := speedtest.Execute(ctx, p, d.speedCfg)
		return wrapExec(tool, err, func() *toolExec { return buildWanSpeedExec(res, msSince(started)) })
	}
}

func buildGeoPingExec(res *geoping.Result, durMS int64) *toolExec {
	rows := make([]ascii.TableRow, 0, len(res.Probes))
	whiskers := make([]WhiskerPoint, 0, len(res.Probes))
	for i := range res.Probes {
		p := &res.Probes[i]
		pst := firstNonEmpty(p.Status, statusINFO)
		loc := firstNonEmpty(p.City, p.Country)
		if p.City != "" && p.Country != "" {
			loc = p.City + ", " + p.Country
		}
		asn := "-"
		if p.ASN > 0 {
			asn = "AS" + strconv.Itoa(p.ASN)
		}
		rtt := "-"
		if p.AvgRTTMS > 0 || pst == statusOK {
			rtt = fmt.Sprintf("%.1f ms", p.AvgRTTMS)
		}
		rows = append(rows, ascii.TableRow{
			Status: pst,
			Cells:  []string{firstNonEmpty(p.Region, "-"), firstNonEmpty(loc, "-"), asn, pst, rtt, firstNonEmpty(p.Error, p.Summary, "-")},
		})
		whiskers = append(whiskers, WhiskerPoint{
			Label:    p.Region + " · " + firstNonEmpty(p.City, p.Country),
			Segment:  p.Region,
			Hostname: p.Network,
			Silent:   pst == statusFAIL && p.AvgRTTMS == 0,
			MinMs:    p.MinRTTMS,
			AvgMs:    p.AvgRTTMS,
			MaxMs:    p.MaxRTTMS,
			LossPct:  p.LossPct,
		})
	}
	avgRTT := "-"
	if res.ReachableCount > 0 {
		avgRTT = fmt.Sprintf("%.1f ms", res.AvgRTTMS)
	}
	auth := "public"
	if res.Authenticated {
		auth = "token"
	}
	return makeExecCard(&cardSpec{
		tool: "geo_ping", title: "REGIONAL GEO-PING", subtitle: res.Type + " · " + res.Region,
		target: res.Target, status: res.Status, durMS: durMS, summary: formatGeoPingSummary(res), raw: res,
		metrics: []ascii.MetricKV{
			{Label: "Probes", Value: strconv.Itoa(res.ProbeCount)},
			{Label: "Reachable", Value: fmt.Sprintf("%d/%d", res.ReachableCount, res.ProbeCount)},
			{Label: "Avg RTT", Value: avgRTT},
			{Label: "Auth", Value: auth},
		},
		headers:  []string{"Region", "Location", "ASN", "Status", "RTT", "Detail"},
		rows:     rows,
		whiskers: whiskers,
		notes:    res.Notes,
	})
}

func buildIPerf3Exec(res *iperf3.Result, durMS int64) *toolExec {
	isUDP := strings.EqualFold(res.Protocol, "udp")
	fourthMetric := ascii.MetricKV{Label: "Retrans", Value: strconv.Itoa(res.Retransmits)}
	headers := []string{"Sec", "Mbps", "Bytes", "Retrans"}
	if isUDP {
		fourthMetric = ascii.MetricKV{Label: "Jitter/Loss", Value: fmt.Sprintf("%.2fms / %.1f%%", res.JitterMS, res.LossPct)}
		headers = []string{"Sec", "Mbps", "Jitter", "Loss"}
	}
	rows := make([]ascii.TableRow, 0, len(res.Intervals))
	spark := make([]float64, 0, len(res.Intervals))
	for i := range res.Intervals {
		iv := &res.Intervals[i]
		spark = append(spark, iv.Mbps)
		secRange := fmt.Sprintf("%.0f-%.0fs", iv.StartSec, iv.EndSec)
		if isUDP {
			st := statusOK
			if iv.LossPct >= 20 {
				st = statusFAIL
			} else if iv.LossPct >= 1 || iv.JitterMS >= 30 {
				st = statusWARN
			}
			rows = append(rows, ascii.TableRow{
				Status: st,
				Cells:  []string{secRange, fmt.Sprintf("%.2f", iv.Mbps), fmt.Sprintf("%.2fms", iv.JitterMS), fmt.Sprintf("%.1f%%", iv.LossPct)},
			})
			continue
		}
		st := statusOK
		if iv.Retransmits > 0 {
			st = statusWARN
		}
		rows = append(rows, ascii.TableRow{
			Status: st,
			Cells:  []string{secRange, fmt.Sprintf("%.2f", iv.Mbps), formatBytesShort(iv.Bytes), strconv.Itoa(iv.Retransmits)},
		})
	}
	return makeExecCard(&cardSpec{
		tool: "iperf3_probe", title: "IPERF3 THROUGHPUT", subtitle: strings.ToUpper(res.Protocol) + " " + res.Direction,
		target: res.Target, status: res.Status, durMS: durMS, summary: formatIPerf3Summary(res), raw: res,
		metrics: []ascii.MetricKV{
			{Label: "Throughput", Value: fmt.Sprintf("%.2f Mbps", res.ThroughputMbps)},
			{Label: "Direction", Value: res.Direction},
			{Label: "Streams", Value: strconv.Itoa(res.Parallel)},
			fourthMetric,
		},
		headers: headers,
		rows:    rows,
		spark:   spark,
	})
}

func buildWanSpeedExec(res *speedtest.Result, durMS int64) *toolExec {
	idleRTT := res.UnloadedRTT.MedianMS
	if idleRTT == 0 {
		idleRTT = res.UnloadedRTT.AvgMS
	}
	spark := make([]float64, 0, len(res.Samples))
	for i := range res.Samples {
		spark = append(spark, res.Samples[i].RTTMS)
	}
	rows := []ascii.TableRow{
		speedPhaseRow("Idle", 0, res.UnloadedRTT, 0, true),
		speedPhaseRow("Download", res.DownloadMbps, res.DownloadLoadedRTT, res.DownloadBloatMS, false),
		speedPhaseRow("Upload", res.UploadMbps, res.UploadLoadedRTT, res.UploadBloatMS, false),
	}
	return makeExecCard(&cardSpec{
		tool: "wan_speed_test", title: "WAN SPEED & LAG UNDER LOAD", subtitle: "Grade " + res.BufferbloatGrade,
		target: firstNonEmpty(res.Target, "speed.cloudflare.com"), status: res.Status, durMS: durMS,
		summary: formatWanSpeedSummary(res), raw: res,
		metrics: []ascii.MetricKV{
			{Label: "Download", Value: fmt.Sprintf("%.1f Mbps", res.DownloadMbps)},
			{Label: "Upload", Value: fmt.Sprintf("%.1f Mbps", res.UploadMbps)},
			{Label: "Idle RTT", Value: fmt.Sprintf("%.1f ms", idleRTT)},
			{Label: "Lag Grade", Value: res.BufferbloatGrade},
		},
		headers: []string{"Phase", "Throughput", "Median RTT", "P95 RTT", "Added Lag"},
		rows:    rows,
		spark:   spark,
		notes:   res.Notes,
	})
}

func speedPhaseRow(phase string, mbps float64, rtt speedtest.LatencyStats, bloatMS float64, isIdle bool) ascii.TableRow {
	st := statusOK
	if rtt.Samples == 0 || (!isIdle && mbps <= 0) || bloatMS >= 400 {
		st = statusFAIL
	} else if bloatMS >= 60 {
		st = statusWARN
	}
	tp, bloat := fmt.Sprintf("%.1f Mbps", mbps), fmt.Sprintf("+%.1f ms", bloatMS)
	if isIdle {
		tp, bloat = "-", "-"
	}
	med, p95 := "-", "-"
	if rtt.Samples > 0 {
		med, p95 = fmt.Sprintf("%.1f ms", rtt.MedianMS), fmt.Sprintf("%.1f ms", rtt.P95MS)
	}
	return ascii.TableRow{Status: st, Cells: []string{phase, tp, med, p95, bloat}}
}

func readFloat(r *argReader, keys ...string) float64 {
	for _, k := range keys {
		raw, ok := r.m[k]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case float64:
			if math.IsNaN(v) || math.IsInf(v, 0) {
				r.setErr(fmt.Errorf("%w: %s must be a finite number", ErrInvalidArgs, k))
				return 0
			}
			return v
		case float32:
			f := float64(v)
			if math.IsNaN(f) || math.IsInf(f, 0) {
				r.setErr(fmt.Errorf("%w: %s must be a finite number", ErrInvalidArgs, k))
				return 0
			}
			return f
		case int:
			return float64(v)
		case int64:
			return float64(v)
		case json.Number:
			f, err := v.Float64()
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				r.setErr(fmt.Errorf("%w: %s invalid number", ErrInvalidArgs, k))
				return 0
			}
			return f
		case string:
			trimmed := strings.TrimSpace(v)
			if trimmed == "" {
				continue
			}
			f, err := strconv.ParseFloat(trimmed, 64)
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				r.setErr(fmt.Errorf("%w: %s invalid number %q", ErrInvalidArgs, k, trimmed))
				return 0
			}
			return f
		default:
			r.setErr(fmt.Errorf("%w: %s must be a number", ErrInvalidArgs, k))
			return 0
		}
	}
	return 0
}

func formatBytesShort(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.2f GB", float64(b)/float64(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MB", float64(b)/float64(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(b)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
