package probe

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"golang.org/x/sync/errgroup"
)

// MTRParams defines configuration for multi-cycle MTR path quality probing.
type MTRParams struct {
	Target    string `json:"target"`
	MaxHops   int    `json:"max_hops,omitempty"`
	Cycles    int    `json:"cycles,omitempty"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
}

// MTRHopResponder tracks per-IP latency samples for one ECMP responder at a hop.
type MTRHopResponder struct {
	IP        string     `json:"ip"`
	Hostname  string     `json:"hostname,omitempty"`
	ProbeRTTs []*float64 `json:"probe_rtts,omitempty"`
	AvgMs     float64    `json:"avg_ms"`
}

// MTRProbeSample records the outcome of a single cycle probe at a given hop.
type MTRProbeSample struct {
	Cycle    int     `json:"cycle"`
	IP       string  `json:"ip"`
	Hostname string  `json:"hostname,omitempty"`
	RTTMs    float64 `json:"rtt_ms"`
	TimedOut bool    `json:"timed_out"`
}

// MTRHop holds packet loss and RTT distribution statistics for one path hop.
type MTRHop struct {
	Hop        int               `json:"hop"`
	IP         string            `json:"ip"`
	Hostname   string            `json:"hostname,omitempty"`
	Segment    string            `json:"segment,omitempty"`
	Silent     bool              `json:"silent,omitempty"`
	Sent       int               `json:"sent"`
	Received   int               `json:"received"`
	LossPct    float64           `json:"loss_pct"`
	LastMs     float64           `json:"last_ms"`
	AvgMs      float64           `json:"avg_ms"`
	BestMs     float64           `json:"best_ms"`
	WorstMs    float64           `json:"worst_ms"`
	StDevMs    float64           `json:"stdev_ms"`
	Responders []MTRHopResponder `json:"responders,omitempty"`
	Probes     []MTRProbeSample  `json:"probes,omitempty"`
}

// MTRResult summarizes hop-by-hop quality metrics across multiple probe cycles.
type MTRResult struct {
	Target            string   `json:"target"`
	ResolvedIP        string   `json:"resolved_ip"`
	ProbeMode         string   `json:"probe_mode"`
	Cycles            int      `json:"cycles"`
	MaxHops           int      `json:"max_hops"`
	Reached           bool     `json:"reached"`
	SilentTransitHops int      `json:"silent_transit_hops,omitempty"`
	DestLossPct       float64  `json:"dest_loss_pct"`
	Hops              []MTRHop `json:"hops"`
	Timestamp         string   `json:"timestamp"`
}

// RecverrEvent represents a parsed Linux IP_RECVERR / IPV6_RECVERR socket error queue message.
type RecverrEvent struct {
	Errno       uint32
	Origin      uint8
	Type        uint8
	Code        uint8
	OffenderIP  string
	IsIPv4      bool
	IsICMP      bool
	TimeExceed  bool
	DestUnreach bool
	PortUnreach bool
}

type hopAccumulator struct {
	ip      string
	sent    int
	rttsMs  []float64
	samples []MTRProbeSample
}

const (
	mtrICMPProtoV4      = 1
	mtrICMPProtoV6      = 58
	defaultMTRMaxHops   = 30
	maxMTRMaxHops       = 30
	ptrConcurrencyLimit = 8
	ptrLookupTimeout    = time.Second
)

var errInvalidMTRProtocol = errors.New("protocol must be 'auto', 'udp', 'icmp', or 'tcp'")

// ExecuteMTRQuality probes hops 1..MaxHops across Cycles rounds to measure per-hop packet
// loss and latency jitter, escalating automatically across ICMP, TCP, and UDP IP_RECVERR modes.
func ExecuteMTRQuality(ctx context.Context, params MTRParams, guard *security.TargetGuard) (*MTRResult, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: context must not be nil", security.ErrTargetInvalid)
	}
	proto, err := normalizeMTRProtocol(params.Protocol)
	if err != nil {
		return nil, err
	}
	resolvedIP, err := validateProbeTarget(ctx, params.Target, guard)
	if err != nil {
		return nil, err
	}
	maxHops, cycles, timeout := normalizeMTRParams(params)
	result := runMTRByProtocol(ctx, resolvedIP, proto, maxHops, cycles, timeout)
	finalizeMTRMetadata(result, resolvedIP)
	resolveMTRHopHostnames(ctx, result.Hops)
	result.Target, result.ResolvedIP, result.MaxHops, result.Timestamp = strings.TrimSpace(params.Target), resolvedIP.String(), maxHops, time.Now().UTC().Format(time.RFC3339)
	if result.Cycles == 0 {
		result.Cycles = cycles
	}
	return result, nil
}

// ExecuteTCPTraceroute executes pure-Go IP_TTL TCP wave probing (443/80 with IP_RECVERR and fallback)
// and populates hop segmentation, CoPP silence metadata, and destination loss.
func ExecuteTCPTraceroute(ctx context.Context, targetIP net.IP, maxHops, cycles int, timeout time.Duration) *MTRResult {
	if ctx == nil || targetIP == nil || targetIP.To16() == nil {
		return &MTRResult{ProbeMode: "tcp_traceroute_fallback", DestLossPct: 100}
	}
	res := executeTCPWaveMTR(ctx, targetIP, maxHops, cycles, timeout)
	finalizeMTRMetadata(res, targetIP)
	res.ResolvedIP, res.MaxHops, res.Timestamp = targetIP.String(), clampMTRParam(maxHops, defaultMTRMaxHops, 1, maxMTRMaxHops), time.Now().UTC().Format(time.RFC3339)
	if res.Cycles == 0 {
		res.Cycles = clampMTRParam(cycles, 4, 1, 10)
	}
	return res
}

func runMTRByProtocol(ctx context.Context, resolvedIP net.IP, proto string, maxHops, cycles int, timeout time.Duration) *MTRResult {
	switch proto {
	case "icmp":
		result, ok := executeICMPMTR(ctx, resolvedIP, maxHops, cycles, timeout, false)
		if !ok || result == nil {
			return &MTRResult{ProbeMode: "icmp", DestLossPct: 100}
		}
		return result
	case "tcp":
		return executeTCPWaveMTR(ctx, resolvedIP, maxHops, cycles, timeout)
	case "udp":
		return ExecuteRecverrWave(ctx, resolvedIP, "udp", maxHops, cycles, timeout)
	default:
		icmpRes, hasICMP := executeICMPMTR(ctx, resolvedIP, maxHops, cycles, timeout, true)
		if hasICMP && icmpRes != nil && icmpRes.Reached {
			return icmpRes
		}
		tcpRes := executeTCPWaveMTR(ctx, resolvedIP, maxHops, cycles, timeout)
		result := selectWinningMTRResult(icmpRes, hasICMP, tcpRes)
		if !result.Reached && ctx.Err() == nil {
			udpRes := ExecuteRecverrWave(ctx, resolvedIP, "udp", maxHops, cycles, timeout)
			result = selectBetweenBestAndUDP(result, udpRes)
		}
		return result
	}
}

func normalizeMTRProtocol(raw string) (string, error) {
	switch proto := strings.ToLower(strings.TrimSpace(raw)); proto {
	case "", "auto":
		return "auto", nil
	case "udp", "icmp", "tcp":
		return proto, nil
	default:
		return "", fmt.Errorf("%w: got %q", errInvalidMTRProtocol, raw)
	}
}

func normalizeMTRParams(params MTRParams) (int, int, time.Duration) {
	maxHops := clampMTRParam(params.MaxHops, defaultMTRMaxHops, 1, maxMTRMaxHops)
	cycles := clampMTRParam(params.Cycles, 4, 1, 10)
	timeoutMS := clampMTRParam(params.TimeoutMS, 900, 100, 5000)
	return maxHops, cycles, time.Duration(timeoutMS) * time.Millisecond
}

func clampMTRParam(val, fallback, minVal, maxVal int) int {
	if val == 0 {
		return fallback
	}
	return min(max(val, minVal), maxVal)
}

func selectWinningMTRResult(icmpRes *MTRResult, hasICMP bool, tcpRes *MTRResult) *MTRResult {
	if !hasICMP || icmpRes == nil {
		if tcpRes != nil {
			return tcpRes
		}
		return &MTRResult{ProbeMode: "tcp_traceroute_fallback"}
	}
	if tcpRes != nil && tcpRes.Reached {
		return tcpRes
	}
	icmpCount, tcpCount := countRespondingHops(icmpRes.Hops), 0
	if tcpRes != nil {
		tcpCount = countRespondingHops(tcpRes.Hops)
	}
	if icmpCount > 0 && icmpCount > tcpCount {
		return icmpRes
	}
	if tcpRes != nil {
		return tcpRes
	}
	return icmpRes
}

func selectBetweenBestAndUDP(best, udpRes *MTRResult) *MTRResult {
	if udpRes == nil || (best != nil && best.Reached) {
		return best
	}
	if best == nil || udpRes.Reached || countRespondingHops(udpRes.Hops) > countRespondingHops(best.Hops) {
		return udpRes
	}
	return best
}

func countRespondingHops(hops []MTRHop) int {
	count := 0
	for i := range hops {
		if hops[i].Received > 0 {
			count++
		}
	}
	return count
}

func trimTrailingSilentHops(hops []MTRHop, reached bool, targetStr string) []MTRHop {
	if !reached || len(hops) == 0 {
		return hops
	}
	lastRespIdx, destIdx := -1, -1
	for i := range hops {
		if hops[i].Received <= 0 {
			continue
		}
		lastRespIdx = i
		if targetStr != "" && hops[i].IP == targetStr && destIdx == -1 {
			destIdx = i
		}
	}
	trimIdx := lastRespIdx
	if destIdx >= 0 {
		trimIdx = destIdx
	}
	if trimIdx >= 0 && trimIdx+1 < len(hops) {
		return hops[:trimIdx+1]
	}
	return hops
}

func finalizeMTRMetadata(res *MTRResult, resolvedIP net.IP) {
	if res == nil {
		return
	}
	targetStr := res.ResolvedIP
	if resolvedIP != nil {
		targetStr = resolvedIP.String()
	}
	res.Hops = trimTrailingSilentHops(res.Hops, res.Reached, targetStr)
	lastRespIdx := -1
	for i := range res.Hops {
		if res.Hops[i].Received > 0 {
			lastRespIdx = i
		}
	}
	silentCount, totalHops := 0, len(res.Hops)
	for i := range res.Hops {
		h := &res.Hops[i]
		h.Silent = h.Received == 0 && (i < lastRespIdx || (res.Reached && i < totalHops-1))
		if h.Silent {
			silentCount++
		}
		h.Segment = assignHopSegment(i, h, targetStr, totalHops, res.Reached)
	}
	res.SilentTransitHops = silentCount
	if !res.Reached {
		res.DestLossPct = 100.0
		return
	}
	if totalHops > 0 {
		res.DestLossPct = res.Hops[totalHops-1].LossPct
		return
	}
	res.DestLossPct = 0.0
}

func assignHopSegment(hopIdx int, h *MTRHop, targetStr string, totalHops int, reached bool) string {
	if (targetStr != "" && h.IP == targetStr) || (reached && hopIdx == totalHops-1) {
		return "Destination"
	}
	if hopIdx == 0 && isGatewayHopIP(h.IP) {
		return "Gateway"
	}
	return "Transit"
}

func isGatewayHopIP(ipStr string) bool {
	if ipStr == "" || ipStr == "*" {
		return false
	}
	ip := net.ParseIP(ipStr)
	return ip != nil && (ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLoopback())
}

func (a *hopAccumulator) record(cycle int, hopIP string, rttMs float64, matched bool, targetStr string) {
	a.sent++
	if !matched || hopIP == "" {
		a.samples = append(a.samples, MTRProbeSample{Cycle: cycle + 1, IP: "*", TimedOut: true})
		return
	}
	if a.ip == "" || (targetStr != "" && hopIP == targetStr && a.ip != targetStr) {
		a.ip = hopIP
	}
	a.rttsMs = append(a.rttsMs, rttMs)
	a.samples = append(a.samples, MTRProbeSample{Cycle: cycle + 1, IP: hopIP, RTTMs: rttMs})
}

func buildMTRHopsFromAccs(accs []hopAccumulator, activeMaxHops int) []MTRHop {
	limit := min(activeMaxHops, len(accs))
	hops := make([]MTRHop, limit)
	for i := range limit {
		hops[i] = buildECMPHop(i+1, &accs[i])
	}
	return hops
}

func buildECMPHop(hopNum int, acc *hopAccumulator) MTRHop {
	h := computeMTRHopStats(hopNum, acc.sent, acc.ip, acc.rttsMs)
	if len(acc.samples) == 0 {
		return h
	}
	h.Probes = acc.samples
	respIdx := make(map[string]int, len(acc.samples))
	responders := make([]MTRHopResponder, 0, 2)
	type respSum struct {
		sum   float64
		count int
	}
	aggs := make([]respSum, 0, 2)
	for i := range acc.samples {
		s := &acc.samples[i]
		if s.TimedOut || s.IP == "" || s.IP == "*" {
			continue
		}
		idx, ok := respIdx[s.IP]
		if !ok {
			idx = len(responders)
			respIdx[s.IP] = idx
			responders = append(responders, MTRHopResponder{IP: s.IP, ProbeRTTs: make([]*float64, len(acc.samples))})
			aggs = append(aggs, respSum{})
		}
		rtt := s.RTTMs
		responders[idx].ProbeRTTs[i] = &rtt
		aggs[idx].sum += rtt
		aggs[idx].count++
	}
	for i := range responders {
		responders[i].AvgMs = aggs[i].sum / float64(aggs[i].count)
	}
	if len(responders) > 0 {
		h.Responders = responders
	}
	return h
}

func computeMTRHopStats(hopNum, sent int, ip string, rttsMs []float64) MTRHop {
	received, lossPct := len(rttsMs), 0.0
	if sent > 0 {
		lossPct = float64(sent-received) / float64(sent) * 100.0
	}
	if received == 0 {
		if ip == "" {
			ip = "*"
		}
		return MTRHop{Hop: hopNum, IP: ip, Sent: sent, LossPct: lossPct}
	}
	bestRTT, worstRTT, sumRTT := rttsMs[0], rttsMs[0], 0.0
	for _, rtt := range rttsMs {
		sumRTT += rtt
		bestRTT, worstRTT = min(bestRTT, rtt), max(worstRTT, rtt)
	}
	avgRTT, sumSq := sumRTT/float64(received), 0.0
	for _, rtt := range rttsMs {
		diff := rtt - avgRTT
		sumSq += diff * diff
	}
	return MTRHop{
		Hop: hopNum, IP: ip, Sent: sent, Received: received, LossPct: lossPct,
		LastMs: rttsMs[received-1], AvgMs: avgRTT, BestMs: bestRTT, WorstMs: worstRTT,
		StDevMs: math.Sqrt(sumSq / float64(received)),
	}
}

func visitHopIPs(hops []MTRHop, fn func(ip string, hostname *string)) {
	for i := range hops {
		fn(hops[i].IP, &hops[i].Hostname)
		for j := range hops[i].Responders {
			fn(hops[i].Responders[j].IP, &hops[i].Responders[j].Hostname)
		}
		for k := range hops[i].Probes {
			fn(hops[i].Probes[k].IP, &hops[i].Probes[k].Hostname)
		}
	}
}

func resolveMTRHopHostnames(ctx context.Context, hops []MTRHop) {
	if len(hops) == 0 || ctx.Err() != nil {
		return
	}
	uniqueIPs, seen := make([]string, 0, len(hops)), make(map[string]int, len(hops))
	visitHopIPs(hops, func(ipStr string, _ *string) {
		if ipStr == "" || ipStr == "*" {
			return
		}
		if _, ok := seen[ipStr]; !ok {
			seen[ipStr] = len(uniqueIPs)
			uniqueIPs = append(uniqueIPs, ipStr)
		}
	})
	if len(uniqueIPs) == 0 {
		return
	}
	resolved := make([]string, len(uniqueIPs))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(ptrConcurrencyLimit)
	for idx, ipStr := range uniqueIPs {
		g.Go(func() error {
			lookupCtx, cancel := context.WithTimeout(gctx, ptrLookupTimeout)
			defer cancel()
			if names, err := net.DefaultResolver.LookupAddr(lookupCtx, ipStr); err == nil && len(names) > 0 {
				resolved[idx] = strings.TrimSuffix(names[0], ".")
			}
			return nil
		})
	}
	_ = g.Wait()
	visitHopIPs(hops, func(ipStr string, hostname *string) {
		if idx, ok := seen[ipStr]; ok {
			*hostname = resolved[idx]
		}
	})
}

func peerIPString(peer net.Addr) string {
	if peer == nil {
		return ""
	}
	if addr, ok := peer.(*net.IPAddr); ok {
		return addr.IP.String()
	}
	if host, _, err := net.SplitHostPort(peer.String()); err == nil {
		return host
	}
	return peer.String()
}
