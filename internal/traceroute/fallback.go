package traceroute

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/probe"
)

type cascadeReq struct {
	target, resolvedIP, targetArg, cmdPath string
	ip                                     net.IP
	lookErr                                error
	maxHops, timeoutSec                    int
	timeout                                time.Duration
	deps                                   execDeps
}

const defaultProbesPerHop = 3

func executeProbeCascade(ctx context.Context, target, resolvedIP, proto string, maxHops, timeoutSec int, deps execDeps) (*TracerouteResponse, error) {
	cmdPath, lookErr := deps.lookPath("traceroute")
	req := cascadeReq{
		target: target, resolvedIP: resolvedIP, targetArg: orDefaultStr(resolvedIP, target), cmdPath: cmdPath,
		ip: net.ParseIP(resolvedIP), lookErr: lookErr, maxHops: maxHops, timeoutSec: timeoutSec,
		timeout: time.Duration(timeoutSec) * time.Second, deps: deps,
	}
	switch proto {
	case "icmp":
		resp, err := runICMPStage(ctx, &req)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, canceledProbeErr(ctxErr, err)
		}
		if err != nil && (resp == nil || len(resp.Hops) == 0) {
			return nil, err
		}
		if resp == nil {
			return nil, errors.New("traceroute icmp probe returned no result")
		}
		return resp, nil
	case "udp":
		return executeUDPOnly(ctx, &req)
	case "tcp":
		return executeTCPOnly(ctx, &req)
	default:
		return executeAutoCascade(ctx, &req)
	}
}

func runICMPStage(ctx context.Context, req *cascadeReq) (*TracerouteResponse, error) {
	if req.deps.icmpExec != nil {
		return req.deps.icmpExec(ctx, req.target, req.resolvedIP, req.maxHops, req.timeoutSec)
	}
	if req.lookErr == nil {
		return runCLIProbe(ctx, req, true)
	}
	if req.ip != nil {
		mtrRes, err := probe.ExecuteMTRQuality(ctx, probe.MTRParams{
			Target: req.ip.String(), MaxHops: req.maxHops, Cycles: defaultProbesPerHop, TimeoutMS: req.timeoutSec * 1000, Protocol: "icmp",
		}, nil)
		if err == nil && mtrRes != nil && (mtrRes.Reached || len(mtrRes.Hops) > 0) {
			return convertMTRToTraceroute(mtrRes, req.target, req.resolvedIP, req.maxHops), nil
		}
	}
	return nil, req.lookErr
}

func runMTRStage(ctx context.Context, req *cascadeReq, proto string) (*TracerouteResponse, error) {
	if req.ip == nil {
		return nil, nil //nolint:nilnil // No resolved IP means this cascade stage is skipped, not failed.
	}
	var mtrRes *probe.MTRResult
	if proto == "tcp_fallback" && req.deps.tcpFallbackFunc != nil {
		mtrRes = req.deps.tcpFallbackFunc(ctx, req.ip, req.maxHops, req.timeout)
	} else if proto != "tcp_fallback" && req.deps.recverrFunc != nil {
		mtrRes = req.deps.recverrFunc(ctx, req.ip, proto, req.maxHops, defaultProbesPerHop, req.timeout)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("traceroute canceled: %w", ctxErr)
	}
	return convertMTRToTraceroute(mtrRes, req.target, req.resolvedIP, req.maxHops), nil
}

func executeUDPOnly(ctx context.Context, req *cascadeReq) (*TracerouteResponse, error) {
	recverrResp, err := runMTRStage(ctx, req, "udp")
	if err != nil {
		return nil, err
	}
	if recverrResp != nil && recverrResp.ProbeMode != "udp_recverr_unsupported" {
		return recverrResp, nil
	}
	if req.lookErr == nil {
		udpResp, udpErr := runCLIProbe(ctx, req, false)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, canceledProbeErr(ctxErr, udpErr)
		}
		return udpResp, udpErr
	}
	if recverrResp != nil {
		return recverrResp, nil
	}
	if req.lookErr != nil {
		return nil, req.lookErr
	}
	return nil, errors.New("udp traceroute requires a resolved IP address or traceroute CLI")
}

func executeTCPOnly(ctx context.Context, req *cascadeReq) (*TracerouteResponse, error) {
	if req.ip == nil {
		return nil, errors.New("tcp traceroute requires a resolved IP address")
	}
	tcpResp, err := runMTRStage(ctx, req, "tcp")
	if err != nil || (tcpResp != nil && (tcpResp.ReachedDestination || len(tcpResp.Hops) > 0)) {
		return tcpResp, err
	}
	if fbResp, fbErr := runMTRStage(ctx, req, "tcp_fallback"); fbErr != nil || fbResp != nil {
		return fbResp, fbErr
	}
	if tcpResp != nil {
		return tcpResp, nil
	}
	return nil, errors.New("tcp traceroute failed: no probe results")
}

func executeAutoCascade(ctx context.Context, req *cascadeReq) (*TracerouteResponse, error) {
	icmpResp, icmpErr := runICMPStage(ctx, req)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, canceledProbeErr(ctxErr, icmpErr)
	}
	if icmpErr == nil && icmpResp != nil && icmpResp.ReachedDestination {
		return icmpResp, nil
	}
	udpRecverrResp, err := runMTRStage(ctx, req, "udp")
	if err != nil {
		return nil, err
	}
	if udpRecverrResp != nil && udpRecverrResp.ProbeMode == "udp_recverr_unsupported" {
		udpRecverrResp = nil
	}
	if udpRecverrResp != nil && udpRecverrResp.ReachedDestination {
		return udpRecverrResp, nil
	}
	tcpResp, err := runMTRStage(ctx, req, "tcp_fallback")
	if err != nil || (tcpResp != nil && tcpResp.ReachedDestination) {
		return tcpResp, err
	}
	var udpCLIResp *TracerouteResponse
	var udpErr error
	if req.lookErr == nil && udpRecverrResp == nil {
		udpCLIResp, udpErr = runCLIProbe(ctx, req, false)
		if ctx.Err() != nil {
			return nil, canceledProbeErr(ctx.Err(), udpErr)
		}
	}
	best := selectBestTraceroute(icmpResp, udpRecverrResp, tcpResp, udpCLIResp)
	if best == nil || (len(best.Hops) == 0 && !best.ReachedDestination) {
		for _, opErr := range []error{icmpErr, udpErr, req.lookErr} {
			if opErr != nil {
				return nil, opErr
			}
		}
		if best == nil {
			return nil, errors.New("traceroute failed: no probe results")
		}
	}
	return best, nil
}

func canceledProbeErr(ctxErr, opErr error) error {
	return map[bool]error{true: opErr, false: fmt.Errorf("traceroute canceled: %w", ctxErr)}[opErr != nil]
}

func runCLIProbe(ctx context.Context, req *cascadeReq, isICMP bool) (*TracerouteResponse, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, time.Duration(req.maxHops*req.timeoutSec+5)*time.Second)
	defer cancel()
	args, probeMode := make([]string, 0, 10), "udp"
	if isICMP {
		args, probeMode = append(args, "-I"), "icmp"
	}
	args = append(args, "-n", "-q", strconv.Itoa(defaultProbesPerHop), "-w", strconv.Itoa(req.timeoutSec), "-m", strconv.Itoa(req.maxHops), "--", req.targetArg)
	cmd := req.deps.commandContext(cmdCtx, req.cmdPath, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to create stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to execute traceroute: %w", err)
	}
	hops, reached, scanErr := parseTracerouteOutput(stdout, req.target, req.resolvedIP)
	waitErr := cmd.Wait()
	if scanErr != nil {
		return nil, fmt.Errorf("failed reading traceroute output: %w", scanErr)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("traceroute canceled: %w", map[bool]error{true: waitErr, false: ctxErr}[waitErr != nil])
	}
	if waitErr != nil && (cmdCtx.Err() != nil || len(hops) == 0) {
		return nil, fmt.Errorf("traceroute failed: %w", waitErr)
	}
	return &TracerouteResponse{
		Target: req.target, ResolvedIP: req.resolvedIP, ProbeMode: probeMode, MaxHops: req.maxHops,
		Hops: hops, ReachedDestination: reached, Timestamp: time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func convertMTRToTraceroute(mtr *probe.MTRResult, target, resolvedIP string, maxHops int) *TracerouteResponse {
	if mtr == nil {
		return nil
	}
	mode, target, resolvedIP := orDefaultStr(mtr.ProbeMode, "tcp_traceroute_fallback"), orDefaultStr(target, mtr.Target), orDefaultStr(resolvedIP, mtr.ResolvedIP)
	if maxHops <= 0 {
		maxHops = mtr.MaxHops
	}
	hops := make([]HopResult, 0, len(mtr.Hops))
	for i := range mtr.Hops {
		mh := &mtr.Hops[i]
		rtts, probes := convertMTRProbes(mh)
		hops = append(hops, HopResult{
			Hop: mh.Hop, IP: orDefaultStr(mh.IP, "*"), Hostname: mh.Hostname, Segment: mh.Segment,
			Silent: mh.Silent, RTTMs: rtts, AvgRTTMs: mh.AvgMs, TimedOut: mh.Received == 0,
			Responders: convertMTRResponders(mh.Responders), Probes: probes,
		})
	}
	return &TracerouteResponse{
		Target: target, ResolvedIP: resolvedIP, ProbeMode: mode, MaxHops: maxHops, Hops: hops,
		ReachedDestination: mtr.Reached, SilentTransitHops: mtr.SilentTransitHops,
		DestLossPct: mtr.DestLossPct, Timestamp: orDefaultStr(mtr.Timestamp, time.Now().UTC().Format(time.RFC3339)),
	}
}

func convertMTRProbes(mh *probe.MTRHop) ([]float64, []ProbeSample) {
	if len(mh.Probes) > 0 {
		probes, rtts := make([]ProbeSample, len(mh.Probes)), make([]float64, 0, len(mh.Probes))
		for j := range mh.Probes {
			ps := &mh.Probes[j]
			probes[j] = ProbeSample{Probe: ps.Cycle, IP: ps.IP, Hostname: ps.Hostname, RTTMs: ps.RTTMs, TimedOut: ps.TimedOut}
			if !ps.TimedOut {
				rtts = append(rtts, ps.RTTMs)
			}
		}
		return rtts, probes
	}
	if mh.Received == 2 && (mh.BestMs > 0 || mh.WorstMs > 0) {
		return []float64{mh.BestMs, mh.WorstMs}, nil
	}
	if mh.Received <= 0 {
		return nil, nil
	}
	rtts := make([]float64, mh.Received)
	for j := range rtts {
		rtts[j] = mh.AvgMs
	}
	return rtts, nil
}

func convertMTRResponders(src []probe.MTRHopResponder) []HopResponder {
	if len(src) == 0 {
		return nil
	}
	out := make([]HopResponder, len(src))
	for j := range src {
		mr := &src[j]
		rttPtrs := make([]*float64, len(mr.ProbeRTTs))
		for k, p := range mr.ProbeRTTs {
			if p != nil {
				v := *p
				rttPtrs[k] = &v
			}
		}
		if len(mr.ProbeRTTs) == 0 {
			rttPtrs = nil
		}
		out[j] = HopResponder{IP: mr.IP, Hostname: mr.Hostname, ProbeRTTs: rttPtrs, AvgRTTMs: mr.AvgMs}
	}
	return out
}

func orDefaultStr(val, fallback string) string {
	return map[bool]string{true: val, false: fallback}[val != ""]
}

func selectBestTraceroute(candidates ...*TracerouteResponse) *TracerouteResponse {
	var best *TracerouteResponse
	bestResp := -1
	for _, c := range candidates {
		if c == nil {
			continue
		}
		if c.ReachedDestination {
			return c
		}
		respCount := 0
		for i := range c.Hops {
			if len(c.Hops[i].RTTMs) > 0 {
				respCount++
			}
		}
		if best == nil || respCount > bestResp || (respCount == bestResp && len(c.Hops) > len(best.Hops)) {
			best, bestResp = c, respCount
		}
	}
	return best
}

func finalizeTracerouteResult(resp *TracerouteResponse, resolvedIP net.IP) {
	if resp == nil {
		return
	}
	targetStr := resp.ResolvedIP
	if resolvedIP != nil {
		targetStr = resolvedIP.String()
	}
	resp.Hops = trimTrailingSilentHops(resp.Hops, resp.ReachedDestination, targetStr, resp.Target)
	lastRespIdx := -1
	for i := range resp.Hops {
		if len(resp.Hops[i].RTTMs) > 0 {
			lastRespIdx = i
		}
	}
	silentCount, totalHops := 0, len(resp.Hops)
	for i := range resp.Hops {
		h := &resp.Hops[i]
		h.Silent = len(h.RTTMs) == 0 && (i < lastRespIdx || (resp.ReachedDestination && i < totalHops-1))
		if h.Silent {
			silentCount++
		}
		h.Segment = assignHopSegment(i, h, targetStr, resp.Target, totalHops, resp.ReachedDestination)
	}
	resp.SilentTransitHops, resp.DestLossPct = silentCount, computeDestLossPct(resp.Hops, resp.ReachedDestination)
}

func trimTrailingSilentHops(hops []HopResult, reached bool, targetStr, rawTarget string) []HopResult {
	if !reached || len(hops) == 0 {
		return hops
	}
	destIdx, lastRespIdx := -1, -1
	for i := range hops {
		if len(hops[i].RTTMs) == 0 {
			continue
		}
		lastRespIdx = i
		if destIdx == -1 && ((targetStr != "" && hops[i].IP == targetStr) || (rawTarget != "" && hops[i].IP == rawTarget)) {
			destIdx = i
		}
	}
	if trimIdx := map[bool]int{true: destIdx, false: lastRespIdx}[destIdx >= 0]; trimIdx >= 0 && trimIdx+1 < len(hops) {
		return hops[:trimIdx+1]
	}
	return hops
}

func assignHopSegment(hopIdx int, h *HopResult, targetStr, rawTarget string, totalHops int, reached bool) string {
	if (targetStr != "" && h.IP == targetStr) || (rawTarget != "" && h.IP == rawTarget) || (reached && hopIdx == totalHops-1) {
		return "Destination"
	}
	if hopIdx == 0 {
		if ip := net.ParseIP(h.IP); ip != nil && (ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLoopback()) {
			return "Gateway"
		}
	}
	return "Transit"
}

func computeDestLossPct(hops []HopResult, reached bool) float64 {
	if !reached {
		return 100.0
	}
	if len(hops) == 0 {
		return 0.0
	}
	n := len(hops[len(hops)-1].RTTMs)
	if n >= defaultProbesPerHop {
		return 0.0
	}
	return float64(defaultProbesPerHop-n) / float64(defaultProbesPerHop) * 100.0
}
