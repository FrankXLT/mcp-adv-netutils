package traceroute

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/probe"
	"github.com/FrankXLT/mcp-adv-netutils/internal/response"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/utils"
	"github.com/mark3labs/mcp-go/mcp"
	"golang.org/x/sync/errgroup"
)

type (
	// TracerouteParams defines the input parameters for a traceroute execution.
	TracerouteParams struct {
		Target   string `json:"target"`
		MaxHops  *int   `json:"max_hops,omitempty"`
		Timeout  *int   `json:"timeout_seconds,omitempty"`
		Protocol string `json:"protocol,omitempty"`
	}

	// HopResponder tracks per-IP latency samples for one ECMP responder at a hop.
	HopResponder struct {
		IP        string     `json:"ip"`
		Hostname  string     `json:"hostname,omitempty"`
		ProbeRTTs []*float64 `json:"probe_rtts,omitempty"`
		AvgRTTMs  float64    `json:"avg_rtt_ms"`
	}

	// ProbeSample records the outcome of a single probe at a given hop.
	ProbeSample struct {
		Probe    int     `json:"probe"`
		IP       string  `json:"ip,omitempty"`
		Hostname string  `json:"hostname,omitempty"`
		RTTMs    float64 `json:"rtt_ms,omitempty"`
		TimedOut bool    `json:"timed_out,omitempty"`
	}

	// HopResult represents a single hop discovered during a traceroute.
	HopResult struct {
		Hop        int            `json:"hop"`
		IP         string         `json:"ip"`
		Hostname   string         `json:"hostname,omitempty"`
		Segment    string         `json:"segment,omitempty"`
		Silent     bool           `json:"silent,omitempty"`
		RTTMs      []float64      `json:"rtt_ms"`
		AvgRTTMs   float64        `json:"avg_rtt_ms"`
		TimedOut   bool           `json:"timed_out"`
		Responders []HopResponder `json:"responders,omitempty"`
		Probes     []ProbeSample  `json:"probes,omitempty"`
	}

	// TracerouteResponse contains the complete traceroute output and metadata.
	TracerouteResponse struct {
		Target             string      `json:"target"`
		ResolvedIP         string      `json:"resolved_ip,omitempty"`
		Protocol           string      `json:"protocol,omitempty"`
		ProbeMode          string      `json:"probe_mode,omitempty"`
		MaxHops            int         `json:"max_hops"`
		SilentTransitHops  int         `json:"silent_transit_hops,omitempty"`
		DestLossPct        float64     `json:"dest_loss_pct"`
		Hops               []HopResult `json:"hops"`
		ReachedDestination bool        `json:"reached_destination"`
		Timestamp          string      `json:"timestamp"`
	}

	execDeps struct {
		lookPath        func(file string) (string, error)
		commandContext  func(ctx context.Context, name string, arg ...string) *exec.Cmd
		lookupIPAddr    func(ctx context.Context, host string) ([]net.IPAddr, error)
		lookupAddr      func(ctx context.Context, addr string) ([]string, error)
		icmpExec        func(ctx context.Context, target, resolvedIP string, maxHops, timeoutSec int) (*TracerouteResponse, error)
		recverrFunc     func(ctx context.Context, ip net.IP, protocol string, maxHops, cycles int, timeout time.Duration) *probe.MTRResult
		tcpFallbackFunc func(ctx context.Context, ip net.IP, maxHops int, timeout time.Duration) *probe.MTRResult
	}
)

const (
	defaultMaxHops       = 30
	maxAllowedHops       = 30
	defaultTimeoutSec    = 1
	maxAllowedTimeoutSec = 5
	ptrConcurrencyLimit  = 8
	ptrTimeout           = time.Second
)

var (
	hopLineRegex                 = regexp.MustCompile(`^\s*(\d+)\s+(.+)$`)
	msRegex                      = regexp.MustCompile(`(\d+(?:\.\d+)?)\s*ms`)
	errInvalidTracerouteProtocol = errors.New("protocol must be 'auto', 'udp', 'icmp', or 'tcp'")
)

func defaultDeps() execDeps {
	return execDeps{
		lookPath:       exec.LookPath,
		commandContext: exec.CommandContext,
		lookupIPAddr:   net.DefaultResolver.LookupIPAddr,
		lookupAddr:     net.DefaultResolver.LookupAddr,
		recverrFunc:    probe.ExecuteRecverrWave,
		tcpFallbackFunc: func(ctx context.Context, ip net.IP, maxHops int, timeout time.Duration) *probe.MTRResult {
			return probe.ExecuteTCPTraceroute(ctx, ip, maxHops, defaultProbesPerHop, timeout)
		},
	}
}

// HandleTraceroute executes a multi-hop route trace to the target.
//
//nolint:gocritic // Exported handler mirrors mcp-go ToolHandlerFunc value parameter.
func HandleTraceroute(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var params TracerouteParams
	if err := request.BindArguments(&params); err != nil {
		return nil, fmt.Errorf("failed to parse tool input: %w", utils.ParseJSONUnmarshalError(err))
	}

	res, err := Execute(ctx, params, nil)
	if err != nil {
		return nil, err
	}

	out, err := response.JSON(res)
	if err != nil {
		return nil, fmt.Errorf("failed to encode traceroute result: %w", err)
	}

	return out, nil
}

// Execute validates the target, runs traceroute, parses hops, and resolves PTR records concurrently.
func Execute(ctx context.Context, params TracerouteParams, guard *security.TargetGuard) (*TracerouteResponse, error) {
	return executeWithDeps(ctx, params, guard, defaultDeps())
}

func executeWithDeps(ctx context.Context, params TracerouteParams, guard *security.TargetGuard, deps execDeps) (*TracerouteResponse, error) {
	if ctx == nil {
		return nil, errors.New("context must not be nil")
	}

	proto, err := normalizeTracerouteProtocol(params.Protocol)
	if err != nil {
		return nil, err
	}

	target, resolvedIP, err := validateAndResolveTarget(ctx, params.Target, guard, deps.lookupIPAddr)
	if err != nil {
		return nil, err
	}

	maxHops := defaultMaxHops
	if params.MaxHops != nil && *params.MaxHops != 0 {
		maxHops = min(max(*params.MaxHops, 1), maxAllowedHops)
	}

	timeoutSec := defaultTimeoutSec
	if params.Timeout != nil {
		timeoutSec = min(max(*params.Timeout, 1), maxAllowedTimeoutSec)
	}

	resp, err := executeProbeCascade(ctx, target, resolvedIP, proto, maxHops, timeoutSec, deps)
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, errors.New("traceroute failed: nil response")
	}

	resp.Protocol = proto
	finalizeTracerouteResult(resp, net.ParseIP(resolvedIP))
	synthesizeSingleResponderHops(resp.Hops)

	if err := resolveHopHostnames(ctx, resp.Hops, deps.lookupAddr); err != nil {
		return nil, err
	}
	return resp, nil
}

func normalizeTracerouteProtocol(raw string) (string, error) {
	switch proto := strings.ToLower(strings.TrimSpace(raw)); proto {
	case "", "auto":
		return "auto", nil
	case "udp", "icmp", "tcp":
		return proto, nil
	default:
		return "", fmt.Errorf("%w: got %q", errInvalidTracerouteProtocol, raw)
	}
}

func validateAndResolveTarget(
	ctx context.Context,
	rawTarget string,
	guard *security.TargetGuard,
	lookupIPAddr func(context.Context, string) ([]net.IPAddr, error),
) (string, string, error) {
	trimmed := strings.TrimSpace(rawTarget)
	if strings.HasPrefix(trimmed, "-") {
		return "", "", fmt.Errorf("%w: target %q must not start with '-'", security.ErrTargetInvalid, trimmed)
	}

	target, err := security.SanitizeTarget(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("target sanitization failed: %w", err)
	}

	if guard != nil {
		ips, valErr := guard.ValidateHostOrIP(ctx, target)
		if valErr != nil {
			return "", "", fmt.Errorf("target validation failed: %w", valErr)
		}
		if len(ips) == 0 {
			return "", "", fmt.Errorf("traceroute target %q returned no allowed IPs", target)
		}
		return target, selectPreferredIP(ips).String(), nil
	}
	if addr, parseErr := netip.ParseAddr(target); parseErr == nil {
		if valErr := (*security.TargetGuard)(nil).ValidateIP(net.IP(addr.Unmap().AsSlice())); valErr != nil {
			return "", "", fmt.Errorf("target validation failed: %w", valErr)
		}
		return target, addr.Unmap().String(), nil
	}
	if isAlternateOrUnvalidatedIPTarget(target) {
		return "", "", fmt.Errorf("%w: unvalidated or alternate-radix IP target %q", security.ErrTargetInvalid, target)
	}
	if ips, lookupErr := lookupIPAddr(ctx, target); lookupErr == nil && len(ips) > 0 {
		resolvedIPs := make([]net.IP, 0, len(ips))
		for _, ipAddr := range ips {
			if valErr := (*security.TargetGuard)(nil).ValidateIP(ipAddr.IP); valErr != nil {
				return "", "", fmt.Errorf("resolved IP for %q blocked: %w", target, valErr)
			}
			resolvedIPs = append(resolvedIPs, ipAddr.IP)
		}
		return target, selectPreferredIP(resolvedIPs).String(), nil
	}
	return target, "", nil
}

func selectPreferredIP(ips []net.IP) net.IP {
	if len(ips) == 0 {
		return nil
	}
	for _, candidate := range ips {
		if candidate.To4() != nil {
			return candidate
		}
	}
	return ips[0]
}

func isAlternateOrUnvalidatedIPTarget(target string) bool {
	if net.ParseIP(target) != nil || strings.ContainsAny(target, ":[]%") {
		return true
	}

	trimmed := strings.TrimSuffix(target, ".")
	if trimmed == "" {
		return true
	}

	labels := strings.Split(trimmed, ".")
	allNumeric := true
	for _, label := range labels {
		if label == "" || !isValidDNSLabelChars(label) {
			return true
		}
		if !isNumericIPLabel(label) {
			allNumeric = false
		}
	}
	return allNumeric
}

func isValidDNSLabelChars(label string) bool {
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func isNumericIPLabel(label string) bool {
	if label == "" {
		return false
	}
	if strings.HasPrefix(label, "0x") || strings.HasPrefix(label, "0X") {
		if len(label) == 2 {
			return false
		}
		for i := 2; i < len(label); i++ {
			c := label[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(label); i++ {
		if label[i] < '0' || label[i] > '9' {
			return false
		}
	}
	return true
}

func parseTracerouteOutput(r io.Reader, target, resolvedIP string) ([]HopResult, bool, error) {
	scanner, hops, reached := bufio.NewScanner(r), make([]HopResult, 0), false
	for scanner.Scan() {
		line := scanner.Text()
		if matches := hopLineRegex.FindStringSubmatch(line); len(matches) >= 3 {
			hopNum, _ := strconv.Atoi(matches[1])
			hop, lineIPs := parseHopDetails(hopNum, matches[2])
			if matchesTarget(lineIPs, target, resolvedIP) {
				reached = true
			}
			hops = append(hops, hop)
			continue
		}
		// Handle continuation lines from multi-IP hops (indented lines without a hop number).
		if len(hops) > 0 && strings.HasPrefix(line, " ") {
			if contIPs, contRTTs := extractIPsAndRTTs(line); len(contIPs) > 0 || len(contRTTs) > 0 {
				last := &hops[len(hops)-1]
				if (last.TimedOut || last.IP == "*") && len(contIPs) > 0 {
					last.IP, last.TimedOut = contIPs[0], false
				}
				if len(contRTTs) > 0 {
					last.RTTMs = append(last.RTTMs, contRTTs...)
					last.AvgRTTMs = averageRTT(last.RTTMs)
				}
				if matchesTarget(contIPs, target, resolvedIP) {
					reached = true
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return hops, reached, fmt.Errorf("scanner error: %w", err)
	}
	return hops, reached, nil
}

func parseHopDetails(hopNum int, rest string) (HopResult, []string) {
	ips, rtts := extractIPsAndRTTs(rest)
	if len(ips) == 0 {
		return HopResult{Hop: hopNum, IP: "*", TimedOut: true}, nil
	}
	return HopResult{Hop: hopNum, IP: ips[0], RTTMs: rtts, AvgRTTMs: averageRTT(rtts)}, ips
}

func extractIPsAndRTTs(rest string) ([]string, []float64) {
	var ips []string
	seenIP := make(map[string]bool)
	for _, field := range strings.Fields(rest) {
		if addr, err := netip.ParseAddr(field); err == nil {
			if ipStr := addr.Unmap().String(); !seenIP[ipStr] {
				seenIP[ipStr] = true
				ips = append(ips, ipStr)
			}
		}
	}
	var rtts []float64
	for _, m := range msRegex.FindAllStringSubmatch(rest, -1) {
		if len(m) >= 2 {
			if val, err := strconv.ParseFloat(m[1], 64); err == nil {
				rtts = append(rtts, val)
			}
		}
	}
	return ips, rtts
}

func averageRTT(rtts []float64) float64 {
	if len(rtts) == 0 {
		return 0.0
	}
	var sum float64
	for _, v := range rtts {
		sum += v
	}
	return sum / float64(len(rtts))
}

func matchesTarget(ips []string, target, resolvedIP string) bool {
	for _, ip := range ips {
		if ip == target || (resolvedIP != "" && ip == resolvedIP) {
			return true
		}
	}
	return false
}

func synthesizeSingleResponderHops(hops []HopResult) {
	for i := range hops {
		h := &hops[i]
		if len(h.Responders) > 0 || h.Silent || h.IP == "" || h.IP == "*" {
			continue
		}
		ptrs := make([]*float64, len(h.RTTMs))
		probes := make([]ProbeSample, len(h.RTTMs))
		for k, rtt := range h.RTTMs {
			v := rtt
			ptrs[k] = &v
			probes[k] = ProbeSample{Probe: k + 1, IP: h.IP, Hostname: h.Hostname, RTTMs: rtt}
		}
		h.Responders = []HopResponder{{IP: h.IP, Hostname: h.Hostname, ProbeRTTs: ptrs, AvgRTTMs: h.AvgRTTMs}}
		if len(h.Probes) == 0 && len(probes) > 0 {
			h.Probes = probes
		}
	}
}

func visitHopIPFields(hops []HopResult, fn func(ip string, timedOut bool, hostname *string)) {
	for i := range hops {
		fn(hops[i].IP, hops[i].TimedOut, &hops[i].Hostname)
		for j := range hops[i].Responders {
			fn(hops[i].Responders[j].IP, false, &hops[i].Responders[j].Hostname)
		}
		for k := range hops[i].Probes {
			fn(hops[i].Probes[k].IP, hops[i].Probes[k].TimedOut, &hops[i].Probes[k].Hostname)
		}
	}
}

func resolveHopHostnames(
	ctx context.Context,
	hops []HopResult,
	lookupAddr func(context.Context, string) ([]string, error),
) error {
	uniqueIPs := make([]string, 0, len(hops))
	seen := make(map[string]int, len(hops))
	visitHopIPFields(hops, func(ip string, timedOut bool, hostname *string) {
		if timedOut || ip == "" || ip == "*" || *hostname != "" {
			return
		}
		if _, ok := seen[ip]; !ok {
			seen[ip] = len(uniqueIPs)
			uniqueIPs = append(uniqueIPs, ip)
		}
	})
	if len(uniqueIPs) == 0 {
		return nil
	}

	resolved := make([]string, len(uniqueIPs))
	g, gCtx := errgroup.WithContext(ctx)
	g.SetLimit(ptrConcurrencyLimit)
	for idx, ipStr := range uniqueIPs {
		g.Go(func() error {
			ptrCtx, cancel := context.WithTimeout(gCtx, ptrTimeout)
			defer cancel()

			if ptrs, err := lookupAddr(ptrCtx, ipStr); err == nil && len(ptrs) > 0 {
				resolved[idx] = strings.TrimSuffix(ptrs[0], ".")
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return fmt.Errorf("failed during PTR lookups: %w", err)
	}

	visitHopIPFields(hops, func(ip string, timedOut bool, hostname *string) {
		if timedOut || *hostname != "" {
			return
		}
		if idx, ok := seen[ip]; ok {
			*hostname = resolved[idx]
		}
	})
	return nil
}
