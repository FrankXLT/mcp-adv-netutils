package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/dns"
	"github.com/FrankXLT/mcp-adv-netutils/internal/mac_lookup"
	"github.com/FrankXLT/mcp-adv-netutils/internal/ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	miekgdns "github.com/miekg/dns"
)

const (
	defaultResolvConfPath = "/etc/resolv.conf"
	quickProbeTimeout     = 400 * time.Millisecond
	wanLookupTimeout      = 1000 * time.Millisecond
	maxWANBodyBytes       = 16 * 1024
)

// NetworkInfoParams controls optional WAN lookup, subnet map target, and quick probes.
type NetworkInfoParams struct {
	IncludeWAN     *bool  `json:"include_wan,omitempty"`
	SubnetCIDR     string `json:"subnet_cidr,omitempty"`
	RunQuickProbes *bool  `json:"run_quick_probes,omitempty"`
}

// HostInfo summarizes the local host identity and runtime platform.
type HostInfo struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
}

// InterfaceInfo describes a local network interface and its bound CIDRs.
type InterfaceInfo struct {
	Name        string   `json:"name"`
	MAC         string   `json:"mac,omitempty"`
	MTU         int      `json:"mtu"`
	Up          bool     `json:"up"`
	CIDRs       []string `json:"cidrs,omitempty"`
	PrimaryIPv4 string   `json:"primary_ipv4,omitempty"`
	PrimaryCIDR string   `json:"primary_cidr,omitempty"`
}

// GatewayInfo reports the discovered default IPv4 gateway and its reachability.
type GatewayInfo struct {
	IP        string  `json:"ip,omitempty"`
	Interface string  `json:"interface,omitempty"`
	RTTMs     float64 `json:"rtt_ms,omitempty"`
	Reachable bool    `json:"reachable"`
}

// WANInfo reports bounded public WAN IP and ASN/organization metadata.
type WANInfo struct {
	PublicIP  string  `json:"public_ip,omitempty"`
	ASN       string  `json:"asn,omitempty"`
	Org       string  `json:"org,omitempty"`
	LatencyMs float64 `json:"latency_ms,omitempty"`
	Reachable bool    `json:"reachable"`
	Source    string  `json:"source,omitempty"`
	Skipped   bool    `json:"skipped,omitempty"`
}

// SubnetDot represents one active host entry inside a /24 subnet dot map.
type SubnetDot struct {
	Octet    int     `json:"octet"`
	IP       string  `json:"ip"`
	Hostname string  `json:"hostname,omitempty"`
	MAC      string  `json:"mac,omitempty"`
	Vendor   string  `json:"vendor,omitempty"`
	Category string  `json:"category"`
	RTTMs    float64 `json:"rtt_ms,omitempty"`
}

// Subnet24Map describes active hosts observed within a local /24 subnet.
type Subnet24Map struct {
	CIDR         string      `json:"cidr,omitempty"`
	GatewayOctet int         `json:"gateway_octet,omitempty"`
	SelfOctet    int         `json:"self_octet,omitempty"`
	ActiveCount  int         `json:"active_count"`
	ActiveHosts  []SubnetDot `json:"active_hosts,omitempty"`
}

// QuickProbeResult records the outcome of a fast bounded connectivity probe.
type QuickProbeResult struct {
	Label  string  `json:"label"`
	Target string  `json:"target"`
	Status string  `json:"status"`
	RTTMs  float64 `json:"rtt_ms,omitempty"`
	Detail string  `json:"detail,omitempty"`
}

// NetworkInfoResult aggregates host, interface, gateway, DNS, WAN, /24 map, and quick probe data.
type NetworkInfoResult struct {
	Host           HostInfo           `json:"host"`
	Interfaces     []InterfaceInfo    `json:"interfaces"`
	DefaultGateway GatewayInfo        `json:"default_gateway"`
	DNSServers     []string           `json:"dns_servers"`
	WAN            WANInfo            `json:"wan"`
	Subnet24       Subnet24Map        `json:"subnet_24"`
	QuickProbes    []QuickProbeResult `json:"quick_probes,omitempty"`
	Timestamp      string             `json:"timestamp"`
}

type wanEndpoints struct{ traceURL, ipInfoURL string }

func defaultWANEndpoints() wanEndpoints {
	return wanEndpoints{traceURL: "https://1.1.1.1/cdn-cgi/trace", ipInfoURL: "https://ipinfo.io/json"}
}

// ExecuteNetworkInfo gathers local host, interface, gateway, DNS, /24 ARP map,
// optional bounded WAN info, and concurrent guarded quick probes.
func ExecuteNetworkInfo(ctx context.Context, params NetworkInfoParams, guard *security.TargetGuard, dnsCfg *dns.QueryConfig) (*NetworkInfoResult, error) {
	return executeNetworkInfo(ctx, params, guard, dnsCfg, defaultWANEndpoints())
}

func executeNetworkInfo(ctx context.Context, params NetworkInfoParams, guard *security.TargetGuard, dnsCfg *dns.QueryConfig, endpoints wanEndpoints) (*NetworkInfoResult, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: context must not be nil", security.ErrTargetInvalid)
	}
	effectiveGuard := guard
	if effectiveGuard == nil {
		var err error
		if effectiveGuard, err = security.NewTargetGuard(nil, nil); err != nil {
			return nil, fmt.Errorf("failed to initialize target guard: %w", err)
		}
	}
	explicitSubnet, err := validateExplicitSubnet24(params.SubnetCIDR, effectiveGuard)
	if err != nil {
		return nil, err
	}

	hostname, _ := os.Hostname()
	host := HostInfo{Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH}
	ifaces, dnsServers := collectHostInterfaces(), collectDNSServers(dnsCfg)
	gw, _ := discoverDefaultGateway(ctx)

	var wan WANInfo
	var probes []QuickProbeResult
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		wan = probeWANInfo(ctx, params.IncludeWAN, effectiveGuard, endpoints)
	}()
	go func() {
		defer wg.Done()
		if params.RunQuickProbes == nil || *params.RunQuickProbes {
			probes = runQuickProbes(ctx, gw.IP, dnsServers, effectiveGuard)
			for i := range probes {
				if probes[i].Label == "Gateway" {
					gw.Reachable, gw.RTTMs = probes[i].Status == "reachable", probes[i].RTTMs
					break
				}
			}
		} else if gw.IP != "" {
			if res, ok := probeQuickTarget(ctx, "Gateway", gw.IP, effectiveGuard); ok {
				gw.Reachable, gw.RTTMs = res.Status == "reachable", res.RTTMs
			}
		}
	}()
	wg.Wait()

	return &NetworkInfoResult{
		Host: host, Interfaces: ifaces, DefaultGateway: gw, DNSServers: dnsServers,
		WAN: wan, Subnet24: buildSubnet24Map(ctx, explicitSubnet, ifaces, host, gw, effectiveGuard),
		QuickProbes: probes, Timestamp: time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func validateExplicitSubnet24(rawCIDR string, guard *security.TargetGuard) (*netip.Prefix, error) {
	trimmed := strings.TrimSpace(rawCIDR)
	if trimmed == "" {
		return nil, nil //nolint:nilnil // Empty input legitimately means "no explicit subnet".
	}
	ip, _, err := guard.ValidateCIDR(trimmed)
	if err != nil {
		return nil, fmt.Errorf("subnet_cidr validation failed: %w", err)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("%w: subnet_cidr must be an IPv4 CIDR", security.ErrTargetInvalid)
	}
	p24 := netip.PrefixFrom(netip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], ip4[3]}), 24).Masked()
	return &p24, nil
}

func collectHostInterfaces() []InterfaceInfo {
	rawIfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]InterfaceInfo, 0, len(rawIfaces))
	for i := range rawIfaces {
		ifi := &rawIfaces[i]
		info := InterfaceInfo{Name: ifi.Name, MAC: ifi.HardwareAddr.String(), MTU: ifi.MTU, Up: ifi.Flags&net.FlagUp != 0}
		if addrs, aErr := ifi.Addrs(); aErr == nil {
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP == nil {
					continue
				}
				ones, bits := ipNet.Mask.Size()
				cidr := fmt.Sprintf("%s/%d", ipNet.IP.String(), ones)
				info.CIDRs = append(info.CIDRs, cidr)
				if bits == 32 && info.PrimaryIPv4 == "" {
					if ip4 := ipNet.IP.To4(); ip4 != nil {
						info.PrimaryIPv4, info.PrimaryCIDR = ip4.String(), cidr
					}
				}
			}
		}
		out = append(out, info)
	}
	return out
}

func collectDNSServers(dnsCfg *dns.QueryConfig) []string {
	var servers []string
	appendUnique := func(list []string) {
		for _, s := range list {
			if trimmed := strings.TrimSpace(s); trimmed != "" && !slices.Contains(servers, trimmed) {
				servers = append(servers, trimmed)
			}
		}
	}
	if dnsCfg != nil && len(dnsCfg.LocalServers) > 0 {
		appendUnique(dnsCfg.LocalServers)
		if len(servers) > 0 {
			return servers
		}
	}
	if cfg, err := miekgdns.ClientConfigFromFile(defaultResolvConfPath); err == nil && cfg != nil {
		appendUnique(cfg.Servers)
	}
	return servers
}

func probeWANInfo(ctx context.Context, includeWAN *bool, guard *security.TargetGuard, endpoints wanEndpoints) WANInfo {
	if includeWAN != nil && !*includeWAN {
		return WANInfo{Skipped: true}
	}
	wanCtx, cancel := context.WithTimeout(ctx, wanLookupTimeout)
	defer cancel()
	transport := &http.Transport{DialContext: guard.DialContext, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: wanLookupTimeout, Transport: transport}
	var wan WANInfo
	blocked, attempted := 0, 0
	for _, ep := range []struct {
		url   string
		parse func([]byte, time.Duration, *WANInfo)
	}{
		{endpoints.traceURL, parseTraceResponse},
		{endpoints.ipInfoURL, parseIPInfoResponse},
	} {
		if ep.url == "" || wanCtx.Err() != nil {
			continue
		}
		attempted++
		start := time.Now()
		body, allowed, ok := guardedHTTPGet(wanCtx, client, guard, ep.url)
		if !allowed {
			blocked++
		} else if ok {
			ep.parse(body, time.Since(start), &wan)
		}
	}
	if attempted > 0 && blocked == attempted {
		return WANInfo{Skipped: true, Source: "blocked_by_guard"}
	}
	return wan
}

func guardedHTTPGet(ctx context.Context, client *http.Client, guard *security.TargetGuard, rawURL string) ([]byte, bool, bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return nil, false, false
	}
	if _, err = guard.ValidateHostOrIP(ctx, u.Hostname()); err != nil {
		return nil, false, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return nil, true, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, true, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, true, false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxWANBodyBytes))
	return data, true, err == nil
}

func parseTraceResponse(body []byte, elapsed time.Duration, wan *WANInfo) {
	for _, line := range strings.Split(string(body), "\n") {
		if k, v, hasEq := strings.Cut(strings.TrimSpace(line), "="); hasEq && k == "ip" {
			if addr, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
				wan.PublicIP, wan.LatencyMs, wan.Reachable, wan.Source = addr.String(), float64(elapsed.Microseconds())/1000.0, true, "cloudflare_trace"
				return
			}
		}
	}
}

func parseIPInfoResponse(body []byte, elapsed time.Duration, wan *WANInfo) {
	var payload struct {
		IP  string `json:"ip"`
		Org string `json:"org"`
	}
	if json.Unmarshal(body, &payload) != nil {
		return
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(payload.IP)); err == nil && wan.PublicIP == "" {
		wan.PublicIP, wan.LatencyMs, wan.Reachable, wan.Source = addr.String(), float64(elapsed.Microseconds())/1000.0, true, "ipinfo"
	}
	if org := strings.TrimSpace(payload.Org); org != "" {
		if asn, rest, ok := strings.Cut(org, " "); ok && strings.HasPrefix(asn, "AS") {
			wan.ASN, wan.Org = asn, strings.TrimSpace(rest)
		} else {
			wan.Org = org
		}
	}
}

func runQuickProbes(ctx context.Context, gwIP string, dnsServers []string, guard *security.TargetGuard) []QuickProbeResult {
	type targetSpec struct{ label, target string }
	specs := make([]targetSpec, 0, 4)
	if gwIP != "" {
		specs = append(specs, targetSpec{"Gateway", gwIP})
	}
	if len(dnsServers) > 0 && dnsServers[0] != "" {
		specs = append(specs, targetSpec{"Local DNS", dnsServers[0]})
	}
	specs = append(specs, targetSpec{"Cloudflare", "1.1.1.1"}, targetSpec{"Public DNS", "9.9.9.9"})
	results, allowed := make([]QuickProbeResult, len(specs)), make([]bool, len(specs))
	var wg sync.WaitGroup
	for i, spec := range specs {
		wg.Add(1)
		go func(idx int, s targetSpec) {
			defer wg.Done()
			results[idx], allowed[idx] = probeQuickTarget(ctx, s.label, s.target, guard)
		}(i, spec)
	}
	wg.Wait()
	out := make([]QuickProbeResult, 0, len(specs))
	for i := range specs {
		if allowed[i] {
			out = append(out, results[i])
		}
	}
	return out
}

func probeQuickTarget(ctx context.Context, label, target string, guard *security.TargetGuard) (QuickProbeResult, bool) {
	if _, err := guard.ValidateHostOrIP(ctx, target); err != nil {
		return QuickProbeResult{}, false
	}
	one := 1
	resp, err := ping.Execute(ctx, ping.PingParams{Target: target, Count: &one}, &ping.Config{Timeout: quickProbeTimeout, Count: 1, Guard: guard})
	if err != nil {
		return QuickProbeResult{Label: label, Target: target, Status: "unreachable", Detail: err.Error()}, true
	}
	status := "unreachable"
	if resp.PacketsReceived > 0 {
		status = "reachable"
	}
	return QuickProbeResult{Label: label, Target: target, Status: status, RTTMs: resp.AvgRTT, Detail: fmt.Sprintf("mode=%s", resp.ProbeMode)}, true
}

func buildSubnet24Map(ctx context.Context, explicit *netip.Prefix, ifaces []InterfaceInfo, host HostInfo, gw GatewayInfo, guard *security.TargetGuard) Subnet24Map {
	targetPrefix := selectSubnet24Prefix(explicit, ifaces, gw, guard)
	if !targetPrefix.IsValid() {
		return Subnet24Map{}
	}
	_, ipNet, err := net.ParseCIDR(targetPrefix.String())
	if err != nil {
		return Subnet24Map{}
	}
	dots := make(map[int]SubnetDot)
	if rawARP, _, arpErr := collectARPEntries(ctx, ipNet, "", false, 500*time.Millisecond, guard); arpErr == nil {
		neighbors, _, _ := buildARPNeighbors(rawARP, ipNet, "", guard)
		for i := range neighbors {
			addr, pErr := netip.ParseAddr(neighbors[i].IP)
			if pErr != nil || !addr.Is4() {
				continue
			}
			oct, cat := int(addr.As4()[3]), "physical"
			if neighbors[i].IsLAA {
				cat = "virtual"
			}
			dots[oct] = SubnetDot{Octet: oct, IP: neighbors[i].IP, Hostname: neighbors[i].Hostname, MAC: neighbors[i].MAC, Vendor: neighbors[i].Vendor, Category: cat}
		}
	}
	res := Subnet24Map{CIDR: targetPrefix.String()}
	overlaySelfAndGateway(&res, dots, targetPrefix, ifaces, host, gw)
	active := make([]SubnetDot, 0, len(dots))
	for _, dot := range dots {
		active = append(active, dot)
	}
	sort.Slice(active, func(i, j int) bool { return active[i].Octet < active[j].Octet })
	res.ActiveCount, res.ActiveHosts = len(active), active
	return res
}

func selectSubnet24Prefix(explicit *netip.Prefix, ifaces []InterfaceInfo, gw GatewayInfo, guard *security.TargetGuard) netip.Prefix {
	if explicit != nil {
		return *explicit
	}
	var candidates []netip.Prefix
	for i := range ifaces {
		addr, err := netip.ParseAddr(ifaces[i].PrimaryIPv4)
		if !ifaces[i].Up || err != nil || !addr.Is4() || addr.IsLoopback() {
			continue
		}
		p24 := netip.PrefixFrom(addr, 24).Masked()
		if gw.Interface != "" && ifaces[i].Name == gw.Interface {
			if _, _, gErr := guard.ValidateCIDR(p24.String()); gErr == nil {
				return p24
			}
		}
		if !addr.IsLinkLocalUnicast() {
			candidates = append(candidates, p24)
		}
	}
	for _, p24 := range candidates {
		if _, _, err := guard.ValidateCIDR(p24.String()); err == nil {
			return p24
		}
	}
	return netip.Prefix{}
}

func overlaySelfAndGateway(res *Subnet24Map, dots map[int]SubnetDot, p24 netip.Prefix, ifaces []InterfaceInfo, host HostInfo, gw GatewayInfo) {
	for i := range ifaces {
		addr, err := netip.ParseAddr(ifaces[i].PrimaryIPv4)
		if err != nil || !addr.Is4() || !p24.Contains(addr) {
			continue
		}
		oct := int(addr.As4()[3])
		if res.SelfOctet == 0 {
			res.SelfOctet = oct
		}
		dot := dots[oct]
		dot.Octet, dot.IP, dot.Hostname, dot.Category, dot.RTTMs = oct, addr.String(), host.Hostname, "self", 0.05
		if dot.MAC == "" && ifaces[i].MAC != "" {
			if lookup, lErr := mac_lookup.Execute(ifaces[i].MAC); lErr == nil {
				dot.MAC, dot.Vendor = lookup.NormalizedMAC, lookup.Vendor
			} else {
				dot.MAC = ifaces[i].MAC
			}
		}
		dots[oct] = dot
	}
	if gwAddr, err := netip.ParseAddr(gw.IP); err == nil && gwAddr.Is4() && p24.Contains(gwAddr) {
		oct := int(gwAddr.As4()[3])
		res.GatewayOctet = oct
		if dot, exists := dots[oct]; exists {
			dot.Category = "gateway"
			if gw.RTTMs > 0 {
				dot.RTTMs = gw.RTTMs
			}
			dots[oct] = dot
		} else if gw.Reachable {
			dot := SubnetDot{Octet: oct, IP: gwAddr.String(), Category: "gateway"}
			if gw.RTTMs > 0 {
				dot.RTTMs = gw.RTTMs
			}
			dots[oct] = dot
		}
	}
}
