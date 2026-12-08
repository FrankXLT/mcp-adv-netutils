package recipes

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/ascii"
	"github.com/FrankXLT/mcp-adv-netutils/internal/http_ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/port_scan"
	"github.com/FrankXLT/mcp-adv-netutils/internal/probe"
	"github.com/FrankXLT/mcp-adv-netutils/internal/resolver"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
	"github.com/FrankXLT/mcp-adv-netutils/internal/tls"
	"github.com/FrankXLT/mcp-adv-netutils/internal/traceroute"
	"github.com/FrankXLT/mcp-adv-netutils/internal/wol"
)

const sampleTimestamp = "2026-12-07T12:00:00Z"

var sampleBuilders = map[string]func() *RecipeResult{
	"recipe_diff_dns":      sampleDiffDNSResult,
	"recipe_diff_http":     sampleDiffHTTPResult,
	"recipe_diff_ping":     sampleDiffPingResult,
	"recipe_diff_snapshot": sampleDiffSnapshotResult,
	"recipe_host_card":     sampleHostCardResult,
	"recipe_lan_radar":     sampleLANRadarResult,
	"recipe_path_autopsy":  samplePathAutopsyResult,
	"recipe_wake_verify":   sampleWakeVerifyResult,
	"render_run_digest":    sampleRenderRunDigestResult,
}

// SampleRecipeTools returns the sorted list of recipe tools supported by SampleRecipeResult.
func SampleRecipeTools() []string {
	tools := make([]string, 0, len(sampleBuilders))
	for tool := range sampleBuilders {
		tools = append(tools, tool)
	}
	slices.Sort(tools)
	return tools
}

// SampleRecipeResult returns a deterministic, offline-constructed RecipeResult for a recipe tool.
func SampleRecipeResult(tool string) (*RecipeResult, error) {
	fn, ok := sampleBuilders[strings.TrimSpace(tool)]
	if !ok {
		return nil, fmt.Errorf("unknown sample recipe tool %q", tool)
	}
	return fn(), nil
}

func sampleDiffPingResult() *RecipeResult {
	specs := buildDiffPingSpecs("192.0.2.1", "198.51.100.2", "203.0.113.1", "api.example.com")
	rtts := []float64{0.18, 1.42, 11.65, 18.30, 24.85}
	hops := make([]DiffPingHop, len(specs))
	var totalSent, totalRecv int
	for i, sp := range specs {
		hops[i] = DiffPingHop{
			Stage: sp.stage, Address: sp.address, ProbeMode: "icmp",
			PacketsSent: 3, PacketsReceived: 3, LossPct: 0, AvgRTTMs: rtts[i],
			Status: StatusOK, Detail: "3/3 ok", role: sp.role,
		}
		totalSent += 3
		totalRecv += 3
	}
	tcpChecks := []DiffPingTCPCheck{
		{Port: 80, State: "SYN-ACK", RTTMs: 22.14},
		{Port: 443, State: "SYN-ACK", RTTMs: 23.40},
	}
	arpRes := &probe.ARPSweepResult{
		TotalCount: 3,
		Neighbors: []probe.ARPNeighbor{{
			IP: "192.0.2.1", MAC: "00:00:5e:00:53:01", Vendor: "Example Router",
			AddressType: "unicast_uaa", Group: "PHYSICAL",
		}},
	}
	rows, spark, health, arpCount := buildDiffPingCardData(hops, tcpChecks, arpRes)
	diag, status := diagnoseDiffPing(hops, tcpChecks)
	return makeRecipeResult(&cardSpec{
		ToolName: "diff_ping", Title: "DIFF PING LADDER", Subtitle: "4-Stage Path & Port Check",
		Target: "api.example.com", Status: status, Summary: diag, DurationMS: 48,
		Metrics: []ascii.MetricKV{
			{Label: "Target IP", Value: "198.51.100.10"},
			{Label: "ARP Cache", Value: strconv.Itoa(arpCount)},
		},
		Headers:     []string{"Stage", "Address", "Mode", "Loss%", "RTT", "Detail"},
		Rows:        rows,
		SparkValues: spark, HealthStates: health,
		RawData: DiffPingData{
			Target: "api.example.com", ResolvedIP: "198.51.100.10", Diagnosis: diag,
			PacketsSent: totalSent, PacketsReceived: totalRecv, Hops: hops,
			TCPChecks: tcpChecks, ARPNeighbors: arpCount, GatewaySource: "param",
		},
	})
}

func sampleDiffDNSResult() *RecipeResult {
	splitRes := &probe.SplitDNSResult{
		Domain:        "app.example.com",
		OverallStatus: "SPLIT-DETECTED",
		SplitDetected: true,
		SplitStatus:   "yes",
		Comparisons: []probe.SplitDNSComparison{
			{
				RecordType: "A", Status: "SPLIT-LOCAL",
				LocalAnswers: []string{"192.0.2.10"}, RemoteAnswers: []string{"203.0.113.10"},
				LocalTTL: 60, RemoteTTL: 300,
			},
			{
				RecordType: "AAAA", Status: "SPLIT-LOCAL",
				LocalAnswers: []string{"2001:db8:1::10"}, RemoteAnswers: []string{"2001:db8:2::10"},
				LocalTTL: 60, RemoteTTL: 300,
			},
			{
				RecordType: "TXT", Status: "MATCH",
				LocalAnswers: []string{"v=spf1 -all"}, RemoteAnswers: []string{"v=spf1 -all"},
				LocalTTL: 300, RemoteTTL: 300,
			},
			{
				RecordType: "MX", Status: "MATCH",
				LocalAnswers: []string{"10 mail.example.com."}, RemoteAnswers: []string{"10 mail.example.com."},
				LocalTTL: 300, RemoteTTL: 300,
			},
		},
		Timestamp: sampleTimestamp,
	}
	resResp := &resolver.ResolverResponse{
		Hostname: "app.example.com", Timestamp: sampleTimestamp, IPVersion: "both",
		IPv4Addresses: []string{"192.0.2.10"}, IPv6Addresses: []string{"2001:db8:1::10"},
	}
	rows, health, status := buildDiffDNSRows(splitRes)
	notes := []string{fmt.Sprintf("System resolver: IPv4=%v IPv6=%v", resResp.IPv4Addresses, resResp.IPv6Addresses)}
	summary := fmt.Sprintf("%s: %s (%d record types checked)", splitRes.Domain, splitRes.OverallStatus, len(splitRes.Comparisons))
	return makeStaticRecipeResult(&cardSpec{
		ToolName: "diff_dns", Title: "DIFF DNS AUDIT", Subtitle: "Local vs Public DoH", Target: splitRes.Domain,
		Status: status, Summary: summary, DurationMS: 34,
		Metrics: []ascii.MetricKV{{Label: "Audit Status", Value: splitRes.OverallStatus}, {Label: "Split DNS", Value: "true"}},
		Headers: []string{"Type", "Result", "Local", "Remote"}, Rows: rows, HealthStates: health, Notes: notes,
		RawData: DiffDNSData{
			Domain: splitRes.Domain, OverallStatus: splitRes.OverallStatus, SplitDetected: splitRes.SplitDetected,
			SplitStatus: splitRes.SplitStatus, Comparisons: splitRes.Comparisons, SystemResolver: resResp,
		},
	})
}

type sampleHTTPConfig struct {
	target     string
	expDays    int
	minTLSDays int
	notAfter   string
	durationMS int64
	httpDNS    float64
	httpTCP    float64
	httpTTFB   float64
	httpTotal  float64
	httpsDNS   float64
	httpsTCP   float64
	httpsTLS   float64
	httpsTTFB  float64
	httpsTotal float64
}

func buildSampleDiffHTTPResult(cfg *sampleHTTPConfig) *RecipeResult {
	httpURL, httpsURL, displayTarget, customPort, _ := deriveAutoHTTPURLs("https://" + cfg.target)
	chainValid, expDays := true, cfg.expDays
	httpEp := DiffHTTPEndpoint{
		URL: httpURL, StatusCode: 301, RedirectURL: httpsURL, StatusText: "301 Moved Permanently",
		DNSMs: cfg.httpDNS, TCPMs: cfg.httpTCP, TTFBMs: cfg.httpTTFB, TotalMs: cfg.httpTotal, Status: StatusOK,
	}
	httpsEp := DiffHTTPEndpoint{
		URL: httpsURL, StatusCode: 200,
		DNSMs: cfg.httpsDNS, TCPMs: cfg.httpsTCP, TLSMs: cfg.httpsTLS, TTFBMs: cfg.httpsTTFB, TotalMs: cfg.httpsTotal,
		ChainValid: &chainValid, ExpiresDays: &expDays, IsExpired: false,
		Subject: "CN=" + cfg.target, Issuer: "CN=Example Intermediate CA, O=Example Trust",
		TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256",
		NotAfter: cfg.notAfter, Status: StatusOK,
	}
	if isTLSExpiringSoon(&httpsEp, cfg.minTLSDays) {
		httpsEp.Status = worstStatus(httpsEp.Status, StatusWARN)
		httpsEp.Detail = joinDetail(httpsEp.Detail, formatTLSExpiringDetail(expDays, cfg.minTLSDays))
	}
	httpsEp.StatusText = formatHTTPSStatusText(&httpsEp, cfg.minTLSDays)
	overall, verdict, protoSummary, summary := finalizeAutoHTTPPair(&httpEp, &httpsEp, displayTarget, customPort, cfg.minTLSDays)
	endpoints := []DiffHTTPEndpoint{httpEp, httpsEp}
	rows, spark, health, _ := buildDiffHTTPRows(endpoints, cfg.minTLSDays)
	return makeStaticRecipeResult(&cardSpec{
		ToolName: "diff_http", Title: "WEBSITE & TLS", Subtitle: verdict, Target: displayTarget,
		Status: overall, Summary: summary, DurationMS: cfg.durationMS,
		Metrics: []ascii.MetricKV{
			{Label: "Protocol", Value: protoSummary},
			{Label: "Verdict", Value: verdict},
			{Label: "Status", Value: overall},
		},
		Headers: diffHTTPHeaders(), Rows: rows, SparkValues: spark, HealthStates: health,
		RawData: DiffHTTPData{
			Mode: autoModeName, Verdict: verdict, ProtocolSummary: protoSummary,
			MinTLSDays: cfg.minTLSDays, Endpoints: endpoints,
		},
	})
}

func sampleDiffHTTPResult() *RecipeResult {
	return buildSampleDiffHTTPResult(&sampleHTTPConfig{
		target: "example.com", expDays: 74, notAfter: "2027-02-19T23:59:59Z", durationMS: 39,
		httpDNS: 4.0, httpTCP: 7.0, httpTTFB: 5.0, httpTotal: 16.0,
		httpsDNS: 4.2, httpsTCP: 7.4, httpsTLS: 14.3, httpsTTFB: 13.1, httpsTotal: 39.0,
	})
}

// SampleDiffHTTPExpiringResult returns a deterministic WARN RecipeResult for an expiring TLS certificate.
func SampleDiffHTTPExpiringResult() (*RecipeResult, error) {
	return buildSampleDiffHTTPResult(&sampleHTTPConfig{
		target: "api.example.com", expDays: 11, minTLSDays: 14, notAfter: "2026-12-18T23:59:59Z", durationMS: 37,
		httpDNS: 4.0, httpTCP: 7.0, httpTTFB: 4.0, httpTotal: 15.0,
		httpsDNS: 4.0, httpsTCP: 7.0, httpsTLS: 14.0, httpsTTFB: 11.0, httpsTotal: 36.0,
	}), nil
}

func sampleDiffSnapshotResult() *RecipeResult {
	baseline := []probe.ARPNeighbor{
		{IP: "192.0.2.1", MAC: "00:00:5e:00:53:01", Vendor: "Example Router", AddressType: "unicast_uaa", Group: "PHYSICAL", Interface: "eth0"},
		{IP: "192.0.2.10", MAC: "00:00:5e:00:53:10", Vendor: "Example Server", AddressType: "unicast_uaa", Group: "PHYSICAL", Interface: "eth0"},
		{IP: "192.0.2.20", MAC: "00:00:5e:00:53:20", Vendor: "Example Workstation", AddressType: "unicast_uaa", Group: "PHYSICAL", Interface: "eth0"},
	}
	current := []probe.ARPNeighbor{
		{IP: "192.0.2.1", MAC: "00:00:5e:00:53:01", Vendor: "Example Router", AddressType: "unicast_uaa", Group: "PHYSICAL", Interface: "eth0"},
		{IP: "192.0.2.10", MAC: "00:00:5e:00:53:10", Vendor: "Example Server", AddressType: "unicast_uaa", Group: "PHYSICAL", Interface: "eth0"},
		{IP: "192.0.2.20", MAC: "00:00:5e:00:53:21", Vendor: "Example Workstation", AddressType: "unicast_uaa", Group: "PHYSICAL", Interface: "eth0"},
		{IP: "192.0.2.35", MAC: "00:00:5e:00:53:35", Vendor: "Example Switch", AddressType: "unicast_uaa", Group: "PHYSICAL", Interface: "eth0"},
	}
	diffs, added, removed, changed := computeARPSnapshotDiff(baseline, current)
	rows, health := make([]ascii.TableRow, 0, len(diffs)), make([]string, 0, len(diffs))
	for i := range diffs {
		d := &diffs[i]
		rows = append(rows, ascii.TableRow{Status: StatusWARN, Cells: []string{d.DiffType, d.IP, d.MAC, d.Vendor, d.Detail}})
		health = append(health, StatusWARN)
	}
	summary := fmt.Sprintf("Baseline %q diff: +%d added, -%d removed, ~%d changed", "office-lan", added, removed, changed)
	return makeStaticRecipeResult(&cardSpec{
		ToolName: "diff_snapshot", Title: "DIFF SNAPSHOT", Subtitle: "ARP Neighbor Delta", Target: "office-lan",
		Status: StatusWARN, Summary: summary, DurationMS: 42,
		Metrics: []ascii.MetricKV{{Label: "Baseline", Value: "office-lan"}, {Label: "+/-/~", Value: fmt.Sprintf("+%d / -%d / ~%d", added, removed, changed)}},
		Headers: []string{"Diff", "IP", "MAC", "Vendor", "Detail"}, Rows: rows, HealthStates: health,
		Notes: []string{"Subnet CIDR: 192.0.2.0/24"},
		RawData: DiffSnapshotData{
			Baseline: "office-lan", Added: added, Removed: removed, Changed: changed,
			TotalCurr: len(current), TotalBase: len(baseline), Diffs: diffs,
		},
	})
}

func sampleHostCardResult() *RecipeResult {
	data := HostCardData{
		Target:     "srv-web.example.net",
		ResolvedIP: "198.51.100.20",
		DNS: &resolver.ResolverResponse{
			Hostname: "srv-web.example.net", Timestamp: sampleTimestamp, IPVersion: "both",
			IPv4Addresses: []string{"198.51.100.20"}, IPv6Addresses: []string{"2001:db8:1::20"},
		},
		ARP: &probe.ARPNeighbor{
			IP: "198.51.100.20", MAC: "00:00:5e:00:53:20", Vendor: "Example Server Corp",
			AddressType: "unicast_uaa", Group: "PHYSICAL", Hostname: "srv-web.example.net", Interface: "eth0",
		},
		Ping: &ping.PingResponse{
			Target: "srv-web.example.net", ResolvedIP: "198.51.100.20", ProbeMode: "icmp",
			PacketsSent: 2, PacketsReceived: 2, PacketLoss: 0, MinRTT: 1.15, MaxRTT: 1.41, AvgRTT: 1.28,
			Timestamp: sampleTimestamp,
		},
		Ports: &port_scan.PortScanResponse{
			Target: "srv-web.example.net", IP: "198.51.100.20", OpenCount: 3, Timestamp: sampleTimestamp,
			Ports: []port_scan.PortResult{
				{Port: 22, State: "open", RTTMs: 1.20, Service: "SSH"},
				{Port: 80, State: "open", RTTMs: 1.31, Service: "HTTP"},
				{Port: 443, State: "open", RTTMs: 1.42, Service: "HTTPS"},
			},
		},
		TLS: &tls.CheckResult{
			Domain: "srv-web.example.net", Port: 443, ServerName: "srv-web.example.net",
			TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384", ChainValid: true,
			PeerCertificates: []tls.CertificateInfo{{
				Subject: "CN=srv-web.example.net", Issuer: "CN=Example CA", ExpiresInDays: 60, IsExpired: false,
			}},
		},
		HTTP: &http_ping.HTTPPingResponse{
			Target: "https://srv-web.example.net", Method: "GET", RequestsSent: 1, SuccessCount: 1,
			AvgTotalTime: 18.4, Timestamp: sampleTimestamp,
		},
	}
	rows, health, spark, status, summary := buildHostCardSummary(&data)
	return makeStaticRecipeResult(&cardSpec{
		ToolName: "host_card", Title: "HOST CARD (L2-L7)", Subtitle: "Full-Stack Inspection",
		Target: data.Target, Status: status, Summary: summary, DurationMS: 86,
		Metrics: []ascii.MetricKV{{Label: "IP", Value: data.ResolvedIP}, {Label: "Status", Value: status}},
		Headers: []string{"Layer", "Check", "Result", "Detail"},
		Rows:    rows, SparkValues: spark, HealthStates: health, RawData: data,
	})
}

func sampleLANRadarResult() *RecipeResult {
	targetCIDR := "192.0.2.0/24"
	arpRes := &probe.ARPSweepResult{
		CIDR: targetCIDR, ProbeMode: "arp", TotalCount: 4, PhysicalCount: 2, VirtualCount: 2, Timestamp: sampleTimestamp,
		Neighbors: []probe.ARPNeighbor{
			{IP: "192.0.2.1", MAC: "00:00:5e:00:53:01", Vendor: "Example Router", AddressType: "unicast_uaa", Group: "PHYSICAL", Hostname: "gw.example.com", Interface: "eth0", IsLAA: false},
			{IP: "192.0.2.15", MAC: "00:00:5e:00:53:15", Vendor: "Example NAS", AddressType: "unicast_uaa", Group: "PHYSICAL", Hostname: "nas.example.com", Interface: "eth0", IsLAA: false},
			{IP: "192.0.2.40", MAC: "02:42:00:00:02:40", Vendor: "Locally Administered (LAA)", AddressType: "locally_administered_laa", Group: "CONTAINER/VM", Hostname: "web-c1.example.com", Interface: "docker0", IsLAA: true},
			{IP: "192.0.2.41", MAC: "02:42:00:00:02:41", Vendor: "Locally Administered (LAA)", AddressType: "locally_administered_laa", Group: "CONTAINER/VM", Hostname: "api-c2.example.com", Interface: "docker0", IsLAA: true},
		},
	}
	scanRes := []probe.SubnetHostProbe{
		{IP: "192.0.2.15", Alive: true, OpenPorts: []int{22, 80, 443}, RTTMs: 0.9, LivenessVia: "tcp_open"},
		{IP: "192.0.2.40", Alive: true, OpenPorts: []int{80, 8080}, RTTMs: 0.4, LivenessVia: "tcp_open"},
	}
	discRes := &probe.DiscoverResult{
		Protocol: "mdns", Count: 1, Timestamp: sampleTimestamp,
		Services: []probe.DiscoveredService{{
			Protocol: "mdns", Name: "Web Portal", ServiceType: "_http._tcp.local",
			Host: "web-c1.example.com", IP: "192.0.2.40", Port: 80, FriendlyName: "web-c1 (_http._tcp.local)",
		}},
	}
	devices, phys, virt, rows, health := fuseLANRadarDataWithCIDR(targetCIDR, arpRes, discRes, scanRes, nil)
	routedCount := countRoutedDevices(devices)
	summary := fmt.Sprintf("LAN Radar: %d device(s) (%d physical, %d container/VM, %d routed), %d service(s)", len(devices), len(phys), len(virt), routedCount, len(discRes.Services))
	return makeStaticRecipeResult(&cardSpec{
		ToolName: "lan_radar", Title: "LAN RADAR", Subtitle: "Physical vs Container / VM",
		Target: targetCIDR, Status: StatusOK, Summary: summary, DurationMS: 112,
		Metrics: []ascii.MetricKV{
			{Label: "Physical", Value: strconv.Itoa(len(phys))},
			{Label: "Container/VM", Value: strconv.Itoa(len(virt))},
			{Label: "Routed", Value: strconv.Itoa(routedCount)},
			{Label: "Devices", Value: strconv.Itoa(len(devices))},
			{Label: "Services", Value: strconv.Itoa(len(discRes.Services))},
		},
		Headers: []string{"Group", "IP", "MAC", "Vendor / Service"},
		Rows:    rows, HealthStates: health,
		RawData: LANRadarData{
			CIDR: targetCIDR, PhysicalUAA: phys, VirtualLAA: virt,
			Services: discRes.Services, SubnetScans: scanRes, Devices: devices,
		},
	})
}

func samplePathAutopsyResult() *RecipeResult {
	target := "203.0.113.10"
	hops := []probe.MTRHop{
		{Hop: 1, IP: "192.0.2.1", Segment: "LAN/Gateway", Sent: 5, Received: 5, LossPct: 0, BestMs: 0.70, AvgMs: 1.10, WorstMs: 1.60, StDevMs: 0.30},
		{Hop: 2, IP: "198.51.100.1", Segment: "Transit", Sent: 5, Received: 5, LossPct: 0, BestMs: 7.40, AvgMs: 9.20, WorstMs: 12.10, StDevMs: 1.80},
		{Hop: 3, IP: "198.51.100.25", Segment: "Transit", Sent: 5, Received: 4, LossPct: 20, BestMs: 14.20, AvgMs: 28.40, WorstMs: 49.50, StDevMs: 14.20},
		{Hop: 4, IP: target, Segment: "Destination", Sent: 5, Received: 5, LossPct: 0, BestMs: 18.10, AvgMs: 21.30, WorstMs: 24.80, StDevMs: 2.40},
	}
	data := PathAutopsyData{
		Target: target, ResolvedIP: target, ProbeMode: "icmp_recverr", Reached: true,
		Ping: &ping.PingResponse{
			Target: target, ResolvedIP: target, ProbeMode: "icmp",
			PacketsSent: 2, PacketsReceived: 2, PacketLoss: 0, MinRTT: 20.9, MaxRTT: 21.7, AvgRTT: 21.3, Timestamp: sampleTimestamp,
		},
		MTU: &probe.MTUProbeResult{
			Target: target, ResolvedIP: target, ProbeMode: "udp_pmtud",
			DiscoveredMTU: 1500, WireGuardSafeMTU: 1420, BlackholeDetected: false, Timestamp: sampleTimestamp,
		},
		MTR: &probe.MTRResult{
			Target: target, ResolvedIP: target, ProbeMode: "icmp_recverr",
			Cycles: 5, MaxHops: 30, Reached: true, DestLossPct: 0, Hops: hops, Timestamp: sampleTimestamp,
		},
		Traceroute: &traceroute.TracerouteResponse{
			Target: target, ResolvedIP: target, ProbeMode: "icmp_recverr", MaxHops: 30,
			ReachedDestination: true, Hops: make([]traceroute.HopResult, len(hops)), Timestamp: sampleTimestamp,
		},
	}
	rows, spark, health, notes, status := analyzePathAutopsy(&data, nil, nil, nil)
	summary := fmt.Sprintf("Path quality & MTU for %s (%s): status %s, MTU=%d (WG=%d)", target, target, status, data.MTU.DiscoveredMTU, data.MTU.WireGuardSafeMTU)
	return makeRecipeResult(&cardSpec{
		ToolName: "path_autopsy", Title: "PATH QUALITY & MTU", Subtitle: "MTR + Path MTU + Trace",
		Target: target, Status: status, Summary: summary, DurationMS: 164,
		Metrics: []ascii.MetricKV{
			{Label: "IP", Value: data.ResolvedIP},
			{Label: "Probe Mode", Value: data.ProbeMode},
			{Label: "Dest Loss", Value: fmt.Sprintf("%.0f%%", data.DestLossPct)},
			{Label: "Silent Transit", Value: strconv.Itoa(data.SilentTransitHops)},
			{Label: "Loss Hops", Value: strconv.Itoa(len(data.LossHops))},
			{Label: "Blackhole", Value: strconv.FormatBool(data.Blackhole)},
		},
		Headers: []string{"Hop", "IP", "Loss%", "AvgMs", "Jitter", "Flag"},
		Rows:    rows, SparkValues: spark, HealthStates: health, Notes: notes, RawData: data,
	})
}

func sampleWakeVerifyResult() *RecipeResult {
	const mac, target, readyVia = "00:00:5e:00:53:42", "192.0.2.42", "icmp+tcp/22"
	const elapsedMS int64 = 1850
	const attempts = 2
	wolRes := &wol.WOLResponse{
		MAC: mac, Normalized: mac, BroadcastIP: "192.0.2.255", Port: 9,
		Success: true, Message: "Magic packet sent", Timestamp: sampleTimestamp,
	}
	lastPing := &ping.PingResponse{
		Target: target, ResolvedIP: target, ProbeMode: "icmp",
		PacketsSent: 1, PacketsReceived: 1, PacketLoss: 0, MinRTT: 1.85, MaxRTT: 1.85, AvgRTT: 1.85, Timestamp: sampleTimestamp,
	}
	lastScan := &port_scan.PortScanResponse{
		Target: target, IP: target, OpenCount: 1, Timestamp: sampleTimestamp,
		Ports: []port_scan.PortResult{{Port: 22, State: "open", RTTMs: 1.92, Service: "SSH"}},
	}
	summary := fmt.Sprintf("Host %s ready via %s in %dms (%d attempt(s))", target, readyVia, elapsedMS, attempts)
	return makeStaticRecipeResult(&cardSpec{
		ToolName: "wake_verify", Title: "WAKE & VERIFY", Subtitle: "WoL + Readiness Poll",
		Target: target, Status: StatusOK, Summary: summary, DurationMS: elapsedMS,
		Metrics: []ascii.MetricKV{
			{Label: "MAC", Value: wolRes.Normalized},
			{Label: "Wake-to-Ready", Value: strconv.FormatInt(elapsedMS, 10) + "ms"},
		},
		Headers: []string{"Phase", "Target", "Channel", "Outcome"}, HealthStates: []string{StatusOK, StatusOK},
		Rows: []ascii.TableRow{
			{Status: StatusOK, Cells: []string{"WoL Packet", wolRes.Normalized, wolRes.BroadcastIP + ":9", "sent"}},
			{Status: StatusOK, Cells: []string{"Readiness", target, readyVia, fmt.Sprintf("%dms (%d tries)", elapsedMS, attempts)}},
		},
		RawData: WakeVerifyData{
			MAC: wolRes.Normalized, Target: target, Ready: true, ReadyVia: readyVia,
			WakeToReadyM: elapsedMS, Attempts: attempts, WOL: wolRes, LastPing: lastPing, LastPortScan: lastScan,
		},
	})
}

func sampleDigestJobs(now time.Time) []store.JobRecord {
	base := now.Unix()
	jobs := make([]store.JobRecord, 0, 28)
	jobs = append(jobs,
		store.JobRecord{JobID: "job-001", ToolName: "recipe_diff_ping", Target: "203.0.113.20", Source: "cron", Status: StatusFAIL, Summary: "Target unreachable across ICMP and TCP 80/443", DurationMS: 1420, CreatedAt: base - 1800, IsIncident: true},
		store.JobRecord{JobID: "job-002", ToolName: "recipe_diff_dns", Target: "app.example.com", Source: "mcp", Status: StatusWARN, Summary: "app.example.com: SPLIT-DETECTED (4 record types)", DurationMS: 44, CreatedAt: base - 3600, IsIncident: true},
		store.JobRecord{JobID: "job-003", ToolName: "recipe_path_autopsy", Target: "203.0.113.10", Source: "cron", Status: StatusWARN, Summary: "Hop 3 partial loss (20%), MTU=1500", DurationMS: 188, CreatedAt: base - 5400, IsIncident: false},
	)
	okTools := []struct {
		tool, target, summary string
		dur                   int64
	}{
		{"recipe_diff_http", "https://app.example.com", "HTTP 301 -> HTTPS 200 OK (TLS 1.3)", 64},
		{"recipe_host_card", "srv-web.example.net", "Host srv-web.example.net (198.51.100.20): ping=OK, 3 open", 88},
		{"recipe_lan_radar", "192.0.2.0/24", "LAN Radar: 4 device(s), 1 service(s)", 112},
		{"recipe_diff_ping", "api.example.com", "All probed path hops healthy", 46},
		{"recipe_wake_verify", "192.0.2.42", "Host 192.0.2.42 ready via icmp+tcp/22", 950},
	}
	for i := range 25 {
		tmpl := okTools[i%len(okTools)]
		jobs = append(jobs, store.JobRecord{
			JobID: fmt.Sprintf("job-%03d", i+4), ToolName: tmpl.tool, Target: tmpl.target,
			Source: "cron", Status: StatusOK, Summary: tmpl.summary,
			DurationMS: tmpl.dur + int64((i%5)*7), CreatedAt: base - int64((i+4)*2400),
		})
	}
	return jobs
}

func sampleRenderRunDigestResult() *RecipeResult {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	jobs := sampleDigestJobs(now)
	winSummary := summarizeLoadedJobs(jobs)
	parsed := parsedDigestFilter{
		window: "24h", sinceUnix: now.Add(-24 * time.Hour).Unix(), untilUnix: now.Unix(),
		sinceISO: now.Add(-24 * time.Hour).Format(time.RFC3339), untilISO: now.Format(time.RFC3339), limit: 28,
	}
	data := buildDigestData(jobs, winSummary, &parsed)
	data.Timestamp = sampleTimestamp
	metrics, notes, summary, overall := buildDigestCardDecorations(&data)
	rows := make([]ascii.TableRow, 0, len(data.Jobs))
	spark := make([]float64, 0, len(data.Jobs))
	health := make([]string, 0, len(data.Jobs))
	for i := range data.Jobs {
		e := &data.Jobs[i]
		health = append(health, e.Status)
		spark = append(spark, float64(e.DurationMS))
		rows = append(rows, ascii.TableRow{
			Status: e.Status,
			Cells:  []string{e.JobID, e.ToolName, e.Target, e.Summary, strconv.FormatInt(e.DurationMS, 10) + "ms"},
		})
	}
	return makeRecipeResult(&cardSpec{
		ToolName: "render_run_digest", Title: "DIAGNOSTIC RUN DIGEST", Subtitle: "Stored Job Summary",
		Target: parsed.window, Status: overall, Summary: summary, DurationMS: 29,
		Metrics: metrics, Headers: []string{"Job ID", "Tool", "Target", "Summary", "Dur"},
		Rows: ascii.SortRowsBySeverity(rows), SparkValues: spark, HealthStates: health,
		Notes: notes, RawData: data,
	})
}
