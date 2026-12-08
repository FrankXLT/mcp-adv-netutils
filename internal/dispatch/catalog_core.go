package dispatch

import (
	"fmt"

	"github.com/FrankXLT/mcp-adv-netutils/internal/ascii"
	"github.com/FrankXLT/mcp-adv-netutils/internal/dns"
	"github.com/FrankXLT/mcp-adv-netutils/internal/geoping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/http_ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/ipcalc"
	"github.com/FrankXLT/mcp-adv-netutils/internal/iperf3"
	"github.com/FrankXLT/mcp-adv-netutils/internal/mac_lookup"
	"github.com/FrankXLT/mcp-adv-netutils/internal/ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/port_scan"
	"github.com/FrankXLT/mcp-adv-netutils/internal/probe"
	"github.com/FrankXLT/mcp-adv-netutils/internal/resolver"
	"github.com/FrankXLT/mcp-adv-netutils/internal/speedtest"
	"github.com/FrankXLT/mcp-adv-netutils/internal/tls"
	"github.com/FrankXLT/mcp-adv-netutils/internal/traceroute"
	"github.com/FrankXLT/mcp-adv-netutils/internal/whois"
	"github.com/FrankXLT/mcp-adv-netutils/internal/wol"
)

const (
	categoryCoreUtility   = "Core & Utility"
	categoryActiveProbes  = "Active L2-L7 Probes"
	categoryRecipes       = "Diagnostic Recipes"
	categoryOpsAndControl = "Digest, Cron, Destinations & Deadbolt"
)

// CatalogEntry holds deterministic default, quick, and rich ASCII cards for a tool.
type CatalogEntry struct {
	Tool     string
	Category string // "Core & Utility", "Active L2-L7 Probes", "Diagnostic Recipes", "Digest, Cron, Destinations & Deadbolt"
	Default  string // 72-column default ASCII card
	Quick    string // <=40-column quick ASCII card
	Rich     string // 76-column rich ASCII card
}

func renderCatalogEntry(tool, category string, exec *toolExec) (CatalogEntry, error) {
	if exec == nil || exec.Card == nil {
		return CatalogEntry{}, fmt.Errorf("missing report card for %s", tool)
	}
	if exec.Card.DurationMS <= 0 {
		exec.Card.DurationMS = 1
	}
	if shouldSuppressStaticVisuals(tool) {
		exec.Card.SuppressVisuals = true
	}
	def, err := ascii.Render(exec.Card, ascii.StyleDefault)
	if err != nil {
		return CatalogEntry{}, fmt.Errorf("render %s default: %w", tool, err)
	}
	quick, err := ascii.Render(exec.Card, ascii.StyleQuick)
	if err != nil {
		return CatalogEntry{}, fmt.Errorf("render %s quick: %w", tool, err)
	}
	rich, err := ascii.Render(exec.Card, ascii.StyleRich)
	if err != nil {
		return CatalogEntry{}, fmt.Errorf("render %s rich: %w", tool, err)
	}
	return CatalogEntry{Tool: tool, Category: category, Default: def, Quick: quick, Rich: rich}, nil
}

// BuildCoreCatalogEntries renders all 15 Core & Utility and 8 Active L2-L7 Probe cards.
func BuildCoreCatalogEntries() ([]CatalogEntry, error) {
	hostWAN, err := coreHostAndWANExecs()
	if err != nil {
		return nil, err
	}
	coreExecs := append(coreNetworkExecs(), coreDNSExecs()...)
	coreExecs = append(coreExecs, hostWAN...)
	entries := make([]CatalogEntry, 0, len(coreExecs)+8)
	for _, ex := range coreExecs {
		entry, err := renderCatalogEntry(ex.Card.ToolName, categoryCoreUtility, ex)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	for _, ex := range activeProbeExecs() {
		entry, err := renderCatalogEntry(ex.Card.ToolName, categoryActiveProbes, ex)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func coreNetworkExecs() []*toolExec {
	pingExec := buildPingExec(&ping.PingResponse{
		Target: "api.example.com", ResolvedIP: "203.0.113.10", ProbeMode: "icmp",
		PacketsSent: 5, PacketsReceived: 5, MinRTT: 11.4, MaxRTT: 16.8, AvgRTT: 13.6,
		Results: []ping.PingResult{
			{Sequence: 1, ResponseTime: 12.1, TTL: 56, Success: true},
			{Sequence: 2, ResponseTime: 11.4, TTL: 56, Success: true},
			{Sequence: 3, ResponseTime: 16.8, TTL: 56, Success: true},
			{Sequence: 4, ResponseTime: 13.9, TTL: 56, Success: true},
			{Sequence: 5, ResponseTime: 13.8, TTL: 56, Success: true},
		},
	}, 1820)

	traceRes := &traceroute.TracerouteResponse{
		Target: "edge.example.net", ResolvedIP: "198.51.100.20", Protocol: "auto", ProbeMode: "icmp",
		MaxHops: 15, ReachedDestination: true,
		Hops: []traceroute.HopResult{
			{Hop: 1, IP: "192.0.2.1", Hostname: "gw.example.net", Segment: "LAN", AvgRTTMs: 0.65},
			{Hop: 2, IP: "198.51.100.1", Hostname: "isp-core.example.net", Segment: "ISP", AvgRTTMs: 8.42},
			{Hop: 3, IP: "198.51.100.20", Hostname: "edge.example.net", Segment: "Destination", AvgRTTMs: 14.20},
		},
	}
	traceExec := applyTracerouteResolvedMode(buildTracerouteExec(traceRes, 420), traceRes)

	passed := true
	httpRes := &http_ping.HTTPPingResponse{
		Target: "https://api.example.com/health", Method: "GET", RequestsSent: 3, SuccessCount: 3,
		AssertionPassed: &passed, Assertions: &http_ping.AssertionReport{Passed: true, Summary: "HTTP 200 & TLS >30d"},
		AvgDNSTime: 4.2, AvgConnTime: 11.5, AvgTLSTime: 18.4, AvgTTFBTime: 46.8, AvgTotalTime: 51.2,
		Results: []http_ping.HTTPPingResult{
			{Sequence: 1, StatusCode: 200, Status: "200 OK", TTFBTime: 48.1, TotalTime: 53.0, Success: true},
			{Sequence: 2, StatusCode: 200, Status: "200 OK", TTFBTime: 45.2, TotalTime: 49.8, Success: true},
			{Sequence: 3, StatusCode: 200, Status: "200 OK", TTFBTime: 47.1, TotalTime: 50.8, Success: true},
		},
	}
	httpExec := applyHTTPAssertionStatus(buildHTTPPingExec(httpRes, 295), httpRes)

	tlsRes := &tls.CheckResult{
		Domain: "api.example.com", Port: 443, ServerName: "api.example.com",
		TLSVersion: "TLSv1.3", CipherSuite: "TLS_AES_128_GCM_SHA256", ChainValid: true,
		PeerCertificates: []tls.CertificateInfo{
			{Subject: "CN=api.example.com", Issuer: "CN=Example R3, O=Example Trust", ExpiresInDays: 74},
			{Subject: "CN=Example R3", Issuer: "CN=Example Root CA", ExpiresInDays: 840, IsCA: true},
		},
	}
	tlsExec := applyTLSMinDays(buildTLSExec(tlsRes, 64), tlsRes, 30)

	scanExec := buildPortScanExec(&port_scan.PortScanResponse{
		Target: "web.example.com", IP: "203.0.113.20", OpenCount: 3,
		Ports: []port_scan.PortResult{
			{Port: 22, State: "open", Service: "ssh", RTTMs: 1.42},
			{Port: 80, State: "open", Service: "http", RTTMs: 1.18},
			{Port: 443, State: "open", Service: "https", RTTMs: 1.25},
			{Port: 8080, State: "closed", Service: "http-alt", RTTMs: 1.10},
		},
	}, 185)

	return []*toolExec{pingExec, traceExec, httpExec, tlsExec, scanExec}
}

func coreDNSExecs() []*toolExec {
	ptr1, ptr2, ptr3 := "gw.example.net", "nas.example.net", "api.example.com"
	localDNS := buildDNSExec("local_dns_query", "api.example.com", "A", &dns.DNSResponse{
		Status: 0, StatusMessage: "NOERROR", Resolver: "192.0.2.53:53", QueryDurationMS: 4.8,
		Answer: []dns.DNSAnswer{
			{Name: "api.example.com", Type: 1, TypeName: "A", TTL: 300, Data: "203.0.113.10"},
			{Name: "api.example.com", Type: 1, TypeName: "A", TTL: 300, Data: "203.0.113.11"},
		},
		RecordTimings: []dns.DNSRecordTiming{{TypeName: "A", DurationMS: 4.8, AnswerCount: 2}},
	}, 14)

	remoteDNS := buildDNSExec("remote_dns_query", "api.example.com", "AAAA", &dns.DNSResponse{
		Status: 0, StatusMessage: "NOERROR", Resolver: "https://dns.example.net/dns-query", QueryDurationMS: 18.4,
		Answer: []dns.DNSAnswer{
			{Name: "api.example.com", Type: 28, TypeName: "AAAA", TTL: 300, Data: "2001:db8::10"},
		},
		RecordTimings: []dns.DNSRecordTiming{{TypeName: "AAAA", DurationMS: 18.4, AnswerCount: 1}},
	}, 28)

	revBatch := buildReverseBatchExec(&dns.ReverseDNSBatchResponse{
		Count: 3,
		Results: map[string]*string{
			"192.0.2.10":   &ptr1,
			"192.0.2.20":   &ptr2,
			"203.0.113.10": &ptr3,
		},
	}, "192.0.2.10,192.0.2.20,203.0.113.10", 22)

	resolveExec := buildResolverExec(&resolver.ResolverResponse{
		Hostname: "api.example.com", IPVersion: "both",
		IPv4Addresses: []string{"203.0.113.10", "203.0.113.11"},
		IPv6Addresses: []string{"2001:db8::10"},
	}, 9)

	whoisExec := buildWhoisExec(&whois.WhoisResponse{
		Domain: "example.com",
		Result: "Domain Name: EXAMPLE.COM\nRegistrar: Example Registrar, LLC\n" +
			"Registry Expiry Date: 2027-08-13T04:00:00Z\n" +
			"Domain Status: clientTransferProhibited\nName Server: NS1.EXAMPLE.COM\nName Server: NS2.EXAMPLE.COM\n",
	}, 140)

	return []*toolExec{localDNS, remoteDNS, revBatch, resolveExec, whoisExec}
}

func coreHostAndWANExecs() ([]*toolExec, error) {
	macExec := buildMACLookupExec(&mac_lookup.MACLookupResult{
		MAC: "00:00:5e:00:53:01", NormalizedMAC: "00:00:5E:00:53:01", OUI: "00:00:5E",
		Vendor: "ICANN / IANA Documentation", AddressType: "unicast_uaa",
	}, 1)

	netInfoExec := buildNetworkInfoExec(&probe.NetworkInfoResult{
		Host: probe.HostInfo{Hostname: "netbox.example.net", OS: "linux", Arch: "amd64"},
		Interfaces: []probe.InterfaceInfo{
			{Name: "eth0", MAC: "00:00:5e:00:53:10", MTU: 1500, Up: true, PrimaryIPv4: "192.0.2.10", PrimaryCIDR: "192.0.2.10/24", CIDRs: []string{"192.0.2.10/24", "2001:db8::10/64"}},
		},
		DefaultGateway: probe.GatewayInfo{IP: "192.0.2.1", Interface: "eth0", RTTMs: 0.48, Reachable: true},
		DNSServers:     []string{"192.0.2.53", "198.51.100.53"},
		WAN:            probe.WANInfo{PublicIP: "203.0.113.1", ASN: "AS64512", Org: "Example Fiber", Reachable: true},
		Subnet24:       probe.Subnet24Map{CIDR: "192.0.2.0/24", GatewayOctet: 1, SelfOctet: 10, ActiveCount: 6},
		QuickProbes:    []probe.QuickProbeResult{{Label: "Gateway", Target: "192.0.2.1", Status: "reachable", RTTMs: 0.48}},
	}, 32)

	splitPrefix := 26
	subnetRes, err := ipcalc.Execute(ipcalc.IPCalcParams{CIDR: "192.0.2.0/24", SplitPrefix: &splitPrefix})
	if err != nil {
		return nil, fmt.Errorf("ip_subnet_calc fixture: %w", err)
	}
	subnetExec := buildIPSubnetExec(subnetRes, 1)

	geoExec := buildGeoPingExec(&geoping.Result{
		Target: "cdn.example.com", Type: "ping", Region: "world",
		ProbeCount: 3, ReachableCount: 3, AvgRTTMS: 28.4, MinRTTMS: 11.2, MaxRTTMS: 54.6, Status: statusOK,
		Probes: []geoping.ProbeResult{
			{Region: "NA", Country: "US", City: "Ashburn", ASN: 64512, Network: "Example Transit", Status: statusOK, MinRTTMS: 10.1, AvgRTTMS: 11.2, MaxRTTMS: 13.0, Summary: "11.2 ms"},
			{Region: "EU", Country: "DE", City: "Frankfurt", ASN: 64513, Network: "Euro Example", Status: statusOK, MinRTTMS: 18.0, AvgRTTMS: 19.4, MaxRTTMS: 21.8, Summary: "19.4 ms"},
			{Region: "AP", Country: "JP", City: "Tokyo", ASN: 64514, Network: "Asia Example", Status: statusOK, MinRTTMS: 51.2, AvgRTTMS: 54.6, MaxRTTMS: 58.1, Summary: "54.6 ms"},
		},
	}, 1340)

	wanExec := buildWanSpeedExec(&speedtest.Result{
		Target: "speed.cloudflare.com", DownloadMbps: 486.4, UploadMbps: 118.9,
		DownloadBytes: 243200000, UploadBytes: 59450000,
		UnloadedRTT:       speedtest.LatencyStats{Samples: 12, MinMS: 12.8, MedianMS: 14.2, AvgMS: 14.4, P95MS: 16.4, MaxMS: 17.8, JitterMS: 1.2},
		DownloadLoadedRTT: speedtest.LatencyStats{Samples: 40, MinMS: 16.4, MedianMS: 21.8, AvgMS: 22.9, P95MS: 31.0, MaxMS: 34.2, JitterMS: 3.8},
		UploadLoadedRTT:   speedtest.LatencyStats{Samples: 40, MinMS: 18.6, MedianMS: 26.5, AvgMS: 27.8, P95MS: 38.2, MaxMS: 42.1, JitterMS: 4.9},
		DownloadBloatMS:   7.6, UploadBloatMS: 12.3, BufferbloatGrade: "A", Status: statusOK, DurationMS: 9600,
		Samples: []speedtest.SpeedSample{
			{ElapsedMS: 0, Phase: "idle", RTTMS: 13.8, UnloadedMS: 14.2},
			{ElapsedMS: 1200, Phase: "idle", RTTMS: 14.4, UnloadedMS: 14.2},
			{ElapsedMS: 2500, Phase: "download", Mbps: 491.2, RTTMS: 21.2, UnloadedMS: 14.2},
			{ElapsedMS: 4000, Phase: "download", Mbps: 494.1, RTTMS: 23.4, UnloadedMS: 14.2},
			{ElapsedMS: 5500, Phase: "download", Mbps: 485.3, RTTMS: 21.7, UnloadedMS: 14.2},
			{ElapsedMS: 7000, Phase: "upload", Mbps: 119.8, RTTMS: 28.4, UnloadedMS: 14.2},
			{ElapsedMS: 8500, Phase: "upload", Mbps: 119.2, RTTMS: 26.8, UnloadedMS: 14.2},
			{ElapsedMS: 9500, Phase: "upload", Mbps: 117.9, RTTMS: 25.9, UnloadedMS: 14.2},
		},
	}, 9600)

	return []*toolExec{macExec, netInfoExec, subnetExec, geoExec, wanExec}, nil
}

func activeProbeExecs() []*toolExec {
	arpExec := buildARPSweepExec(&probe.ARPSweepResult{
		CIDR: "192.0.2.0/24", ProbeMode: "active", TotalCount: 3, PhysicalCount: 2, VirtualCount: 1,
		Neighbors: []probe.ARPNeighbor{
			{IP: "192.0.2.1", MAC: "00:00:5e:00:53:01", Vendor: "Example Router", AddressType: "unicast_uaa", Group: "PHYSICAL", Hostname: "gw.example.net"},
			{IP: "192.0.2.20", MAC: "00:00:5e:00:53:20", Vendor: "Example NAS", AddressType: "unicast_uaa", Group: "PHYSICAL", Hostname: "nas.example.net"},
			{IP: "192.0.2.50", MAC: "02:42:00:00:02:50", Vendor: "Container / VM MAC", AddressType: "locally_administered_laa", Group: "CONTAINER/VM", Hostname: "app-pod.example.net", IsLAA: true},
		},
	}, 310)

	mtuExec := buildMTUProbeExec(&probe.MTUProbeResult{
		Target: "vpn.example.com", ResolvedIP: "198.51.100.30", ProbeMode: "icmp_df",
		DiscoveredMTU: 1500, WireGuardSafeMTU: 1420,
		Steps: []probe.MTUStep{
			{PayloadSize: 1252, WireMTU: 1280, Success: true, RTTMs: 11.4},
			{PayloadSize: 1392, WireMTU: 1420, Success: true, RTTMs: 12.1},
			{PayloadSize: 1472, WireMTU: 1500, Success: true, RTTMs: 12.8},
		},
	}, 185)

	mtrExec := buildMTRExec(&probe.MTRResult{
		Target: "api.example.com", ResolvedIP: "203.0.113.10", ProbeMode: "icmp", Cycles: 10, MaxHops: 15, Reached: true,
		Hops: []probe.MTRHop{
			{Hop: 1, IP: "192.0.2.1", Hostname: "gw.example.net", Segment: "LAN", Sent: 10, Received: 10, AvgMs: 0.62, BestMs: 0.45, WorstMs: 0.90, StDevMs: 0.14},
			{Hop: 2, IP: "198.51.100.1", Hostname: "core.example.net", Segment: "ISP", Sent: 10, Received: 10, AvgMs: 8.15, BestMs: 7.40, WorstMs: 9.80, StDevMs: 0.65},
			{Hop: 3, IP: "203.0.113.10", Hostname: "api.example.com", Segment: "Destination", Sent: 10, Received: 10, AvgMs: 14.30, BestMs: 12.80, WorstMs: 16.90, StDevMs: 1.12},
		},
	}, 2150)

	discoverExec := buildDiscoverExec(&probe.DiscoverResult{
		Protocol: "both", Count: 2,
		Services: []probe.DiscoveredService{
			{Protocol: "mdns", Name: "nas._smb._tcp.local", ServiceType: "_smb._tcp", IP: "192.0.2.20", Port: 445, FriendlyName: "nas.example.net"},
			{Protocol: "ssdp", ServiceType: "urn:schemas-upnp-org:device:MediaServer:1", IP: "192.0.2.30", Port: 8200, FriendlyName: "media.example.net"},
		},
	}, 1250)

	splitDNSExec := buildSplitDNSExec(&probe.SplitDNSResult{
		Domain: "intranet.example.com", OverallStatus: "SPLIT-DETECTED", SplitDetected: true, SplitStatus: "yes",
		Comparisons: []probe.SplitDNSComparison{
			{RecordType: "A", Status: "SPLIT-LOCAL", LocalAnswers: []string{"192.0.2.40"}, RemoteAnswers: []string{"203.0.113.40"}, LocalTTL: 60, RemoteTTL: 300},
			{RecordType: "AAAA", Status: "MATCH", LocalAnswers: []string{"2001:db8::40"}, RemoteAnswers: []string{"2001:db8::40"}, LocalTTL: 300, RemoteTTL: 300},
		},
	}, 48)

	snmpExec := buildSNMPExec(&probe.SNMPResult{
		Target: "sw-core.example.net", ResolvedIP: "192.0.2.2", SysName: "sw-core.example.net", SysUpTime: "42d 07h 15m",
		Interfaces: []probe.SNMPInterface{
			{Index: 1, Name: "Gi1/0/1", OperStatus: "up", SpeedMbps: 1000},
			{Index: 2, Name: "Gi1/0/2", OperStatus: "up", SpeedMbps: 2500},
			{Index: 3, Name: "Gi1/0/3", OperStatus: "down", SpeedMbps: 0},
		},
		FDB: []probe.SNMPFDBEntry{
			{MAC: "00:00:5E:00:53:10", BridgePort: 1, IfIndex: 1, IfName: "Gi1/0/1"},
			{MAC: "00:00:5E:00:53:20", BridgePort: 2, IfIndex: 2, IfName: "Gi1/0/2"},
		},
	}, 112)

	iperfExec := buildIPerf3Exec(&iperf3.Result{
		Target: "iperf.example.net", ResolvedIP: "198.51.100.50", Port: 5201, Protocol: "tcp",
		Direction: "upload", Parallel: 4, DurationSeconds: 5, ThroughputMbps: 938.42, Status: statusOK,
		Intervals: []iperf3.IntervalSample{
			{Second: 1, StartSec: 0, EndSec: 1, Bytes: 116800000, Mbps: 934.4},
			{Second: 2, StartSec: 1, EndSec: 2, Bytes: 117900000, Mbps: 943.2},
			{Second: 3, StartSec: 2, EndSec: 3, Bytes: 117100000, Mbps: 936.8},
			{Second: 4, StartSec: 3, EndSec: 4, Bytes: 117600000, Mbps: 940.8},
			{Second: 5, StartSec: 4, EndSec: 5, Bytes: 117100000, Mbps: 936.9},
		},
	}, 5040)

	wolExec := buildWOLExec(&wol.WOLResponse{
		MAC: "00:00:5e:00:53:99", Normalized: "00:00:5E:00:53:99",
		BroadcastIP: "192.0.2.255", Port: 9, Success: true, Message: "magic packet sent",
	}, 6)

	return []*toolExec{arpExec, mtuExec, mtrExec, discoverExec, splitDNSExec, snmpExec, iperfExec, wolExec}
}
