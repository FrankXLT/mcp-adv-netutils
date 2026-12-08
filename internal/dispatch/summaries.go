package dispatch

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/FrankXLT/mcp-adv-netutils/internal/dns"
	"github.com/FrankXLT/mcp-adv-netutils/internal/geoping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/http_ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/iperf3"
	"github.com/FrankXLT/mcp-adv-netutils/internal/mac_lookup"
	"github.com/FrankXLT/mcp-adv-netutils/internal/ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/port_scan"
	"github.com/FrankXLT/mcp-adv-netutils/internal/probe"
	"github.com/FrankXLT/mcp-adv-netutils/internal/recipes"
	"github.com/FrankXLT/mcp-adv-netutils/internal/resolver"
	"github.com/FrankXLT/mcp-adv-netutils/internal/speedtest"
	"github.com/FrankXLT/mcp-adv-netutils/internal/tls"
	"github.com/FrankXLT/mcp-adv-netutils/internal/traceroute"
	"github.com/FrankXLT/mcp-adv-netutils/internal/whois"
	"github.com/FrankXLT/mcp-adv-netutils/internal/wol"
)

func pluralWord(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}

func formatPingSummary(res *ping.PingResponse) string {
	unit := pluralWord(res.PacketsSent, "packet", "packets")
	if res.PacketsReceived == 0 {
		return fmt.Sprintf("Unreachable — 0 of %d %s returned (100%% packet loss)", res.PacketsSent, unit)
	}
	if res.PacketLoss > 0 {
		return fmt.Sprintf("Partial loss — %d of %d %s returned (%.0f%% packet loss, %.2f ms average)",
			res.PacketsReceived, res.PacketsSent, unit, res.PacketLoss, res.AvgRTT)
	}
	return fmt.Sprintf("Reachable — %d of %d %s returned in %.2f ms average (min %.2f ms, max %.2f ms)",
		res.PacketsReceived, res.PacketsSent, unit, res.AvgRTT, res.MinRTT, res.MaxRTT)
}

func formatHTTPPingSummary(res *http_ping.HTTPPingResponse) string {
	reqWord := pluralWord(res.RequestsSent, "request", "requests")
	if res.SuccessCount == 0 {
		return fmt.Sprintf("Website unreachable — 0 of %d %s %s succeeded", res.RequestsSent, res.Method, reqWord)
	}
	if res.FailureCount > 0 {
		return fmt.Sprintf("Intermittent response — %d of %d %s %s succeeded in %.1f ms average",
			res.SuccessCount, res.RequestsSent, res.Method, reqWord, res.AvgTotalTime)
	}
	lastCode := 0
	for i := range res.Results {
		if res.Results[i].Success && res.Results[i].StatusCode > 0 {
			lastCode = res.Results[i].StatusCode
		}
	}
	if lastCode > 0 {
		return fmt.Sprintf("HTTP %d responded in %.1f ms average (%d of %d %s succeeded)",
			lastCode, res.AvgTotalTime, res.SuccessCount, res.RequestsSent, reqWord)
	}
	return fmt.Sprintf("Responded in %.1f ms average (%d of %d %s succeeded)",
		res.AvgTotalTime, res.SuccessCount, res.RequestsSent, reqWord)
}

func formatTracerouteSummary(res *traceroute.TracerouteResponse) string {
	n := len(res.Hops)
	if n == 0 {
		return fmt.Sprintf("Route trace to %s returned no responding hops", res.Target)
	}
	hopWord, mode := pluralWord(n, "hop", "hops"), firstNonEmpty(res.ProbeMode, "icmp")
	if !res.ReachedDestination {
		return fmt.Sprintf("Traced %d %s toward %s via %s without reaching destination%s", n, hopWord, res.Target, mode, formatSilentTransitClause(res.SilentTransitHops, false))
	}
	msg := fmt.Sprintf("Reached %s in %d %s via %s", res.Target, n, hopWord, mode)
	if last := res.Hops[n-1]; !last.TimedOut && last.AvgRTTMs > 0 {
		msg += fmt.Sprintf(" (%.1f ms final hop)", last.AvgRTTMs)
	}
	msg += formatSilentTransitClause(res.SilentTransitHops, true)
	if res.DestLossPct >= 20 {
		msg += fmt.Sprintf("; %.0f%% dest loss", res.DestLossPct)
	}
	return msg
}

func formatTLSSummary(res *tls.CheckResult) string {
	if len(res.PeerCertificates) == 0 {
		return fmt.Sprintf("No TLS certificate presented by %s:%d", res.Domain, res.Port)
	}
	leaf := res.PeerCertificates[0]
	ver := firstNonEmpty(res.TLSVersion, "TLS")
	if leaf.IsExpired {
		return fmt.Sprintf("Certificate expired for %s (%s)", res.Domain, ver)
	}
	dayWord := pluralWord(leaf.ExpiresInDays, "day", "days")
	if !res.ChainValid {
		return fmt.Sprintf("Certificate trust issue on %s (%s, %d %s remaining)", res.Domain, ver, leaf.ExpiresInDays, dayWord)
	}
	if leaf.ExpiresInDays <= 14 {
		return fmt.Sprintf("TLS certificate expires in %d %s on %s (%s)", leaf.ExpiresInDays, dayWord, res.Domain, ver)
	}
	return fmt.Sprintf("Valid %s certificate for %s — expires in %d %s", ver, res.Domain, leaf.ExpiresInDays, dayWord)
}

func formatDNSSummary(domain, rt string, res *dns.DNSResponse) string {
	if res.Status == 3 {
		return fmt.Sprintf("No %s records found for %s (domain does not exist)", rt, domain)
	}
	if res.Status != 0 {
		return fmt.Sprintf("%s lookup failed for %s (%s)", rt, domain, firstNonEmpty(res.StatusMessage, "resolver error"))
	}
	if len(res.Answer) == 0 {
		return fmt.Sprintf("No %s records returned for %s", rt, domain)
	}
	preview := make([]string, 0, 2)
	for i := 0; i < len(res.Answer) && i < 2; i++ {
		if d := strings.TrimSpace(res.Answer[i].Data); d != "" {
			preview = append(preview, d)
		}
	}
	recWord := pluralWord(len(res.Answer), "record", "records")
	if len(res.Answer) > 2 {
		return fmt.Sprintf("Returned %d %s %s for %s (%s, ...)", len(res.Answer), rt, recWord, domain, strings.Join(preview, ", "))
	}
	return fmt.Sprintf("Returned %d %s %s for %s (%s)", len(res.Answer), rt, recWord, domain, strings.Join(preview, ", "))
}

func formatResolverSummary(res *resolver.ResolverResponse) string {
	if res.Failed {
		return fmt.Sprintf("Could not resolve %s (%s)", res.Hostname, firstNonEmpty(res.Error, "lookup failed"))
	}
	v4, v6 := len(res.IPv4Addresses), len(res.IPv6Addresses)
	switch {
	case v4 > 0 && v6 > 0:
		return fmt.Sprintf("Resolved %s to %d IPv4 and %d IPv6 addresses", res.Hostname, v4, v6)
	case v4 > 0:
		return fmt.Sprintf("Resolved %s to %d IPv4 %s", res.Hostname, v4, pluralWord(v4, "address", "addresses"))
	case v6 > 0:
		return fmt.Sprintf("Resolved %s to %d IPv6 %s", res.Hostname, v6, pluralWord(v6, "address", "addresses"))
	default:
		return fmt.Sprintf("No IP addresses resolved for %s", res.Hostname)
	}
}

func formatReverseBatchSummary(resolved, total int) string {
	return fmt.Sprintf("Resolved reverse names for %d of %d IP %s",
		resolved, total, pluralWord(total, "address", "addresses"))
}

func formatSplitDNSSummary(res *probe.SplitDNSResult) string {
	typeWord := pluralWord(len(res.Comparisons), "type", "types")
	switch {
	case res.OverallStatus == "PUBLIC-UNREACHABLE":
		return fmt.Sprintf("Public DoH resolvers are unreachable for %s (outbound port 443 may be blocked or filtered) — split-DNS status is unknown across %d record %s",
			res.Domain, len(res.Comparisons), typeWord)
	case res.OverallStatus == "ERROR":
		return fmt.Sprintf("DNS comparison failed for %s across %d record %s", res.Domain, len(res.Comparisons), typeWord)
	case res.SplitDetected:
		return fmt.Sprintf("Local and public DNS answers differ for %s across %d record %s", res.Domain, len(res.Comparisons), typeWord)
	case res.OverallStatus == "PARTIAL-ERROR", res.SplitStatus == "unknown":
		return fmt.Sprintf("Split-DNS status is unknown for %s due to resolver errors across %d record %s",
			res.Domain, len(res.Comparisons), typeWord)
	default:
		return fmt.Sprintf("Local and public DNS answers match for %s (%d record %s checked)", res.Domain, len(res.Comparisons), typeWord)
	}
}

func formatPortScanSummary(res *port_scan.PortScanResponse, filtered int) string {
	scanned := len(res.Ports)
	if res.OpenCount == 0 && filtered == scanned && scanned > 0 {
		return fmt.Sprintf("All %d scanned ports on %s appear filtered (no response)", scanned, res.Target)
	}
	if res.OpenCount == 0 {
		return fmt.Sprintf("No open TCP ports found across %d scanned %s on %s",
			scanned, pluralWord(scanned, "port", "ports"), res.Target)
	}
	openPorts := make([]string, 0, min(res.OpenCount, 4))
	for i := range res.Ports {
		if res.Ports[i].State == "open" {
			openPorts = append(openPorts, strconv.Itoa(res.Ports[i].Port))
			if len(openPorts) == 4 {
				break
			}
		}
	}
	suffix := ""
	if res.OpenCount > 4 {
		suffix = ", ..."
	}
	return fmt.Sprintf("Found %d open TCP %s on %s (%s%s)",
		res.OpenCount, pluralWord(res.OpenCount, "port", "ports"), res.Target, strings.Join(openPorts, ", "), suffix)
}

func formatMTUSummary(res *probe.MTUProbeResult) string {
	if res.BlackholeDetected || res.DiscoveredMTU == 0 {
		return fmt.Sprintf("Path packet size probe detected fragmentation blocking toward %s", res.Target)
	}
	return fmt.Sprintf("Maximum path packet size is %d bytes to %s (WireGuard safe: %d bytes)",
		res.DiscoveredMTU, res.Target, res.WireGuardSafeMTU)
}

func formatSilentTransitClause(silent int, reached bool) string {
	if silent <= 0 {
		return ""
	}
	if reached {
		return fmt.Sprintf("; %d silent transit %s flowing (ICMP rate-limited)", silent, pluralWord(silent, "router", "routers"))
	}
	return fmt.Sprintf("; %d silent transit %s before tail", silent, pluralWord(silent, "hop", "hops"))
}

func formatMTRSummary(res *probe.MTRResult, hasIssue bool) string {
	n, mode, destLoss := len(res.Hops), firstNonEmpty(res.ProbeMode, "icmp"), res.DestLossPct
	if res.Reached && n > 0 && destLoss == 0 {
		destLoss = res.Hops[n-1].LossPct
	}
	if !res.Reached && n == 0 {
		return fmt.Sprintf("Path quality trace (%s) to %s returned no responding hops", mode, res.Target)
	}
	hopWord := pluralWord(n, "hop", "hops")
	if !res.Reached {
		return fmt.Sprintf("Traced %d %s toward %s via %s without reaching destination (%.0f%% dest loss)%s",
			n, hopWord, res.Target, mode, destLoss, formatSilentTransitClause(res.SilentTransitHops, false))
	}
	issueNote := ""
	if hasIssue {
		issueNote = " — packet loss or high jitter detected"
	}
	return fmt.Sprintf("Reached %s in %d %s via %s (%.0f%% dest loss)%s%s",
		res.Target, n, hopWord, mode, destLoss, issueNote, formatSilentTransitClause(res.SilentTransitHops, true))
}

func formatWOLSummary(res *wol.WOLResponse) string {
	if !res.Success {
		return fmt.Sprintf("Failed to send wake packet to %s (%s)", res.Normalized, firstNonEmpty(res.Message, "send error"))
	}
	return fmt.Sprintf("Wake packet sent to %s via %s:%d", res.Normalized, res.BroadcastIP, res.Port)
}

func formatWhoisSummary(res *whois.WhoisResponse, fieldCount int) string {
	if strings.TrimSpace(res.Result) == "" {
		return fmt.Sprintf("No domain registration record returned for %s", res.Domain)
	}
	return fmt.Sprintf("Retrieved domain registration details for %s (%d %s)", res.Domain, fieldCount, pluralWord(fieldCount, "field", "fields"))
}

func formatMACLookupSummary(res *mac_lookup.MACLookupResult) string {
	kind := map[bool]string{false: "Physical Hardware", true: "Container / Virtual Adapter"}[res.IsLocallyAdministered]
	return fmt.Sprintf("%s belongs to %s (%s)", res.NormalizedMAC, res.Vendor, kind)
}

func formatARPSweepSummary(res *probe.ARPSweepResult) string {
	total := res.PhysicalCount + res.VirtualCount
	return fmt.Sprintf("Found %d active local %s (%d physical hardware, %d containers or VMs)", total, pluralWord(total, "device", "devices"), res.PhysicalCount, res.VirtualCount)
}

func formatDiscoverSummary(res *probe.DiscoverResult) string {
	return fmt.Sprintf("Discovered %d advertised local %s", res.Count, pluralWord(res.Count, "service", "services"))
}

func formatSNMPSummary(res *probe.SNMPResult) string {
	return fmt.Sprintf("Read %d switch %s and %d learned MAC %s on %s",
		len(res.Interfaces), pluralWord(len(res.Interfaces), "port", "ports"),
		len(res.FDB), pluralWord(len(res.FDB), "entry", "entries"), firstNonEmpty(res.SysName, res.Target, res.ResolvedIP))
}

func formatPathAutopsySummary(data *recipes.PathAutopsyData) string {
	if data == nil {
		return "Path quality & MTU check returned no diagnostic data"
	}
	state := map[bool]string{false: "Unreachable", true: "Reached"}[data.Reached]
	msg := fmt.Sprintf("%s %s (%s) via %s (%.0f%% dest loss)%s",
		state, data.Target, firstNonEmpty(data.ResolvedIP, data.Target), firstNonEmpty(data.ProbeMode, "icmp"), data.DestLossPct,
		formatSilentTransitClause(data.SilentTransitHops, data.Reached))
	if len(data.LossHops) > 0 {
		msg += fmt.Sprintf("; loss on %s %v", pluralWord(len(data.LossHops), "hop", "hops"), data.LossHops)
	}
	if data.Blackhole {
		msg += "; MTU blackhole (fragmentation blocked)"
	}
	return msg
}

func formatRenderDigestSummary(data *recipes.DigestData) string {
	if data == nil {
		return "No digest data available"
	}
	total, passRate, incidents, scope := data.TotalJobs, 0.0, data.IncidentCount, "recent jobs"
	if ws := data.WindowSummary; ws != nil {
		total, passRate, incidents = ws.TotalMatching, ws.PassRatePct, ws.IncidentCount
	} else if total > 0 {
		passRate = float64(data.OKCount) / float64(total) * 100
	}
	if data.Window != "" {
		scope = data.Window + " window"
	}
	if total == 0 {
		return fmt.Sprintf("No stored jobs matched %s", scope)
	}
	return fmt.Sprintf("Audited %d %s in %s — %.1f%% pass rate (%d OK, %d WARN, %d FAIL, %d %s)",
		total, pluralWord(total, "job", "jobs"), scope, passRate, data.OKCount, data.WarnCount, data.FailCount, incidents, pluralWord(incidents, "incident", "incidents"))
}

func formatGeoPingSummary(res *geoping.Result) string {
	if res == nil {
		return "Regional geo-ping returned no result"
	}
	probeWord := pluralWord(res.ProbeCount, "probe", "probes")
	if res.ReachableCount == 0 {
		return fmt.Sprintf("Unreachable from all %d regional %s (%s %s)", res.ProbeCount, probeWord, res.Type, res.Target)
	}
	if res.ReachableCount < res.ProbeCount {
		return fmt.Sprintf("Partial reachability — %d of %d %s reached %s (%s, %.1f ms avg)",
			res.ReachableCount, res.ProbeCount, probeWord, res.Target, res.Region, res.AvgRTTMS)
	}
	return fmt.Sprintf("Reachable from %d of %d %s (%s) — %.1f ms avg (min %.1f ms, max %.1f ms)",
		res.ReachableCount, res.ProbeCount, probeWord, res.Region, res.AvgRTTMS, res.MinRTTMS, res.MaxRTTMS)
}

func formatIPerf3Summary(res *iperf3.Result) string {
	if res == nil {
		return "iPerf3 throughput probe returned no result"
	}
	proto := strings.ToUpper(firstNonEmpty(res.Protocol, "tcp"))
	if res.ThroughputMbps <= 0 {
		return fmt.Sprintf("No %s %s throughput measured to %s:%d (%s)", proto, res.Direction, res.Target, res.Port, res.Status)
	}
	if strings.EqualFold(res.Protocol, "udp") {
		return fmt.Sprintf("Measured %.2f Mbps UDP %s to %s:%d (jitter %.2f ms, %.1f%% loss)",
			res.ThroughputMbps, res.Direction, res.Target, res.Port, res.JitterMS, res.LossPct)
	}
	return fmt.Sprintf("Measured %.2f Mbps TCP %s to %s:%d (%d %s, %d %s)",
		res.ThroughputMbps, res.Direction, res.Target, res.Port, res.Parallel, pluralWord(res.Parallel, "stream", "streams"),
		res.Retransmits, pluralWord(res.Retransmits, "retransmit", "retransmits"))
}

func formatWanSpeedSummary(res *speedtest.Result) string {
	if res == nil {
		return "WAN speed test returned no result"
	}
	idle := res.UnloadedRTT.MedianMS
	if idle == 0 {
		idle = res.UnloadedRTT.AvgMS
	}
	maxBloat := max(res.DownloadBloatMS, res.UploadBloatMS)
	return fmt.Sprintf("Download %.1f Mbps / Upload %.1f Mbps — Grade %s lag under load (idle %.1f ms, +%.1f ms under load)",
		res.DownloadMbps, res.UploadMbps, firstNonEmpty(res.BufferbloatGrade, "?"), idle, maxBloat)
}
