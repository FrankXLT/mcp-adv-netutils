package recipes

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/ascii"
	"github.com/FrankXLT/mcp-adv-netutils/internal/ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/probe"
	"golang.org/x/sync/errgroup"
)

// DiffPingParams configures a multi-hop comparative reachability diagnostic ladder.
type DiffPingParams struct {
	Target        string `json:"target"`
	Gateway       string `json:"gateway,omitempty"`
	WireGuardPeer string `json:"wireguard_peer,omitempty"`
	ReferenceHost string `json:"reference_host,omitempty"`
	Canary        string `json:"canary,omitempty"`
	Count         int    `json:"count,omitempty"`
}

// DiffPingHop records probe results for a single stage of the DiffPing ladder.
type DiffPingHop struct {
	Stage           string  `json:"stage"`
	Address         string  `json:"address"`
	ProbeMode       string  `json:"probe_mode,omitempty"`
	PacketsSent     int     `json:"packets_sent"`
	PacketsReceived int     `json:"packets_received"`
	LossPct         float64 `json:"loss_pct"`
	AvgRTTMs        float64 `json:"avg_rtt_ms"`
	Status          string  `json:"status"`
	Detail          string  `json:"detail,omitempty"`
	ARPMAC          string  `json:"arp_mac,omitempty"`
	ARPPresent      bool    `json:"arp_present,omitempty"`
	role            string
}

// DiffPingData contains hop-by-hop results, TCP L3 verification, ARP findings, and diagnosis.
type DiffPingData struct {
	Target          string             `json:"target"`
	ResolvedIP      string             `json:"resolved_ip"`
	Diagnosis       string             `json:"diagnosis"`
	PacketsSent     int                `json:"packets_sent"`
	PacketsReceived int                `json:"packets_received"`
	Hops            []DiffPingHop      `json:"hops"`
	TCPChecks       []DiffPingTCPCheck `json:"tcp_checks"`
	ARPNeighbors    int                `json:"arp_neighbors"`
	GatewaySource   string             `json:"gateway_source,omitempty"`
}

type pingHopSpec struct{ role, stage, address string }

const (
	defaultWANRefIP    = "1.1.1.1"
	defaultDiffPingCnt = 3
)

// ExecuteDiffPing probes loopback, gateway, optional WireGuard peer, WAN reference host, and target concurrently,
// alongside TCP 80/443 RST/SYN-ACK and ARP neighbor verification to localize path failures.
func ExecuteDiffPing(ctx context.Context, deps Dependencies, params *DiffPingParams) (*RecipeResult, error) {
	if err := validateContext(ctx); err != nil {
		return nil, err
	}
	if params == nil {
		params = &DiffPingParams{}
	}
	targetIP, cleanTarget, err := resolveRecipeTarget(ctx, params.Target, deps.Guard)
	if err != nil {
		return nil, err
	}
	started := time.Now()
	gw, gwSrc := resolveGateway(params.Gateway)
	cnt := params.Count
	if cnt <= 0 {
		cnt = defaultDiffPingCnt
	}
	specs := buildDiffPingSpecs(gw, params.WireGuardPeer, firstNonEmpty(params.ReferenceHost, params.Canary, defaultWANRefIP), cleanTarget)
	hops := make([]DiffPingHop, len(specs))
	var tcpChecks []DiffPingTCPCheck
	var arpRes *probe.ARPSweepResult
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(6)
	for i, sp := range specs {
		g.Go(func() error { hops[i] = runHopPing(gctx, sp, cnt, deps.pingCfg()); return nil })
	}
	g.Go(func() error { tcpChecks = probeTCPReachability(gctx, targetIP, []int{80, 443}); return nil })
	g.Go(func() error {
		arpRes, _ = probe.ExecuteARPSweep(gctx, probe.ARPSweepParams{}, deps.Guard, deps.dnsCfg())
		return nil
	})
	_ = g.Wait()

	rows, spark, health, arpCount := buildDiffPingCardData(hops, tcpChecks, arpRes)
	diag, status := diagnoseDiffPing(hops, tcpChecks)
	var totalSent, totalRecv int
	for i := range hops {
		totalSent, totalRecv = totalSent+hops[i].PacketsSent, totalRecv+hops[i].PacketsReceived
	}
	var notes []string
	if gw == "" {
		notes = append(notes, "Default gateway not detected (pass gateway explicitly if needed)")
	}
	return makeRecipeResult(&cardSpec{
		ToolName: "diff_ping", Title: "DIFF PING LADDER", Subtitle: "4-Stage Path & Port Check", Target: cleanTarget,
		Status: status, Summary: diag, DurationMS: time.Since(started).Milliseconds(),
		Metrics: []ascii.MetricKV{{Label: "Target IP", Value: targetIP.String()}, {Label: "ARP Cache", Value: strconv.Itoa(arpCount)}},
		Headers: []string{"Stage", "Address", "Mode", "Loss%", "RTT", "Detail"}, Rows: rows, SparkValues: spark, HealthStates: health, Notes: notes,
		RawData: DiffPingData{Target: cleanTarget, ResolvedIP: targetIP.String(), Diagnosis: diag, PacketsSent: totalSent, PacketsReceived: totalRecv, Hops: hops, TCPChecks: tcpChecks, ARPNeighbors: arpCount, GatewaySource: gwSrc},
	}), nil
}

func buildDiffPingSpecs(gw, wgPeer, wanRef, target string) []pingHopSpec {
	type stageCandidate struct{ role, label, address string }
	candidates := []stageCandidate{
		{role: "local", label: "Local Adapter", address: "127.0.0.1"},
		{role: "gateway", label: "Gateway", address: strings.TrimSpace(gw)},
		{role: "wg", label: "WG/WAN Peer", address: strings.TrimSpace(wgPeer)},
	}
	if ref := strings.TrimSpace(wanRef); ref != "" && ref != target {
		candidates = append(candidates, stageCandidate{role: "wan_ref", label: "WAN Reference", address: ref})
	}
	candidates = append(candidates, stageCandidate{role: "target", label: "Target", address: target})
	specs := make([]pingHopSpec, 0, len(candidates))
	for _, c := range candidates {
		if c.address != "" {
			specs = append(specs, pingHopSpec{role: c.role, stage: fmt.Sprintf("[%d] %s", len(specs)+1, c.label), address: c.address})
		}
	}
	return specs
}

func runHopPing(ctx context.Context, sp pingHopSpec, cnt int, cfg *ping.Config) DiffPingHop {
	res, err := ping.Execute(ctx, ping.PingParams{Target: sp.address, Count: &cnt}, cfg)
	if err != nil {
		return DiffPingHop{Stage: sp.stage, Address: sp.address, LossPct: 100, Status: StatusFAIL, Detail: err.Error(), role: sp.role}
	}
	st := StatusOK
	if res.PacketsReceived == 0 {
		st = StatusFAIL
	} else if res.PacketLoss > 0 {
		st = StatusWARN
	}
	return DiffPingHop{Stage: sp.stage, Address: sp.address, ProbeMode: res.ProbeMode, PacketsSent: res.PacketsSent, PacketsReceived: res.PacketsReceived, LossPct: res.PacketLoss, AvgRTTMs: res.AvgRTT, Status: st, Detail: fmt.Sprintf("%d/%d ok", res.PacketsReceived, res.PacketsSent), role: sp.role}
}

func hopRole(h *DiffPingHop) string {
	if h.role != "" {
		return h.role
	}
	for _, m := range []struct{ substr, role string }{
		{"Local Adapter", "local"},
		{"Gateway", "gateway"},
		{"WG/WAN Peer", "wg"},
		{"WAN Reference", "wan_ref"},
		{"Public DNS", "wan_ref"},
		{"Target", "target"},
	} {
		if strings.Contains(h.Stage, m.substr) {
			return m.role
		}
	}
	return ""
}

func diagnoseDiffPing(hops []DiffPingHop, tcpChecks []DiffPingTCPCheck) (string, string) {
	if len(hops) == 0 {
		return "No hops probed", StatusFAIL
	}
	targetHop := &hops[len(hops)-1]
	if targetHop.Status == StatusFAIL && slices.ContainsFunc(tcpChecks, func(c DiffPingTCPCheck) bool { return c.State == "SYN-ACK" || c.State == "RST" }) {
		return "ICMP filtered — TCP RST/SYN-ACK proves bidirectional L3 routing", StatusWARN
	}
	failMsgs := map[string]string{"local": "Local adapter/loopback stack failure", "gateway": "L2/Gateway unreachable (check local ARP and link)", "wg": "WireGuard/WAN peer unreachable"}
	for i := range hops[:len(hops)-1] {
		if hops[i].Status != StatusFAIL {
			continue
		}
		role := hopRole(&hops[i])
		if msg, ok := failMsgs[role]; ok {
			return msg, StatusFAIL
		}
		if role == "wan_ref" && targetHop.Status == StatusFAIL {
			return "Upstream reference host and target both unreachable", StatusFAIL
		}
	}
	if targetHop.Status == StatusFAIL {
		return "Target unreachable across ICMP and TCP 80/443 probes", StatusFAIL
	}
	for i := range hops {
		if hops[i].Status == StatusWARN {
			return "Path degraded: partial packet loss detected", StatusWARN
		}
	}
	return "All probed path hops healthy", StatusOK
}

func buildDiffPingCardData(hops []DiffPingHop, tcpChecks []DiffPingTCPCheck, arpRes *probe.ARPSweepResult) ([]ascii.TableRow, []float64, []string, int) {
	byIP, arpCount := make(map[string]probe.ARPNeighbor), 0
	if arpRes != nil {
		arpCount = arpRes.TotalCount
		for i := range arpRes.Neighbors {
			byIP[arpRes.Neighbors[i].IP] = arpRes.Neighbors[i]
		}
	}
	rows, spark, health := make([]ascii.TableRow, 0, len(hops)+len(tcpChecks)), make([]float64, 0, len(hops)), make([]string, 0, len(hops)+len(tcpChecks))
	for i := range hops {
		h, detail := &hops[i], hops[i].Detail
		if n, ok := byIP[h.Address]; ok {
			h.ARPPresent, h.ARPMAC, detail = true, n.MAC, detail+" arp="+n.MAC
		}
		rows = append(rows, ascii.TableRow{Status: h.Status, Cells: []string{h.Stage, h.Address, h.ProbeMode, fmt.Sprintf("%.0f%%", h.LossPct), fmt.Sprintf("%.2fms", h.AvgRTTMs), detail}})
		spark, health = append(spark, h.AvgRTTMs), append(health, h.Status)
	}
	for _, c := range tcpChecks {
		st := StatusOK
		if c.State == "TIMEOUT" {
			st = StatusWARN
		}
		rows = append(rows, ascii.TableRow{Status: st, Cells: []string{"TCP Check", ":" + strconv.Itoa(c.Port), "tcp", "-", fmt.Sprintf("%.2fms", c.RTTMs), c.State}})
		health = append(health, st)
	}
	return rows, spark, health, arpCount
}
