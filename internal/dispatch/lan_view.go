package dispatch

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/FrankXLT/mcp-adv-netutils/internal/ascii"
	"github.com/FrankXLT/mcp-adv-netutils/internal/ipcalc"
	"github.com/FrankXLT/mcp-adv-netutils/internal/probe"
	"github.com/FrankXLT/mcp-adv-netutils/internal/recipes"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
)

const maxQuickRangeValueRunes = 31

func compactIPRange(first, last netip.Addr, hostCount string) string {
	if !first.IsValid() && !last.IsValid() {
		return ""
	}
	if !first.IsValid() {
		return last.String()
	}
	if !last.IsValid() {
		return first.String()
	}
	first = first.Unmap()
	last = last.Unmap()

	var base string
	switch {
	case first == last:
		base = first.String()
	case first.Is4() && last.Is4():
		a, b := first.As4(), last.As4()
		if a[0] == b[0] && a[1] == b[1] && a[2] == b[2] {
			base = fmt.Sprintf("%s–.%d", first.String(), b[3])
		} else {
			base = first.String() + "–" + last.String()
		}
	case first.Is6() && last.Is6():
		base = first.String() + "–" + last.String()
		if utf8.RuneCountInString(base) > maxQuickRangeValueRunes {
			b := last.As16()
			lastHextet := fmt.Sprintf("%x", uint16(b[14])<<8|uint16(b[15]))
			compacted := first.String() + "–…" + lastHextet
			if utf8.RuneCountInString(compacted) <= maxQuickRangeValueRunes {
				base = compacted
			}
		}
	default:
		base = first.String() + "–" + last.String()
	}

	if hostCount != "" {
		withCount := base + " (" + hostCount + ")"
		if utf8.RuneCountInString(withCount) <= maxQuickRangeValueRunes {
			return withCount
		}
	}
	return base
}

func formatSubnetRange(firstStr, lastStr, hostCount string) string {
	first, firstErr := netip.ParseAddr(strings.TrimSpace(firstStr))
	last, lastErr := netip.ParseAddr(strings.TrimSpace(lastStr))
	if firstErr == nil && lastErr == nil {
		return compactIPRange(first, last, hostCount)
	}
	fallback := firstStr + " - " + lastStr
	if firstStr == "" || lastStr == "" {
		fallback = firstNonEmpty(firstStr, lastStr)
	}
	if hostCount != "" && fallback != "" {
		withCount := fallback + " (" + hostCount + ")"
		if utf8.RuneCountInString(withCount) <= maxQuickRangeValueRunes {
			return withCount
		}
	}
	return fallback
}

func (d *Dispatcher) runV220Tool(ctx context.Context, tool string, r *argReader, started time.Time) (*toolExec, error) {
	if tool == "ip_subnet_calc" {
		return d.execIPSubnetCalc(r, started)
	}
	return d.execNetworkInfo(ctx, r, started)
}

func (d *Dispatcher) execIPSubnetCalc(r *argReader, started time.Time) (*toolExec, error) {
	supernets := r.strs("supernet_cidrs")
	cidr := r.str("cidr")
	if cidr == "" && len(supernets) == 0 {
		cidr = r.str("target")
	}
	p := ipcalc.IPCalcParams{
		CIDR:          cidr,
		SplitPrefix:   r.optI("split_prefix"),
		SubnetsCount:  r.optI("subnets_count"),
		SupernetCIDRs: supernets,
	}
	if r.err != nil {
		return nil, r.err
	}
	res, err := ipcalc.Execute(p)
	return wrapExec("ip_subnet_calc", err, func() *toolExec {
		return buildIPSubnetExec(res, msSince(started))
	})
}

func buildIPSubnetExec(res *ipcalc.IPCalcResult, durMS int64) *toolExec {
	rangeRow := formatSubnetRange(res.FirstUsable, res.LastUsable, "")
	rangeMetric := formatSubnetRange(res.FirstUsable, res.LastUsable, res.UsableHosts)
	rows := []ascii.TableRow{
		{Status: statusOK, Cells: []string{"Network", res.NetworkAddress, res.CanonicalCIDR}},
		{Status: statusOK, Cells: []string{"Mask / Wildcard", res.Netmask, res.WildcardMask}},
		{Status: statusOK, Cells: []string{"Usable Range", rangeRow, res.UsableHosts + " / " + res.TotalAddresses}},
		{Status: statusINFO, Cells: []string{"Reverse DNS", res.ReverseDNSZone, res.IPClass}},
		{Status: statusINFO, Cells: []string{"Hex / Int", res.HexIP, res.IntegerIP}},
	}
	if res.BroadcastAddress != "" {
		rows = append(rows, ascii.TableRow{Status: statusOK, Cells: []string{"Broadcast", res.BroadcastAddress, res.Scope}})
	}
	for i := range res.Subnets {
		c := &res.Subnets[i]
		rows = append(rows, ascii.TableRow{
			Status: statusINFO,
			Cells:  []string{fmt.Sprintf("Child #%d", c.Index), c.CIDR, formatSubnetRange(c.FirstUsable, c.LastUsable, c.UsableHosts)},
		})
	}
	if res.Supernet != nil {
		rows = append(rows, ascii.TableRow{
			Status: statusOK,
			Cells:  []string{"Supernet", res.Supernet.SummaryCIDR, fmt.Sprintf("exact=%t %.1f%% (%d inputs)", res.Supernet.ContiguousExact, res.Supernet.CoveredPct, res.Supernet.InputCount)},
		})
	}
	summary := fmt.Sprintf("%s (%s): %s usable hosts", res.CanonicalCIDR, res.Scope, res.UsableHosts)
	if len(res.Subnets) > 0 {
		summary = fmt.Sprintf("%s -> %d child subnets", summary, len(res.Subnets))
	}
	metrics := []ascii.MetricKV{{Label: "Canonical", Value: res.CanonicalCIDR}}
	if rangeMetric != "" {
		metrics = append(metrics, ascii.MetricKV{Label: "Range", Value: rangeMetric})
	}
	metrics = append(metrics, ascii.MetricKV{Label: "Scope", Value: res.Scope}, ascii.MetricKV{Label: "Usable", Value: res.UsableHosts})
	return makeExecCard(&cardSpec{
		tool: "ip_subnet_calc", title: "IP / SUBNET CALCULATOR", subtitle: fmt.Sprintf("%s /%d", res.Version, res.PrefixLen),
		target: res.CanonicalCIDR, status: statusOK, durMS: durMS, raw: res, summary: summary,
		metrics: metrics, headers: []string{"Property", "Value", "Detail"}, rows: rows, suppressVisuals: true,
	})
}

func (d *Dispatcher) execNetworkInfo(ctx context.Context, r *argReader, started time.Time) (*toolExec, error) {
	p := probe.NetworkInfoParams{
		IncludeWAN:     r.optB("include_wan"),
		SubnetCIDR:     r.str("subnet_cidr", "cidr", "target"),
		RunQuickProbes: r.optB("run_quick_probes"),
	}
	if r.err != nil {
		return nil, r.err
	}
	res, err := probe.ExecuteNetworkInfo(ctx, p, d.guard, d.dnsCfg)
	return wrapExec("network_info", err, func() *toolExec {
		return buildNetworkInfoExec(res, msSince(started))
	})
}

func buildNetworkInfoExec(res *probe.NetworkInfoResult, durMS int64) *toolExec {
	wanVal := firstNonEmpty(res.WAN.PublicIP, "unreachable")
	if res.WAN.Skipped {
		wanVal = "skipped"
	}
	rows := make([]ascii.TableRow, 0, len(res.Interfaces)+len(res.QuickProbes))
	for i := range res.Interfaces {
		ifc := &res.Interfaces[i]
		st, stateLabel := statusWARN, "down"
		if ifc.Up {
			st, stateLabel = statusOK, "up"
		}
		rows = append(rows, ascii.TableRow{
			Status: st,
			Cells:  []string{"IFACE", ifc.Name, firstNonEmpty(ifc.PrimaryCIDR, strings.Join(ifc.CIDRs, ", "), "-"), fmt.Sprintf("%s mtu=%d", stateLabel, ifc.MTU)},
		})
	}
	for i := range res.QuickProbes {
		qp := &res.QuickProbes[i]
		st := statusWARN
		if qp.Status == "reachable" {
			st = statusOK
		}
		rows = append(rows, ascii.TableRow{
			Status: st,
			Cells:  []string{"PROBE", qp.Label, qp.Target, fmt.Sprintf("%s (%.2fms)", qp.Status, qp.RTTMs)},
		})
	}
	target := firstNonEmpty(res.Subnet24.CIDR, res.Host.Hostname, "localhost")
	gwVal := firstNonEmpty(res.DefaultGateway.IP, "none")
	dnsVal := firstNonEmpty(strings.Join(res.DNSServers, ", "), "none")
	summary := fmt.Sprintf("%s (%s/%s): gw=%s wan=%s active=%d", firstNonEmpty(res.Host.Hostname, "localhost"), res.Host.OS, res.Host.Arch, gwVal, wanVal, res.Subnet24.ActiveCount)
	return makeExecCard(&cardSpec{
		tool: "network_info", title: "HOST & NETWORK INFO", subtitle: res.Host.OS + "/" + res.Host.Arch,
		target: target, status: statusOK, durMS: durMS, raw: res, summary: summary,
		metrics: []ascii.MetricKV{{Label: "Gateway", Value: gwVal}, {Label: "WAN IP", Value: wanVal}, {Label: "/24 Active", Value: strconv.Itoa(res.Subnet24.ActiveCount)}, {Label: "DNS", Value: dnsVal}},
		headers: []string{"Kind", "Name", "Address", "Detail"}, rows: rows, suppressVisuals: true,
	})
}

func extractLANInventory(data *recipes.LANRadarData, now time.Time) *LANInventoryView {
	capturedAt := now.UTC().Format(time.RFC3339)
	if len(data.Devices) > 0 {
		return buildFusedLANInventory(data.Devices, data.Services, capturedAt)
	}
	phys := make([]LANHostView, 0, len(data.PhysicalUAA))
	for i := range data.PhysicalUAA {
		n := &data.PhysicalUAA[i]
		phys = append(phys, LANHostView{IP: n.IP, Hostname: n.Hostname, MAC: n.MAC, Vendor: n.Vendor, Segment: "uaa"})
	}
	virt := make([]LANHostView, 0, len(data.VirtualLAA))
	for i := range data.VirtualLAA {
		n := &data.VirtualLAA[i]
		virt = append(virt, LANHostView{IP: n.IP, Hostname: n.Hostname, MAC: n.MAC, Vendor: n.Vendor, Runtime: "Container / VM MAC", Segment: "laa"})
	}
	return &LANInventoryView{CapturedAt: capturedAt, Physical: phys, Virtual: virt, Services: slices.Clone(data.Services)}
}

func buildFusedLANInventory(devices []recipes.LANFusedDevice, services []probe.DiscoveredService, capturedAt string) *LANInventoryView {
	phys, virt := make([]LANHostView, 0, len(devices)), make([]LANHostView, 0)
	for i := range devices {
		dev := &devices[i]
		runtimeLabel := ""
		switch dev.Segment {
		case "laa":
			runtimeLabel = "Container / VM MAC"
		case "routed":
			runtimeLabel = "Cross-VLAN / Routed"
		}
		host := LANHostView{
			IP: dev.IP, Hostname: dev.Hostname, MAC: dev.MAC, Vendor: dev.Vendor, Runtime: runtimeLabel,
			Segment: dev.Segment, RTTMs: dev.RTTMs, OpenPorts: slices.Clone(dev.OpenPorts),
			RefusedPorts: slices.Clone(dev.RefusedPorts), LivenessVia: dev.LivenessVia,
			NetBIOSName: dev.NetBIOSName, Workgroup: dev.Workgroup, FriendlyName: dev.FriendlyName,
			Manufacturer: dev.Manufacturer, ModelName: dev.ModelName, PresentationURL: dev.PresentationURL,
			ServiceCount: len(dev.Services), Services: slices.Clone(dev.Services),
		}
		if dev.Segment == "laa" {
			virt = append(virt, host)
		} else {
			phys = append(phys, host)
		}
	}
	return &LANInventoryView{CapturedAt: capturedAt, Physical: phys, Virtual: virt, Services: slices.Clone(services)}
}

func (d *Dispatcher) hydrateLANInventory(ctx context.Context, view *LANInventoryView) {
	if d.jobStore == nil || view == nil {
		return
	}
	total := len(view.Physical) + len(view.Virtual)
	if total == 0 {
		return
	}
	recs := make([]store.LANDeviceRecord, 0, total)
	appendRec := func(h *LANHostView) {
		key := lanDeviceKey(h)
		if key == "" {
			return
		}
		recs = append(recs, store.LANDeviceRecord{
			DeviceKey: key, IP: h.IP, MAC: h.MAC, Hostname: h.Hostname, Vendor: h.Vendor,
			Segment: h.Segment, NetBIOSName: h.NetBIOSName, Workgroup: h.Workgroup,
		})
	}
	for i := range view.Physical {
		appendRec(&view.Physical[i])
	}
	for i := range view.Virtual {
		appendRec(&view.Virtual[i])
	}
	if len(recs) == 0 {
		return
	}
	hydrated, err := d.jobStore.UpsertLANDevices(ctx, recs, time.Now().UTC().Unix())
	if err != nil {
		return
	}
	stamp := func(h *LANHostView) {
		if rec, ok := hydrated[lanDeviceKey(h)]; ok {
			h.FirstSeen, h.LastSeen = rec.FirstSeen, rec.LastSeen
		}
	}
	for i := range view.Physical {
		stamp(&view.Physical[i])
	}
	for i := range view.Virtual {
		stamp(&view.Virtual[i])
	}
}

func lanDeviceKey(h *LANHostView) string {
	if mac := strings.ToUpper(strings.TrimSpace(h.MAC)); mac != "" {
		return mac
	}
	if ip := strings.TrimSpace(h.IP); ip != "" {
		return "ip:" + ip
	}
	return ""
}
