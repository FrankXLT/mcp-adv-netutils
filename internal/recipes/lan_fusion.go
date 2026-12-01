package recipes

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/ascii"
	"github.com/FrankXLT/mcp-adv-netutils/internal/probe"
	"golang.org/x/sync/errgroup"
)

const (
	groupLabelRoutedTCP      = "[ROUTED - TCP]"
	defaultLANNetBIOSTimeout = 350 * time.Millisecond
)

// LANFusedDevice unifies L2 ARP, cross-VLAN TCP liveness, NetBIOS, mDNS, and SSDP/UPnP identity per IP.
type LANFusedDevice struct {
	IP              string                    `json:"ip"`
	Hostname        string                    `json:"hostname,omitempty"`
	MAC             string                    `json:"mac,omitempty"`
	Vendor          string                    `json:"vendor,omitempty"`
	IsLAA           bool                      `json:"is_laa,omitempty"`
	Segment         string                    `json:"segment"` // "uaa", "laa", or "routed"
	Interface       string                    `json:"interface,omitempty"`
	RTTMs           float64                   `json:"rtt_ms,omitempty"`
	OpenPorts       []int                     `json:"open_ports,omitempty"`
	RefusedPorts    []int                     `json:"refused_ports,omitempty"`
	LivenessVia     string                    `json:"liveness_via,omitempty"`
	NetBIOSName     string                    `json:"netbios_name,omitempty"`
	Workgroup       string                    `json:"workgroup,omitempty"`
	FriendlyName    string                    `json:"friendly_name,omitempty"`
	Manufacturer    string                    `json:"manufacturer,omitempty"`
	ModelName       string                    `json:"model_name,omitempty"`
	PresentationURL string                    `json:"presentation_url,omitempty"`
	Services        []probe.DiscoveredService `json:"services,omitempty"`
}

func executeLANRadar(ctx context.Context, deps Dependencies, params LANRadarParams) (*RecipeResult, error) {
	if err := validateContext(ctx); err != nil {
		return nil, err
	}
	started := time.Now()
	var arpRes *probe.ARPSweepResult
	var discRes *probe.DiscoverResult
	var scanRes []probe.SubnetHostProbe
	var arpErr, discErr, scanErr error

	g, gctx := errgroup.WithContext(ctx)
	goRun(g, func() {
		arpRes, arpErr = probe.ExecuteARPSweep(gctx, probe.ARPSweepParams{CIDR: params.CIDR, ActiveProbe: params.ActiveARP, ResolvePTR: params.ResolvePTR}, deps.Guard, deps.dnsCfg())
	})
	if params.DiscoverServices {
		goRun(g, func() {
			discRes, discErr = probe.ExecuteMDNSSSDPDiscover(gctx, probe.DiscoverParams{Protocol: "both", TimeoutMS: 800}, deps.Guard)
		})
	}
	if params.TCPProbe && strings.TrimSpace(params.CIDR) != "" {
		goRun(g, func() {
			scanRes, scanErr = probe.ExecuteSubnetPortScan(gctx, probe.SubnetScanParams{CIDR: params.CIDR}, deps.Guard)
		})
	}
	_ = g.Wait()
	if arpErr != nil {
		return nil, fmt.Errorf("LAN ARP sweep failed: %w", arpErr)
	}

	targetCIDR := resolveTargetCIDR(params.CIDR, arpRes)
	var nbMap map[string]probe.NetBIOSInfo
	uniqueIPs := collectUniqueLANIPs(targetCIDR, arpRes, discRes, scanRes)
	if len(uniqueIPs) > 0 && (params.NetBIOS || params.DiscoverServices || params.TCPProbe) {
		nbMap = probe.EnrichNetBIOSBatch(ctx, uniqueIPs, defaultLANNetBIOSTimeout)
	}

	devices, phys, virt, rows, health := fuseLANRadarDataWithCIDR(targetCIDR, arpRes, discRes, scanRes, nbMap)
	status, discWarn, notes := collectLANWarnings(discErr, scanErr)
	var services []probe.DiscoveredService
	if discRes != nil {
		services = discRes.Services
	}
	routedCount := countRoutedDevices(devices)
	summary := fmt.Sprintf("LAN Radar: %d device(s) (%d physical UAA, %d docker/VM LAA, %d routed), %d service(s)", len(devices), len(phys), len(virt), routedCount, len(services))

	return makeRecipeResult(&cardSpec{
		ToolName: "lan_radar", Title: "LAN RADAR", Subtitle: "UAA Physical vs LAA Virtual", Target: firstNonEmpty(arpRes.CIDR, "local-arp"),
		Status: status, Summary: summary, DurationMS: time.Since(started).Milliseconds(),
		Metrics: []ascii.MetricKV{
			{Label: "Physical UAA", Value: strconv.Itoa(len(phys))},
			{Label: "Docker/VM LAA", Value: strconv.Itoa(len(virt))},
			{Label: "Routed", Value: strconv.Itoa(routedCount)},
			{Label: "Devices", Value: strconv.Itoa(len(devices))},
			{Label: "Services", Value: strconv.Itoa(len(services))},
		},
		Headers: []string{"Group", "IP", "MAC", "Vendor / Service"}, Rows: rows, HealthStates: health, Notes: notes,
		RawData: LANRadarData{CIDR: arpRes.CIDR, PhysicalUAA: phys, VirtualLAA: virt, Services: services, SubnetScans: scanRes, Devices: devices, DiscoveryWarning: discWarn},
	}), nil
}

func resolveTargetCIDR(paramCIDR string, arpRes *probe.ARPSweepResult) string {
	arpCIDR := ""
	if arpRes != nil {
		arpCIDR = arpRes.CIDR
	}
	return firstNonEmpty(strings.TrimSpace(paramCIDR), strings.TrimSpace(arpCIDR))
}

func parseTargetPrefix(targetCIDR string) netip.Prefix {
	if prefix, err := netip.ParsePrefix(strings.TrimSpace(targetCIDR)); err == nil {
		return prefix.Masked()
	}
	return netip.Prefix{}
}

func isPromotableServiceIP(rawIP string, targetPrefix netip.Prefix) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return !addr.IsLoopback() && (!targetPrefix.IsValid() || targetPrefix.Contains(addr))
}

func collectUniqueLANIPs(targetCIDR string, arpRes *probe.ARPSweepResult, discRes *probe.DiscoverResult, scanRes []probe.SubnetHostProbe) []string {
	seen := make(map[string]struct{})
	var ips []string
	add := func(rawIP string) {
		ip := strings.TrimSpace(rawIP)
		if ip == "" {
			return
		}
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			ips = append(ips, ip)
		}
	}
	if arpRes != nil {
		for i := range arpRes.Neighbors {
			add(arpRes.Neighbors[i].IP)
		}
	}
	for i := range scanRes {
		if scanRes[i].Alive {
			add(scanRes[i].IP)
		}
	}
	if discRes != nil {
		targetPrefix := parseTargetPrefix(targetCIDR)
		for i := range discRes.Services {
			if isPromotableServiceIP(discRes.Services[i].IP, targetPrefix) {
				add(discRes.Services[i].IP)
			}
		}
	}
	return ips
}

func collectLANWarnings(discErr, scanErr error) (string, string, []string) {
	status := StatusOK
	var warnParts, notes []string
	if discErr != nil {
		status = StatusWARN
		warnParts = append(warnParts, discErr.Error())
		notes = append(notes, "Service discovery warning: "+discErr.Error())
	}
	if scanErr != nil {
		status = StatusWARN
		warnParts = append(warnParts, scanErr.Error())
		notes = append(notes, "TCP subnet scan warning: "+scanErr.Error())
	}
	return status, strings.Join(warnParts, "; "), notes
}

func countRoutedDevices(devices []LANFusedDevice) int {
	n := 0
	for i := range devices {
		if devices[i].Segment == "routed" {
			n++
		}
	}
	return n
}

func fuseLANRadarData(
	arpRes *probe.ARPSweepResult,
	discRes *probe.DiscoverResult,
	scanRes []probe.SubnetHostProbe,
	nbMap map[string]probe.NetBIOSInfo,
) ([]LANFusedDevice, []probe.ARPNeighbor, []probe.ARPNeighbor, []ascii.TableRow, []string) {
	return fuseLANRadarDataWithCIDR(resolveTargetCIDR("", arpRes), arpRes, discRes, scanRes, nbMap)
}

func fuseLANRadarDataWithCIDR(
	targetCIDR string,
	arpRes *probe.ARPSweepResult,
	discRes *probe.DiscoverResult,
	scanRes []probe.SubnetHostProbe,
	nbMap map[string]probe.NetBIOSInfo,
) ([]LANFusedDevice, []probe.ARPNeighbor, []probe.ARPNeighbor, []ascii.TableRow, []string) {
	devices, byIP, phys, virt := initDevicesFromARP(arpRes)
	devices = mergeSubnetScansIntoDevices(devices, byIP, scanRes)
	devices = mergeServicesIntoDevices(devices, byIP, discRes, targetCIDR)
	devices = mergeNetBIOSIntoDevices(devices, byIP, nbMap)
	rows, health := buildFusedLANRows(devices, discRes)
	return devices, phys, virt, rows, health
}

func initDevicesFromARP(arpRes *probe.ARPSweepResult) ([]LANFusedDevice, map[string]int, []probe.ARPNeighbor, []probe.ARPNeighbor) {
	var devices []LANFusedDevice
	var phys, virt []probe.ARPNeighbor
	byIP := make(map[string]int)
	if arpRes == nil {
		return devices, byIP, phys, virt
	}
	for i := range arpRes.Neighbors {
		n := &arpRes.Neighbors[i]
		seg := "uaa"
		if n.IsLAA {
			seg = "laa"
			virt = append(virt, *n)
		} else {
			phys = append(phys, *n)
		}
		if _, exists := byIP[n.IP]; exists {
			continue
		}
		byIP[n.IP] = len(devices)
		devices = append(devices, LANFusedDevice{
			IP: n.IP, Hostname: n.Hostname, MAC: n.MAC, Vendor: n.Vendor,
			IsLAA: n.IsLAA, Segment: seg, Interface: n.Interface, LivenessVia: "arp",
		})
	}
	return devices, byIP, phys, virt
}

func mergeSubnetScansIntoDevices(devices []LANFusedDevice, byIP map[string]int, scanRes []probe.SubnetHostProbe) []LANFusedDevice {
	for i := range scanRes {
		p := &scanRes[i]
		if !p.Alive || p.IP == "" {
			continue
		}
		if idx, exists := byIP[p.IP]; exists {
			devices[idx].OpenPorts = slices.Clone(p.OpenPorts)
			devices[idx].RefusedPorts = slices.Clone(p.RefusedPorts)
			if p.RTTMs > 0 && (devices[idx].RTTMs == 0 || p.RTTMs < devices[idx].RTTMs) {
				devices[idx].RTTMs = p.RTTMs
			}
			continue
		}
		via := p.LivenessVia
		if via == "" {
			via = map[bool]string{true: "tcp_open", false: "tcp_rst"}[len(p.OpenPorts) > 0]
		}
		byIP[p.IP] = len(devices)
		devices = append(devices, LANFusedDevice{
			IP: p.IP, Segment: "routed", RTTMs: p.RTTMs,
			OpenPorts: slices.Clone(p.OpenPorts), RefusedPorts: slices.Clone(p.RefusedPorts),
			LivenessVia: via,
		})
	}
	return devices
}

func mergeNetBIOSIntoDevices(devices []LANFusedDevice, byIP map[string]int, nbMap map[string]probe.NetBIOSInfo) []LANFusedDevice {
	if len(nbMap) == 0 {
		return devices
	}
	ips := make([]string, 0, len(nbMap))
	for ip := range nbMap {
		ips = append(ips, ip)
	}
	slices.Sort(ips)

	for _, ip := range ips {
		nb := nbMap[ip]
		if idx, ok := byIP[ip]; ok {
			devices[idx].NetBIOSName = nb.NetBIOSName
			devices[idx].Workgroup = nb.Workgroup
			if devices[idx].Hostname == "" && nb.NetBIOSName != "" {
				devices[idx].Hostname = nb.NetBIOSName
			}
			continue
		}
		if ip == "" || (nb.NetBIOSName == "" && nb.Workgroup == "") {
			continue
		}
		byIP[ip] = len(devices)
		devices = append(devices, LANFusedDevice{
			IP: ip, Hostname: nb.NetBIOSName, Segment: "routed",
			LivenessVia: "netbios", NetBIOSName: nb.NetBIOSName, Workgroup: nb.Workgroup,
		})
	}
	return devices
}

func mergeServicesIntoDevices(devices []LANFusedDevice, byIP map[string]int, discRes *probe.DiscoverResult, targetCIDR string) []LANFusedDevice {
	if discRes == nil {
		return devices
	}
	targetPrefix := parseTargetPrefix(targetCIDR)
	for i := range discRes.Services {
		svc := &discRes.Services[i]
		ip := strings.TrimSpace(svc.IP)
		if ip == "" {
			continue
		}
		if idx, ok := byIP[ip]; ok {
			devices[idx].Services = append(devices[idx].Services, *svc)
			devices[idx].FriendlyName = firstNonEmpty(devices[idx].FriendlyName, svc.FriendlyName)
			devices[idx].Manufacturer = firstNonEmpty(devices[idx].Manufacturer, svc.Manufacturer)
			devices[idx].ModelName = firstNonEmpty(devices[idx].ModelName, svc.ModelName)
			devices[idx].PresentationURL = firstNonEmpty(devices[idx].PresentationURL, svc.PresentationURL)
			if devices[idx].Hostname == "" && svc.Host != "" {
				devices[idx].Hostname = svc.Host
			}
			continue
		}
		if !isPromotableServiceIP(ip, targetPrefix) {
			continue
		}
		byIP[ip] = len(devices)
		devices = append(devices, LANFusedDevice{
			IP: ip, Hostname: svc.Host, Segment: "routed", LivenessVia: svc.Protocol,
			FriendlyName: svc.FriendlyName, Manufacturer: svc.Manufacturer,
			ModelName: svc.ModelName, PresentationURL: svc.PresentationURL,
			Services: []probe.DiscoveredService{*svc},
		})
	}
	return devices
}

func buildFusedLANRows(devices []LANFusedDevice, discRes *probe.DiscoverResult) ([]ascii.TableRow, []string) {
	var rows, laaRows, routedRows []ascii.TableRow
	var health, laaHealth, routedHealth []string
	for i := range devices {
		d := &devices[i]
		switch d.Segment {
		case "uaa":
			rows = append(rows, ascii.TableRow{Status: StatusOK, Cells: []string{groupLabelPhysicalUAA, d.IP, d.MAC, formatLANDeviceDetail(d)}})
			health = append(health, StatusOK)
		case "laa":
			laaRows = append(laaRows, ascii.TableRow{Status: StatusINFO, Cells: []string{groupLabelVirtualLAA, d.IP, d.MAC, formatLANDeviceDetail(d)}})
			laaHealth = append(laaHealth, StatusINFO)
		case "routed":
			routedRows = append(routedRows, ascii.TableRow{Status: StatusOK, Cells: []string{groupLabelRoutedTCP, d.IP, firstNonEmpty(d.LivenessVia, "routed"), formatLANDeviceDetail(d)}})
			routedHealth = append(routedHealth, StatusOK)
		}
	}
	rows = append(rows, laaRows...)
	rows = append(rows, routedRows...)
	health = append(health, laaHealth...)
	health = append(health, routedHealth...)
	if discRes != nil {
		for i := range discRes.Services {
			s := &discRes.Services[i]
			rows = append(rows, ascii.TableRow{Status: StatusINFO, Cells: []string{"[SERVICE - " + strings.ToUpper(s.Protocol) + "]", s.IP, ":" + strconv.Itoa(s.Port), firstNonEmpty(s.FriendlyName, s.Name, s.ServiceType, s.Server)}})
			health = append(health, StatusINFO)
		}
	}
	return rows, health
}

func formatLANDeviceDetail(d *LANFusedDevice) string {
	base := firstNonEmpty(d.FriendlyName, d.Hostname, d.Vendor)
	if len(d.OpenPorts) == 0 && len(d.RefusedPorts) == 0 {
		return base
	}
	var portInfo string
	if len(d.OpenPorts) > 0 {
		portInfo = fmt.Sprintf("open=%v", d.OpenPorts)
	} else {
		portInfo = fmt.Sprintf("rst=%v", d.RefusedPorts)
	}
	if base == "" {
		return portInfo
	}
	return base + " (" + portInfo + ")"
}
