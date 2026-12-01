package probe

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/mac_lookup"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
)

type subnetProbers struct {
	collectARP func(ctx context.Context, targetNet *net.IPNet, ifaceFilter string, activeProbe bool, timeout time.Duration, guard *security.TargetGuard) ([]rawARPEntry, string, error)
	scanSubnet func(ctx context.Context, params SubnetScanParams, guard *security.TargetGuard) ([]SubnetHostProbe, error)
}

const (
	crossVLANScanTimeout     = 900 * time.Millisecond
	crossVLANProbeTimeoutMS  = 140
	crossVLANScanConcurrency = 128
)

func buildSubnet24Map(ctx context.Context, explicit *netip.Prefix, ifaces []InterfaceInfo, host HostInfo, gw GatewayInfo, guard *security.TargetGuard, allowActiveProbe bool) Subnet24Map {
	return buildSubnet24MapWithProbers(ctx, explicit, ifaces, host, gw, guard, allowActiveProbe, subnetProbers{
		collectARP: collectARPEntries,
		scanSubnet: ExecuteSubnetPortScan,
	})
}

func buildSubnet24MapWithProbers(ctx context.Context, explicit *netip.Prefix, ifaces []InterfaceInfo, host HostInfo, gw GatewayInfo, guard *security.TargetGuard, allowActiveProbe bool, probers subnetProbers) Subnet24Map {
	targetPrefix := selectSubnet24Prefix(explicit, ifaces, gw, guard)
	if !targetPrefix.IsValid() {
		return Subnet24Map{}
	}
	_, ipNet, err := net.ParseCIDR(targetPrefix.String())
	if err != nil {
		return Subnet24Map{}
	}

	dots := make(map[int]SubnetDot)
	if probers.collectARP != nil {
		if rawARP, _, arpErr := probers.collectARP(ctx, ipNet, "", false, 500*time.Millisecond, guard); arpErr == nil {
			populateARPSubnetDots(dots, rawARP, ipNet, guard)
		}
	}

	res := Subnet24Map{CIDR: targetPrefix.String()}
	overlaySelfAndGateway(&res, dots, targetPrefix, ifaces, host, gw)

	allowActiveSubnetProbe := allowActiveProbe && targetPrefix.Addr().Is4() && targetPrefix.Bits() == 24 && !targetPrefix.Addr().IsLoopback()
	if allowActiveSubnetProbe && probers.scanSubnet != nil && (explicit != nil || !hasARPNeighborDot(dots)) {
		promoteRoutedSubnetDots(ctx, dots, targetPrefix, guard, probers.scanSubnet)
	}

	active := make([]SubnetDot, 0, len(dots))
	for _, dot := range dots {
		active = append(active, dot)
	}
	sort.Slice(active, func(i, j int) bool { return active[i].Octet < active[j].Octet })
	res.ActiveCount, res.ActiveHosts = len(active), active
	return res
}

func populateARPSubnetDots(dots map[int]SubnetDot, rawARP []rawARPEntry, ipNet *net.IPNet, guard *security.TargetGuard) {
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

func hasARPNeighborDot(dots map[int]SubnetDot) bool {
	for _, dot := range dots {
		if dot.Category != "self" && dot.Category != "gateway" {
			return true
		}
	}
	return false
}

func promoteRoutedSubnetDots(ctx context.Context, dots map[int]SubnetDot, targetPrefix netip.Prefix, guard *security.TargetGuard, scanSubnet func(context.Context, SubnetScanParams, *security.TargetGuard) ([]SubnetHostProbe, error)) {
	probeCtx, cancel := context.WithTimeout(ctx, crossVLANScanTimeout)
	defer cancel()
	probes, scanErr := scanSubnet(probeCtx, SubnetScanParams{CIDR: targetPrefix.String(), Ports: []int{22, 80, 443, 445}, TimeoutMS: crossVLANProbeTimeoutMS, Concurrency: crossVLANScanConcurrency, BestEffortOnTimeout: true}, guard)
	if scanErr != nil {
		return
	}

	for i := range probes {
		if !probes[i].Alive {
			continue
		}
		addr, err := netip.ParseAddr(probes[i].IP)
		if err != nil || !addr.Is4() {
			continue
		}
		oct := int(addr.As4()[3])
		if _, exists := dots[oct]; exists {
			continue
		}
		dots[oct] = SubnetDot{Octet: oct, IP: probes[i].IP, Category: "routed", RTTMs: probes[i].RTTMs}
	}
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
		if dot, exists := dots[oct]; exists || gw.Reachable {
			if !exists {
				dot = SubnetDot{Octet: oct, IP: gwAddr.String()}
			}
			dot.Category = "gateway"
			if gw.RTTMs > 0 {
				dot.RTTMs = gw.RTTMs
			}
			dots[oct] = dot
		}
	}
}
