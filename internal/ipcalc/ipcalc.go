// Package ipcalc provides pure-Go IPv4 and IPv6 subnet calculation, splitting,
// and supernet summarization without performing any network I/O.
package ipcalc

import (
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"net/netip"
	"sort"
	"strings"
)

const (
	maxSubnetChildren = 256
	ipv4Bits          = 32
	ipv6Bits          = 128
)

// IPCalcParams defines inputs for IP/CIDR inspection, subnet splitting, and supernetting.
type IPCalcParams struct {
	CIDR          string   `json:"cidr"`
	SplitPrefix   *int     `json:"split_prefix,omitempty"`
	SubnetsCount  *int     `json:"subnets_count,omitempty"`
	SupernetCIDRs []string `json:"supernet_cidrs,omitempty"`
}

// SubnetChild describes one child subnet produced by a split operation.
type SubnetChild struct {
	Index       int     `json:"index"`
	CIDR        string  `json:"cidr"`
	Network     string  `json:"network"`
	Broadcast   string  `json:"broadcast,omitempty"`
	FirstUsable string  `json:"first_usable"`
	LastUsable  string  `json:"last_usable"`
	UsableHosts string  `json:"usable_hosts"`
	PctOfParent float64 `json:"pct_of_parent"`
}

// SupernetPlan summarizes multiple CIDRs into a covering supernet route.
type SupernetPlan struct {
	SummaryCIDR     string   `json:"summary_cidr"`
	InputCount      int      `json:"input_count"`
	ContiguousExact bool     `json:"contiguous_exact"`
	CoveredPct      float64  `json:"covered_pct"`
	Inputs          []string `json:"inputs"`
}

// IPCalcResult contains the full analysis of an IPv4 or IPv6 CIDR block.
type IPCalcResult struct {
	Input            string        `json:"input"`
	CanonicalCIDR    string        `json:"canonical_cidr"`
	Version          string        `json:"version"`
	PrefixLen        int           `json:"prefix_len"`
	IPAddress        string        `json:"ip_address"`
	NetworkAddress   string        `json:"network_address"`
	BroadcastAddress string        `json:"broadcast_address,omitempty"`
	Netmask          string        `json:"netmask"`
	WildcardMask     string        `json:"wildcard_mask"`
	FirstUsable      string        `json:"first_usable"`
	LastUsable       string        `json:"last_usable"`
	TotalAddresses   string        `json:"total_addresses"`
	UsableHosts      string        `json:"usable_hosts"`
	IPClass          string        `json:"ip_class"`
	Scope            string        `json:"scope"`
	BinaryNetmask    string        `json:"binary_netmask"`
	IntegerIP        string        `json:"integer_ip"`
	HexIP            string        `json:"hex_ip"`
	ReverseDNSZone   string        `json:"reverse_dns_zone"`
	Subnets          []SubnetChild `json:"subnets,omitempty"`
	Supernet         *SupernetPlan `json:"supernet,omitempty"`
}

// Execute calculates IPv4/IPv6 subnet properties, optional child splits, and optional supernet summary.
func Execute(params IPCalcParams) (*IPCalcResult, error) {
	var supernet *SupernetPlan
	if len(params.SupernetCIDRs) > 0 {
		plan, err := computeSupernet(params.SupernetCIDRs)
		if err != nil {
			return nil, err
		}
		supernet = plan
	}
	rawCIDR, inputLabel := strings.TrimSpace(params.CIDR), strings.TrimSpace(params.CIDR)
	if rawCIDR == "" {
		if supernet == nil {
			return nil, errors.New("cidr is required when supernet_cidrs is empty")
		}
		rawCIDR, inputLabel = supernet.SummaryCIDR, strings.Join(supernet.Inputs, ", ")
	}
	prefix, err := netip.ParsePrefix(rawCIDR)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q: %w", rawCIDR, err)
	}
	res := analyzePrefix(inputLabel, prefix)
	res.Supernet = supernet
	if targetPrefix, hasSplit, sErr := resolveSplitPrefix(prefix, params.SplitPrefix, params.SubnetsCount); sErr != nil {
		return nil, sErr
	} else if hasSplit {
		res.Subnets = buildSubnets(prefix.Masked(), targetPrefix)
	}
	return res, nil
}

func analyzePrefix(input string, prefix netip.Prefix) *IPCalcResult {
	addr, masked := prefix.Addr(), prefix.Masked()
	netAddr, bitsLen, isV4 := masked.Addr(), prefix.Bits(), prefix.Addr().Is4()
	version, broadcast := "IPv6", ""
	netmaskAddr, wildcardAddr := buildMasks(isV4, bitsLen)
	lastAddr := prefixLastAddr(masked)
	firstUsable, lastUsable, usableHosts := computeUsableRange(netAddr, lastAddr, bitsLen, isV4)
	if isV4 {
		version, broadcast = "IPv4", lastAddr.String()
	}
	return &IPCalcResult{
		Input: input, CanonicalCIDR: masked.String(), Version: version, PrefixLen: bitsLen,
		IPAddress: addr.String(), NetworkAddress: netAddr.String(), BroadcastAddress: broadcast,
		Netmask: netmaskAddr.String(), WildcardMask: wildcardAddr.String(),
		FirstUsable: firstUsable.String(), LastUsable: lastUsable.String(),
		TotalAddresses: pow2Big(maxBitsFor(isV4) - bitsLen).String(), UsableHosts: usableHosts.String(),
		IPClass: classifyIPClass(addr), Scope: classifyScope(addr),
		BinaryNetmask: formatBinaryMask(netmaskAddr), IntegerIP: addrToBig(addr).String(),
		HexIP: fmt.Sprintf("0x%0*x", len(addr.AsSlice())*2, addrToBig(addr)), ReverseDNSZone: buildReverseDNSZone(netAddr, bitsLen),
	}
}

func resolveSplitPrefix(prefix netip.Prefix, splitPrefix, subnetsCount *int) (int, bool, error) {
	if splitPrefix != nil && subnetsCount != nil {
		return 0, false, errors.New("specify either split_prefix or subnets_count, not both")
	}
	maxBits, parentBits := maxBitsFor(prefix.Addr().Is4()), prefix.Bits()
	if splitPrefix != nil {
		if *splitPrefix < parentBits || *splitPrefix > maxBits {
			return 0, false, fmt.Errorf("split_prefix /%d must be between /%d and /%d", *splitPrefix, parentBits, maxBits)
		}
		return *splitPrefix, true, nil
	}
	if subnetsCount == nil {
		return 0, false, nil
	}
	if *subnetsCount < 1 {
		return 0, false, fmt.Errorf("subnets_count must be >= 1, got %d", *subnetsCount)
	}
	target := parentBits + bits.Len(uint(*subnetsCount-1))
	if target > maxBits {
		return 0, false, fmt.Errorf("cannot split /%d into %d subnets (requires /%d > /%d)", parentBits, *subnetsCount, target, maxBits)
	}
	return target, true, nil
}

func buildSubnets(parent netip.Prefix, childBits int) []SubnetChild {
	isV4, extraBits := parent.Addr().Is4(), childBits-parent.Bits()
	totalCount, pct := pow2Big(extraBits), 0.0
	if extraBits <= 62 {
		pct = 100.0 / float64(uint64(1)<<extraBits)
	}
	limit := maxSubnetChildren
	if totalCount.IsInt64() && totalCount.Int64() < int64(limit) {
		limit = int(totalCount.Int64())
	}
	step, cur := pow2Big(maxBitsFor(isV4)-childBits), addrToBig(parent.Addr())
	children := make([]SubnetChild, 0, limit)
	for i := range limit {
		netAddr := bigToAddr(cur, isV4)
		lastAddr := prefixLastAddr(netip.PrefixFrom(netAddr, childBits))
		firstUsable, lastUsable, usable := computeUsableRange(netAddr, lastAddr, childBits, isV4)
		broadcast := ""
		if isV4 {
			broadcast = lastAddr.String()
		}
		children = append(children, SubnetChild{
			Index: i + 1, CIDR: netip.PrefixFrom(netAddr, childBits).String(), Network: netAddr.String(), Broadcast: broadcast,
			FirstUsable: firstUsable.String(), LastUsable: lastUsable.String(), UsableHosts: usable.String(), PctOfParent: pct,
		})
		cur = new(big.Int).Add(cur, step)
	}
	return children
}

type ipInterval struct{ start, end *big.Int }

func computeSupernet(rawCIDRs []string) (*SupernetPlan, error) {
	var expectV4 *bool
	canonical, intervals := make([]string, 0, len(rawCIDRs)), make([]ipInterval, 0, len(rawCIDRs))
	var minStart, maxEnd *big.Int
	for _, raw := range rawCIDRs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil, errors.New("supernet_cidrs contains an empty entry")
		}
		p, err := netip.ParsePrefix(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid supernet CIDR %q: %w", trimmed, err)
		}
		isV4 := p.Addr().Is4()
		if expectV4 == nil {
			expectV4 = &isV4
		} else if *expectV4 != isV4 {
			return nil, errors.New("supernet_cidrs cannot mix IPv4 and IPv6 prefixes")
		}
		masked := p.Masked()
		canonical = append(canonical, masked.String())
		start, end := addrToBig(masked.Addr()), addrToBig(prefixLastAddr(masked))
		intervals = append(intervals, ipInterval{start, end})
		if minStart == nil || start.Cmp(minStart) < 0 {
			minStart = new(big.Int).Set(start)
		}
		if maxEnd == nil || end.Cmp(maxEnd) > 0 {
			maxEnd = new(big.Int).Set(end)
		}
	}
	isV4 := *expectV4
	maxBits := maxBitsFor(isV4)
	summaryBits := maxBits - new(big.Int).Xor(minStart, maxEnd).BitLen()
	summaryPrefix := netip.PrefixFrom(bigToAddr(minStart, isV4), summaryBits).Masked()
	covered, summaryTotal := sumMergedIntervals(intervals), pow2Big(maxBits-summaryBits)
	pct, _ := new(big.Rat).SetFrac(new(big.Int).Mul(covered, big.NewInt(100)), summaryTotal).Float64()
	return &SupernetPlan{
		SummaryCIDR: summaryPrefix.String(), InputCount: len(canonical),
		ContiguousExact: covered.Cmp(summaryTotal) == 0, CoveredPct: pct, Inputs: canonical,
	}, nil
}

func sumMergedIntervals(intervals []ipInterval) *big.Int {
	sort.Slice(intervals, func(i, j int) bool {
		if cmp := intervals[i].start.Cmp(intervals[j].start); cmp != 0 {
			return cmp < 0
		}
		return intervals[i].end.Cmp(intervals[j].end) < 0
	})
	total, one := big.NewInt(0), big.NewInt(1)
	curStart, curEnd := new(big.Int).Set(intervals[0].start), new(big.Int).Set(intervals[0].end)
	for i := 1; i < len(intervals); i++ {
		if intervals[i].start.Cmp(new(big.Int).Add(curEnd, one)) <= 0 {
			if intervals[i].end.Cmp(curEnd) > 0 {
				curEnd.Set(intervals[i].end)
			}
			continue
		}
		total.Add(total, new(big.Int).Add(new(big.Int).Sub(curEnd, curStart), one))
		curStart, curEnd = new(big.Int).Set(intervals[i].start), new(big.Int).Set(intervals[i].end)
	}
	return total.Add(total, new(big.Int).Add(new(big.Int).Sub(curEnd, curStart), one))
}

func buildMasks(isV4 bool, prefixBits int) (netip.Addr, netip.Addr) {
	size := maxBitsFor(isV4) / 8
	mask, wild := make([]byte, size), make([]byte, size)
	for i := range prefixBits {
		mask[i/8] |= 1 << (7 - (i % 8))
	}
	for i := range size {
		wild[i] = ^mask[i]
	}
	m, _ := netip.AddrFromSlice(mask)
	w, _ := netip.AddrFromSlice(wild)
	return m, w
}

func prefixLastAddr(masked netip.Prefix) netip.Addr {
	isV4 := masked.Addr().Is4()
	hostMask := new(big.Int).Sub(pow2Big(maxBitsFor(isV4)-masked.Bits()), big.NewInt(1))
	return bigToAddr(new(big.Int).Or(addrToBig(masked.Addr()), hostMask), isV4)
}

func computeUsableRange(netAddr, lastAddr netip.Addr, prefixBits int, isV4 bool) (netip.Addr, netip.Addr, *big.Int) {
	total := pow2Big(maxBitsFor(isV4) - prefixBits)
	if !isV4 {
		if prefixBits >= 127 {
			return netAddr, lastAddr, total
		}
		return bigToAddr(new(big.Int).Add(addrToBig(netAddr), big.NewInt(1)), false), lastAddr, total
	}
	if prefixBits == 32 {
		return netAddr, netAddr, big.NewInt(1)
	}
	if prefixBits == 31 {
		return netAddr, lastAddr, big.NewInt(2)
	}
	first := bigToAddr(new(big.Int).Add(addrToBig(netAddr), big.NewInt(1)), true)
	last := bigToAddr(new(big.Int).Sub(addrToBig(lastAddr), big.NewInt(1)), true)
	return first, last, new(big.Int).Sub(total, big.NewInt(2))
}

func classifyIPClass(addr netip.Addr) string {
	if !addr.Is4() {
		if addr.IsMulticast() {
			return "IPv6 Multicast"
		}
		return "IPv6"
	}
	f := addr.As4()[0]
	if f < 128 {
		return "Class A"
	}
	if f < 192 {
		return "Class B"
	}
	if f < 224 {
		return "Class C"
	}
	if f < 240 {
		return "Class D (Multicast)"
	}
	return "Class E (Reserved)"
}

var extraScopeRules = []struct {
	prefix netip.Prefix
	label  string
}{
	{netip.MustParsePrefix("100.64.0.0/10"), "CGNAT"},
	{netip.MustParsePrefix("192.0.2.0/24"), "Documentation"},
	{netip.MustParsePrefix("198.51.100.0/24"), "Documentation"},
	{netip.MustParsePrefix("203.0.113.0/24"), "Documentation"},
	{netip.MustParsePrefix("2001:db8::/32"), "Documentation"},
	{netip.MustParsePrefix("240.0.0.0/4"), "Reserved"},
}

func classifyScope(addr netip.Addr) string {
	switch {
	case addr.IsUnspecified():
		return "Unspecified"
	case addr.IsLoopback():
		return "Loopback"
	case addr.IsMulticast():
		return "Multicast"
	case addr.IsLinkLocalUnicast():
		return "Link-Local"
	case addr.IsPrivate():
		if addr.Is4() {
			return "Private RFC1918"
		}
		return "ULA"
	}
	for _, rule := range extraScopeRules {
		if rule.prefix.Contains(addr) {
			return rule.label
		}
	}
	return "Public"
}

func formatBinaryMask(mask netip.Addr) string {
	if mask.Is4() {
		b := mask.As4()
		return fmt.Sprintf("%08b.%08b.%08b.%08b", b[0], b[1], b[2], b[3])
	}
	b, groups := mask.As16(), make([]string, 8)
	for i := range 8 {
		groups[i] = fmt.Sprintf("%016b", uint16(b[i*2])<<8|uint16(b[i*2+1]))
	}
	return strings.Join(groups, ":")
}

func buildReverseDNSZone(netAddr netip.Addr, prefixBits int) string {
	rev := func(n int, elem func(int) string, suffix string) string {
		parts := make([]string, 0, n)
		for i := n - 1; i >= 0; i-- {
			parts = append(parts, elem(i))
		}
		return strings.Join(parts, ".") + suffix
	}
	if netAddr.Is4() {
		if prefixBits == 0 {
			return "in-addr.arpa"
		}
		b := netAddr.As4()
		if prefixBits > 24 && prefixBits < 32 {
			return fmt.Sprintf("%d/%d.%d.%d.%d.in-addr.arpa", b[3], prefixBits, b[2], b[1], b[0])
		}
		return rev(max(prefixBits/8, 1), func(i int) string { return fmt.Sprintf("%d", b[i]) }, ".in-addr.arpa")
	}
	nibbleCount := prefixBits / 4
	if nibbleCount == 0 {
		return "ip6.arpa"
	}
	hexStr := fmt.Sprintf("%032x", addrToBig(netAddr))
	return rev(nibbleCount, func(i int) string { return string(hexStr[i]) }, ".ip6.arpa")
}

func maxBitsFor(isV4 bool) int {
	if isV4 {
		return ipv4Bits
	}
	return ipv6Bits
}

func pow2Big(exp int) *big.Int           { return new(big.Int).Lsh(big.NewInt(1), uint(exp)) }
func addrToBig(addr netip.Addr) *big.Int { return new(big.Int).SetBytes(addr.AsSlice()) }
func bigToAddr(val *big.Int, isV4 bool) netip.Addr {
	buf := make([]byte, maxBitsFor(isV4)/8)
	val.FillBytes(buf)
	addr, _ := netip.AddrFromSlice(buf)
	return addr
}
