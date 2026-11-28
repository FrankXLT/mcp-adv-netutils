package ipcalc

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func intPtr(v int) *int {
	return &v
}

func TestExecuteIPv4StandardAndEdgePrefixes(t *testing.T) {
	t.Parallel()

	res, err := Execute(IPCalcParams{CIDR: "192.168.1.50/24"})
	require.NoError(t, err)
	assert.Equal(t, "192.168.1.50/24", res.Input)
	assert.Equal(t, "192.168.1.0/24", res.CanonicalCIDR)
	assert.Equal(t, "IPv4", res.Version)
	assert.Equal(t, 24, res.PrefixLen)
	assert.Equal(t, "192.168.1.50", res.IPAddress)
	assert.Equal(t, "192.168.1.0", res.NetworkAddress)
	assert.Equal(t, "192.168.1.255", res.BroadcastAddress)
	assert.Equal(t, "255.255.255.0", res.Netmask)
	assert.Equal(t, "0.0.0.255", res.WildcardMask)
	assert.Equal(t, "192.168.1.1", res.FirstUsable)
	assert.Equal(t, "192.168.1.254", res.LastUsable)
	assert.Equal(t, "256", res.TotalAddresses)
	assert.Equal(t, "254", res.UsableHosts)
	assert.Equal(t, "Class C", res.IPClass)
	assert.Equal(t, "Private RFC1918", res.Scope)
	assert.Equal(t, "11111111.11111111.11111111.00000000", res.BinaryNetmask)
	assert.Equal(t, "3232235826", res.IntegerIP)
	assert.Equal(t, "0xc0a80132", res.HexIP)
	assert.Equal(t, "1.168.192.in-addr.arpa", res.ReverseDNSZone)

	p31, err := Execute(IPCalcParams{CIDR: "10.0.0.0/31"})
	require.NoError(t, err)
	assert.Equal(t, "2", p31.TotalAddresses)
	assert.Equal(t, "2", p31.UsableHosts)
	assert.Equal(t, "10.0.0.0", p31.FirstUsable)
	assert.Equal(t, "10.0.0.1", p31.LastUsable)

	p32, err := Execute(IPCalcParams{CIDR: "10.0.0.5/32"})
	require.NoError(t, err)
	assert.Equal(t, "1", p32.TotalAddresses)
	assert.Equal(t, "1", p32.UsableHosts)
	assert.Equal(t, "10.0.0.5", p32.FirstUsable)
	assert.Equal(t, "10.0.0.5", p32.LastUsable)
	assert.Equal(t, "5.0.0.10.in-addr.arpa", p32.ReverseDNSZone)
}

func TestExecuteIPv6AndScopes(t *testing.T) {
	t.Parallel()

	v6, err := Execute(IPCalcParams{CIDR: "2001:db8:abcd:0012::1/64"})
	require.NoError(t, err)
	assert.Equal(t, "IPv6", v6.Version)
	assert.Equal(t, "2001:db8:abcd:12::/64", v6.CanonicalCIDR)
	assert.Empty(t, v6.BroadcastAddress)
	assert.Equal(t, "ffff:ffff:ffff:ffff::", v6.Netmask)
	assert.Equal(t, "::ffff:ffff:ffff:ffff", v6.WildcardMask)
	assert.Equal(t, "2001:db8:abcd:12::1", v6.FirstUsable)
	assert.Equal(t, "2001:db8:abcd:12:ffff:ffff:ffff:ffff", v6.LastUsable)
	assert.Equal(t, "18446744073709551616", v6.TotalAddresses)
	assert.Equal(t, "Documentation", v6.Scope)
	assert.Equal(t, "2.1.0.0.d.c.b.a.8.b.d.0.1.0.0.2.ip6.arpa", v6.ReverseDNSZone)

	scopeCases := []struct {
		cidr  string
		scope string
	}{
		{"10.1.2.3/8", "Private RFC1918"},
		{"100.64.1.1/10", "CGNAT"},
		{"127.0.0.1/8", "Loopback"},
		{"169.254.10.1/16", "Link-Local"},
		{"224.0.0.1/24", "Multicast"},
		{"198.51.100.1/24", "Documentation"},
		{"8.8.8.8/32", "Public"},
		{"fd12:3456:789a::/48", "ULA"},
		{"fe80::1/64", "Link-Local"},
		{"ff02::1/128", "Multicast"},
		{"::1/128", "Loopback"},
	}

	for _, tc := range scopeCases {
		res, scopeErr := Execute(IPCalcParams{CIDR: tc.cidr})
		require.NoError(t, scopeErr, tc.cidr)
		assert.Equal(t, tc.scope, res.Scope, tc.cidr)
	}
}

func TestExecuteSplitByPrefixAndCountAndCap(t *testing.T) {
	t.Parallel()

	// Split by count=3 rounds up to 4 (/26 subnets).
	byCount, err := Execute(IPCalcParams{
		CIDR:         "192.168.10.0/24",
		SubnetsCount: intPtr(3),
	})
	require.NoError(t, err)
	require.Len(t, byCount.Subnets, 4)
	assert.Equal(t, "192.168.10.0/26", byCount.Subnets[0].CIDR)
	assert.Equal(t, "192.168.10.62", byCount.Subnets[0].LastUsable)
	assert.Equal(t, "62", byCount.Subnets[0].UsableHosts)
	assert.InDelta(t, 25.0, byCount.Subnets[0].PctOfParent, 0.001)
	assert.Equal(t, "192.168.10.192/26", byCount.Subnets[3].CIDR)
	assert.Equal(t, "192.168.10.255", byCount.Subnets[3].Broadcast)

	// Split IPv6 by prefix.
	v6Split, err := Execute(IPCalcParams{
		CIDR:        "fd00:10::/48",
		SplitPrefix: intPtr(50),
	})
	require.NoError(t, err)
	require.Len(t, v6Split.Subnets, 4)
	assert.Equal(t, "fd00:10::/50", v6Split.Subnets[0].CIDR)
	assert.Equal(t, "fd00:10:0:c000::/50", v6Split.Subnets[3].CIDR)

	// Cap at 256 returned children when splitting /16 -> /26 (1024 total subnets).
	capped, err := Execute(IPCalcParams{
		CIDR:        "10.20.0.0/16",
		SplitPrefix: intPtr(26),
	})
	require.NoError(t, err)
	assert.Len(t, capped.Subnets, maxSubnetChildren)
	assert.Equal(t, "10.20.0.0/26", capped.Subnets[0].CIDR)
	assert.Equal(t, "10.20.63.192/26", capped.Subnets[255].CIDR)
}

func TestExecuteSupernettingAndValidationErrors(t *testing.T) {
	t.Parallel()

	exact, err := Execute(IPCalcParams{
		SupernetCIDRs: []string{"192.168.0.0/24", "192.168.1.0/24"},
	})
	require.NoError(t, err)
	require.NotNil(t, exact.Supernet)
	assert.Equal(t, "192.168.0.0/23", exact.Supernet.SummaryCIDR)
	assert.True(t, exact.Supernet.ContiguousExact)
	assert.InDelta(t, 100.0, exact.Supernet.CoveredPct, 0.001)
	assert.Equal(t, 2, exact.Supernet.InputCount)
	assert.Equal(t, "192.168.0.0/23", exact.CanonicalCIDR)

	gapped, err := Execute(IPCalcParams{
		CIDR:          "192.168.0.0/22",
		SupernetCIDRs: []string{"192.168.0.0/24", "192.168.2.0/24"},
	})
	require.NoError(t, err)
	require.NotNil(t, gapped.Supernet)
	assert.Equal(t, "192.168.0.0/22", gapped.Supernet.SummaryCIDR)
	assert.False(t, gapped.Supernet.ContiguousExact)
	assert.InDelta(t, 50.0, gapped.Supernet.CoveredPct, 0.001)

	overlapped, err := Execute(IPCalcParams{
		SupernetCIDRs: []string{"10.1.0.0/24", "10.1.0.128/25", "10.1.1.0/24"},
	})
	require.NoError(t, err)
	require.NotNil(t, overlapped.Supernet)
	assert.Equal(t, "10.1.0.0/23", overlapped.Supernet.SummaryCIDR)
	assert.True(t, overlapped.Supernet.ContiguousExact)
	assert.InDelta(t, 100.0, overlapped.Supernet.CoveredPct, 0.001)

	v6Super, err := Execute(IPCalcParams{
		SupernetCIDRs: []string{"2001:db8:0::/48", "2001:db8:1::/48"},
	})
	require.NoError(t, err)
	require.NotNil(t, v6Super.Supernet)
	assert.Equal(t, "2001:db8::/47", v6Super.Supernet.SummaryCIDR)
	assert.True(t, v6Super.Supernet.ContiguousExact)

	_, err = Execute(IPCalcParams{})
	assert.Error(t, err)

	_, err = Execute(IPCalcParams{CIDR: "not-a-cidr"})
	assert.Error(t, err)

	_, err = Execute(IPCalcParams{
		CIDR:         "192.168.1.0/24",
		SplitPrefix:  intPtr(26),
		SubnetsCount: intPtr(4),
	})
	assert.Error(t, err)

	_, err = Execute(IPCalcParams{
		CIDR:        "192.168.1.0/30",
		SplitPrefix: intPtr(33),
	})
	assert.Error(t, err)

	_, err = Execute(IPCalcParams{
		CIDR:         "192.168.1.0/30",
		SubnetsCount: intPtr(8),
	})
	assert.Error(t, err)

	_, err = Execute(IPCalcParams{
		SupernetCIDRs: []string{"192.168.0.0/24", "2001:db8::/32"},
	})
	assert.Error(t, err)
}
