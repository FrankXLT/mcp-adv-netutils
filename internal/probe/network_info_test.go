package probe

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/dns"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func boolPtr(v bool) *bool { return &v }

func TestNetworkInfoExecuteOfflineAndValidation(t *testing.T) {
	t.Parallel()

	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)

	res, err := ExecuteNetworkInfo(context.Background(), NetworkInfoParams{
		IncludeWAN:     boolPtr(false),
		RunQuickProbes: boolPtr(false),
		SubnetCIDR:     "127.0.0.0/24",
	}, guard, &dns.QueryConfig{LocalServers: []string{"127.0.0.53", "1.1.1.1"}})
	require.NoError(t, err)
	assert.Equal(t, runtime.GOOS, res.Host.OS)
	assert.Equal(t, runtime.GOARCH, res.Host.Arch)
	assert.NotEmpty(t, res.Interfaces)
	assert.Equal(t, []string{"127.0.0.53", "1.1.1.1"}, res.DNSServers)
	assert.True(t, res.WAN.Skipped)
	assert.False(t, res.WAN.Reachable)
	assert.Empty(t, res.QuickProbes)
	assert.Equal(t, "127.0.0.0/24", res.Subnet24.CIDR)
	assert.NotEmpty(t, res.Timestamp)

	if runtime.GOOS == "linux" && res.DefaultGateway.IP != "" {
		gwAddr, gwErr := netip.ParseAddr(res.DefaultGateway.IP)
		require.NoError(t, gwErr)
		assert.True(t, gwAddr.Is4())
		assert.NotEmpty(t, res.DefaultGateway.Interface)
	}

	_, err = ExecuteNetworkInfo(nil, NetworkInfoParams{}, guard, nil) //nolint:staticcheck // Intentional nil context test.
	assert.Error(t, err)

	_, err = ExecuteNetworkInfo(context.Background(), NetworkInfoParams{
		IncludeWAN:     boolPtr(false),
		RunQuickProbes: boolPtr(false),
		SubnetCIDR:     "169.254.169.0/24",
	}, guard, nil)
	assert.ErrorIs(t, err, security.ErrTargetDenied)

	_, err = ExecuteNetworkInfo(context.Background(), NetworkInfoParams{
		IncludeWAN:     boolPtr(false),
		RunQuickProbes: boolPtr(false),
		SubnetCIDR:     "2001:db8::/64",
	}, guard, nil)
	assert.Error(t, err)
}

func TestNetworkInfoWANLookupAndGuard(t *testing.T) {
	t.Parallel()

	traceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("fl=12f\nip=203.0.113.42\ncolo=IAD\n"))
	}))
	defer traceSrv.Close()

	ipInfoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"203.0.113.42","org":"AS64512 Example Net"}`))
	}))
	defer ipInfoSrv.Close()

	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)

	wan := probeWANInfo(context.Background(), nil, guard, wanEndpoints{
		traceURL:  traceSrv.URL,
		ipInfoURL: ipInfoSrv.URL,
	})
	assert.True(t, wan.Reachable)
	assert.False(t, wan.Skipped)
	assert.Equal(t, "203.0.113.42", wan.PublicIP)
	assert.Equal(t, "cloudflare_trace", wan.Source)
	assert.Equal(t, "AS64512", wan.ASN)
	assert.Equal(t, "Example Net", wan.Org)

	// Fallback to ipinfo when trace returns 500.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failSrv.Close()

	fallbackWAN := probeWANInfo(context.Background(), nil, guard, wanEndpoints{
		traceURL:  failSrv.URL,
		ipInfoURL: ipInfoSrv.URL,
	})
	assert.True(t, fallbackWAN.Reachable)
	assert.Equal(t, "203.0.113.42", fallbackWAN.PublicIP)
	assert.Equal(t, "ipinfo", fallbackWAN.Source)

	// Guard blocking all public endpoints marks WAN skipped gracefully.
	lanOnlyGuard, err := security.NewTargetGuard([]string{"10.0.0.0/8"}, nil)
	require.NoError(t, err)

	blockedWAN := probeWANInfo(context.Background(), boolPtr(true), lanOnlyGuard, wanEndpoints{
		traceURL:  traceSrv.URL,
		ipInfoURL: ipInfoSrv.URL,
	})
	assert.True(t, blockedWAN.Skipped)
	assert.False(t, blockedWAN.Reachable)
	assert.Equal(t, "blocked_by_guard", blockedWAN.Source)
}

func TestNetworkInfoQuickProbesGuardFiltering(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Allow only loopback so public 1.1.1.1 / 9.9.9.9 and RFC1918 are omitted by TargetGuard.
	loopGuard, err := security.NewTargetGuard([]string{"127.0.0.0/8"}, nil)
	require.NoError(t, err)

	probes := runQuickProbes(ctx, "192.168.1.1", []string{"127.0.0.1"}, loopGuard)
	require.Len(t, probes, 1)
	assert.Equal(t, "Local DNS", probes[0].Label)
	assert.Equal(t, "127.0.0.1", probes[0].Target)

	// Empty allowlist with specific deny on 9.9.9.9 omits only Public DNS.
	denyQuad9, err := security.NewTargetGuard(nil, []string{"9.9.9.9/32", "1.1.1.1/32"})
	require.NoError(t, err)
	filtered := runQuickProbes(ctx, "", nil, denyQuad9)
	assert.Empty(t, filtered)
}

func TestNetworkInfoSubnet24OverlayAndDNS(t *testing.T) {
	t.Parallel()

	p24 := netip.MustParsePrefix("192.168.50.0/24")
	dots := map[int]SubnetDot{
		1:  {Octet: 1, IP: "192.168.50.1", MAC: "B8:27:EB:11:22:33", Category: "physical"},
		42: {Octet: 42, IP: "192.168.50.42", MAC: "02:42:AC:11:00:02", Category: "virtual"},
	}
	res := Subnet24Map{CIDR: p24.String()}
	ifaces := []InterfaceInfo{
		{Name: "eth0", MAC: "00:11:22:33:44:55", Up: true, PrimaryIPv4: "192.168.50.10"},
	}
	host := HostInfo{Hostname: "workstation"}
	gw := GatewayInfo{IP: "192.168.50.1", Interface: "eth0", RTTMs: 0.42, Reachable: true}

	overlaySelfAndGateway(&res, dots, p24, ifaces, host, gw)
	assert.Equal(t, 10, res.SelfOctet)
	assert.Equal(t, 1, res.GatewayOctet)
	assert.Equal(t, "self", dots[10].Category)
	assert.Equal(t, 0.05, dots[10].RTTMs)
	assert.Equal(t, "workstation", dots[10].Hostname)
	assert.Equal(t, "gateway", dots[1].Category)
	assert.Equal(t, 0.42, dots[1].RTTMs)
	assert.Equal(t, "B8:27:EB:11:22:33", dots[1].MAC)

	servers := collectDNSServers(&dns.QueryConfig{LocalServers: []string{"192.168.50.1", "192.168.50.1", " 1.1.1.1 "}})
	assert.Equal(t, []string{"192.168.50.1", "1.1.1.1"}, servers)
}

func TestNetworkInfoSubnet24RoutedPromotionWhenARPEmpty(t *testing.T) {
	t.Parallel()

	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)

	ifaces := []InterfaceInfo{{Name: "eth0", MAC: "00:11:22:33:44:55", Up: true, PrimaryIPv4: "10.254.253.10"}}
	host := HostInfo{Hostname: "bridge-host"}
	gw := GatewayInfo{IP: "10.254.253.1", Interface: "eth0", RTTMs: 0.5, Reachable: true}

	// Empty ARP triggers bounded cross-VLAN TCP probe and promotes Alive hosts as "routed" without overwriting self/gateway.
	scanCalled := 0
	res := buildSubnet24MapWithProbers(context.Background(), nil, ifaces, host, gw, guard, true, subnetProbers{
		collectARP: func(_ context.Context, _ *net.IPNet, _ string, _ bool, _ time.Duration, _ *security.TargetGuard) ([]rawARPEntry, string, error) {
			return nil, "", nil
		},
		scanSubnet: func(ctx context.Context, params SubnetScanParams, _ *security.TargetGuard) ([]SubnetHostProbe, error) {
			scanCalled++
			deadline, hasDeadline := ctx.Deadline()
			assert.True(t, hasDeadline)
			assert.LessOrEqual(t, time.Until(deadline), 950*time.Millisecond)
			assert.Greater(t, time.Until(deadline), 600*time.Millisecond)
			assert.Equal(t, "10.254.253.0/24", params.CIDR)
			assert.Equal(t, []int{22, 80, 443, 445}, params.Ports)
			assert.Equal(t, 140, params.TimeoutMS)
			assert.Equal(t, 128, params.Concurrency)
			assert.True(t, params.BestEffortOnTimeout)
			return []SubnetHostProbe{
				{IP: "10.254.253.1", Alive: true, RTTMs: 1.5, LivenessVia: livenessViaTCPOpen},
				{IP: "10.254.253.25", Alive: true, RTTMs: 3.25, LivenessVia: livenessViaTCPOpen},
				{IP: "10.254.253.40", Alive: true, RTTMs: 2.1, LivenessVia: livenessViaTCPRST},
				{IP: "10.254.253.99", Alive: false},
			}, nil
		},
	})
	assert.Equal(t, 1, scanCalled)
	assert.Equal(t, "10.254.253.0/24", res.CIDR)
	assert.Equal(t, 4, res.ActiveCount)
	require.Len(t, res.ActiveHosts, 4)
	assert.Equal(t, "gateway", res.ActiveHosts[0].Category)
	assert.Equal(t, "self", res.ActiveHosts[1].Category)
	assert.Equal(t, SubnetDot{Octet: 25, IP: "10.254.253.25", Category: "routed", RTTMs: 3.25}, res.ActiveHosts[2])
	assert.Equal(t, SubnetDot{Octet: 40, IP: "10.254.253.40", Category: "routed", RTTMs: 2.1}, res.ActiveHosts[3])

	// Non-empty ARP neighbor suppresses active TCP probe when explicit subnet is nil.
	scanCalled = 0
	resWithARP := buildSubnet24MapWithProbers(context.Background(), nil, ifaces, host, gw, guard, true, subnetProbers{
		collectARP: func(_ context.Context, _ *net.IPNet, _ string, _ bool, _ time.Duration, _ *security.TargetGuard) ([]rawARPEntry, string, error) {
			return []rawARPEntry{{ip: net.ParseIP("10.254.253.5"), mac: "00:11:22:33:44:66"}}, "", nil
		},
		scanSubnet: func(_ context.Context, _ SubnetScanParams, _ *security.TargetGuard) ([]SubnetHostProbe, error) {
			scanCalled++
			return nil, nil
		},
	})
	assert.Equal(t, 0, scanCalled)
	assert.Equal(t, 3, resWithARP.ActiveCount)

	// Explicit subnet still runs cross-VLAN probe even if ARP has a neighbor, without overwriting ARP entry.
	explicit := netip.MustParsePrefix("10.254.254.0/24")
	scanCalled = 0
	resExplicit := buildSubnet24MapWithProbers(context.Background(), &explicit, ifaces, host, gw, guard, true, subnetProbers{
		collectARP: func(_ context.Context, _ *net.IPNet, _ string, _ bool, _ time.Duration, _ *security.TargetGuard) ([]rawARPEntry, string, error) {
			return []rawARPEntry{{ip: net.ParseIP("10.254.254.5"), mac: "00:11:22:33:44:77"}}, "", nil
		},
		scanSubnet: func(_ context.Context, _ SubnetScanParams, _ *security.TargetGuard) ([]SubnetHostProbe, error) {
			scanCalled++
			return []SubnetHostProbe{
				{IP: "10.254.254.5", Alive: true, RTTMs: 4.0, LivenessVia: livenessViaTCPOpen},
				{IP: "10.254.254.30", Alive: true, RTTMs: 2.8, LivenessVia: livenessViaTCPRST},
			}, nil
		},
	})
	assert.Equal(t, 1, scanCalled)
	require.Len(t, resExplicit.ActiveHosts, 2)
	assert.Equal(t, "physical", resExplicit.ActiveHosts[0].Category)
	assert.Equal(t, SubnetDot{Octet: 30, IP: "10.254.254.30", Category: "routed", RTTMs: 2.8}, resExplicit.ActiveHosts[1])

	// Partial alive hosts returned when deadline expires with BestEffortOnTimeout=true are still promoted.
	tightCtx, cancelTight := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancelTight()
	partialDots := map[int]SubnetDot{1: {Octet: 1, IP: "10.254.254.1", Category: "gateway"}}
	promoteRoutedSubnetDots(tightCtx, partialDots, explicit, guard, func(ctx context.Context, params SubnetScanParams, _ *security.TargetGuard) ([]SubnetHostProbe, error) {
		assert.True(t, params.BestEffortOnTimeout)
		<-ctx.Done()
		return []SubnetHostProbe{{IP: "10.254.254.77", Alive: true, RTTMs: 4.5, LivenessVia: livenessViaTCPOpen}}, nil
	})
	assert.Equal(t, SubnetDot{Octet: 77, IP: "10.254.254.77", Category: "routed", RTTMs: 4.5}, partialDots[77])
}

func TestNetworkInfoSubnet24OfflineAndLoopbackSkip(t *testing.T) {
	t.Parallel()

	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)

	loopback := netip.MustParsePrefix("127.0.0.0/24")
	scanCalled := 0
	neverScan := func(_ context.Context, _ SubnetScanParams, _ *security.TargetGuard) ([]SubnetHostProbe, error) {
		scanCalled++
		return nil, nil
	}
	emptyARP := func(_ context.Context, _ *net.IPNet, _ string, _ bool, _ time.Duration, _ *security.TargetGuard) ([]rawARPEntry, string, error) {
		return nil, "", nil
	}

	// Loopback prefix must never trigger active TCP probing even when allowActiveProbe=true.
	_ = buildSubnet24MapWithProbers(context.Background(), &loopback, nil, HostInfo{}, GatewayInfo{}, guard, true, subnetProbers{
		collectARP: emptyARP,
		scanSubnet: neverScan,
	})
	assert.Equal(t, 0, scanCalled)

	// Offline mode (allowActiveProbe=false) must skip active TCP probing on non-loopback subnets.
	routed := netip.MustParsePrefix("10.254.253.0/24")
	_ = buildSubnet24MapWithProbers(context.Background(), &routed, nil, HostInfo{}, GatewayInfo{}, guard, false, subnetProbers{
		collectARP: emptyARP,
		scanSubnet: neverScan,
	})
	assert.Equal(t, 0, scanCalled)

	// End-to-end offline loopback check remains fast and produces no routed dots.
	start := time.Now()
	res, err := ExecuteNetworkInfo(context.Background(), NetworkInfoParams{
		IncludeWAN:     boolPtr(false),
		RunQuickProbes: boolPtr(false),
		SubnetCIDR:     "127.0.0.0/24",
	}, guard, nil)
	require.NoError(t, err)
	assert.Less(t, time.Since(start), 2*time.Second)
	for _, dot := range res.Subnet24.ActiveHosts {
		assert.NotEqual(t, "routed", dot.Category)
	}
}
