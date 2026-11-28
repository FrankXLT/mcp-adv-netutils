package probe

import (
	"context"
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
