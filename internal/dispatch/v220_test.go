package dispatch

import (
	"context"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/ipcalc"
	"github.com/FrankXLT/mcp-adv-netutils/internal/probe"
	"github.com/FrankXLT/mcp-adv-netutils/internal/recipes"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
	"github.com/FrankXLT/mcp-adv-netutils/internal/traceroute"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestV220DispatchIPSubnetCalc(t *testing.T) {
	t.Parallel()
	env := newMockEnv(t)
	ctx := context.Background()

	out, err := env.disp.Dispatch(ctx, Request{
		Tool: "ip_subnet_calc",
		Args: map[string]any{"cidr": "192.168.10.5/24"},
	})
	require.NoError(t, err)
	assert.Equal(t, "OK", out.Status)
	assert.Equal(t, "192.168.10.0/24", out.Target)
	res, ok := out.Data.(*ipcalc.IPCalcResult)
	require.True(t, ok)
	assert.Equal(t, "254", res.UsableHosts)
	assert.Contains(t, out.Output, "IP / SUBNET CALCULATOR")

	splitOut, err := env.disp.Dispatch(ctx, Request{
		Tool: "ip_subnet_calc",
		Args: map[string]any{"cidr": "10.0.0.0/24", "split_prefix": 26},
	})
	require.NoError(t, err)
	splitRes := splitOut.Data.(*ipcalc.IPCalcResult)
	require.Len(t, splitRes.Subnets, 4)
	assert.Equal(t, "10.0.0.0/26", splitRes.Subnets[0].CIDR)

	superOut, err := env.disp.Dispatch(ctx, Request{
		Tool: "ip_subnet_calc",
		Args: map[string]any{"supernet_cidrs": []string{"10.2.0.0/24", "10.2.1.0/24"}},
	})
	require.NoError(t, err)
	superRes := superOut.Data.(*ipcalc.IPCalcResult)
	require.NotNil(t, superRes.Supernet)
	assert.Equal(t, "10.2.0.0/23", superRes.Supernet.SummaryCIDR)
	assert.True(t, superRes.Supernet.ContiguousExact)

	_, err = env.disp.Dispatch(ctx, Request{Tool: "ip_subnet_calc", Args: map[string]any{}})
	assert.Error(t, err)
	_, err = env.disp.Dispatch(ctx, Request{Tool: "ip_subnet_calc", Args: map[string]any{"cidr": "bad-cidr"}})
	assert.Error(t, err)
	_, err = env.disp.Dispatch(ctx, Request{Tool: "ip_subnet_calc", Args: map[string]any{"cidr": "10.0.0.0/24", "split_prefix": "bad"}})
	assert.ErrorIs(t, err, ErrInvalidArgs)
}

func TestV220DispatchNetworkInfo(t *testing.T) {
	t.Parallel()
	env := newMockEnv(t)
	ctx := context.Background()

	out, err := env.disp.Dispatch(ctx, Request{
		Tool: "network_info",
		Args: map[string]any{"include_wan": false, "run_quick_probes": false, "subnet_cidr": "127.0.0.0/24"},
	})
	require.NoError(t, err)
	assert.Equal(t, "OK", out.Status)
	assert.Nil(t, out.Whiskers)
	info, ok := out.Data.(*probe.NetworkInfoResult)
	require.True(t, ok)
	assert.True(t, info.WAN.Skipped)
	assert.Equal(t, "127.0.0.0/24", info.Subnet24.CIDR)
	assert.Contains(t, out.Output, "HOST & NETWORK INFO")

	_, err = env.disp.Dispatch(ctx, Request{
		Tool: "network_info",
		Args: map[string]any{"include_wan": false, "run_quick_probes": false, "subnet_cidr": "169.254.169.0/24"},
	})
	assert.Error(t, err)

	_, err = env.disp.Dispatch(ctx, Request{
		Tool: "network_info",
		Args: map[string]any{"include_wan": "not-a-bool"},
	})
	assert.ErrorIs(t, err, ErrInvalidArgs)
}

func TestV220TracerouteProtocolAndDNSAutoTimings(t *testing.T) {
	t.Parallel()
	env := newMockEnv(t)
	ctx := context.Background()

	_, err := env.disp.Dispatch(ctx, Request{
		Tool: "traceroute",
		Args: map[string]any{"target": "127.0.0.1", "protocol": "sctp"},
	})
	assert.Error(t, err)

	trOut, err := env.disp.Dispatch(ctx, Request{
		Tool: "traceroute",
		Args: map[string]any{"target": "127.0.0.1", "protocol": "tcp", "max_hops": 2, "timeout_seconds": 1},
	})
	require.NoError(t, err)
	trRes, ok := trOut.Data.(*traceroute.TracerouteResponse)
	require.True(t, ok)
	assert.Equal(t, "tcp", trRes.Protocol)

	modeCard := buildTracerouteExec(&traceroute.TracerouteResponse{Target: "1.1.1.1", Protocol: "tcp", ProbeMode: "tcp_syn", ReachedDestination: true, Hops: []traceroute.HopResult{{Hop: 1, IP: "1.1.1.1", AvgRTTMs: 2.5}}}, 5)
	require.NotEmpty(t, modeCard.Card.Metrics)
	assert.Equal(t, "Mode", modeCard.Card.Metrics[0].Label)
	assert.Equal(t, "tcp_syn", modeCard.Card.Metrics[0].Value)

	dnsOut, err := env.disp.Dispatch(ctx, Request{
		Tool: "local_dns_query",
		Args: map[string]any{"domain": "ok.example.com", "record_type": "AUTO"},
	})
	require.NoError(t, err)
	assert.Equal(t, "OK", dnsOut.Status)
	require.Len(t, dnsOut.DNSComparisons, 7)
	assert.Equal(t, "A", dnsOut.DNSComparisons[0].Resolver)
	assert.Equal(t, "NOERROR", dnsOut.DNSComparisons[0].Status)
	assert.True(t, dnsOut.DNSComparisons[0].Match)
	assert.Equal(t, []string{"1 record(s)"}, dnsOut.DNSComparisons[0].Answers)
	assert.Greater(t, dnsOut.DNSComparisons[0].LatencyMs, 0.0)
}

func TestV220LANRadarFusedInventoryAndSQLiteHydration(t *testing.T) {
	t.Parallel()
	env := newMockEnv(t)
	ctx := context.Background()

	// Dispatch recipe_lan_radar with new TCPProbe and NetBIOS flags.
	radarOut, err := env.disp.Dispatch(ctx, Request{
		Tool: "recipe_lan_radar",
		Args: map[string]any{"cidr": "127.0.0.0/29", "tcp_probe": true, "netbios": false},
	})
	require.NoError(t, err)
	require.NotNil(t, radarOut.LANInventory)

	// Verify fused LAN device extraction preserves all v2.2.0 fields and services.
	svc := probe.DiscoveredService{Protocol: "mdns", IP: "192.168.1.20", Port: 8009, Name: "Living Room TV"}
	now := time.Now().UTC()
	view := extractLANInventory(&recipes.LANRadarData{
		Services: []probe.DiscoveredService{svc},
		Devices: []recipes.LANFusedDevice{
			{
				IP: "192.168.1.20", Hostname: "tv.local", MAC: "AA:BB:CC:DD:EE:01", Vendor: "VendorA",
				Segment: "uaa", RTTMs: 2.4, OpenPorts: []int{8008, 8009}, RefusedPorts: []int{22},
				LivenessVia: "tcp", NetBIOSName: "TVBOX", Workgroup: "HOME",
				FriendlyName: "Living Room", Manufacturer: "Acme", ModelName: "M1",
				PresentationURL: "http://192.168.1.20/", Services: []probe.DiscoveredService{svc},
			},
			{IP: "10.99.0.5", Segment: "routed", OpenPorts: []int{443}, LivenessVia: "tcp"},
			{IP: "172.17.0.2", MAC: "02:42:ac:11:00:02", Segment: "laa"},
		},
	}, now)
	require.Len(t, view.Physical, 2)
	require.Len(t, view.Virtual, 1)
	require.Len(t, view.Services, 1)
	assert.Equal(t, 1, view.Physical[0].ServiceCount)
	assert.Equal(t, []int{8008, 8009}, view.Physical[0].OpenPorts)
	assert.Equal(t, []int{22}, view.Physical[0].RefusedPorts)
	assert.Equal(t, "TVBOX", view.Physical[0].NetBIOSName)
	assert.Equal(t, "HOME", view.Physical[0].Workgroup)
	assert.Equal(t, "Living Room", view.Physical[0].FriendlyName)

	// Seed an older FirstSeen in SQLite, then hydrate twice and verify FirstSeen immutability & LastSeen advancement.
	seedUnix := now.Unix() - 120
	_, err = env.disp.Store().UpsertLANDevices(ctx, []store.LANDeviceRecord{
		{DeviceKey: "AA:BB:CC:DD:EE:01", IP: "192.168.1.20", MAC: "AA:BB:CC:DD:EE:01", Segment: "uaa", FirstSeen: seedUnix},
	}, seedUnix)
	require.NoError(t, err)

	env.disp.hydrateLANInventory(ctx, view)
	assert.Equal(t, seedUnix, view.Physical[0].FirstSeen)
	assert.Greater(t, view.Physical[0].LastSeen, seedUnix)
	assert.Greater(t, view.Physical[1].FirstSeen, int64(0))
	assert.Equal(t, view.Physical[1].FirstSeen, view.Physical[1].LastSeen)

	// Second hydration via arp_neighbor_sweep path preserves FirstSeen and keeps/advances LastSeen.
	arpExec := buildARPSweepExec(&probe.ARPSweepResult{
		Neighbors: []probe.ARPNeighbor{{IP: "192.168.1.20", MAC: "AA:BB:CC:DD:EE:01"}},
	}, 1)
	env.disp.hydrateLANInventory(ctx, arpExec.LANInventory)
	assert.Equal(t, seedUnix, arpExec.LANInventory.Physical[0].FirstSeen)
	assert.GreaterOrEqual(t, arpExec.LANInventory.Physical[0].LastSeen, view.Physical[0].LastSeen)
}

func TestSelectPrimaryDiffHTTPEndpoint(t *testing.T) {
	t.Parallel()
	valid := true
	httpRedirect := recipes.DiffHTTPEndpoint{URL: "http://example.com", StatusCode: 301, TotalMs: 12}
	httpsHealthy := recipes.DiffHTTPEndpoint{URL: "https://example.com", StatusCode: 200, TotalMs: 38, TLSMs: 14, ChainValid: &valid}
	httpsClosed := recipes.DiffHTTPEndpoint{URL: "https://192.168.1.50", PortClosed: true}
	httpOK := recipes.DiffHTTPEndpoint{URL: "http://192.168.1.50", StatusCode: 200, TotalMs: 8}

	picked := selectPrimaryDiffHTTPEndpoint([]recipes.DiffHTTPEndpoint{httpRedirect, httpsHealthy})
	require.NotNil(t, picked)
	assert.Equal(t, "https://example.com", picked.URL)

	pickedHTTPOnly := selectPrimaryDiffHTTPEndpoint([]recipes.DiffHTTPEndpoint{httpOK, httpsClosed})
	require.NotNil(t, pickedHTTPOnly)
	assert.Equal(t, "http://192.168.1.50", pickedHTTPOnly.URL)
}

