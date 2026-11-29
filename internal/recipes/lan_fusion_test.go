package recipes

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/ascii"
	"github.com/FrankXLT/mcp-adv-netutils/internal/probe"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildLANRadarRows(arpRes *probe.ARPSweepResult, discRes *probe.DiscoverResult) ([]probe.ARPNeighbor, []probe.ARPNeighbor, []ascii.TableRow, []string) {
	_, phys, virt, rows, health := fuseLANRadarData(arpRes, discRes, nil, nil)
	return phys, virt, rows, health
}

func TestFuseLANRadarData(t *testing.T) {
	t.Parallel()

	arpRes := &probe.ARPSweepResult{
		CIDR: "192.168.1.0/24",
		Neighbors: []probe.ARPNeighbor{
			{IP: "192.168.1.20", MAC: "00:11:32:AA:BB:CC", Vendor: "Synology", Interface: "eth0", IsLAA: false},
			{IP: "172.17.0.2", MAC: "02:42:AC:11:00:02", Vendor: "Docker", Interface: "docker0", IsLAA: true},
		},
	}
	scanRes := []probe.SubnetHostProbe{
		{IP: "192.168.1.20", Alive: true, OpenPorts: []int{5000, 5001}, RTTMs: 1.1, LivenessVia: "tcp_open"},
		{IP: "10.10.20.5", Alive: true, OpenPorts: []int{22, 8080}, RTTMs: 2.4, LivenessVia: "tcp_open"},
		{IP: "10.10.20.6", Alive: true, RefusedPorts: []int{80}, RTTMs: 3.1},
		{IP: "10.10.20.99", Alive: false},
	}
	nbMap := map[string]probe.NetBIOSInfo{
		"192.168.1.20": {IP: "192.168.1.20", NetBIOSName: "SYNOLOGY", Workgroup: "HOMELAB"},
		"10.10.20.5":   {IP: "10.10.20.5", NetBIOSName: "PROXMOX", Workgroup: "WORKGROUP"},
	}
	discRes := &probe.DiscoverResult{
		Services: []probe.DiscoveredService{
			{
				Protocol:        "ssdp",
				IP:              "192.168.1.20",
				Port:            5000,
				Name:            "uuid:nas::upnp:rootdevice",
				FriendlyName:    "DiskStation",
				Manufacturer:    "Synology Inc.",
				ModelName:       "DS920+",
				PresentationURL: "http://192.168.1.20:5000/",
			},
			{
				Protocol: "mdns",
				IP:       "172.17.0.2",
				Host:     "container.local",
				Port:     8000,
				Name:     "worker._http._tcp.local",
			},
		},
	}

	devices, phys, virt, rows, health := fuseLANRadarData(arpRes, discRes, scanRes, nbMap)
	require.Len(t, phys, 1)
	require.Len(t, virt, 1)
	require.Len(t, devices, 4)
	require.Len(t, rows, 6)
	require.Len(t, health, 6)

	byIP := make(map[string]LANFusedDevice, len(devices))
	for _, d := range devices {
		byIP[d.IP] = d
	}

	nas := byIP["192.168.1.20"]
	assert.Equal(t, "uaa", nas.Segment)
	assert.Equal(t, "arp", nas.LivenessVia)
	assert.Equal(t, "SYNOLOGY", nas.Hostname)
	assert.Equal(t, "SYNOLOGY", nas.NetBIOSName)
	assert.Equal(t, "HOMELAB", nas.Workgroup)
	assert.Equal(t, []int{5000, 5001}, nas.OpenPorts)
	assert.InDelta(t, 1.1, nas.RTTMs, 0.01)
	assert.Equal(t, "DiskStation", nas.FriendlyName)
	assert.Equal(t, "Synology Inc.", nas.Manufacturer)
	assert.Equal(t, "DS920+", nas.ModelName)
	assert.Equal(t, "http://192.168.1.20:5000/", nas.PresentationURL)
	require.Len(t, nas.Services, 1)

	laa := byIP["172.17.0.2"]
	assert.Equal(t, "laa", laa.Segment)
	assert.Equal(t, "container.local", laa.Hostname)
	require.Len(t, laa.Services, 1)

	routedOpen := byIP["10.10.20.5"]
	assert.Equal(t, "routed", routedOpen.Segment)
	assert.Equal(t, "tcp_open", routedOpen.LivenessVia)
	assert.Equal(t, []int{22, 8080}, routedOpen.OpenPorts)
	assert.Equal(t, "PROXMOX", routedOpen.NetBIOSName)
	assert.Equal(t, "WORKGROUP", routedOpen.Workgroup)

	routedRST := byIP["10.10.20.6"]
	assert.Equal(t, "routed", routedRST.Segment)
	assert.Equal(t, "tcp_rst", routedRST.LivenessVia)
	assert.Equal(t, []int{80}, routedRST.RefusedPorts)

	assert.Equal(t, groupLabelPhysicalUAA, rows[0].Cells[0])
	assert.Equal(t, groupLabelVirtualLAA, rows[1].Cells[0])
	assert.Equal(t, groupLabelRoutedTCP, rows[2].Cells[0])
	assert.Equal(t, groupLabelRoutedTCP, rows[3].Cells[0])
	assert.Equal(t, "[SERVICE - SSDP]", rows[4].Cells[0])
	assert.Equal(t, "[SERVICE - MDNS]", rows[5].Cells[0])
}

func TestBuildLANRadarRowsBackwardsCompat(t *testing.T) {
	t.Parallel()

	arpRes := &probe.ARPSweepResult{
		Neighbors: []probe.ARPNeighbor{
			{IP: "192.168.1.10", MAC: "B8:27:EB:01:02:03", Vendor: "Raspberry Pi"},
			{IP: "172.17.0.2", MAC: "02:42:AC:11:00:02", Vendor: "Docker", IsLAA: true},
		},
	}
	phys, virt, rows, health := buildLANRadarRows(arpRes, nil)
	require.Len(t, phys, 1)
	require.Len(t, virt, 1)
	require.Len(t, rows, 2)
	require.Len(t, health, 2)
	assert.Equal(t, groupLabelPhysicalUAA, rows[0].Cells[0])
	assert.Equal(t, groupLabelVirtualLAA, rows[1].Cells[0])
}

func TestExecuteLANRadarMetricsAndWarnings(t *testing.T) {
	t.Parallel()

	status, warn, notes := collectLANWarnings(errors.New("mdns err"), errors.New("tcp err"))
	assert.Equal(t, StatusWARN, status)
	assert.Contains(t, warn, "mdns err")
	assert.Contains(t, warn, "tcp err")
	require.Len(t, notes, 2)

	guard, err := security.NewTargetGuard([]string{"127.0.0.1/32"}, nil)
	require.NoError(t, err)

	res, err := ExecuteLANRadar(context.Background(), Dependencies{Guard: guard}, LANRadarParams{
		CIDR:     "127.0.0.1/32",
		TCPProbe: true,
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, StatusOK, res.Status)

	data, ok := res.Data.(LANRadarData)
	require.True(t, ok)
	assert.Equal(t, "127.0.0.1/32", data.CIDR)

	metricLabels := make(map[string]string, len(res.Card.Metrics))
	for _, m := range res.Card.Metrics {
		metricLabels[m.Label] = m.Value
	}
	assert.Contains(t, metricLabels, "Physical UAA")
	assert.Contains(t, metricLabels, "Docker/VM LAA")
	assert.Contains(t, metricLabels, "Routed")
	assert.Contains(t, metricLabels, "Devices")
	assert.Contains(t, metricLabels, "Services")
}

func TestExecutePathAutopsyDefaultMaxHops30(t *testing.T) {
	t.Parallel()

	assert.Equal(t, 30, defaultPathAutopsyMaxHops)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res, err := ExecutePathAutopsy(ctx, Dependencies{}, PathAutopsyParams{
		Target: "127.0.0.1",
		Cycles: 1,
	})
	require.NoError(t, err)
	data, ok := res.Data.(PathAutopsyData)
	require.True(t, ok)
	assert.Equal(t, "127.0.0.1", data.ResolvedIP)
	assert.True(t, data.Reached)
	assert.NotNil(t, data.MTR)
}
