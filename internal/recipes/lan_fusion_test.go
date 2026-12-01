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
	_, phys, virt, rows, health := fuseLANRadarDataWithCIDR("", arpRes, discRes, nil, nil)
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

	devices, phys, virt, rows, health := fuseLANRadarDataWithCIDR("", arpRes, discRes, scanRes, nbMap)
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

func TestCrossVLANHostPromotionToRouted(t *testing.T) {
	t.Parallel()

	arpRes := &probe.ARPSweepResult{
		CIDR:      "10.10.20.0/24",
		Neighbors: nil,
	}
	scanRes := []probe.SubnetHostProbe{
		{IP: "10.10.20.5", Alive: true, OpenPorts: []int{22, 443}, RTTMs: 2.1, LivenessVia: "tcp_open"},
		{IP: "10.10.20.6", Alive: true, RefusedPorts: []int{80}, RTTMs: 1.8},
	}
	discRes := &probe.DiscoverResult{
		Services: []probe.DiscoveredService{
			{
				Protocol:        "mdns",
				IP:              "10.10.20.10",
				Host:            "printer.local",
				Port:            631,
				Name:            "Brother._ipp._tcp.local",
				FriendlyName:    "Office Printer",
				Manufacturer:    "Brother",
				ModelName:       "HL-L2390DW",
				PresentationURL: "http://10.10.20.10/",
			},
			{
				Protocol:        "ssdp",
				IP:              "10.10.20.11",
				Port:            1900,
				Name:            "uuid:tv::upnp:rootdevice",
				FriendlyName:    "Living Room TV",
				Manufacturer:    "LG",
				ModelName:       "OLED55",
				PresentationURL: "http://10.10.20.11:8080/",
			},
			{
				Protocol: "mdns",
				IP:       "192.168.1.99",
				Host:     "other-vlan-nas.local",
				Port:     5000,
				Name:     "nas._http._tcp.local",
			},
			{
				Protocol:     "ssdp",
				IP:           "172.16.0.5",
				Port:         1400,
				FriendlyName: "Other VLAN Speaker",
			},
			{
				Protocol: "mdns",
				IP:       "127.0.0.1",
				Host:     "localhost.local",
				Port:     8080,
			},
		},
	}
	nbMap := map[string]probe.NetBIOSInfo{
		"10.10.20.10": {IP: "10.10.20.10", NetBIOSName: "PRINTER-NB", Workgroup: "WORKGROUP"},
		"10.10.20.12": {IP: "10.10.20.12", NetBIOSName: "FILESERVER", Workgroup: "CORP"},
		"10.10.20.13": {IP: "10.10.20.13"},
	}

	devices, phys, virt, rows, health := fuseLANRadarDataWithCIDR(arpRes.CIDR, arpRes, discRes, scanRes, nbMap)
	assert.Empty(t, phys)
	assert.Empty(t, virt)

	routedCount := countRoutedDevices(devices)
	assert.Positive(t, routedCount)
	assert.Equal(t, 5, routedCount)
	require.Len(t, devices, 5)
	require.Len(t, rows, 10)
	require.Len(t, health, 10)

	byIP := make(map[string]LANFusedDevice, len(devices))
	for _, d := range devices {
		byIP[d.IP] = d
		assert.Equal(t, "routed", d.Segment)
	}

	tcpOpen := byIP["10.10.20.5"]
	assert.Equal(t, "tcp_open", tcpOpen.LivenessVia)
	assert.Equal(t, []int{22, 443}, tcpOpen.OpenPorts)

	tcpRST := byIP["10.10.20.6"]
	assert.Equal(t, "tcp_rst", tcpRST.LivenessVia)
	assert.Equal(t, []int{80}, tcpRST.RefusedPorts)

	mdnsDev := byIP["10.10.20.10"]
	assert.Equal(t, "mdns", mdnsDev.LivenessVia)
	assert.Equal(t, "printer.local", mdnsDev.Hostname)
	assert.Equal(t, "Office Printer", mdnsDev.FriendlyName)
	assert.Equal(t, "Brother", mdnsDev.Manufacturer)
	assert.Equal(t, "HL-L2390DW", mdnsDev.ModelName)
	assert.Equal(t, "http://10.10.20.10/", mdnsDev.PresentationURL)
	assert.Equal(t, "PRINTER-NB", mdnsDev.NetBIOSName)
	assert.Equal(t, "WORKGROUP", mdnsDev.Workgroup)
	require.Len(t, mdnsDev.Services, 1)

	ssdpDev := byIP["10.10.20.11"]
	assert.Equal(t, "ssdp", ssdpDev.LivenessVia)
	assert.Equal(t, "Living Room TV", ssdpDev.FriendlyName)
	assert.Equal(t, "LG", ssdpDev.Manufacturer)
	assert.Equal(t, "OLED55", ssdpDev.ModelName)
	assert.Equal(t, "http://10.10.20.11:8080/", ssdpDev.PresentationURL)
	require.Len(t, ssdpDev.Services, 1)

	nbDev := byIP["10.10.20.12"]
	assert.Equal(t, "netbios", nbDev.LivenessVia)
	assert.Equal(t, "FILESERVER", nbDev.Hostname)
	assert.Equal(t, "FILESERVER", nbDev.NetBIOSName)
	assert.Equal(t, "CORP", nbDev.Workgroup)

	assert.NotContains(t, byIP, "192.168.1.99")
	assert.NotContains(t, byIP, "172.16.0.5")
	assert.NotContains(t, byIP, "127.0.0.1")
	assert.NotContains(t, byIP, "10.10.20.13")
}

func TestCollectUniqueLANIPsFiltersServicesToTargetCIDR(t *testing.T) {
	t.Parallel()

	arpRes := &probe.ARPSweepResult{
		CIDR: "10.10.20.0/24",
		Neighbors: []probe.ARPNeighbor{
			{IP: "10.10.20.1"},
		},
	}
	scanRes := []probe.SubnetHostProbe{
		{IP: "10.10.20.1", Alive: true},
		{IP: "10.10.20.5", Alive: true},
		{IP: "10.10.20.9", Alive: false},
	}
	discRes := &probe.DiscoverResult{
		Services: []probe.DiscoveredService{
			{Protocol: "mdns", IP: "10.10.20.10"},
			{Protocol: "ssdp", IP: "10.10.20.10"},
			{Protocol: "mdns", IP: "192.168.1.99"},
			{Protocol: "ssdp", IP: "127.0.0.1"},
		},
	}

	scoped := collectUniqueLANIPs("10.10.20.0/24", arpRes, discRes, scanRes)
	assert.Equal(t, []string{"10.10.20.1", "10.10.20.5", "10.10.20.10"}, scoped)

	unscoped := collectUniqueLANIPs("", nil, discRes, nil)
	assert.Equal(t, []string{"10.10.20.10", "192.168.1.99"}, unscoped)
}
