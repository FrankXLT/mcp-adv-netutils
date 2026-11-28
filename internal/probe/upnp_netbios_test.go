package probe

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUPnPXMLFetchAndParsing(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/valid.xml":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <friendlyName>  Synology NAS  </friendlyName>
    <manufacturer>Synology Inc.</manufacturer>
    <modelName>DS920+</modelName>
    <presentationURL>http://192.168.1.20:5000/</presentationURL>
  </device>
</root>`))
		case "/unsafe-pres.xml":
			_, _ = w.Write([]byte(`<root><device><friendlyName>Cam</friendlyName><presentationURL>javascript:alert(1)</presentationURL></device></root>`))
		case "/redirect":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/oversized.xml":
			_, _ = w.Write([]byte("<root><device><friendlyName>" + strings.Repeat("A", 80*1024) + "</friendlyName></device></root>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dialToServer := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}

	ctx := context.Background()
	info, err := fetchUPnPDeviceInfo(ctx, "http://192.168.1.20:5000/valid.xml", nil, dialToServer)
	require.NoError(t, err)
	assert.Equal(t, "Synology NAS", info.FriendlyName)
	assert.Equal(t, "Synology Inc.", info.Manufacturer)
	assert.Equal(t, "DS920+", info.ModelName)
	assert.Equal(t, "http://192.168.1.20:5000/", info.PresentationURL)

	unsafeInfo, err := fetchUPnPDeviceInfo(ctx, "http://192.168.1.20/unsafe-pres.xml", nil, dialToServer)
	require.NoError(t, err)
	assert.Equal(t, "Cam", unsafeInfo.FriendlyName)
	assert.Empty(t, unsafeInfo.PresentationURL)

	_, err = fetchUPnPDeviceInfo(ctx, "http://192.168.1.20/redirect", nil, dialToServer)
	require.Error(t, err)
	assert.ErrorIs(t, err, errUPnPRedirectBlocked)

	_, err = fetchUPnPDeviceInfo(ctx, "http://192.168.1.20/oversized.xml", nil, dialToServer)
	require.Error(t, err) // truncated at 64 KiB fails XML closing tag cleanly

	_, err = fetchUPnPDeviceInfo(ctx, "http://192.168.1.20/missing.xml", nil, dialToServer)
	require.Error(t, err)
}

func TestUPnPSSRFRejectionAndPrivateAllow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	blockedURLs := []string{
		"",
		"ftp://192.168.1.1/desc.xml",
		"file:///etc/passwd",
		"http://user:pass@192.168.1.1/desc.xml",
		"http://127.0.0.1:8080/desc.xml",
		"http://[::1]:8080/desc.xml",
		"http://169.254.169.254/latest/meta-data/",
		"http://[fe80::1]/desc.xml",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://8.8.8.8/desc.xml",
		"http://239.255.255.250:1900/desc.xml",
		"http://192.168.1.1:99999/desc.xml",
	}
	for _, raw := range blockedURLs {
		_, err := FetchUPnPDeviceInfo(ctx, raw, nil)
		require.Error(t, err, "expected SSRF/validation rejection for %q", raw)
	}

	denyGuard, err := security.NewTargetGuard(nil, []string{"192.168.1.0/24"})
	require.NoError(t, err)
	_, err = FetchUPnPDeviceInfo(ctx, "http://192.168.1.50/desc.xml", denyGuard)
	require.Error(t, err)
	assert.ErrorIs(t, err, security.ErrTargetDenied)

	for _, allowed := range []string{
		"http://192.168.1.50:8080/desc.xml",
		"http://10.0.0.5/desc.xml",
		"http://172.16.5.20/desc.xml",
		"https://[fd12:3456::1]:8443/desc.xml",
	} {
		_, addr, _, valErr := validateUPnPLocationURL(ctx, allowed, nil)
		require.NoError(t, valErr, "expected valid private LAN URL %q", allowed)
		assert.True(t, addr.IsPrivate())
	}
}

func TestEnrichSSDPServicesDeduplication(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	services := []DiscoveredService{
		{Protocol: protocolSSDP, IP: "192.168.1.10", Location: "http://192.168.1.10:1900/desc.xml"},
		{Protocol: protocolSSDP, IP: "192.168.1.10", Location: "http://192.168.1.10:1900/desc.xml"},
		{Protocol: protocolMDNS, IP: "192.168.1.20", Location: "http://192.168.1.10:1900/desc.xml"},
	}
	enrichSSDPServicesWithFetcher(context.Background(), services, nil, func(_ context.Context, loc string, _ *security.TargetGuard) (*UPnPDeviceInfo, error) {
		calls.Add(1)
		assert.Equal(t, "http://192.168.1.10:1900/desc.xml", loc)
		return &UPnPDeviceInfo{FriendlyName: "Router", Manufacturer: "Acme", ModelName: "R1", PresentationURL: "http://192.168.1.10/"}, nil
	})

	assert.Equal(t, int32(1), calls.Load())
	assert.Equal(t, "Router", services[0].FriendlyName)
	assert.Equal(t, "Router", services[1].FriendlyName)
	assert.Equal(t, "Acme", services[0].Manufacturer)
	assert.Equal(t, "R1", services[0].ModelName)
	assert.Empty(t, services[2].FriendlyName)
}

func TestNetBIOSQueryAndBatchWithUDPServer(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	lc := &net.ListenConfig{}
	pc, err := lc.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = pc.Close() }()

	go func() {
		buf := make([]byte, 512)
		for {
			n, raddr, readErr := pc.ReadFrom(buf)
			if readErr != nil {
				return
			}
			if n < 50 || binary.BigEndian.Uint16(buf[46:48]) != netbiosTypeNBSTAT {
				continue
			}
			resp := buildTestNBSTATResponse(binary.BigEndian.Uint16(buf[0:2]))
			_, _ = pc.WriteTo(resp, raddr)
		}
	}()

	port := pc.LocalAddr().(*net.UDPAddr).Port
	info, err := queryNetBIOSPort(ctx, "127.0.0.1", port, 500*time.Millisecond)
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1", info.IP)
	assert.Equal(t, "NAS-BOX", info.NetBIOSName)
	assert.Equal(t, "HOMELAB", info.Workgroup)
	assert.Equal(t, []string{"NAS-BOX", "HOMELAB"}, info.Names)

	batch := enrichNetBIOSBatchPort(ctx, []string{"127.0.0.1", "127.0.0.1", "invalid-ip"}, port, 500*time.Millisecond)
	require.Len(t, batch, 1)
	assert.Equal(t, "NAS-BOX", batch["127.0.0.1"].NetBIOSName)
	assert.Equal(t, "HOMELAB", batch["127.0.0.1"].Workgroup)
}

func TestNetBIOSValidationAndMalformedPackets(t *testing.T) {
	t.Parallel()

	//nolint:staticcheck // intentionally testing nil context guard
	_, err := QueryNetBIOS(nil, "127.0.0.1", 0)
	require.Error(t, err)

	_, err = QueryNetBIOS(context.Background(), "not-an-ip", 0)
	require.Error(t, err)

	valid := buildTestNBSTATResponse(0x1234)
	_, err = parseNBSTATResponse(valid, 0x9999, "192.168.1.10")
	require.ErrorIs(t, err, errNetBIOSMalformed)

	_, err = parseNBSTATResponse([]byte{0x12, 0x34}, 0x1234, "192.168.1.10")
	require.ErrorIs(t, err, errNetBIOSMalformed)

	truncatedRData := append([]byte(nil), valid...)
	truncatedRData[len(truncatedRData)-10] = 99
	_, err = parseNBSTATResponse(truncatedRData[:len(truncatedRData)-20], 0x1234, "192.168.1.10")
	require.Error(t, err)
}

func buildTestNBSTATResponse(txID uint16) []byte {
	entries := []struct {
		name   string
		suffix byte
		flags  uint16
	}{
		{name: "NAS-BOX", suffix: 0x00, flags: 0x0400},
		{name: "NAS-BOX", suffix: 0x20, flags: 0x0400},
		{name: "HOMELAB", suffix: 0x00, flags: netbiosGroupFlag | 0x0400},
		{name: "\x01\x02__MSBROWSE__\x02", suffix: 0x01, flags: netbiosGroupFlag},
	}

	rdata := make([]byte, 1+len(entries)*18)
	rdata[0] = byte(len(entries))
	for i, e := range entries {
		off := 1 + i*18
		copy(rdata[off:off+15], "               ")
		copy(rdata[off:off+15], e.name)
		rdata[off+15] = e.suffix
		binary.BigEndian.PutUint16(rdata[off+16:off+18], e.flags)
	}

	pkt := make([]byte, 12+34+10+len(rdata))
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	binary.BigEndian.PutUint16(pkt[2:4], 0x8400) // authoritative response, RCODE=0
	binary.BigEndian.PutUint16(pkt[6:8], 1)      // ANCOUNT=1
	pkt[12] = 0x20
	copy(pkt[13:45], "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	pkt[45] = 0x00
	binary.BigEndian.PutUint16(pkt[46:48], netbiosTypeNBSTAT)
	binary.BigEndian.PutUint16(pkt[48:50], netbiosClassIN)
	binary.BigEndian.PutUint16(pkt[54:56], uint16(len(rdata)))
	copy(pkt[56:], rdata)
	return pkt
}
