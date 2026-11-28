package webui_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/dispatch"
	internaldns "github.com/FrankXLT/mcp-adv-netutils/internal/dns"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
	"github.com/FrankXLT/mcp-adv-netutils/internal/webui"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startMockLocalDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	started := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			if len(r.Question) > 0 {
				q := r.Question[0]
				hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 120}
				switch q.Qtype {
				case dns.TypeA:
					m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: net.ParseIP("93.184.216.34")})
				case dns.TypeSOA:
					m.Answer = append(m.Answer, &dns.SOA{
						Hdr: hdr, Ns: "ns1.example.com.", Mbox: "hostmaster.example.com.",
						Serial: 2026112801, Refresh: 7200, Retry: 900, Expire: 1209600, Minttl: 300,
					})
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out starting mock DNS server")
	}
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestWebUIInfoEndpointAuthAndParams(t *testing.T) {
	t.Parallel()

	// Locked studio returns 401 on GET /api/info and 405 on POST /api/info.
	deps := newTestStudio(t, "alpha bravo charlie")
	lockedResp := doReq(t, deps.handler, http.MethodGet, "/api/info?include_wan=0", "")
	assert.Equal(t, http.StatusUnauthorized, lockedResp.Code)
	assert.Equal(t, true, decodeMap(t, lockedResp)["locked"])

	methodErr := doReq(t, deps.handler, http.MethodPost, "/api/info", "")
	assert.Equal(t, http.StatusMethodNotAllowed, methodErr.Code)

	// Unlock and verify /api/info payload & query parameter propagation.
	unlock := doReq(t, deps.handler, http.MethodPost, "/api/unlock", `{"passphrase":"alpha bravo charlie"}`)
	require.Equal(t, http.StatusOK, unlock.Code)
	cookie := findCookie(t, unlock, "netutils_session")
	require.NotNil(t, cookie)

	infoResp := doReqWithCookies(t, deps.handler, http.MethodGet, "/api/info?include_wan=0&run_quick_probes=false&subnet_cidr=192.0.2.0/24", "", []*http.Cookie{cookie})
	require.Equal(t, http.StatusOK, infoResp.Code, "body=%s", infoResp.Body.String())

	payload := decodeMap(t, infoResp)
	assert.Equal(t, "network_info", payload["tool"])
	data, ok := payload["data"].(map[string]any)
	require.True(t, ok, "expected data object in /api/info response")
	assert.Contains(t, data, "host")
	assert.Contains(t, data, "interfaces")
	assert.Contains(t, data, "dns_servers")
	assert.Contains(t, data, "subnet_24")

	wan, ok := data["wan"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, true, wan["skipped"])
	assert.Nil(t, data["quick_probes"])

	subnet24, ok := data["subnet_24"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "192.0.2.0/24", subnet24["cidr"])

	// Nil dispatcher returns 503 Service Unavailable.
	nilDispHandler, err := webui.NewHandler(webui.Config{Version: "2.2.0"})
	require.NoError(t, err)
	unavail := doReq(t, nilDispHandler, http.MethodGet, "/api/info", "")
	assert.Equal(t, http.StatusServiceUnavailable, unavail.Code)
}

func TestWebUIRunIPSubnetCalcAndDNSAuto(t *testing.T) {
	t.Parallel()

	dnsAddr := startMockLocalDNS(t)
	st, err := store.Open(context.Background(), ":memory:", 8)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)
	disp, err := dispatch.New(dispatch.Config{
		Version: "2.2.0",
		Guard:   guard,
		Store:   st,
		DNS:     &internaldns.QueryConfig{Timeout: 2 * time.Second, LocalServers: []string{dnsAddr}},
	})
	require.NoError(t, err)

	h, err := webui.NewHandler(webui.Config{Version: "2.2.0", Dispatcher: disp, Store: st})
	require.NoError(t, err)

	// Run ip_subnet_calc via POST /api/run.
	calcBody, err := json.Marshal(map[string]any{
		"tool":  "ip_subnet_calc",
		"style": "json",
		"args":  map[string]any{"cidr": "192.168.10.0/24", "split_prefix": 26},
	})
	require.NoError(t, err)
	calcResp := doReq(t, h, http.MethodPost, "/api/run", string(calcBody))
	require.Equal(t, http.StatusOK, calcResp.Code, "body=%s", calcResp.Body.String())
	calcMap := decodeMap(t, calcResp)
	assert.Equal(t, "ip_subnet_calc", calcMap["tool"])
	calcData, ok := calcMap["data"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "192.168.10.0", calcData["network_address"])
	subnets, ok := calcData["subnets"].([]any)
	require.True(t, ok)
	assert.Len(t, subnets, 4)

	// Run local_dns_query with record_type AUTO via POST /api/run.
	dnsBody, err := json.Marshal(map[string]any{
		"tool":  "local_dns_query",
		"style": "json",
		"args":  map[string]any{"domain": "example.com", "record_type": "AUTO"},
	})
	require.NoError(t, err)
	dnsResp := doReq(t, h, http.MethodPost, "/api/run", string(dnsBody))
	require.Equal(t, http.StatusOK, dnsResp.Code, "body=%s", dnsResp.Body.String())
	dnsMap := decodeMap(t, dnsResp)
	assert.Equal(t, "local_dns_query", dnsMap["tool"])
	dnsData, ok := dnsMap["data"].(map[string]any)
	require.True(t, ok)
	timings, ok := dnsData["record_timings"].([]any)
	require.True(t, ok)
	assert.Len(t, timings, 7)
	answers, ok := dnsData["answer"].([]any)
	require.True(t, ok)
	require.Len(t, answers, 2)
	soaAns, ok := answers[1].(map[string]any)
	require.True(t, ok)
	assert.NotEmpty(t, soaAns["raw_text"])
	assert.Contains(t, soaAns, "parsed_soa")
}
