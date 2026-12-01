package webui_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/cronmon"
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

func TestWebUICronWatcherNodeAssertionsAndIncidentLog(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.Open(ctx, ":memory:", 8)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)
	db := security.NewDeadbolt(security.DeadboltConfig{
		PassHash:               security.NormalizePhrase("bravo uniform"),
		TTL:                    5 * time.Minute,
		AllowLockedCronSummary: true,
	})
	wl := &cronmon.WatchlistFile{
		Version: 1,
		Items: []cronmon.WatchItem{
			{
				Key: "edge-http", Schedule: "*/5 * * * *", Tool: "http_ping", Target: "https://edge.example.com/health",
				Node: "edge-node", Enabled: true,
				Assertions: &store.MonitorAssertions{HTTPMethod: "GET", ExpectedStatus: "200", MinTLSDays: 14, BodyContains: "ok"},
			},
			{
				Key: "unpolled-gw", Schedule: "*/5 * * * *", Tool: "ping", Target: "192.0.2.50:443", Enabled: true,
				Assertions: &store.MonitorAssertions{ExpectedStatus: "200"},
			},
		},
	}
	sched, err := cronmon.NewScheduler(&cronmon.SchedulerConfig{
		Store: st, Watchlist: wl, Guard: guard,
		Runner: func(_ context.Context, _ cronmon.WatchItem) (*cronmon.RunResult, error) {
			return &cronmon.RunResult{Status: "OK", DurationMS: 10}, nil
		},
	})
	require.NoError(t, err)
	disp, err := dispatch.New(dispatch.Config{
		Version: "2.3.0-test", Deadbolt: db, Guard: guard, Store: st, Scheduler: sched, AllowLockedCronSummary: true,
	})
	require.NoError(t, err)
	h, err := webui.NewHandler(webui.Config{
		Version: "2.3.0-test", Dispatcher: disp, Store: st, Scheduler: sched, Deadbolt: db, AllowLockedCronSummary: true,
	})
	require.NoError(t, err)

	now := time.Now().UTC()
	_, _, err = st.RecordCronTickWithNode(ctx, "edge-http", "edge-node", "http_ping", "https://edge.example.com/health", "OK", "job-1", "healthy", 20, now.Add(-10*time.Minute))
	require.NoError(t, err)
	_, _, err = st.RecordCronTickWithNode(ctx, "edge-http", "edge-node", "http_ping", "https://edge.example.com/health", "FAIL", "job-2", "status 503", 45, now.Add(-5*time.Minute))
	require.NoError(t, err)

	// Locked /api/cron redacts watchlist and returns empty incident_log [].
	lockedResp := doReq(t, h, http.MethodGet, "/api/cron?range=24h", "")
	require.Equal(t, http.StatusOK, lockedResp.Code)
	assert.NotContains(t, lockedResp.Body.String(), "edge-node")
	assert.NotContains(t, lockedResp.Body.String(), "status 503")
	lockedMap := decodeMap(t, lockedResp)
	assert.Equal(t, []any{}, lockedMap["watchlist"])
	assert.Equal(t, []any{}, lockedMap["incident_log"])

	// Unlock and verify watchlist[].node, watchlist[].assertions, and incident_log transitions.
	unlock := doReq(t, h, http.MethodPost, "/api/unlock", `{"passphrase":"bravo uniform"}`)
	require.Equal(t, http.StatusOK, unlock.Code)
	cookie := findCookie(t, unlock, "netutils_session")
	require.NotNil(t, cookie)

	// Invalid assertion on /api/watchlist returns 400.
	badWL := doReqWithCookies(t, h, http.MethodPost, "/api/watchlist", `{"action":"add","key":"bad-a","schedule":"*/5 * * * *","tool":"http_ping","target":"https://edge.example.com","assertions":{"body_regex":"[bad"}}`, []*http.Cookie{cookie})
	assert.Equal(t, http.StatusBadRequest, badWL.Code)

	cronResp := doReqWithCookies(t, h, http.MethodGet, "/api/cron?range=24h", "", []*http.Cookie{cookie})
	require.Equal(t, http.StatusOK, cronResp.Code, "body=%s", cronResp.Body.String())

	var payload struct {
		Watchlist []struct {
			Key        string `json:"key"`
			Node       string `json:"node"`
			Assertions *struct {
				HTTPMethod     string `json:"http_method"`
				ExpectedStatus string `json:"expected_status"`
				MinTLSDays     int    `json:"min_tls_days"`
				BodyContains   string `json:"body_contains"`
				State          string `json:"state"`
			} `json:"assertions"`
		} `json:"watchlist"`
		IncidentLog []struct {
			JobKey    string `json:"job_key"`
			Node      string `json:"node"`
			ToolName  string `json:"tool_name"`
			Target    string `json:"target"`
			PrevState string `json:"prev_state"`
			NextState string `json:"next_state"`
			RawStatus string `json:"raw_status"`
			Summary   string `json:"summary"`
			JobID     string `json:"job_id"`
			CreatedAt string `json:"created_at"`
		} `json:"incident_log"`
	}
	require.NoError(t, json.Unmarshal(cronResp.Body.Bytes(), &payload))
	require.Len(t, payload.Watchlist, 2)
	assert.Equal(t, "edge-node", payload.Watchlist[0].Node)
	require.NotNil(t, payload.Watchlist[0].Assertions)
	assert.Equal(t, "GET", payload.Watchlist[0].Assertions.HTTPMethod)
	assert.Equal(t, "200", payload.Watchlist[0].Assertions.ExpectedStatus)
	assert.Equal(t, 14, payload.Watchlist[0].Assertions.MinTLSDays)
	assert.Equal(t, "ok", payload.Watchlist[0].Assertions.BodyContains)
	assert.Equal(t, "fail", payload.Watchlist[0].Assertions.State)

	assert.Equal(t, "192.0.2.50", payload.Watchlist[1].Node)
	require.NotNil(t, payload.Watchlist[1].Assertions)
	assert.Empty(t, payload.Watchlist[1].Assertions.State)

	require.Len(t, payload.IncidentLog, 1)
	inc := payload.IncidentLog[0]
	assert.Equal(t, "edge-http", inc.JobKey)
	assert.Equal(t, "edge-node", inc.Node)
	assert.Equal(t, "http_ping", inc.ToolName)
	assert.Equal(t, "Healthy", inc.PrevState)
	assert.Equal(t, "Failed", inc.NextState)
	assert.Equal(t, "FAIL", inc.RawStatus)
	assert.Equal(t, "status 503", inc.Summary)
	assert.Equal(t, "job-2", inc.JobID)
	_, parseErr := time.Parse(time.RFC3339, inc.CreatedAt)
	assert.NoError(t, parseErr)

	// Clearing node and assertions via POST /api/watchlist clears both on the watchlist item.
	clearWL := doReqWithCookies(t, h, http.MethodPost, "/api/watchlist", `{"action":"update","key":"edge-http","node":"","assertions":{}}`, []*http.Cookie{cookie})
	require.Equal(t, http.StatusOK, clearWL.Code, "body=%s", clearWL.Body.String())
	var clearRes cronmon.ManageResult
	require.NoError(t, json.Unmarshal(clearWL.Body.Bytes(), &clearRes))
	require.NotNil(t, clearRes.Item)
	assert.Empty(t, clearRes.Item.Node)
	assert.Nil(t, clearRes.Item.Assertions)

	cronAfter := doReqWithCookies(t, h, http.MethodGet, "/api/cron?range=24h", "", []*http.Cookie{cookie})
	require.Equal(t, http.StatusOK, cronAfter.Code)
	payload.Watchlist = nil
	payload.IncidentLog = nil
	require.NoError(t, json.Unmarshal(cronAfter.Body.Bytes(), &payload))
	assert.Nil(t, payload.Watchlist[0].Assertions)
}
