package dns

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildAutoTestReply(r *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(r)
	if len(r.Question) == 0 {
		return m
	}
	q := r.Question[0]
	hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 300}
	switch q.Qtype {
	case dns.TypeA:
		m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: net.ParseIP("93.184.216.34")})
	case dns.TypeAAAA:
		m.Answer = append(m.Answer, &dns.AAAA{Hdr: hdr, AAAA: net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")})
	case dns.TypeCNAME:
		m.Answer = append(m.Answer, &dns.CNAME{Hdr: hdr, Target: "alias.example.com."})
	case dns.TypeMX:
		m.Answer = append(m.Answer, &dns.MX{Hdr: hdr, Preference: 10, Mx: "mail.example.com."})
	case dns.TypeNS:
		m.Answer = append(m.Answer, &dns.NS{Hdr: hdr, Ns: "ns1.example.com."})
	case dns.TypeTXT:
		m.Answer = append(m.Answer, &dns.TXT{Hdr: hdr, Txt: []string{"v=spf1 -all"}})
	case dns.TypeSOA:
		m.Answer = append(m.Answer, &dns.SOA{
			Hdr: hdr, Ns: "ns1.example.com.", Mbox: "hostmaster.example.com.",
			Serial: 2026112801, Refresh: 7200, Retry: 900, Expire: 1209600, Minttl: 300,
		})
	}
	return m
}

func TestExecuteLocalAutoSweepAndSOAMetadata(t *testing.T) {
	t.Parallel()

	addr := startTestDNSServer(t, "udp", dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
			time.Sleep(5 * time.Millisecond) // Ensure canonical ordering is independent of arrival order.
		}
		_ = w.WriteMsg(buildAutoTestReply(r))
	}))

	cfg := &QueryConfig{Timeout: 2 * time.Second, LocalServers: []string{addr}}
	res, err := ExecuteLocal(context.Background(), DNSQueryParams{Domain: "example.com", RecordType: " aUtO "}, cfg)
	require.NoError(t, err)
	assert.Equal(t, dns.RcodeSuccess, res.Status)
	assert.Equal(t, "NOERROR", res.StatusMessage)
	assert.Equal(t, addr, res.Resolver)
	assert.Greater(t, res.QueryDurationMS, 0.0)

	wantOrder := []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"}
	require.Len(t, res.Question, len(wantOrder))
	require.Len(t, res.Answer, len(wantOrder))
	require.Len(t, res.RecordTimings, len(wantOrder))

	for i, wantType := range wantOrder {
		assert.Equal(t, wantType, res.Question[i].TypeName)
		assert.Equal(t, wantType, res.Answer[i].TypeName)
		assert.NotEmpty(t, res.Answer[i].RawText)
		assert.Equal(t, wantType, res.RecordTimings[i].TypeName)
		assert.Greater(t, res.RecordTimings[i].DurationMS, 0.0)
		assert.Equal(t, 1, res.RecordTimings[i].AnswerCount)
		assert.Equal(t, dns.RcodeSuccess, res.RecordTimings[i].Status)
		assert.Empty(t, res.RecordTimings[i].Error)
		if wantType != "SOA" {
			assert.Nil(t, res.Answer[i].ParsedSOA)
		}
	}

	soaAns := res.Answer[6]
	require.NotNil(t, soaAns.ParsedSOA)
	assert.Equal(t, "ns1.example.com.", soaAns.ParsedSOA.MName)
	assert.Equal(t, "hostmaster.example.com.", soaAns.ParsedSOA.RName)
	assert.Equal(t, uint32(2026112801), soaAns.ParsedSOA.Serial)
	assert.Equal(t, uint32(7200), soaAns.ParsedSOA.Refresh)
	assert.Equal(t, uint32(900), soaAns.ParsedSOA.Retry)
	assert.Equal(t, uint32(1209600), soaAns.ParsedSOA.Expire)
	assert.Equal(t, uint32(300), soaAns.ParsedSOA.MinTTL)
	assert.Contains(t, soaAns.RawText, "ns1.example.com.")

	// Single-type SOA query also populates RawText, ParsedSOA, Resolver, and QueryDurationMS.
	singleSOA, err := ExecuteLocal(context.Background(), DNSQueryParams{Domain: "example.com", RecordType: "SOA"}, cfg)
	require.NoError(t, err)
	require.Len(t, singleSOA.Answer, 1)
	assert.Equal(t, addr, singleSOA.Resolver)
	assert.Greater(t, singleSOA.QueryDurationMS, 0.0)
	assert.NotEmpty(t, singleSOA.Answer[0].RawText)
	require.NotNil(t, singleSOA.Answer[0].ParsedSOA)
	assert.Equal(t, uint32(2026112801), singleSOA.Answer[0].ParsedSOA.Serial)
}

func TestExecuteRemoteAutoAndMixedStatuses(t *testing.T) {
	t.Parallel()

	dohSrv := startMockDoHServer(t, func(r *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(r)
		if len(r.Question) == 0 {
			return m
		}
		switch r.Question[0].Qtype {
		case dns.TypeA, dns.TypeSOA:
			return buildAutoTestReply(r)
		case dns.TypeAAAA:
			m.Rcode = dns.RcodeNameError
			return m
		default:
			return m // NOERROR with 0 answers
		}
	}, 0)

	cfg := &QueryConfig{Timeout: 2 * time.Second, RemoteServerAddress: dohSrv.URL}
	res, err := ExecuteRemote(context.Background(), DNSQueryParams{Domain: "example.org", RecordType: "auto"}, cfg)
	require.NoError(t, err)
	assert.Equal(t, dns.RcodeSuccess, res.Status)
	assert.Equal(t, "NOERROR", res.StatusMessage)
	assert.Equal(t, dohSrv.URL, res.Resolver)
	assert.Greater(t, res.QueryDurationMS, 0.0)
	require.Len(t, res.Answer, 2)
	assert.Equal(t, "A", res.Answer[0].TypeName)
	assert.Equal(t, "SOA", res.Answer[1].TypeName)
	require.NotNil(t, res.Answer[1].ParsedSOA)

	require.Len(t, res.RecordTimings, 7)
	assert.Equal(t, 1, res.RecordTimings[0].AnswerCount) // A
	assert.Equal(t, dns.RcodeNameError, res.RecordTimings[1].Status)
	assert.Equal(t, 0, res.RecordTimings[1].AnswerCount) // AAAA NXDOMAIN
	assert.Equal(t, 1, res.RecordTimings[6].AnswerCount) // SOA

	// Verify MCP JSON serialization round-trip via HandleRemoteDNSQuery.
	mcpRes, err := HandleRemoteDNSQuery(context.Background(), makeToolRequest(map[string]any{
		"domain":      "example.org",
		"record_type": "AUTO",
	}), cfg)
	require.NoError(t, err)
	textContent, ok := mcp.AsTextContent(mcpRes.Content[0])
	require.True(t, ok)
	var decoded DNSResponse
	require.NoError(t, json.Unmarshal([]byte(textContent.Text), &decoded))
	assert.Equal(t, dohSrv.URL, decoded.Resolver)
	assert.Len(t, decoded.RecordTimings, 7)
	require.Len(t, decoded.Answer, 2)
	require.NotNil(t, decoded.Answer[1].ParsedSOA)
}

func TestAutoSweepEdgeCasesAndValidation(t *testing.T) {
	t.Parallel()

	// Empty record_type validation remains preserved.
	for _, rt := range []string{"", "   "} {
		_, err := ExecuteLocal(context.Background(), DNSQueryParams{Domain: "example.com", RecordType: rt}, nil)
		require.EqualError(t, err, `parameter "record_type" is required`)
		_, err = ExecuteRemote(context.Background(), DNSQueryParams{Domain: "example.com", RecordType: rt}, nil)
		require.EqualError(t, err, `parameter "record_type" is required`)
	}

	// Invalid domain fails validation in AUTO mode.
	_, err := ExecuteLocal(context.Background(), DNSQueryParams{Domain: "bad..example.com", RecordType: "AUTO"}, nil)
	require.Error(t, err)
	_, err = ExecuteRemote(context.Background(), DNSQueryParams{Domain: "-invalid.example", RecordType: "AUTO"}, nil)
	require.Error(t, err)

	// TargetGuard blocks disallowed servers in AUTO mode.
	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)
	_, err = ExecuteLocal(context.Background(), DNSQueryParams{Domain: "example.com", RecordType: "AUTO"}, &QueryConfig{
		Timeout: time.Second, LocalServers: []string{"169.254.169.254"}, Guard: guard,
	})
	require.ErrorIs(t, err, security.ErrTargetDenied)
	_, err = ExecuteRemote(context.Background(), DNSQueryParams{Domain: "example.com", RecordType: "AUTO"}, &QueryConfig{
		Timeout: time.Second, RemoteServerAddress: "http://169.254.169.254/dns-query", Guard: guard,
	})
	require.ErrorIs(t, err, security.ErrTargetDenied)

	// All NXDOMAIN returns non-zero NXDOMAIN status.
	nxAddr := startTestDNSServer(t, "udp", dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(m)
	}))
	nxRes, err := ExecuteLocal(context.Background(), DNSQueryParams{Domain: "missing.example.com", RecordType: "AUTO"}, &QueryConfig{
		Timeout: 2 * time.Second, LocalServers: []string{nxAddr},
	})
	require.NoError(t, err)
	assert.Equal(t, dns.RcodeNameError, nxRes.Status)
	assert.Equal(t, "NXDOMAIN", nxRes.StatusMessage)
	assert.Empty(t, nxRes.Answer)

	// Partial transport error keeps NOERROR when another query succeeds and records error in RecordTimings.
	partialRes, err := executeAutoSweep(context.Background(), "example.com", func(_ context.Context, m *dns.Msg) (*dns.Msg, string, error) {
		if m.Question[0].Qtype == dns.TypeTXT {
			return nil, "", errors.New("simulated txt failure")
		}
		return buildAutoTestReply(m), "mock-resolver", nil
	})
	require.NoError(t, err)
	assert.Equal(t, dns.RcodeSuccess, partialRes.Status)
	require.Len(t, partialRes.RecordTimings, 7)
	assert.Equal(t, -1, partialRes.RecordTimings[5].Status)
	assert.Contains(t, partialRes.RecordTimings[5].Error, "simulated txt failure")

	// Canceled context fails all queries and propagates context.Canceled.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = ExecuteLocal(canceledCtx, DNSQueryParams{Domain: "example.com", RecordType: "AUTO"}, &QueryConfig{
		Timeout: time.Second, LocalServers: []string{nxAddr},
	})
	require.ErrorIs(t, err, context.Canceled)
}
