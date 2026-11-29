package dns

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/miekg/dns"
	"golang.org/x/sync/errgroup"
)

var autoRecordTypes = []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"}

// SOARecord represents parsed fields from a Start of Authority (SOA) resource record.
type SOARecord struct {
	MName   string `json:"mname"`
	RName   string `json:"rname"`
	Serial  uint32 `json:"serial"`
	Refresh uint32 `json:"refresh"`
	Retry   uint32 `json:"retry"`
	Expire  uint32 `json:"expire"`
	MinTTL  uint32 `json:"min_ttl"`
}

// DNSRecordTiming records per-record-type timing and outcome metadata for AUTO queries.
type DNSRecordTiming struct {
	TypeName    string  `json:"type_name"`
	DurationMS  float64 `json:"duration_ms"`
	AnswerCount int     `json:"answer_count"`
	Status      int     `json:"status"`
	Error       string  `json:"error,omitempty"`
}

type autoRecordResult struct {
	typeName   string
	msg        *dns.Msg
	resolver   string
	durationMS float64
	err        error
}

func isAutoRecordType(recordType string) bool {
	return strings.EqualFold(strings.TrimSpace(recordType), "AUTO")
}

func validateDomain(domain string) (string, error) {
	cleanDomain, err := security.SanitizeTarget(domain)
	if err != nil {
		return "", fmt.Errorf("invalid domain: %w", err)
	}
	if strings.Contains(cleanDomain, "..") || strings.HasPrefix(cleanDomain, ".") {
		return "", fmt.Errorf("invalid domain format: %q", cleanDomain)
	}
	return cleanDomain, nil
}

func buildDNSQuestionMsg(cleanDomain string, recordType uint16) *dns.Msg {
	fqdn := cleanDomain
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	m := new(dns.Msg)
	m.SetQuestion(fqdn, recordType)
	m.RecursionDesired = true
	return m
}

func parseSOA(rr dns.RR) *SOARecord {
	soa, ok := rr.(*dns.SOA)
	if !ok || soa == nil {
		return nil
	}
	return &SOARecord{
		MName:   soa.Ns,
		RName:   soa.Mbox,
		Serial:  soa.Serial,
		Refresh: soa.Refresh,
		Retry:   soa.Retry,
		Expire:  soa.Expire,
		MinTTL:  soa.Minttl,
	}
}

func durationMS(start time.Time) float64 {
	return float64(time.Since(start).Nanoseconds()) / 1e6
}

func executeAutoLocal(ctx context.Context, params DNSQueryParams, config *QueryConfig) (*DNSResponse, error) {
	cleanDomain, err := validateDomain(params.Domain)
	if err != nil {
		return nil, err
	}
	servers, err := resolveLocalServers(ctx, config)
	if err != nil {
		return nil, err
	}
	return executeAutoSweep(ctx, cleanDomain, func(qCtx context.Context, m *dns.Msg) (*dns.Msg, string, error) {
		return queryLocalMsg(qCtx, m, servers, config)
	})
}

func executeAutoRemote(ctx context.Context, params DNSQueryParams, config *QueryConfig, primaryDefault, fallbackDefault string) (*DNSResponse, error) {
	cleanDomain, err := validateDomain(params.Domain)
	if err != nil {
		return nil, err
	}
	return executeAutoSweep(ctx, cleanDomain, func(qCtx context.Context, m *dns.Msg) (*dns.Msg, string, error) {
		return queryRemoteMsg(qCtx, m, config, primaryDefault, fallbackDefault)
	})
}

func executeAutoSweep(ctx context.Context, cleanDomain string, queryFn func(context.Context, *dns.Msg) (*dns.Msg, string, error)) (*DNSResponse, error) {
	sweepStart := time.Now()
	results := make([]autoRecordResult, len(autoRecordTypes))

	g, gCtx := errgroup.WithContext(ctx)
	for i, recType := range autoRecordTypes {
		g.Go(func() error {
			recStart := time.Now()
			qtype, err := ConvertToQType(recType)
			if err != nil {
				results[i] = autoRecordResult{
					typeName:   recType,
					durationMS: durationMS(recStart),
					err:        err,
				}
				return nil //nolint:nilerr // Per-record failure is captured in results; the sweep continues.
			}
			msg := buildDNSQuestionMsg(cleanDomain, qtype)
			respMsg, resolver, queryErr := queryFn(gCtx, msg)
			results[i] = autoRecordResult{
				typeName:   recType,
				msg:        respMsg,
				resolver:   resolver,
				durationMS: durationMS(recStart),
				err:        queryErr,
			}
			return nil
		})
	}
	_ = g.Wait()

	return buildAutoResponse(results, durationMS(sweepStart))
}

func buildAutoResponse(results []autoRecordResult, totalDurationMS float64) (*DNSResponse, error) {
	agg := &DNSResponse{
		Question:        make([]DNSQuestion, 0, len(results)),
		RecordTimings:   make([]DNSRecordTiming, 0, len(results)),
		QueryDurationMS: totalDurationMS,
	}

	var firstErr error
	succeededCount := 0
	anyNoError := false
	firstNonZeroStatus := -1
	firstNonZeroMsg := ""

	for _, res := range results {
		timing := DNSRecordTiming{
			TypeName:   res.typeName,
			DurationMS: res.durationMS,
		}
		if res.err != nil || res.msg == nil {
			timing.Status = -1
			if res.err != nil {
				timing.Error = res.err.Error()
				if firstErr == nil {
					firstErr = res.err
				}
			}
			agg.RecordTimings = append(agg.RecordTimings, timing)
			continue
		}

		succeededCount++
		parsed := createDNSResponse(res.msg)
		timing.Status = parsed.Status
		timing.AnswerCount = len(parsed.Answer)
		agg.RecordTimings = append(agg.RecordTimings, timing)

		agg.Question = append(agg.Question, parsed.Question...)
		agg.Answer = append(agg.Answer, parsed.Answer...)
		agg.Truncated = agg.Truncated || parsed.Truncated
		if agg.Resolver == "" && res.resolver != "" {
			agg.Resolver = res.resolver
		}
		if agg.EDNSClientSubnet == "" && parsed.EDNSClientSubnet != "" {
			agg.EDNSClientSubnet = parsed.EDNSClientSubnet
		}
		if succeededCount == 1 {
			agg.AuthenticatedData = parsed.AuthenticatedData
			agg.CheckingDisabled = parsed.CheckingDisabled
		} else {
			agg.AuthenticatedData = agg.AuthenticatedData && parsed.AuthenticatedData
			agg.CheckingDisabled = agg.CheckingDisabled && parsed.CheckingDisabled
		}

		if parsed.Status == dns.RcodeSuccess {
			anyNoError = true
		} else if firstNonZeroStatus == -1 {
			firstNonZeroStatus = parsed.Status
			firstNonZeroMsg = parsed.StatusMessage
		}
	}

	if succeededCount == 0 {
		if firstErr == nil {
			return nil, errors.New("DNS AUTO query failed: no responses received")
		}
		return nil, fmt.Errorf("DNS AUTO query failed: %w", firstErr)
	}

	if anyNoError {
		agg.Status = dns.RcodeSuccess
		agg.StatusMessage = dns.RcodeToString[dns.RcodeSuccess]
	} else if firstNonZeroStatus != -1 {
		agg.Status = firstNonZeroStatus
		agg.StatusMessage = firstNonZeroMsg
	}

	return agg, nil
}
