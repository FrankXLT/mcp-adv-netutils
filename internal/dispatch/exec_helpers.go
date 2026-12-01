package dispatch

import (
	"fmt"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/ascii"
	"github.com/FrankXLT/mcp-adv-netutils/internal/traceroute"
)

const (
	maxWhoisNameServers = 6
	maxWhoisStatuses    = 6
)

type whoisParsed struct {
	registrar   string
	created     string
	expires     string
	nameServers []string
	statuses    []string
}

func extractWhoisRows(raw string) []ascii.TableRow {
	var parsed whoisParsed
	seenNS := make(map[string]bool)
	seenStatus := make(map[string]bool)

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "%") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ">") {
			continue
		}
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		field := classifyWhoisField(k)
		val := strings.TrimSpace(v)
		if field == "" || val == "" {
			continue
		}
		recordWhoisField(&parsed, field, val, seenNS, seenStatus)
	}

	return buildWhoisTableRows(&parsed)
}

func classifyWhoisField(rawKey string) string {
	kl := strings.ToLower(strings.TrimSpace(rawKey))
	switch {
	case kl == "registrar" || kl == "registrar name" || kl == "sponsoring registrar":
		return "Registrar"
	case kl == "created" || kl == "created on" || kl == "created date" || kl == "registration date" || kl == "domain registration date" || strings.Contains(kl, "creation"):
		return "Created"
	case strings.Contains(kl, "expir") || kl == "paid-till":
		return "Expires"
	case kl == "name server" || kl == "name servers" || kl == "nserver" || kl == "nameserver":
		return "Name Server"
	case kl == "domain status" || kl == "status" || kl == "epp status" || kl == "registration status":
		return "Status"
	default:
		return ""
	}
}

func recordWhoisField(p *whoisParsed, field, val string, seenNS, seenStatus map[string]bool) {
	switch field {
	case "Registrar":
		if p.registrar == "" {
			p.registrar = val
		}
	case "Created":
		if p.created == "" {
			p.created = val
		}
	case "Expires":
		if p.expires == "" {
			p.expires = val
		}
	case "Name Server":
		ns := normalizeWhoisNameServer(val)
		if ns == "" {
			return
		}
		if !seenNS[ns] {
			seenNS[ns] = true
			p.nameServers = append(p.nameServers, ns)
		}
	case "Status":
		st := normalizeWhoisStatus(val)
		if st == "" {
			return
		}
		key := strings.ToLower(st)
		if !seenStatus[key] {
			seenStatus[key] = true
			p.statuses = append(p.statuses, st)
		}
	}
}

func normalizeWhoisNameServer(val string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(val), "."))
}

func normalizeWhoisStatus(val string) string {
	s := strings.TrimSpace(val)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	cut := -1
	for _, scheme := range []string{"https://", "http://"} {
		if idx := strings.Index(lower, scheme); idx >= 0 && (cut < 0 || idx < cut) {
			cut = idx
		}
	}
	if cut >= 0 {
		s = strings.TrimSpace(s[:cut])
		s = strings.TrimSpace(strings.TrimSuffix(s, "("))
	}
	return s
}

func buildWhoisTableRows(p *whoisParsed) []ascii.TableRow {
	nsCount := min(len(p.nameServers), maxWhoisNameServers)
	stCount := min(len(p.statuses), maxWhoisStatuses)
	rows := make([]ascii.TableRow, 0, 3+nsCount+stCount)
	if p.registrar != "" {
		rows = append(rows, ascii.TableRow{Status: statusOK, Cells: []string{"Registrar", p.registrar}})
	}
	if p.created != "" {
		rows = append(rows, ascii.TableRow{Status: statusOK, Cells: []string{"Created", p.created}})
	}
	if p.expires != "" {
		rows = append(rows, ascii.TableRow{Status: statusOK, Cells: []string{"Expires", p.expires}})
	}
	for i := range nsCount {
		rows = append(rows, ascii.TableRow{Status: statusOK, Cells: []string{"Name Server", p.nameServers[i]}})
	}
	for i := range stCount {
		rows = append(rows, ascii.TableRow{Status: statusOK, Cells: []string{"Status", p.statuses[i]}})
	}
	return rows
}

func applyTracerouteResolvedMode(exec *toolExec, res *traceroute.TracerouteResponse) *toolExec {
	if exec == nil || exec.Card == nil || res == nil {
		return exec
	}
	proto := strings.ToLower(strings.TrimSpace(res.Protocol))
	probeMode := strings.TrimSpace(res.ProbeMode)
	if (proto == "" || proto == "auto") && probeMode != "" {
		resolved := strings.ToUpper(probeMode)
		exec.Card.Subtitle = resolved
		for i := range exec.Card.Metrics {
			if exec.Card.Metrics[i].Label == "Mode" {
				exec.Card.Metrics[i].Value = resolved
				break
			}
		}
	}
	return exec
}

func wrapExec(tool string, err error, fn func() *toolExec) (*toolExec, error) {
	if err != nil {
		return nil, fmt.Errorf("%s: %w", tool, err)
	}
	return fn(), nil
}

func splitTrim(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func msSince(started time.Time) int64 {
	durMS, _ := measureDuration(started)
	return durMS
}
