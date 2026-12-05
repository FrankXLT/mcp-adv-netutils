package webui

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/cronmon"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
)

const maxRecentStatuses = 8

var statusSeverity = map[string]int{"OK": 1, "WARN": 2, "FAIL": 3}

type durAgg struct {
	sum, max float64
	count    int64
}

type dailyKeyAgg struct {
	durAgg
	ok, warn, fail int64
}

type watchGroup struct {
	key, target, tool, node, schedule string
	jobKeys                           map[string]struct{}
	merged                            *store.CronStateRecord
	assertions                        *store.MonitorAssertions
}

type watchMergeInput struct {
	key, target, tool, node, schedule string
	state                             *store.CronStateRecord
	assertions                        *store.MonitorAssertions
}

func buildStripDays(daily []store.CronDailyStat) []stripDay {
	byDay := make(map[string]*dailyKeyAgg)
	for i := range daily {
		d := &daily[i]
		a := byDay[d.DayUTC]
		if a == nil {
			a = &dailyKeyAgg{}
			byDay[d.DayUTC] = a
		}
		ticks := d.OKCount + d.WarnCount + d.FailCount
		a.ok, a.warn, a.fail = a.ok+d.OKCount, a.warn+d.WarnCount, a.fail+d.FailCount
		a.sum, a.count = a.sum+d.AvgDurationMS*float64(ticks), a.count+ticks
	}
	days := slices.Sorted(maps.Keys(byDay))
	strip := make([]stripDay, 0, len(days))
	for _, day := range days {
		a, status, avg := byDay[day], "OK", 0.0
		if a.fail > 0 {
			status = "FAIL"
		} else if a.warn > 0 {
			status = "WARN"
		}
		if a.count > 0 {
			avg = roundTo(a.sum/float64(a.count), 2)
		}
		strip = append(strip, stripDay{Label: day, Status: status, AvgMs: avg, Detail: fmt.Sprintf("%d/%d checks OK · avg %.1f ms", a.ok, a.count, avg)})
	}
	return strip
}

func buildWatchlistRows(items []cronmon.WatchItem, cronStatus *store.CronSummary, jobs []store.JobRecord) []watchlistRow {
	stateByKey, dailyByKey := make(map[string]*store.CronStateRecord), make(map[string]dailyKeyAgg)
	if cronStatus != nil {
		for i := range cronStatus.States {
			stateByKey[cronStatus.States[i].JobKey] = &cronStatus.States[i]
		}
		for i := range cronStatus.DailyStats {
			d := &cronStatus.DailyStats[i]
			ticks := d.OKCount + d.WarnCount + d.FailCount
			c := dailyByKey[d.JobKey]
			c.sum, c.count = c.sum+d.AvgDurationMS*float64(ticks), c.count+ticks
			c.ok, c.warn, c.fail = c.ok+d.OKCount, c.warn+d.WarnCount, c.fail+d.FailCount
			dailyByKey[d.JobKey] = c
		}
	}
	// jobs arrive newest-first from ListJobs; keep up to 8 scheduled cron statuses per pair and reverse to oldest -> newest.
	jobDur, recentByPair := make(map[string]durAgg), make(map[string][]string)
	for i := range jobs {
		j := &jobs[i]
		if !strings.EqualFold(strings.TrimSpace(j.Source), "cron") {
			continue
		}
		pk, d := normalizeWatchPair(j.ToolName, j.Target), float64(j.DurationMS)
		c := jobDur[pk]
		c.sum, c.count, c.max = c.sum+d, c.count+1, max(c.max, d)
		jobDur[pk] = c
		if len(recentByPair[pk]) < maxRecentStatuses {
			if st := strings.ToUpper(strings.TrimSpace(j.Status)); st != "" {
				recentByPair[pk] = append(recentByPair[pk], st)
			}
		}
	}
	for _, list := range recentByPair {
		slices.Reverse(list)
	}
	groups := make(map[string]*watchGroup, len(items)+len(stateByKey))
	order := make([]string, 0, len(items)+len(stateByKey))
	usedStates := make(map[string]struct{}, len(stateByKey))
	for i := range items {
		it := &items[i]
		st := stateByKey[it.Key]
		if st != nil {
			usedStates[it.Key] = struct{}{}
		}
		node := it.Node
		if node == "" && it.Assertions != nil {
			node = it.Assertions.Node
		}
		mergeWatchGroup(groups, &order, &watchMergeInput{
			key: it.Key, target: it.Target, tool: it.Tool, node: node, schedule: it.Schedule,
			state: st, assertions: it.Assertions,
		})
	}
	for _, k := range slices.Sorted(maps.Keys(stateByKey)) {
		if _, ok := usedStates[k]; !ok && !strings.HasPrefix(k, "dest_") {
			st := stateByKey[k]
			mergeWatchGroup(groups, &order, &watchMergeInput{
				key: st.JobKey, target: st.Target, tool: st.ToolName, state: st,
			})
		}
	}
	rows := make([]watchlistRow, 0, len(order))
	for _, pk := range order {
		rows = append(rows, makeWatchlistRow(groups[pk], dailyByKey, jobDur[pk], recentByPair[pk]))
	}
	return rows
}

func normalizeWatchPair(tool, target string) string {
	return strings.ToLower(strings.TrimSpace(tool)) + "\x00" + strings.ToLower(strings.TrimSpace(target))
}

func mergeWatchGroup(groups map[string]*watchGroup, order *[]string, in *watchMergeInput) {
	pk := normalizeWatchPair(in.tool, in.target)
	g := groups[pk]
	node := cronmon.DeriveNodeGroup(in.node, in.target)
	if g == nil {
		g = &watchGroup{
			key: in.key, target: in.target, tool: in.tool, node: node, schedule: strings.TrimSpace(in.schedule),
			jobKeys: map[string]struct{}{in.key: {}}, assertions: cloneMonitorAssertions(in.assertions),
		}
		groups[pk] = g
		*order = append(*order, pk)
	} else {
		if in.key != "" {
			g.jobKeys[in.key] = struct{}{}
			if g.key == "" || (strings.HasPrefix(g.key, "dest_") && !strings.HasPrefix(in.key, "dest_")) {
				g.key = in.key
			}
		}
		if g.node == "" || (!strings.HasPrefix(in.key, "dest_") && strings.TrimSpace(in.node) != "") {
			g.node = node
		}
		if g.schedule == "" || (!strings.HasPrefix(in.key, "dest_") && strings.TrimSpace(in.schedule) != "") {
			g.schedule = strings.TrimSpace(in.schedule)
		}
		if in.assertions != nil && (g.assertions == nil || !strings.HasPrefix(in.key, "dest_")) {
			g.assertions = cloneMonitorAssertions(in.assertions)
		}
	}
	st := in.state
	if st == nil {
		return
	}
	if g.merged == nil {
		cp := *st
		g.merged = &cp
		return
	}
	if st.LastTickAt > g.merged.LastTickAt {
		cp := *st
		g.merged = &cp
		return
	}
	if st.LastTickAt < g.merged.LastTickAt {
		return
	}
	g.merged.ActiveAlert = g.merged.ActiveAlert || st.ActiveAlert
	g.merged.ConsecutiveNonOK = max(g.merged.ConsecutiveNonOK, st.ConsecutiveNonOK)
	if statusSeverity[strings.ToUpper(strings.TrimSpace(st.LastStatus))] > statusSeverity[strings.ToUpper(strings.TrimSpace(g.merged.LastStatus))] {
		g.merged.LastStatus = st.LastStatus
	}
}

func makeWatchlistRow(g *watchGroup, dailyByKey map[string]dailyKeyAgg, jobStat durAgg, recent []string) watchlistRow {
	var dailySum float64
	var dailyCount, ok, warn, fail int64
	for jk := range g.jobKeys {
		a := dailyByKey[jk]
		dailySum, dailyCount = dailySum+a.sum, dailyCount+a.count
		ok, warn, fail = ok+a.ok, warn+a.warn, fail+a.fail
	}
	hasMergedTick := g.merged != nil && (g.merged.LastTickAt > 0 || strings.TrimSpace(g.merged.LastStatus) != "")
	hasTick := hasMergedTick || (ok+warn+fail) > 0 || len(recent) > 0
	health, hyst, lastTick := "PENDING", "Not run yet", ""
	if hasMergedTick {
		health, hyst = "OK", "Healthy"
		if s := strings.ToUpper(strings.TrimSpace(g.merged.LastStatus)); s != "" {
			health = s
		}
		switch {
		case g.merged.ActiveAlert || g.merged.ConsecutiveNonOK >= 2:
			hyst = "Alerting"
		case g.merged.ConsecutiveNonOK > 0:
			hyst = strconv.Itoa(g.merged.ConsecutiveNonOK) + "/2 failed"
		}
		if g.merged.LastTickAt > 0 {
			lastTick = time.Unix(g.merged.LastTickAt, 0).UTC().Format(time.RFC3339)
		}
	} else if hasTick {
		health, hyst = "OK", "Healthy"
		if len(recent) > 0 {
			health = recent[len(recent)-1]
		}
	}
	var avgPtr, maxPtr, uptimePtr *float64
	if dailyCount > 0 {
		avgPtr = floatPtr(roundTo(dailySum/float64(dailyCount), 2))
	} else if jobStat.count > 0 {
		avgPtr = floatPtr(roundTo(jobStat.sum/float64(jobStat.count), 2))
	}
	if jobStat.count > 0 {
		maxPtr = floatPtr(roundTo(jobStat.max, 2))
	}
	if total := ok + warn + fail; total > 0 {
		uptimePtr = floatPtr(roundTo((float64(ok)/float64(total))*100, 1))
	}
	assertionStatus := health
	if !hasMergedTick && len(recent) > 0 {
		assertionStatus = recent[len(recent)-1]
	}
	return watchlistRow{
		Key: g.key, Node: cronmon.DeriveNodeGroup(g.node, g.target), Schedule: g.schedule,
		Target: g.target, Check: g.tool, Health: health, Hysteresis: hyst,
		AvgMS: avgPtr, MaxMS: maxPtr, UptimePct: uptimePtr,
		LastTick: lastTick, RecentStatuses: recent,
		Assertions: toWatchlistAssertionView(g.assertions, hasTick, assertionStatus),
	}
}
