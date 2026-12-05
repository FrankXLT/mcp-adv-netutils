// Package ascii provides three-tier terminal and wire-capped JSON report rendering.
package ascii

import (
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	statusFAIL = "FAIL"
	statusWARN = "WARN"
	statusOK   = "OK"
	statusINFO = "INFO"
)

var sparkBlocks = []rune("▁▂▃▄▅▆▇█")

// RuneLen returns the number of Unicode runes in s.
func RuneLen(s string) int { return utf8.RuneCountInString(s) }

// VisibleWidth returns the visible rune width of s after control-character sanitization.
func VisibleWidth(s string) int { return utf8.RuneCountInString(sanitizeLine(s)) }

// PadRight pads s on the right with spaces until its rune count reaches width.
// If s already meets or exceeds width, or width is non-positive, s is returned sanitized.
func PadRight(s string, width int) string { return padSpaces(s, width, false) }

// PadLeft pads s on the left with spaces until its rune count reaches width.
// If s already meets or exceeds width, or width is non-positive, s is returned sanitized.
func PadLeft(s string, width int) string { return padSpaces(s, width, true) }

func padSpaces(s string, width int, left bool) string {
	clean := sanitizeLine(s)
	n := utf8.RuneCountInString(clean)
	if width <= 0 || n >= width {
		return clean
	}
	pad := strings.Repeat(" ", width-n)
	if left {
		return pad + clean
	}
	return clean + pad
}

// ClipWidth truncates s to at most width runes, appending "…" when truncated.
func ClipWidth(s string, width int) string {
	if width <= 0 {
		return ""
	}
	clean := sanitizeLine(s)
	runes := []rune(clean)
	if len(runes) <= width {
		return clean
	}
	if width == 1 {
		return "…"
	}
	return string(runes[:width-1]) + "…"
}

// FitExact fits s to exactly width runes by truncating with "…" or padding spaces on the right.
func FitExact(s string, width int) string {
	if width <= 0 {
		return ""
	}
	return PadRight(ClipWidth(s, width), width)
}

// FitRight fits s to exactly width runes by truncating with "…" or padding spaces on the left.
func FitRight(s string, width int) string {
	if width <= 0 {
		return ""
	}
	return PadLeft(ClipWidth(s, width), width)
}

// Sparkline renders a Unicode sparkline of exact rune length width using "▁▂▃▄▅▆▇█"
// and "─" for zero, missing, or invalid values.
func Sparkline(values []float64, width int) string {
	if width <= 0 {
		return ""
	}
	if len(values) == 0 {
		return strings.Repeat("─", width)
	}
	sampled := resampleSparkValues(values, width)
	minPos, maxVal, hasPos := math.MaxFloat64, 0.0, false
	for _, v := range sampled {
		if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
			continue
		}
		if !hasPos || v < minPos {
			minPos = v
		}
		maxVal = max(maxVal, v)
		hasPos = true
	}
	out := make([]rune, width)
	for i := range width {
		if i >= len(sampled) || !hasPos || math.IsNaN(sampled[i]) || math.IsInf(sampled[i], 0) || sampled[i] <= 0 {
			out[i] = '─'
			continue
		}
		if maxVal == minPos {
			out[i] = sparkBlocks[3]
			continue
		}
		norm := (sampled[i] - minPos) / (maxVal - minPos)
		idx := min(max(int(math.Round(norm*float64(len(sparkBlocks)-1))), 0), len(sparkBlocks)-1)
		out[i] = sparkBlocks[idx]
	}
	return string(out)
}

// HealthStrip renders a compact status strip of exact rune length width,
// mapping OK->█, WARN->▒, FAIL->!, and empty/unknown->·.
func HealthStrip(statuses []string, width int) string {
	if width <= 0 {
		return ""
	}
	if len(statuses) == 0 {
		return strings.Repeat("·", width)
	}
	sampled := resampleHealthStatuses(statuses, width)
	glyphs := map[string]rune{statusOK: '█', statusWARN: '▒', statusFAIL: '!', statusINFO: '▓'}
	out := make([]rune, width)
	for i := range width {
		out[i] = '·'
		if i < len(sampled) {
			if g, ok := glyphs[normalizeStatus(sampled[i])]; ok {
				out[i] = g
			}
		}
	}
	return string(out)
}

// LatencyBar renders a proportional horizontal bar of exact rune length width using "█▓░".
func LatencyBar(val, maxVal float64, width int) string {
	if width <= 0 {
		return ""
	}
	if math.IsNaN(val) || math.IsInf(val, 0) || math.IsNaN(maxVal) || math.IsInf(maxVal, 0) || maxVal <= 0 || val <= 0 {
		return strings.Repeat("░", width)
	}
	scaled := min(val/maxVal, 1) * float64(width)
	full := int(math.Floor(scaled))
	frac := scaled - float64(full)
	out := make([]rune, width)
	for i := range width {
		switch {
		case i < full:
			out[i] = '█'
		case i == full && (frac >= 0.25 || (val > 0 && full == 0)):
			out[i] = '▓'
		default:
			out[i] = '░'
		}
	}
	return string(out)
}

// FormatStatusTag formats a status string into a canonical bracketed tag ([OK], [WARN], [FAIL], or [INFO]).
func FormatStatusTag(status string) string {
	switch normalizeStatus(status) {
	case statusFAIL:
		return "[FAIL]"
	case statusWARN:
		return "[WARN]"
	case statusOK:
		return "[OK]"
	default:
		return "[INFO]"
	}
}

func sanitizeLine(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
		} else if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func normalizeStatus(status string) string {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case statusFAIL, "ERROR", "ERR", "CRITICAL", "DOWN":
		return statusFAIL
	case statusWARN, "WARNING", "DEGRADED":
		return statusWARN
	case statusOK, "PASS", "UP", "HEALTHY":
		return statusOK
	case "":
		return ""
	default:
		return statusINFO
	}
}

func severityRank(status string) int {
	switch normalizeStatus(status) {
	case statusFAIL:
		return 0
	case statusWARN:
		return 1
	default:
		return 2
	}
}

func resampleSparkValues(values []float64, width int) []float64 {
	if len(values) <= width {
		return values
	}
	out := make([]float64, width)
	n := len(values)
	for i := range width {
		start, end := i*n/width, min(max((i+1)*n/width, i*n/width+1), n)
		sum, count := 0.0, 0
		for j := start; j < end; j++ {
			if v := values[j]; !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0 {
				sum += v
				count++
			}
		}
		if count > 0 {
			out[i] = sum / float64(count)
		}
	}
	return out
}

func resampleHealthStatuses(statuses []string, width int) []string {
	if len(statuses) <= width {
		return statuses
	}
	out := make([]string, width)
	n := len(statuses)
	for i := range width {
		start, end := i*n/width, min(max((i+1)*n/width, i*n/width+1), n)
		best, bestRank := "", 3
		for j := start; j < end; j++ {
			st := normalizeStatus(statuses[j])
			if st == "" {
				continue
			}
			if r := severityRank(st); r < bestRank {
				bestRank, best = r, st
			}
		}
		out[i] = best
	}
	return out
}

func hasSeriesSpark(values []float64) bool {
	if len(values) < 3 {
		return false
	}
	for _, v := range values {
		if v > 0 && !math.IsNaN(v) && !math.IsInf(v, 0) {
			return true
		}
	}
	return false
}

func hasSeriesHealth(states []string) bool {
	count := 0
	for _, s := range states {
		if strings.TrimSpace(s) != "" {
			count++
			if count >= 3 {
				return true
			}
		}
	}
	return false
}

func formatVisualRow(card *ReportCard, barWidth int) string {
	if card == nil || card.SuppressVisuals || barWidth <= 0 {
		return ""
	}
	showSpark, showHealth := hasSeriesSpark(card.SparkValues), hasSeriesHealth(card.HealthStates)
	if !showSpark && !showHealth {
		return ""
	}
	var parts []string
	if showSpark {
		parts = append(parts, "Trend: "+Sparkline(card.SparkValues, barWidth))
	}
	if showHealth {
		parts = append(parts, "Health: "+HealthStrip(card.HealthStates, barWidth))
	}
	return strings.Join(parts, "  ")
}

func formatPeakSpreadSummary(values []float64, width int) string {
	const prefix = "Peak:   "
	if width <= RuneLen(prefix) || !hasSeriesSpark(values) {
		return ""
	}
	minPos, maxVal, sumPos, posCount := math.MaxFloat64, 0.0, 0.0, 0
	for _, v := range values {
		if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
			continue
		}
		minPos, maxVal = min(minPos, v), max(maxVal, v)
		sumPos += v
		posCount++
	}
	if posCount == 0 {
		return ""
	}
	avgVal := sumPos / float64(posCount)
	rangeText := formatCompactFloat(minPos) + ".." + formatCompactFloat(maxVal)
	avail := width - RuneLen(prefix)
	if barW := avail - 1 - RuneLen(rangeText); barW >= 4 {
		return prefix + LatencyBar(avgVal, maxVal, barW) + " " + rangeText
	}
	if avail >= RuneLen(rangeText) {
		return prefix + rangeText
	}
	return ClipWidth(prefix+rangeText, width)
}

func formatCompactFloat(v float64) string {
	if v == 0 {
		return "0"
	}
	if v > 0 && v < 0.1 {
		return strconv.FormatFloat(v, 'f', 2, 64)
	}
	if v >= 100 || math.Abs(v-math.Round(v)) < 0.05 {
		return strconv.FormatInt(int64(math.Round(v)), 10)
	}
	return strconv.FormatFloat(v, 'f', 1, 64)
}

func buildRichLegend(card *ReportCard) string {
	var tokens []string
	if hasSeriesHealth(card.HealthStates) {
		hs := HealthStrip(card.HealthStates, 23)
		for _, g := range []struct {
			r rune
			s string
		}{{'█', "█ OK"}, {'▒', "▒ WARN"}, {'!', "! FAIL"}, {'▓', "▓ INFO"}, {'·', "· empty"}} {
			if strings.ContainsRune(hs, g.r) {
				tokens = append(tokens, g.s)
			}
		}
	}
	if hasSeriesSpark(card.SparkValues) {
		sp := Sparkline(card.SparkValues, 23)
		if strings.ContainsAny(sp, "▁▂▃▄▅▆▇█") {
			tokens = append(tokens, "▁..█ trend")
		}
		if strings.ContainsRune(sp, '─') {
			tokens = append(tokens, "─ none")
		}
	}
	if len(tokens) == 0 {
		return ""
	}
	return "Legend: " + strings.Join(tokens, "  ")
}
