package ascii

import "strings"

const statusColWidth = 6 // "[FAIL]"

// renderTableLines formats headers and rows into fixed-width table lines.
func renderTableLines(headers []string, rows []TableRow, width int) []string {
	numCols := len(headers)
	for _, r := range rows {
		numCols = max(numCols, len(r.Cells))
	}
	if numCols == 0 {
		out := make([]string, 0, len(rows))
		for _, r := range rows {
			out = append(out, FitExact(FormatStatusTag(r.Status), width))
		}
		return out
	}

	availCells := max(width-statusColWidth-1, numCols)
	colWidths := computeColWidths(headers, rows, numCols, availCells)
	out := make([]string, 0, len(rows)+2)
	if len(headers) > 0 {
		out = append(out,
			FitExact(formatTableRecord("STAT", headers, colWidths, statusColWidth), width),
			strings.Repeat("─", width),
		)
	}
	for _, r := range rows {
		out = append(out, FitExact(formatTableRecord(FormatStatusTag(r.Status), r.Cells, colWidths, statusColWidth), width))
	}
	return out
}

// computeColWidths allocates column widths, protecting numeric metrics and compact verdicts
// from mid-value truncation while water-filling remaining space across elastic columns.
func computeColWidths(headers []string, rows []TableRow, numCols, avail int) []int {
	usable := max(avail-(numCols-1), numCols)
	desired := make([]int, numCols)
	for i := 0; i < numCols && i < len(headers); i++ {
		desired[i] = max(desired[i], VisibleWidth(headers[i]))
	}
	for _, r := range rows {
		for i := 0; i < numCols && i < len(r.Cells); i++ {
			desired[i] = max(desired[i], VisibleWidth(r.Cells[i]))
		}
	}
	totalDesired := 0
	for i := range numCols {
		desired[i] = max(desired[i], 1)
		totalDesired += desired[i]
	}

	widths := make([]int, numCols)
	if totalDesired <= usable {
		copy(widths, desired)
		widths[numCols-1] += usable - totalDesired
		return widths
	}

	minElastic := make([]int, numCols)
	var protIdxs, elasticIdxs []int
	sumProt, sumMinElastic := 0, 0
	for i := range numCols {
		if isProtectedColumn(i, headers, rows) {
			protIdxs = append(protIdxs, i)
			sumProt += desired[i]
		} else {
			elasticIdxs = append(elasticIdxs, i)
			minElastic[i] = min(desired[i], 4)
			sumMinElastic += minElastic[i]
		}
	}

	if sumProt+sumMinElastic <= usable {
		for _, i := range protIdxs {
			widths[i] = desired[i]
		}
		if len(elasticIdxs) > 0 {
			allocateElasticProportional(widths, desired, minElastic, elasticIdxs, usable-sumProt)
		} else if len(protIdxs) > 0 {
			widths[protIdxs[len(protIdxs)-1]] += usable - sumProt
		}
		return widths
	}

	if len(elasticIdxs) > 0 && usable-sumMinElastic >= len(protIdxs) {
		for _, i := range elasticIdxs {
			widths[i] = minElastic[i]
		}
		allocateProportional(widths, desired, protIdxs, usable-sumMinElastic)
		return widths
	}

	allIdxs := make([]int, numCols)
	for i := range numCols {
		allIdxs[i] = i
	}
	allocateProportional(widths, desired, allIdxs, usable)
	return widths
}

func allocateElasticProportional(widths, desired, minElastic, elasticIdxs []int, budget int) {
	if len(elasticIdxs) == 0 {
		return
	}
	sumMin6, floorCap := 0, 4
	for _, i := range elasticIdxs {
		sumMin6 += min(desired[i], 6)
	}
	if sumMin6 <= budget {
		floorCap = 6
	}
	capW, totalW := max(budget, 24), 0
	for _, i := range elasticIdxs {
		minElastic[i] = min(desired[i], floorCap)
		totalW += min(desired[i], capW)
	}
	totalW = max(totalW, len(elasticIdxs))
	allocated := 0
	for _, i := range elasticIdxs {
		widths[i] = min(max(min(desired[i], capW)*budget/totalW, minElastic[i]), desired[i])
		allocated += widths[i]
	}
	allocated = distributeRemainder(widths, desired, elasticIdxs, allocated, budget)
	shrinkExcess(widths, nil, elasticIdxs, shrinkExcess(widths, minElastic, elasticIdxs, allocated, budget), budget)
}

func allocateProportional(widths, targets, idxs []int, budget int) {
	if len(idxs) == 0 {
		return
	}
	totalTarget := 0
	for _, i := range idxs {
		totalTarget += targets[i]
	}
	totalTarget = max(totalTarget, len(idxs))
	allocated := 0
	for _, i := range idxs {
		widths[i] = max(targets[i]*budget/totalTarget, 1)
		allocated += widths[i]
	}
	allocated = distributeRemainder(widths, targets, idxs, allocated, budget)
	shrinkExcess(widths, nil, idxs, allocated, budget)
}

func distributeRemainder(widths, targets, idxs []int, allocated, budget int) int {
	for allocated < budget {
		progressed := false
		for _, i := range idxs {
			if allocated < budget && widths[i] < targets[i] {
				widths[i]++
				allocated++
				progressed = true
			}
		}
		if !progressed {
			widths[idxs[len(idxs)-1]] += budget - allocated
			return budget
		}
	}
	return allocated
}

func shrinkExcess(widths, minFloors, idxs []int, allocated, budget int) int {
	for k := len(idxs) - 1; k >= 0 && allocated > budget; k-- {
		i, floor := idxs[k], 1
		if minFloors != nil {
			floor = max(minFloors[i], 1)
		}
		if widths[i] > floor {
			drop := min(widths[i]-floor, allocated-budget)
			widths[i] -= drop
			allocated -= drop
		}
	}
	return allocated
}

func isProtectedColumn(colIdx int, headers []string, rows []TableRow) bool {
	verdictCol := colIdx < len(headers) && isVerdictHeader(headers[colIdx])
	if colIdx < len(headers) && isElasticHeader(headers[colIdx]) {
		return false
	}
	hasValue := false
	for _, r := range rows {
		if colIdx >= len(r.Cells) {
			continue
		}
		raw := r.Cells[colIdx]
		cell := strings.TrimSpace(sanitizeLine(raw))
		if cell == "" {
			continue
		}
		hasValue = true
		if verdictCol {
			if strings.ContainsAny(strings.TrimSpace(raw), "\r\n") || VisibleWidth(cell) > 20 {
				return false
			}
		} else if !isCompactProtectedCell(cell) {
			return false
		}
	}
	if hasValue {
		return true
	}
	if colIdx >= len(headers) {
		return false
	}
	hw := VisibleWidth(strings.TrimSpace(headers[colIdx]))
	return hw > 0 && hw <= 10
}

func isVerdictHeader(header string) bool {
	h := strings.ToLower(strings.TrimSpace(sanitizeLine(header)))
	return h == "verdict" || h == "status" || h == "state"
}

func isElasticHeader(header string) bool {
	switch strings.ToLower(strings.TrimSpace(sanitizeLine(header))) {
	case "url", "target", "host", "hostname", "resolver", "location", "subject",
		"banner", "detail", "details", "domain", "endpoint", "path", "error",
		"message", "note", "notes", "issuer", "server", "address", "ip", "fqdn",
		"cname", "answer", "summary":
		return true
	}
	return false
}

func isCompactProtectedCell(cell string) bool {
	w := VisibleWidth(cell)
	if w == 0 || strings.EqualFold(cell, "n/a") || cell == "-" || cell == "--" || cell == "*" || isNumericMetricCell(cell) {
		return true
	}
	if w > 18 {
		return false
	}
	if strings.Contains(cell, "->") || strings.Contains(cell, "→") {
		return true
	}
	lower := strings.ToLower(cell)
	for _, prefix := range []string{"valid", "invalid", "expiring", "expired", "revoked", "self-signed", "untrusted"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return w <= 10 && !strings.Contains(cell, "://") && !strings.HasPrefix(cell, "/") && len(strings.Fields(cell)) < 3
}

func isNumericMetricCell(cell string) bool {
	if VisibleWidth(cell) > 16 {
		return false
	}
	if strings.Contains(cell, "/") {
		parts := strings.Split(cell, "/")
		if len(parts) == 2 && isNumericSegment(parts[0]) && isProtoToken(parts[1]) {
			return true
		}
		hasNum := false
		for _, p := range parts {
			if isNumericSegment(p) {
				hasNum = true
			} else if strings.TrimSpace(p) != "-" {
				return false
			}
		}
		return hasNum
	}
	if idx := strings.IndexByte(cell, '-'); idx > 0 && idx < len(cell)-1 && isNumericSegment(cell[:idx]) && isNumericSegment(cell[idx+1:]) {
		return true
	}
	return isNumericSegment(cell)
}

func isNumericSegment(seg string) bool {
	s := strings.TrimSpace(seg)
	if s != "" && (s[0] == '+' || s[0] == '-') {
		s = s[1:]
	}
	if s == "" {
		return false
	}
	i, dots, digits := 0, 0, 0
	for ; i < len(s); i++ {
		switch {
		case s[i] >= '0' && s[i] <= '9':
			digits++
		case s[i] == '.' && dots == 0:
			dots++
		case s[i] == '.':
			return false
		default:
			goto done
		}
	}
done:
	if digits == 0 {
		return false
	}
	return isKnownUnit(strings.ToLower(strings.TrimSpace(s[i:])))
}

func isKnownUnit(u string) bool {
	switch u {
	case "", "%", "ms", "us", "µs", "μs", "ns", "s", "m", "h", "d",
		"b", "kb", "mb", "gb", "tb", "kib", "mib", "gib",
		"bps", "kbps", "mbps", "gbps", "db", "dbm", "hz", "khz", "mhz":
		return true
	}
	return false
}

func isProtoToken(tok string) bool {
	t := strings.ToLower(strings.TrimSpace(tok))
	return t == "tcp" || t == "udp" || t == "sctp" || t == "icmp" || t == "tls" || t == "quic"
}

func formatTableRecord(tag string, cells []string, colWidths []int, statusW int) string {
	var b strings.Builder
	b.WriteString(FitExact(tag, statusW))
	for i, w := range colWidths {
		b.WriteByte(' ')
		cell := ""
		if i < len(cells) {
			cell = cells[i]
		}
		b.WriteString(FitExact(cell, w))
	}
	return b.String()
}

// formatQuickRows formats table rows for <=40-col mobile views without truncating multi-cell rows.
func formatQuickRows(rows []TableRow, width int) []string {
	if len(rows) == 0 || width <= 0 {
		return nil
	}
	sorted := SortRowsBySeverity(rows)
	out := make([]string, 0, len(sorted))
	for _, r := range sorted {
		out = append(out, formatSingleQuickRow(r, width)...)
	}
	return out
}

func formatSingleQuickRow(r TableRow, width int) []string {
	tag := FormatStatusTag(r.Status)
	cells := make([]string, 0, len(r.Cells))
	for _, raw := range r.Cells {
		if c := strings.TrimSpace(sanitizeLine(raw)); c != "" {
			cells = append(cells, c)
		}
	}
	if len(cells) == 0 {
		return []string{ClipWidth(tag, width)}
	}
	if single := tag + " " + strings.Join(cells, " "); VisibleWidth(single) <= width {
		return []string{single}
	}
	const indent = "  "
	var out []string
	cur := tag
	for _, cell := range cells {
		if cur != "" {
			if candidate := cur + " " + cell; VisibleWidth(candidate) <= width {
				cur = candidate
				continue
			}
			out = append(out, cur)
			cur = ""
		}
		if VisibleWidth(indent+cell) <= width {
			cur = indent + cell
			continue
		}
		for _, wLine := range wrapText(cell, max(width-VisibleWidth(indent), 1)) {
			out = append(out, indent+wLine)
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func wrapText(s string, width int) []string {
	if width <= 0 {
		return nil
	}
	words := strings.Fields(strings.TrimSpace(sanitizeLine(s)))
	if len(words) == 0 {
		return nil
	}
	var lines []string
	var cur strings.Builder
	curLen := 0
	for _, w := range words {
		wLen := RuneLen(w)
		if wLen > width {
			if curLen > 0 {
				lines = append(lines, cur.String())
				cur.Reset()
				curLen = 0
			}
			for runes := []rune(w); len(runes) > 0; {
				take := min(len(runes), width)
				if take == width && len(runes) > width {
					lines = append(lines, string(runes[:take]))
					runes = runes[take:]
				} else {
					cur.WriteString(string(runes))
					curLen = len(runes)
					break
				}
			}
			continue
		}
		switch {
		case curLen == 0:
			cur.WriteString(w)
			curLen = wLen
		case curLen+1+wLen <= width:
			cur.WriteByte(' ')
			cur.WriteString(w)
			curLen += 1 + wLen
		default:
			lines = append(lines, cur.String())
			cur.Reset()
			cur.WriteString(w)
			curLen = wLen
		}
	}
	if curLen > 0 {
		lines = append(lines, cur.String())
	}
	return lines
}

func wrapNotes(notes []string, width int) []string {
	out := make([]string, 0, len(notes))
	for _, note := range notes {
		for idx, wLine := range wrapText(note, width-2) {
			prefix := "  "
			if idx == 0 {
				prefix = "• "
			}
			out = append(out, prefix+wLine)
		}
	}
	return out
}

func wrapHanging(text string, width int, indent string) []string {
	if width <= 0 {
		return nil
	}
	joined := strings.Join(strings.Fields(strings.TrimSpace(sanitizeLine(text))), " ")
	if joined == "" {
		return nil
	}
	firstLines := wrapText(joined, width)
	if len(firstLines) <= 1 {
		return firstLines
	}
	rest := strings.TrimSpace(strings.TrimPrefix(joined, firstLines[0]))
	out := []string{firstLines[0]}
	for _, l := range wrapText(rest, max(width-VisibleWidth(indent), 1)) {
		out = append(out, indent+l)
	}
	return out
}

func formatMetricsTwoCol(metrics []MetricKV, width int) []string {
	if len(metrics) == 0 {
		return nil
	}
	colW := (width - 2) / 2
	out := make([]string, 0, (len(metrics)+1)/2)
	for i := 0; i < len(metrics); i += 2 {
		left := metrics[i].Label + ": " + metrics[i].Value
		if i+1 < len(metrics) {
			right := metrics[i+1].Label + ": " + metrics[i+1].Value
			out = append(out, FitExact(left, colW)+"  "+FitExact(right, width-colW-2))
			continue
		}
		out = append(out, FitExact(left, width))
	}
	return out
}

func formatFullBanner(left, right string, width int) string {
	rightClean := sanitizeLine(right)
	rightW := RuneLen(rightClean)
	if rightW == 0 {
		return FitExact(left, width)
	}
	if width-1-rightW <= 0 {
		return FitRight(rightClean, width)
	}
	leftPart := ClipWidth(left, width-1-rightW)
	return leftPart + strings.Repeat(" ", width-VisibleWidth(leftPart)-rightW) + rightClean
}
