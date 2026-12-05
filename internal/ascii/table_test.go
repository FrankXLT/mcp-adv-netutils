package ascii

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProtectedVerdictAndNumericColumns72Cols(t *testing.T) {
	t.Parallel()

	card := &ReportCard{
		Title:      "Website & TLS Audit",
		Subtitle:   "prod-edge",
		ToolName:   "check_website",
		Target:     "https://api.prod-gateway.internal.example.net/v2/healthz",
		Status:     "WARN",
		DurationMS: 38,
		Headers:    []string{"Endpoint", "Verdict", "Phases", "Total", "Cert"},
		Rows: []TableRow{
			{
				Status: "OK",
				Cells:  []string{"https://api.prod-gateway.internal.example.net/v2/healthz", "200 OK · TLS 1.3", "2/5/12/18", "38ms", "valid (74d)"},
			},
			{
				Status: "INFO",
				Cells:  []string{"http://portal.prod-gateway.internal.example.net/login", "301 → HTTPS", "1/3/8/11", "23ms", "valid (120d)"},
			},
			{
				Status: "WARN",
				Cells:  []string{"https://billing-edge.us-east-1.example.com/checkout", "Cert Expiring Soon", "3/7/15/22", "112ms", "expiring (10d)"},
			},
		},
	}

	out, err := Render(card, StyleDefault)
	require.NoError(t, err)

	for i, line := range strings.Split(out, "\n") {
		assert.Equal(t, 72, VisibleWidth(line), "line %d (%q) must be 72 cols", i+1, line)
	}
	for _, want := range []string{
		"200 OK · TLS 1.3",
		"301 → HTTPS",
		"Cert Expiring Soon",
		"2/5/12/18",
		"38ms",
		"112ms",
		"valid (74d)",
		"expiring (10d)",
	} {
		assert.Contains(t, out, want)
	}

	// Long prose (>20 chars) or multi-line cells in Verdict/Status/State fall back to elastic.
	assert.True(t, isProtectedColumn(0, []string{"Verdict"}, []TableRow{{Cells: []string{"Cert Expiring Soon"}}}))
	assert.False(t, isProtectedColumn(0, []string{"Verdict"}, []TableRow{{Cells: []string{"TLS handshake timed out waiting for peer"}}}))
	assert.False(t, isProtectedColumn(0, []string{"Status"}, []TableRow{{Cells: []string{"ok\nmore"}}}))
	assert.True(t, isProtectedColumn(0, []string{"State"}, []TableRow{{Cells: []string{"200 OK · TLS 1.3"}}}))
}

func TestAllocateElasticProportionalAndCronWatchlist(t *testing.T) {
	t.Parallel()

	desired := []int{9, 17, 17, 9, 75}
	widths := make([]int, 5)
	minElastic := make([]int, 5)
	elasticIdxs := []int{1, 2, 4}
	allocateElasticProportional(widths, desired, minElastic, elasticIdxs, 43)
	assert.Equal(t, 43, widths[1]+widths[2]+widths[4])
	assert.GreaterOrEqual(t, widths[4], 24)
	assert.GreaterOrEqual(t, widths[1], 6)
	assert.GreaterOrEqual(t, widths[2], 6)

	// Tight budget (< sum of 6-char mins) falls back to 4-char floor.
	tightDesired := []int{20, 20, 20}
	tightW := make([]int, 3)
	tightMin := make([]int, 3)
	allocateElasticProportional(tightW, tightDesired, tightMin, []int{0, 1, 2}, 14)
	assert.Equal(t, 14, tightW[0]+tightW[1]+tightW[2])
	for _, w := range tightW {
		assert.GreaterOrEqual(t, w, 4)
	}

	// Short elastic column clamped up to floor shrinks sibling above floor to respect budget.
	clampDesired := []int{100, 4}
	clampW := make([]int, 2)
	clampMin := make([]int, 2)
	allocateElasticProportional(clampW, clampDesired, clampMin, []int{0, 1}, 20)
	assert.Equal(t, 4, clampW[1])
	assert.Equal(t, 16, clampW[0])

	watchlist := &ReportCard{
		Title:      "CRON WATCHLIST",
		Subtitle:   "24h",
		ToolName:   "get_cron_status",
		Status:     "OK",
		DurationMS: 4,
		Headers:    []string{"KEY", "TOOL", "TARGET", "HYST", "DETAIL"},
		Rows: []TableRow{
			{
				Status: "OK",
				Cells: []string{
					"mac-local",
					"mac_vendor_lookup",
					"02:42:ac:11:00:02",
					"0/2 clear",
					"02:42:AC:11:00:02 -> Docker/Moby Virtual NIC (matched baseline vendor)",
				},
			},
		},
	}

	out, err := Render(watchlist, StyleDefault)
	require.NoError(t, err)
	for i, line := range strings.Split(out, "\n") {
		assert.Equal(t, 72, VisibleWidth(line), "line %d (%q) must be 72 cols", i+1, line)
	}
	assert.Contains(t, out, "02:42:AC:11:00:02")
	assert.Contains(t, out, "0/2 clear")
	assert.Contains(t, out, "mac-local")
}

func TestRichVisualsSuppressionAndSeriesGate(t *testing.T) {
	t.Parallel()

	baseCard := func(suppress bool, sparks []float64, health []string) *ReportCard {
		return &ReportCard{
			Title:           "Subnet Latency Probe",
			Subtitle:        "vlan-10",
			ToolName:        "ping_sweep",
			Target:          "198.51.100.0/24",
			Status:          "WARN",
			DurationMS:      85,
			SuppressVisuals: suppress,
			Metrics: []MetricKV{
				{Label: "Alive", Value: "12"},
				{Label: "Dead", Value: "1"},
				{Label: "Avg RTT", Value: "14.2ms"},
				{Label: "Loss", Value: "7.7%"},
			},
			SparkValues:  sparks,
			HealthStates: health,
			Headers:      []string{"HOST", "STATE", "RTT"},
			Rows: []TableRow{
				{Status: "OK", Cells: []string{"198.51.100.1", "up", "10.2ms"}},
				{Status: "WARN", Cells: []string{"198.51.100.2", "slow", "22.8ms"}},
			},
		}
	}

	// Case 1: SuppressVisuals=true hides Trend/Health/Load/Peak/Legend even with >=3 samples.
	suppressedOut, err := Render(baseCard(true, []float64{10.2, 14.5, 22.8, 12.1}, []string{"OK", "WARN", "FAIL", "OK"}), StyleRich)
	require.NoError(t, err)
	for i, line := range strings.Split(suppressedOut, "\n") {
		assert.Equal(t, 76, VisibleWidth(line), "suppressed line %d (%q) must be 76 cols", i+1, line)
	}
	for _, forbidden := range []string{"Trend:", "Health:", "Load:", "Peak:", "Legend:"} {
		assert.NotContains(t, suppressedOut, forbidden)
	}
	assert.Contains(t, suppressedOut, "Alive: 12")
	assert.Contains(t, suppressedOut, "Dead: 1")
	assert.Contains(t, suppressedOut, "Avg RTT: 14.2ms")
	assert.Contains(t, suppressedOut, "Loss: 7.7%")

	// Case 2: <3 samples suppresses Trend/Health/Load/Peak/Legend and keeps balanced 2-col metrics.
	fewSamplesOut, err := Render(baseCard(false, []float64{10.2, 14.5}, []string{"OK", "WARN"}), StyleRich)
	require.NoError(t, err)
	for i, line := range strings.Split(fewSamplesOut, "\n") {
		assert.Equal(t, 76, VisibleWidth(line), "few-sample line %d (%q) must be 76 cols", i+1, line)
	}
	for _, forbidden := range []string{"Trend:", "Health:", "Load:", "Peak:", "Legend:"} {
		assert.NotContains(t, fewSamplesOut, forbidden)
	}
	assert.Contains(t, fewSamplesOut, "Alive: 12")
	assert.Contains(t, fewSamplesOut, "Loss: 7.7%")

	// Case 3: >=3 samples renders Trend, Health, Peak (not Load), and Legend.
	seriesOut, err := Render(baseCard(false, []float64{10.2, 14.5, 22.8, 12.1}, []string{"OK", "WARN", "FAIL", "OK"}), StyleRich)
	require.NoError(t, err)
	for i, line := range strings.Split(seriesOut, "\n") {
		assert.Equal(t, 76, VisibleWidth(line), "series line %d (%q) must be 76 cols", i+1, line)
	}
	assert.Contains(t, seriesOut, "Trend:")
	assert.Contains(t, seriesOut, "Health:")
	assert.Contains(t, seriesOut, "Peak:")
	assert.Contains(t, seriesOut, "Legend:")
	assert.NotContains(t, seriesOut, "Load:")
}

func TestQuick40ColWrappingAndFooter(t *testing.T) {
	t.Parallel()

	card := &ReportCard{
		Title:      "CIDR Sweep",
		Subtitle:   "edge-west",
		ToolName:   "ping_sweep",
		Target:     "subnet-alpha.prod-west-2.internal.example.net",
		Status:     "WARN",
		DurationMS: 310,
		JobID:      "job_123456",
		ExpiresIn:  "30d",
		Metrics: []MetricKV{
			{Label: "Range", Value: "198.51.100.1–.254 (254)"},
			{Label: "Alive", Value: "42"},
			{Label: "Loss", Value: "0.0%"},
		},
		Headers: []string{"HOST", "STATE", "RTT", "DETAIL"},
		Rows: []TableRow{
			{Status: "WARN", Cells: []string{"198.51.100.10", "slow", "42.5ms", "gateway-edge-01"}},
			{Status: "OK", Cells: []string{"198.51.100.1", "up", "4.2ms", "core-router-a"}},
		},
		Notes: []string{
			"Verify firewall ACL on egress interface eth0 before the next scheduled sweep.",
		},
	}

	out, err := Render(card, StyleQuick)
	require.NoError(t, err)

	lines := strings.Split(out, "\n")
	require.NotEmpty(t, lines)
	for i, line := range lines {
		assert.LessOrEqual(t, VisibleWidth(line), 40, "line %d (%q) exceeds 40 cols", i+1, line)
	}
	for _, want := range []string{
		"Range: 198.51.100.1–.254 (254)",
		"Alive: 42",
		"Loss: 0.0%",
		"198.51.100.10",
		"42.5ms",
		"gateway-edge-01",
		"core-router-a",
		"firewall",
		"scheduled",
		"job: job_123456 (30d)",
	} {
		assert.Contains(t, out, want)
	}
}

func TestEmptyRowsOmitsTableHeadersAndRules(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		rows []TableRow
	}{
		{name: "nil_rows", rows: nil},
		{name: "empty_slice", rows: []TableRow{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			card := &ReportCard{
				Title:      "Empty Sweep",
				ToolName:   "ping_sweep",
				Target:     "192.0.2.0/24",
				Status:     "OK",
				DurationMS: 12,
				Headers:    []string{"HOST", "STATE", "RTT"},
				Rows:       tc.rows,
			}

			defOut, err := Render(card, StyleDefault)
			require.NoError(t, err)
			assert.NotContains(t, defOut, "STAT")
			assert.NotContains(t, defOut, "HOST")
			assert.NotContains(t, defOut, strings.Repeat("─", 72))

			richOut, err := Render(card, StyleRich)
			require.NoError(t, err)
			assert.NotContains(t, richOut, "STAT")
			assert.NotContains(t, richOut, "HOST")
			assert.NotContains(t, richOut, "╟"+strings.Repeat("─", 74)+"╢")
		})
	}
}

func TestAllZeroSparkSeriesOmittedRichAndDefault(t *testing.T) {
	t.Parallel()

	zeros := []float64{0, 0, 0, 0}
	assert.False(t, hasSeriesSpark(zeros))
	assert.Empty(t, formatPeakSpreadSummary(zeros, 40))

	makeCard := func(health []string) *ReportCard {
		return &ReportCard{
			Title:        "Zero Loss Probe",
			Subtitle:     "edge",
			ToolName:     "ping_sweep",
			Target:       "198.51.100.0/24",
			Status:       "FAIL",
			DurationMS:   45,
			SparkValues:  zeros,
			HealthStates: health,
			Metrics: []MetricKV{
				{Label: "Alive", Value: "0"},
				{Label: "Loss", Value: "100.0%"},
			},
			Headers: []string{"HOST", "STATE", "RTT"},
			Rows:    []TableRow{{Status: "FAIL", Cells: []string{"198.51.100.1", "down", "-"}}},
		}
	}

	for _, renderFn := range []func(*ReportCard) (string, error){
		func(c *ReportCard) (string, error) { return Render(c, StyleRich) },
		func(c *ReportCard) (string, error) { return Render(c, StyleDefault) },
	} {
		out, err := renderFn(makeCard(nil))
		require.NoError(t, err)
		for _, forbidden := range []string{"Trend:", "Peak:", "Legend:", "Health:", "─ none"} {
			assert.NotContains(t, out, forbidden)
		}
	}

	// With >=3 real HealthStates, Health and Legend render without hollow spark Trend/Peak/─ none.
	withHealth := makeCard([]string{"FAIL", "FAIL", "FAIL", "FAIL"})
	richHealthOut, err := Render(withHealth, StyleRich)
	require.NoError(t, err)
	assert.Contains(t, richHealthOut, "Health:")
	assert.Contains(t, richHealthOut, "Legend:")
	assert.Contains(t, richHealthOut, "! FAIL")
	for _, forbidden := range []string{"Trend:", "Peak:", "─ none"} {
		assert.NotContains(t, richHealthOut, forbidden)
	}

	defHealthOut, err := Render(withHealth, StyleDefault)
	require.NoError(t, err)
	for _, forbidden := range []string{"Trend:", "Peak:", "Legend:", "─ none"} {
		assert.NotContains(t, defHealthOut, forbidden)
	}
}

func TestProtectedCert100dAndSlashPlaceholderPhases72Cols(t *testing.T) {
	t.Parallel()

	assert.True(t, isCompactProtectedCell("expiring (100d)"))
	assert.True(t, isNumericMetricCell("1200/50/-/300"))
	assert.False(t, isNumericMetricCell("-/-/-"))

	longEndpoint := "https://very-long-checkout-gateway.us-west-2.internal.example.net/api/v2/payments/status"
	card := &ReportCard{
		Title:      "Plain HTTP & Cert Audit",
		Subtitle:   "edge",
		ToolName:   "check_website",
		Target:     "checkout-gateway",
		Status:     "WARN",
		DurationMS: 1550,
		Headers:    []string{"Endpoint", "Verdict", "Phases", "Total", "Cert"},
		Rows: []TableRow{
			{
				Status: "WARN",
				Cells:  []string{longEndpoint, "200 OK", "1200/50/-/300", "1550ms", "expiring (100d)"},
			},
		},
	}

	out, err := Render(card, StyleDefault)
	require.NoError(t, err)
	for i, line := range strings.Split(out, "\n") {
		assert.Equal(t, 72, VisibleWidth(line), "line %d (%q) must be 72 cols", i+1, line)
	}
	for _, want := range []string{"200 OK", "1200/50/-/300", "1550ms", "expiring (100d)", "https://very-long-c…"} {
		assert.Contains(t, out, want)
	}
	assert.NotContains(t, out, "payments/status")
}
