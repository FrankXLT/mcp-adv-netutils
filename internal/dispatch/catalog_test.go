package dispatch

import (
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	rfc1918Regexp = regexp.MustCompile(`\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b`)
	dotLANRegexp  = regexp.MustCompile(`(?i)\b[a-z0-9._-]+\.lan\b`)
)

func TestCanonicalCatalogCoversAll38Tools(t *testing.T) {
	entries, err := CanonicalCatalog()
	require.NoError(t, err)
	require.Len(t, entries, len(canonicalToolNames))

	seen := make(map[string]struct{}, len(entries))
	names := make([]string, 0, len(entries))
	catCounts := make(map[string]int, 4)

	for _, entry := range entries {
		_, dup := seen[entry.Tool]
		require.False(t, dup, "duplicate catalog tool %q", entry.Tool)
		seen[entry.Tool] = struct{}{}
		names = append(names, entry.Tool)
		catCounts[entry.Category]++

		assertCatalogEntryCardShapes(t, entry)
		assertNoLeakedPrivateTargets(t, entry)
	}

	sortedNames := slices.Clone(names)
	slices.Sort(sortedNames)
	assert.Equal(t, canonicalToolNames, sortedNames)

	assert.Equal(t, []string{
		categoryCoreUtility,
		categoryActiveProbes,
		categoryRecipes,
		categoryOpsAndControl,
	}, CatalogCategories())
	assert.Equal(t, 15, catCounts[categoryCoreUtility])
	assert.Equal(t, 8, catCounts[categoryActiveProbes])
	assert.Equal(t, 8, catCounts[categoryRecipes])
	assert.Equal(t, 7, catCounts[categoryOpsAndControl])

	byTool, err := CatalogByTool()
	require.NoError(t, err)
	require.Len(t, byTool, len(canonicalToolNames))

	assertCatalogPlainLanguageStrings(t, byTool)
}

func assertCatalogEntryCardShapes(t *testing.T, entry CatalogEntry) {
	t.Helper()

	require.NotEmpty(t, entry.Default, "empty Default card for %s", entry.Tool)
	for i, line := range strings.Split(entry.Default, "\n") {
		runes := utf8.RuneCountInString(line)
		assert.LessOrEqual(t, runes, 72, "Default card %s line %d exceeds 72 runes (%d): %q", entry.Tool, i+1, runes, line)
		if isRuleLine(line) {
			assert.Equal(t, 72, runes, "Default card %s rule line %d must be 72 runes (%d): %q", entry.Tool, i+1, runes, line)
		}
	}

	require.NotEmpty(t, entry.Quick, "empty Quick card for %s", entry.Tool)
	for i, line := range strings.Split(entry.Quick, "\n") {
		runes := utf8.RuneCountInString(line)
		assert.LessOrEqual(t, runes, 40, "Quick card %s line %d exceeds 40 runes (%d): %q", entry.Tool, i+1, runes, line)
	}

	require.NotEmpty(t, entry.Rich, "empty Rich card for %s", entry.Tool)
	assert.True(t, strings.HasPrefix(entry.Rich, "╔"), "Rich card %s must start with ╔", entry.Tool)
	assert.True(t, strings.HasSuffix(entry.Rich, "╝"), "Rich card %s must end with ╝", entry.Tool)
	for i, line := range strings.Split(entry.Rich, "\n") {
		runes := utf8.RuneCountInString(line)
		assert.Equal(t, 76, runes, "Rich card %s line %d must be 76 runes (%d): %q", entry.Tool, i+1, runes, line)
	}
}

func isRuleLine(line string) bool {
	if utf8.RuneCountInString(line) < 3 {
		return false
	}
	for _, ch := range []string{"═", "─", "=", "-"} {
		if strings.Trim(line, ch) == "" {
			return true
		}
	}
	return false
}

func assertNoLeakedPrivateTargets(t *testing.T, entry CatalogEntry) {
	t.Helper()
	for style, text := range map[string]string{
		"default": entry.Default,
		"quick":   entry.Quick,
		"rich":    entry.Rich,
	} {
		if match := rfc1918Regexp.FindString(text); match != "" {
			assert.Fail(t, fmt.Sprintf("%s (%s) leaked RFC 1918 IP %q", entry.Tool, style, match))
		}
		if match := dotLANRegexp.FindString(text); match != "" {
			assert.Fail(t, fmt.Sprintf("%s (%s) leaked .lan hostname %q", entry.Tool, style, match))
		}
	}
}

func assertCatalogPlainLanguageStrings(t *testing.T, byTool map[string]CatalogEntry) {
	t.Helper()

	wan := byTool["wan_speed_test"]
	for _, card := range []string{wan.Default, wan.Rich} {
		assert.Contains(t, card, "WAN SPEED & LAG UNDER LOAD")
		assert.Contains(t, card, "Lag Grade")
		assert.Contains(t, card, "Added Lag")
		assert.Contains(t, card, "lag under load")
		assert.NotContains(t, strings.ToUpper(card), "BUFFERBLOAT")
	}
	assert.Contains(t, wan.Quick, "WAN SPEED & LAG UNDER LOAD")
	assert.Contains(t, wan.Quick, "Lag Grade")
	assert.Contains(t, wan.Quick, "lag under load")
	assert.NotContains(t, strings.ToUpper(wan.Quick), "BUFFERBLOAT")

	dp := byTool["recipe_diff_ping"]
	assert.Contains(t, dp.Default, "4-Stage Path & Port Check")
	assert.Contains(t, dp.Rich, "4-Stage Path & Port Check")

	for _, tool := range []string{"recipe_diff_dns", "split_dns_audit"} {
		entry := byTool[tool]
		for _, card := range []string{entry.Default, entry.Rich} {
			assert.Contains(t, card, "Result", "tool %s missing Result", tool)
			assert.Contains(t, card, "Local Differs", "tool %s missing Local Differs", tool)
			assert.NotContains(t, card, "Classification", "tool %s should not contain Classification", tool)
			assert.NotContains(t, card, "SPLIT-LOCAL", "tool %s should not contain SPLIT-LOCAL", tool)
		}
		assert.Contains(t, entry.Quick, "Local Differs", "tool %s quick missing Local Differs", tool)
		assert.NotContains(t, entry.Quick, "Classification", "tool %s quick should not contain Classification", tool)
		assert.NotContains(t, entry.Quick, "SPLIT-LOCAL", "tool %s quick should not contain SPLIT-LOCAL", tool)
	}

	snmp := byTool["snmp_switch_port"]
	assert.Contains(t, snmp.Default, "Port")
	assert.Contains(t, snmp.Default, "Status")
	assert.Contains(t, snmp.Rich, "Port")
	assert.Contains(t, snmp.Rich, "Status")

	rev := byTool["dns_reverse_batch"]
	assert.Contains(t, rev.Default, "IP Address")
	assert.Contains(t, rev.Default, "Hostname")
	assert.Contains(t, rev.Rich, "IP Address")
	assert.Contains(t, rev.Rich, "Hostname")

	pa := byTool["recipe_path_autopsy"]
	assert.Contains(t, pa.Default, "PATH QUALITY & MTU")
	assert.Contains(t, pa.Quick, "PATH QUALITY & MTU")
	assert.Contains(t, pa.Rich, "PATH QUALITY & MTU")
}

type docCardExpectation struct {
	tool  string
	style string
}

var (
	refCardRegexp     = regexp.MustCompile("(?s)<summary>Sample Terminal Output — <code>([a-z0-9_]+)</code></summary>\\s*```text\\n(.*?)\\n```")
	htmlPreviewRegexp = regexp.MustCompile(`(?s)<pre class="ascii-preview"[^>]*>(.*?)</pre>`)
)

func TestCatalogDocAndShowcaseParity(t *testing.T) {
	byTool, err := CatalogByTool()
	require.NoError(t, err)

	assertReferenceDocParity(t, byTool)
	assertMarkdownCardsParity(t, "docs/EVERYDAY_WORKFLOWS.md", byTool, []docCardExpectation{
		{"recipe_diff_http", "default"},
		{"recipe_diff_http", "quick"},
		{"recipe_diff_http_expiring", "default"},
		{"recipe_diff_dns", "default"},
		{"recipe_diff_dns", "quick"},
		{"recipe_diff_ping", "default"},
		{"recipe_diff_ping", "rich"},
		{"recipe_path_autopsy", "rich"},
		{"recipe_lan_radar", "default"},
		{"wan_speed_test", "rich"},
		{"get_cron_status", "rich"},
	})
	assertMarkdownCardsParity(t, "docs/STUDIO_TOUR.md", byTool, []docCardExpectation{
		{"recipe_diff_http", "default"},
		{"recipe_diff_http", "quick"},
		{"recipe_diff_http", "rich"},
	})

	assertMarkdownCardsParity(t, "README.md", byTool, []docCardExpectation{
		{"recipe_diff_http", "default"},
		{"wan_speed_test", "rich"},
	})

	assertSiteShowcaseParity(t, byTool)
}

func assertReferenceDocParity(t *testing.T, byTool map[string]CatalogEntry) {
	t.Helper()
	raw := readRepoFile(t, "docs/REFERENCE.md")
	matches := refCardRegexp.FindAllStringSubmatch(raw, -1)
	require.Len(t, matches, len(byTool), "docs/REFERENCE.md sample card count")

	seen := make(map[string]struct{}, len(byTool))
	for _, m := range matches {
		tool, actual := m[1], m[2]
		_, dup := seen[tool]
		require.False(t, dup, "duplicate docs/REFERENCE.md card for %q", tool)
		seen[tool] = struct{}{}
		assert.Equal(t, lookupDocCard(t, byTool, tool, "default"), actual, "docs/REFERENCE.md card mismatch for %s", tool)
	}
}

func assertMarkdownCardsParity(t *testing.T, relPath string, byTool map[string]CatalogEntry, expected []docCardExpectation) {
	t.Helper()
	blocks := extractTextCodeBlocks(t, relPath)
	require.Len(t, blocks, len(expected), "%s terminal card count", relPath)
	for i, exp := range expected {
		assert.Equal(t, lookupDocCard(t, byTool, exp.tool, exp.style), blocks[i], "%s card #%d (%s %s)", relPath, i+1, exp.tool, exp.style)
	}
}

func assertSiteShowcaseParity(t *testing.T, byTool map[string]CatalogEntry) {
	t.Helper()
	raw := readRepoFile(t, "site/index.html")
	matches := htmlPreviewRegexp.FindAllStringSubmatch(raw, -1)
	require.Len(t, matches, 2, "site/index.html ascii-preview card count")

	expected := []docCardExpectation{
		{"recipe_diff_http", "default"},
		{"wan_speed_test", "rich"},
	}
	for i, exp := range expected {
		actual := strings.TrimRight(html.UnescapeString(matches[i][1]), "\n")
		assert.Equal(t, lookupDocCard(t, byTool, exp.tool, exp.style), actual, "site/index.html card #%d (%s %s)", i+1, exp.tool, exp.style)
	}
}

func lookupDocCard(t *testing.T, byTool map[string]CatalogEntry, tool, style string) string {
	t.Helper()
	if entry, ok := byTool[tool]; ok {
		switch style {
		case "default":
			return strings.TrimRight(entry.Default, "\n")
		case "quick":
			return strings.TrimRight(entry.Quick, "\n")
		case "rich":
			return strings.TrimRight(entry.Rich, "\n")
		default:
			require.FailNowf(t, "invalid style", "style=%q", style)
		}
	}
	card, err := RenderExtraDocCard(tool, style)
	require.NoError(t, err, "RenderExtraDocCard(%q, %q)", tool, style)
	return strings.TrimRight(card, "\n")
}

func extractTextCodeBlocks(t *testing.T, relPath string) []string {
	t.Helper()
	var blocks, cur []string
	inBlock := false
	for _, line := range strings.Split(readRepoFile(t, relPath), "\n") {
		if !inBlock {
			if strings.TrimSpace(line) == "```text" {
				inBlock = true
				cur = nil
			}
			continue
		}
		if strings.TrimSpace(line) == "```" {
			blocks = append(blocks, strings.Join(cur, "\n"))
			inBlock = false
			continue
		}
		cur = append(cur, line)
	}
	require.False(t, inBlock, "unterminated ```text block in %s", relPath)
	return blocks
}

func readRepoFile(t *testing.T, relPath string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", relPath))
	require.NoError(t, err)
	return strings.ReplaceAll(string(raw), "\r\n", "\n")
}
