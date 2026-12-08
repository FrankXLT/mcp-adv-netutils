package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/FrankXLT/mcp-adv-netutils/internal/dispatch"
)

const (
	referencePath  = "docs/REFERENCE.md"
	contractAnchor = "## Three-Tier ASCII Output Contract"
)

type dumpToolCard struct {
	Category string `json:"category"`
	Default  string `json:"default"`
	Quick    string `json:"quick"`
	Rich     string `json:"rich"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "gen_docs_cards: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("gen_docs_cards", flag.ContinueOnError)
	dumpJSON := fs.String("dump-json", "", "write canonical catalog JSON to path")
	showTool := fs.String("show", "", "print rendered terminal card for tool")
	style := fs.String("style", "default", "card style for --show (default|quick|rich)")
	writeRef := fs.Bool("write-reference", false, "update docs/REFERENCE.md with 38 sample cards")
	checkRef := fs.Bool("check-reference", false, "verify docs/REFERENCE.md matches CanonicalCatalog")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	selected := 0
	for _, set := range []bool{*dumpJSON != "", *showTool != "", *writeRef, *checkRef} {
		if set {
			selected++
		}
	}
	if selected != 1 {
		return errors.New("specify exactly one of --dump-json, --show, --write-reference, or --check-reference")
	}
	entries, err := dispatch.CanonicalCatalog()
	if err != nil {
		return fmt.Errorf("build canonical catalog: %w", err)
	}
	switch {
	case *dumpJSON != "":
		return writeDumpJSON(*dumpJSON, entries)
	case *showTool != "":
		return printToolCard(*showTool, *style, entries)
	case *writeRef:
		return syncReference(entries, true)
	default:
		return syncReference(entries, false)
	}
}

func writeDumpJSON(outPath string, entries []dispatch.CatalogEntry) error {
	payload := make(map[string]any, len(entries)+1)
	payload["categories"] = dispatch.CatalogCategories()
	for _, e := range entries {
		payload[e.Tool] = dumpToolCard{Category: e.Category, Default: e.Default, Quick: e.Quick, Rich: e.Rich}
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal catalog json: %w", err)
	}
	data = append(data, '\n')
	clean := filepath.Clean(outPath)
	if err := os.MkdirAll(filepath.Dir(clean), 0o750); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	// #nosec G304 -- outPath is an explicit CLI flag destination cleaned via filepath.Clean.
	if err := os.WriteFile(clean, data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", clean, err)
	}
	return nil
}

func printToolCard(tool, style string, entries []dispatch.CatalogEntry) error {
	for _, entry := range entries {
		if entry.Tool != tool {
			continue
		}
		cards := map[string]string{"default": entry.Default, "quick": entry.Quick, "rich": entry.Rich}
		card, ok := cards[strings.ToLower(strings.TrimSpace(style))]
		if !ok {
			return fmt.Errorf("invalid style %q: expected default, quick, or rich", style)
		}
		if _, err := fmt.Println(strings.TrimRight(card, "\n")); err != nil {
			return fmt.Errorf("print card: %w", err)
		}
		return nil
	}
	if card, err := dispatch.RenderExtraDocCard(tool, style); err == nil {
		if _, pErr := fmt.Println(strings.TrimRight(card, "\n")); pErr != nil {
			return fmt.Errorf("print card: %w", pErr)
		}
		return nil
	}
	return fmt.Errorf("unknown tool %q", tool)
}

func syncReference(entries []dispatch.CatalogEntry, write bool) error {
	raw, err := os.ReadFile(referencePath)
	if err != nil {
		return fmt.Errorf("read %s: %w", referencePath, err)
	}
	content := string(raw)
	expected, err := buildReferenceMarkdown(content, entries)
	if err != nil {
		return err
	}
	if write {
		cleanRef := filepath.Clean(referencePath)
		// #nosec G703 -- referencePath is a constant repository file path cleaned via filepath.Clean.
		if err := os.WriteFile(cleanRef, []byte(expected), 0o600); err != nil {
			return fmt.Errorf("write %s: %w", cleanRef, err)
		}
		return nil
	}
	if content == expected {
		return nil
	}
	var mismatched []string
	for _, entry := range entries {
		if !strings.Contains(content, formatDetailsBlock(&entry)) {
			mismatched = append(mismatched, entry.Tool)
		}
	}
	if len(mismatched) > 0 {
		return fmt.Errorf("%s has missing or outdated cards (%d): %s", referencePath, len(mismatched), strings.Join(mismatched, ", "))
	}
	return fmt.Errorf("%s formatting differs from deterministic output; run --write-reference", referencePath)
}

func buildReferenceMarkdown(src string, entries []dispatch.CatalogEntry) (string, error) {
	anchorIdx := strings.Index(src, contractAnchor)
	if anchorIdx < 0 {
		return "", fmt.Errorf("missing %q in %s", contractAnchor, referencePath)
	}
	byTool := make(map[string]dispatch.CatalogEntry, len(entries))
	for _, entry := range entries {
		byTool[entry.Tool] = entry
	}
	head := strings.TrimRight(src[:anchorIdx], "\n")
	tail := src[anchorIdx:]
	out, seen, err := rewriteCategorySections(strings.Split(head, "\n"), byTool)
	if err != nil {
		return "", err
	}
	if len(seen) != len(entries) {
		var missing []string
		for _, entry := range entries {
			if _, ok := seen[entry.Tool]; !ok {
				missing = append(missing, entry.Tool)
			}
		}
		return "", fmt.Errorf("tools missing from %s tables: %s", referencePath, strings.Join(missing, ", "))
	}
	return strings.Join(out, "\n") + "\n" + tail, nil
}

func rewriteCategorySections(lines []string, byTool map[string]dispatch.CatalogEntry) ([]string, map[string]struct{}, error) {
	out := make([]string, 0, len(lines)+len(byTool)*8)
	seen := make(map[string]struct{}, len(byTool))
	for i := 0; i < len(lines); i++ {
		if !strings.HasPrefix(lines[i], "### ") {
			out = append(out, lines[i])
			continue
		}
		out = append(out, lines[i])
		for i++; i < len(lines) && strings.TrimSpace(lines[i]) == ""; i++ {
			out = append(out, lines[i])
		}
		var tableTools []string
		for ; i < len(lines) && strings.HasPrefix(lines[i], "|"); i++ {
			out = append(out, lines[i])
			if tool := parseTableTool(lines[i]); tool != "" {
				tableTools = append(tableTools, tool)
			}
		}
		nextIdx, err := skipExistingDetails(lines, i)
		if err != nil {
			return nil, nil, err
		}
		i = nextIdx - 1
		for _, tool := range tableTools {
			entry, ok := byTool[tool]
			if !ok {
				return nil, nil, fmt.Errorf("tool %q in %s not found in CanonicalCatalog", tool, referencePath)
			}
			if _, dup := seen[tool]; dup {
				return nil, nil, fmt.Errorf("duplicate tool %q in %s", tool, referencePath)
			}
			seen[tool] = struct{}{}
			out = append(out, "", formatDetailsBlock(&entry))
		}
		out = append(out, "")
	}
	return out, seen, nil
}

func skipExistingDetails(lines []string, start int) (int, error) {
	i := start
	for ; i < len(lines) && !strings.HasPrefix(lines[i], "### "); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" {
			continue
		}
		if trimmed != "<details>" {
			return 0, fmt.Errorf("unexpected content outside <details> block at line %d: %s", i+1, lines[i])
		}
		for i < len(lines) && strings.TrimSpace(lines[i]) != "</details>" {
			i++
		}
		if i >= len(lines) {
			return 0, fmt.Errorf("unterminated <details> block starting at line %d", start+1)
		}
	}
	return i, nil
}

func parseTableTool(line string) string {
	if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "| `"); ok {
		if tool, _, found := strings.Cut(rest, "`"); found {
			return tool
		}
	}
	return ""
}

func formatDetailsBlock(entry *dispatch.CatalogEntry) string {
	card := strings.TrimRight(entry.Default, "\n")
	return fmt.Sprintf("<details>\n<summary>Sample Terminal Output — <code>%s</code></summary>\n\n```text\n%s\n```\n\n</details>", entry.Tool, card)
}
