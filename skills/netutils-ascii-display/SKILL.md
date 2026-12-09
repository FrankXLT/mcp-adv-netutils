---
name: netutils-ascii-display
description: Format, render, and present mcp-adv-netutils diagnostic output using deterministic ASCII/TUI styles (default, quick, rich, json), verbatim fenced text blocks, and render_run_digest (job_ids re-rendering + historical time-window auditing across the 38-tool v2.6.0 suite including geo_ping, iperf3_probe, and wan_speed_test).
---

# `netutils-ascii-display`

Operational playbook for rendering `mcp-adv-netutils` diagnostic results across all **38 MCP tools** (including Wave 2 `geo_ping`, `iperf3_probe`, and `wan_speed_test`) with deterministic column widths, clean mobile readability, and structured JSON fallback.

## Style Reference

Pass the `style` parameter on supported diagnostic recipes, Wave 2 probes (`geo_ping`, `iperf3_probe`, `wan_speed_test`), or `render_run_digest`:

| `style` | Width / Size | Layout | Intended Client |
| :--- | :--- | :--- | :--- |
| `default` | **72 cols exact** | Full-width continuous banner + continuous `═` divider (zero col-41 pipe), aligned status badges | Desktop chat, terminal logs |
| `quick` | **`<= 40` cols** | Borderless, non-clipping mobile wrapping, compact ranges & `job: <id> (<exp>)` footer | Mobile (`390px` viewport), narrow panes |
| `rich` | **76 cols exact** | Boxed TUI (`╔═...═╗` Unicode box frames), series-only `Trend:`/`Health:`/`Peak:` visuals | Wide terminals, incident reports |
| `json` | **`< 18.5 KB`** | Structured payload with `FAIL` and `WARN` entries sorted first | Programmatic pipelines, UI studio |

### Three-Tier ASCII Parity & Column Protection
- **`default` (`72` cols exact)**: Renders a full-width continuous banner with right-aligned status badge/duration and a continuous `72`-char `═` divider (zero column-41 `|` pipe), balanced 2-column metrics, and a full `job_id: <id>  |  expires_in: <exp>` footer.
- **`quick` (`<= 40` cols)**: Uses non-clipping multi-cell row wrapping (`  ` continuation lines instead of truncating values), compact subnet range formatting (e.g., `198.51.100.1–.254 (254)`), and a compact `job: <id> (<exp>)` footer.
- **`rich` (`76` cols exact)**: Wraps `72`-col inner content in Unicode double-line box frames (`╔═...═╗` / `╠═...═╣` / `╟─...─╢` / `╚═...═╝`).
- **Protected Numeric & Compact Verdict Columns**: Table sizing protects numeric metrics (timings, ports, hops, ratios) and compact verdicts (such as `valid (Nd)`, `expiring (Nd)`, `invalid (Nd)`, `expired`, `->`/`→`) from mid-value truncation, trimming only elastic columns (`Endpoint`, `URL`, `Target`, `Host`, `Detail`, `Issuer`, `Answer`, `Summary`).
- **Series-Only `rich` Visuals**: `Trend:`, `Health:`, `Peak:`, and `Legend:` rows are rendered strictly on multi-sample series (`>= 3` samples/states). Static or single-shot checks (`< 3` samples) render balanced 2-column metrics without hollow bars or unnecessary `Legend:` lines.
- **Website & TLS (`recipe_diff_http` / `tls_certificate_check`)**: Uses a unified 5-column terminal table (`Endpoint | Verdict | Phases | Total | Cert`) and a default **14-day TLS expiry warning floor** (`<= 14d` or `< min_tls_days` -> `[WARN] Cert Expiring Soon` with `"TLS certificate expires in Nd"`; automated 30–60d certificates report healthy).

### Sorting & Truncation Rules (`json`)
- Results are ordered by severity: `FAIL` -> `WARN` -> `OK` / `INFO`.
- Payload size is capped strictly below `18.5 KB` so tool outputs remain within MCP transport and context budgets (especially for multi-interval `iperf3_probe`, multi-phase `wan_speed_test` sample arrays, and multi-region `geo_ping` probe lists). When trimming is required, healthy `OK` detail rows are compacted first while preserving all `FAIL` and `WARN` findings.

## Mandatory Verbatim Presentation Rule

Always wrap `default`, `quick`, and `rich` ASCII output verbatim inside a fenced `text` code block:

````markdown
```text
[paste exact tool output here without re-indenting or reflowing]
```
````

- **Never** wrap ASCII tables in proportional Markdown prose, blockquotes, or regular Markdown tables.
- **Never** add trailing spaces, re-wrap lines, or strip box-drawing characters.
- For `390px` mobile chats or tight notification cards, always choose `style: "quick"` so lines never exceed `40` columns.

## Re-Rendering Persisted Runs & Historical Window Digests (`render_run_digest`)

Use `render_run_digest` either to re-render stored `job_ids` (from `get_cron_status`, `get_job_report`, or a recipe/Wave 2 run) or to run **1-call historical time-window audits** without calling `get_job_report` per row:

- **Persisted Run Re-Rendering (`job_ids`)**: Pass stored `job_ids` to switch layouts cleanly:
  - **Mobile Triage** (`style: "quick"`, `<= 40` cols) for quick status checks on phones.
  - **Incident Review** (`style: "rich"`, `76` cols) for boxed hop ladders, latency histograms, throughput and lag under load (bufferbloat) summaries, and badge context.
  - **Automation / Diffing** (`style: "json"`, `< 18.5 KB`) for severity-sorted `FAIL`/`WARN` records.
- **Historical Time-Window Audits**: Pass `window` (`"1h"`, `"6h"`, `"24h"`, `"7d"`, `"30d"`), optional `since`/`until`, `target`, `tool_name`, `status`, `incidents_only`, and `limit` (default `25`, max `100`) to emit a **1-call severity-sorted digest + `window_summary` trend readout** (`< 18.5 KB` `json` or fixed `72c` `default` / `<= 40c` `quick` / `76c` `rich` ASCII).

## Quick Decision Checklist

- Is the user on mobile or asking for a quick summary? -> `style: "quick"` (`<= 40` cols).
- Standard desktop / agent summary? -> `style: "default"` (`72` cols).
- Deep path/sweep/throughput and lag under load (bufferbloat) review or archived postmortem? -> `style: "rich"` (`76` cols).
- Need machine-readable triage sorted by severity? -> `style: "json"` (`< 18.5 KB`).
