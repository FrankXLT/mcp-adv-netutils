#!/usr/bin/env python3
"""scripts/site_docs_compiler.py — Unified 10-Chapter OAW Docs Compiler."""
from __future__ import annotations

from datetime import datetime, timezone
import html
import json
from pathlib import Path
import re
from typing import Any

GROUPS = ["Getting Started", "Architecture and Studio", "Tools and Operations", "Workflows and Releases"]
_CORE_TOOLS = frozenset({
    "local_dns_query", "remote_dns_query", "whois_query", "resolve_hostname", "mac_vendor_lookup",
    "dns_reverse_batch", "ip_subnet_calc", "ping", "tls_certificate_check", "http_ping",
    "traceroute", "tcp_port_scan", "wol_wake", "network_info", "geo_ping",
})
_PROBE_TOOLS = frozenset({
    "arp_neighbor_sweep", "mtu_path_probe", "mtr_path_quality", "mdns_ssdp_discover",
    "split_dns_audit", "snmp_switch_port", "iperf3_probe", "wan_speed_test",
})
_RECIPE_TOOLS = frozenset({
    "recipe_diff_ping", "recipe_diff_dns", "recipe_diff_http", "recipe_diff_snapshot",
    "recipe_host_card", "recipe_lan_radar", "recipe_path_autopsy", "recipe_wake_verify",
})
_MANAGE_TOOLS = frozenset({
    "render_run_digest", "get_cron_status", "manage_cron_watchlist",
    "manage_saved_destinations", "get_job_report", "unlock_netutils", "lock_netutils",
})
_NON_READONLY = frozenset({
    "wol_wake", "recipe_wake_verify", "recipe_diff_snapshot", "manage_cron_watchlist",
    "manage_saved_destinations", "unlock_netutils", "lock_netutils", "iperf3_probe", "wan_speed_test",
})
_TOOL_LAYERS = {
    "mac_vendor_lookup": "L2", "wol_wake": "L2", "arp_neighbor_sweep": "L2", "snmp_switch_port": "L2",
    "network_info": "L2/L3", "ping": "L3", "traceroute": "L3", "ip_subnet_calc": "L3",
    "mtu_path_probe": "L3", "mtr_path_quality": "L3", "geo_ping": "L3/L7",
    "tcp_port_scan": "L4", "iperf3_probe": "L4", "wan_speed_test": "L4/L7",
}
_HEADING_RE = re.compile(r"^(#{1,4})\s+(.*?)\s*#*\s*$")
_FENCE_RE = re.compile(r"^```([A-Za-z0-9_+-]*)\s*$")
_UL_RE = re.compile(r"^(\s*)[-*+]\s+(.*)$")
_OL_RE = re.compile(r"^(\s*)\d+\.\s+(.*)$")
_CALLOUT_RE = re.compile(r"^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*(.*)$", re.I)
_RFC1918_RE = re.compile(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?:/\d{1,2})?\b")
_LAN_RE = re.compile(r"(?<![a-z0-9-])([a-z0-9-]*)\.lan(?!\.example\b)\b", re.I)

def _sanitize_public_text(text: str) -> str:
    """Scrub private LAN ranges, .lan hostnames, personal domains, and disallowed labels."""
    out = (text or "").replace("192.168.1.0/24", "192.0.2.0/24").replace("192.168.1.105", "192.0.2.105")
    out = out.replace("192.168.1.1", "192.0.2.1").replace("192.168.0.0/16", "RFC1918 private subnets")
    out = out.replace("10.0.0.0/8", "RFC1918 Class-A subnets").replace("172.16.0.0/12", "RFC1918 Class-B subnets")
    out = _RFC1918_RE.sub("198.51.100.1", out)
    out = _LAN_RE.sub(lambda m: f"{m.group(1)}.internal" if m.group(1) else "local-only", out)
    out = re.sub(r"serenitycreek\.net", "example.net", out, flags=re.I)
    out = re.sub(r"\bQuiet\s+UI\b", "OAW Design", out, flags=re.I)
    out = re.sub(r"\bOperator\s+Studio\b", "Network Studio", out)
    return re.sub(r"\bplain[\s-]+english\b", "everyday", out, flags=re.I)

def _esc(text: str, quote: bool = False) -> str:
    return html.escape(_sanitize_public_text(text), quote=quote)

def _strip_html(raw_html: str) -> str:
    no_svg = re.sub(r"<svg[\s\S]*?</svg>", " ", raw_html or "")
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", no_svg))).strip()

def _slugify(text: str, used_ids: set[str]) -> str:
    clean = re.sub(r"`([^`]*)`", r"\1", re.sub(r"<[^>]+>", "", text))
    base = re.sub(r"[^a-z0-9]+", "-", clean.lower()).strip("-") or "section"
    cand, idx = base, 2
    while cand in used_ids:
        cand, idx = f"{base}-{idx}", idx + 1
    used_ids.add(cand)
    return cand

def _render_inline(text: str) -> str:
    """Render inline Markdown code, links, and emphasis without raw HTML passthrough."""
    codes, links = [], []
    safe = _sanitize_public_text(text)
    safe = re.sub(r"`([^`\n]+)`", lambda m: codes.append(f"<code>{html.escape(m.group(1), quote=False)}</code>") or f"\x00C{len(codes)-1}\x00", safe)
    safe = html.escape(safe, quote=False)
    emph = lambda s: re.sub(r"(?<!\*)\*([^\n*]+?)\*(?!\*)", r"<em>\1</em>", re.sub(r"\*\*([^\n*]+?)\*\*", r"<strong>\1</strong>", s))

    def _link(m: re.Match[str]) -> str:
        href = html.unescape(m.group(2)).strip()
        href = {"SECURITY.md": "#ch-security", "./SECURITY.md": "#ch-security", "docs/WORKFLOWS.md": "#ch-workflows",
                "./docs/WORKFLOWS.md": "#ch-workflows", "README.md": "#ch-overview", "./README.md": "#ch-overview"}.get(href, href)
        if href.startswith(("skills/", "LICENSE", "ROADMAP.md", "watchlist.yaml")):
            href = f"https://github.com/FrankXLT/mcp-adv-netutils/blob/main/{href}"
        ext = ' rel="noopener noreferrer"' if href.startswith("http") else ""
        links.append(f'<a href="{html.escape(href, quote=True)}"{ext}>{emph(m.group(1))}</a>')
        return f"\x00L{len(links)-1}\x00"

    safe = emph(re.sub(r"\[([^\]]+)\]\(([^)]+)\)", _link, safe))
    safe = re.sub(r"\x00L(\d+)\x00", lambda m: links[int(m.group(1))], safe)
    return re.sub(r"\x00C(\d+)\x00", lambda m: codes[int(m.group(1))], safe)

def _split_row(line: str) -> list[str]:
    return [c.replace(r"\|", "|").strip() for c in re.split(r"(?<!\\)\|", line.strip().removeprefix("|").removesuffix("|"))]

def _is_table_sep(line: str) -> bool:
    cells = _split_row(line)
    return bool(cells) and all(re.fullmatch(r":?-{3,}:?", c.strip()) for c in cells)

def _parse_list(lines: list[str], i: int) -> tuple[str, int]:
    """Parse ordered/unordered lists, keeping nested sub-lists and indented continuations inside <li>."""
    ordered = _OL_RE.match(lines[i]) is not None
    pat, indent, items = (_OL_RE if ordered else _UL_RE), len(lines[i]) - len(lines[i].lstrip()), []
    while i < len(lines) and (m := pat.match(lines[i])) and len(m.group(1)) == indent:
        body, i = [_render_inline(m.group(2))], i + 1
        while i < len(lines):
            if (sm := _UL_RE.match(lines[i]) or _OL_RE.match(lines[i])) and len(sm.group(1)) > indent:
                sub, i = _parse_list(lines, i)
                body.append(sub)
            elif re.match(r"^\s{2,}\S", lines[i]) and not lines[i].lstrip().startswith((">", "#", "```")):
                body, i = [*body, " ", _render_inline(lines[i].strip())], i + 1
            else:
                break
        items.append(f"<li>{''.join(body)}</li>")
    return f"<{'ol' if ordered else 'ul'}>{''.join(items)}</{'ol' if ordered else 'ul'}>", i

def _md_to_html(md_text: str, used_ids: set[str], heading_shift: int = 0) -> str:
    """Compile GFM subset (headings, lists, tables, code, blockquotes) with zero <hr> tags."""
    lines = re.sub(r"<!--[\s\S]*?-->", "", md_text.replace("\r\n", "\n")).splitlines()
    out, i = [], 0
    while i < len(lines):
        raw, s = lines[i], lines[i].strip()
        if not s or re.fullmatch(r"[-*_]{3,}", s):
            i += 1
        elif (fm := _FENCE_RE.match(s)):
            lang, buf, i = fm.group(1), [], i + 1
            while i < len(lines) and lines[i].strip() != "```":
                buf.append(lines[i])
                i += 1
            i += 1
            cls = f' class="language-{_esc(lang, True)}"' if lang else ""
            out.append(f"<pre><code{cls}>{_esc(chr(10).join(buf))}</code></pre>")
        elif (hm := _HEADING_RE.match(raw)):
            lvl = max(2, min(4, len(hm.group(1)) + heading_shift))
            out.append(f'<h{lvl} id="{_slugify(hm.group(2), used_ids)}">{_render_inline(hm.group(2))}</h{lvl}>')
            i += 1
        elif i + 1 < len(lines) and "|" in raw and _is_table_sep(lines[i + 1]):
            headers, rows, i = _split_row(raw), [], i + 2
            while i < len(lines) and "|" in lines[i] and lines[i].strip():
                rows.append(_split_row(lines[i]))
                i += 1
            ths = "".join(f"<th>{_render_inline(h)}</th>" for h in headers)
            trs = ["<tr>" + "".join(f"<td>{_render_inline(c)}</td>" for c in (r + [""] * len(headers))[:len(headers)]) + "</tr>" for r in rows]
            out.append(f'<div class="doc-table-wrap"><table><thead><tr>{ths}</tr></thead><tbody>{"".join(trs)}</tbody></table></div>')
        elif raw.lstrip().startswith(">"):
            ql = []
            while i < len(lines) and lines[i].lstrip().startswith(">"):
                ql.append(re.sub(r"^\s*>\s?", "", lines[i]))
                i += 1
            tone = ""
            if ql and (cm := _CALLOUT_RE.match(ql[0].strip())):
                tone, ql[0] = f' class="docs-callout" data-tone="{cm.group(1).lower()}"', cm.group(2).strip()
            out.append(f"<blockquote{tone}>{''.join(f'<p>{_render_inline(p)}</p>' for p in chr(10).join(ql).split(chr(10)*2) if p.strip())}</blockquote>")
        elif _UL_RE.match(raw) or _OL_RE.match(raw):
            list_html, i = _parse_list(lines, i)
            out.append(list_html)
        else:
            pl, i = [s], i + 1
            while i < len(lines) and lines[i].strip() and not _HEADING_RE.match(lines[i]) and not _FENCE_RE.match(lines[i].strip()) and not _UL_RE.match(lines[i]) and not _OL_RE.match(lines[i]) and not re.fullmatch(r"[-*_]{3,}", lines[i].strip()):
                if i + 1 < len(lines) and "|" in lines[i] and _is_table_sep(lines[i + 1]):
                    break
                pl.append(lines[i].strip())
                i += 1
            out.append(f"<p>{_render_inline(' '.join(pl))}</p>")
    return "\n".join(out)

def extract_studio_views(repo_root: Path) -> list[dict[str, Any]]:
    """Parse `internal/webui/assets/studio_rail.js` for the 20 Studio views across 5 groups."""
    js_path = repo_root / "internal" / "webui" / "assets" / "studio_rail.js"
    m = re.search(r"const\s+TOOLS\s*=\s*\[([\s\S]*?)\];", js_path.read_text(encoding="utf-8"))
    if not m:
        raise RuntimeError(f"Could not locate TOOLS array in {js_path}")
    views: list[dict[str, Any]] = []
    for blk in re.findall(r"\{\s*id:\s*\"[^\"]+\"[\s\S]*?modes:\s*\[[\s\S]*?\]\s*\}", m.group(1)):
        f = lambda k: _sanitize_public_text(fm.group(1)) if (fm := re.search(rf'\b{k}:\s*"([^"]*)"', blk)) else ""
        modes = [{"value": mv, "label": ml} for mv, ml in re.findall(r'value:\s*"([^"]+)",\s*label:\s*"([^"]+)"', blk)]
        views.append({
            "id": f("id"), "label": f("label"), "group": f("group"), "mcpTool": f("mcpTool"),
            "defaultTarget": f("defaultTarget"), "targetHint": f("targetHint"), "runButtonLabel": f("runButtonLabel"),
            "supportsChart": "supportsChart: true" in blk, "hasCommandBar": "hasCommandBar: true" in blk, "modes": modes,
        })
    return views

def _tool_category(name: str) -> tuple[str, str]:
    if name in _CORE_TOOLS:
        return "Core & Utility", "core"
    if name in _PROBE_TOOLS:
        return "Active Probes", "probes"
    if name in _RECIPE_TOOLS:
        return "Diagnostic Recipes", "recipes"
    return ("Digest, Cron, Destinations & Deadbolt", "manage") if name in _MANAGE_TOOLS else ("Core & Utility", "core")

def extract_mcp_tools(repo_root: Path) -> list[dict[str, Any]]:
    """Parse `internal/server/toolspecs.go` for all 38 MCP tools, categories, and readOnly flags."""
    src = (repo_root / "internal" / "server" / "toolspecs.go").read_text(encoding="utf-8")
    tools: list[dict[str, Any]] = []
    gated = {"iperf3_probe", "wan_speed_test", "manage_cron_watchlist", "manage_saved_destinations", "wol_wake", "recipe_wake_verify"}
    for name, desc in re.findall(r'new(?:DNSQuery)?Tool\(\s*"([^"]+)"\s*,\s*"([^"]+)"', src):
        category, slug = _tool_category(name)
        tools.append({
            "name": name, "description": _sanitize_public_text(desc), "category": category, "groupSlug": slug,
            "layer": _TOOL_LAYERS.get(name, "Control" if slug == "manage" else "L7"),
            "readOnly": name not in _NON_READONLY, "deadboltGated": name in gated,
        })
    return tools

def _make_chapter(
    cid: str, num: int, group: str, title: str, short_title: str,
    summary: str, html_str: str, keywords: list[str],
) -> dict[str, Any]:
    clean_html = _sanitize_public_text(html_str)
    subs = [{"id": m.group(1), "title": t} for m in re.finditer(r'<h2\s+id="([^"]+)">([\s\S]*?)</h2>', clean_html) if (t := _strip_html(m.group(2)))]
    return {
        "id": cid, "num": num, "group": group, "title": title, "shortTitle": short_title,
        "kicker": f"{num:02d} · {group}", "summary": _sanitize_public_text(summary),
        "subsections": subs, "html": clean_html, "keywords": keywords, "searchText": _strip_html(clean_html),
    }

def _md_section(md: str, heading_prefix: str) -> str:
    m = re.search(rf"(?m)^{re.escape(heading_prefix)}[^\n]*\n([\s\S]*?)(?=^## |\Z)", md)
    return m.group(1).strip() if m else ""

def _build_overview_chapter(readme: str, counts: dict[str, int], used_ids: set[str]) -> dict[str, Any]:
    cards = (
        f'<div class="doc-cards">'
        f'<div class="doc-card"><strong>{counts["mcpTools"]} MCP Tools</strong><span>Core, Active Probes, Recipes, and Cron/Deadbolt controls</span></div>'
        f'<div class="doc-card"><strong>{counts["studioViews"]} Studio Views</strong><span>Adaptive Left Tool Rail across 5 operational groups</span></div>'
        f'<div class="doc-card"><strong>{counts["diagnosticRecipes"]} Diagnostic Recipes</strong><span>Multi-probe differential ladders and host dossiers</span></div>'
        f'<div class="doc-card"><strong>{counts["bundledSkills"]} Bundled Skills</strong><span>Ready-to-use agent playbooks in skills/</span></div></div>'
    )
    body = (
        '<h2 id="ov-capabilities">Platform Capabilities</h2>'
        '<p><strong>Advanced Network Utilities</strong> (<code>mcp-adv-netutils</code>) is a pure-Go (<code>CGO_ENABLED=0</code>) '
        'Model Context Protocol (MCP) server, scheduled cron monitor, and embedded 4-theme Network Studio (<code>/web</code>) '
        'engineered for Layer 1–Layer 7 diagnostics across home labs, multi-VLAN infrastructure, and container hosts.</p>'
        f'{cards}<h2 id="ov-highlights">v2.4.0 Highlights</h2>{_md_to_html(_md_section(readme, "## What\'s New in v2.4.0"), used_ids)}'
    )
    return _make_chapter(
        "ch-overview", 1, GROUPS[0], "Project Overview", "Overview",
        "Capabilities summary, key platform metrics, and v2.4.0 highlights across MCP, Cron Watcher, and Network Studio.",
        body, ["overview", "v2.4.0", "geo_ping", "iperf3_probe", "wan_speed_test", "studio", "38 tools"],
    )

def _build_quickstart_chapter(readme: str, used_ids: set[str]) -> dict[str, Any]:
    clients_md = (
        "### Client Setup (Gemini CLI, Antigravity, Claude Desktop / Code)\n\n"
        "- **Gemini CLI & Antigravity (`settings.json` / `mcp_config.json`)**: Connect via local `--stdio` or LAN Streamable HTTP (`/lan/{LAN_MCP_TOKEN}/mcp`).\n"
        "- **Claude Desktop / Claude Code**: Configure `command: \"docker\"` with `run -i --rm ghcr.io/frankxlt/mcp-adv-netutils:latest --stdio`, or point remote clients to `/{PATH_SECRET}/mcp`.\n"
        "- **Binary Build**: `CGO_ENABLED=0 go build -ldflags=\"-s -w\" -o mcp-adv-netutils .`\n"
    )
    body = _md_to_html(_md_section(readme, "## Deployment & Setup") + "\n\n" + clients_md, used_ids, heading_shift=-1)
    return _make_chapter(
        "ch-quickstart", 2, GROUPS[0], "Quickstart and Setup Guide", "Quickstart & Setup",
        "Docker Compose and Go binary installation, stdio vs Streamable HTTP/SSE doorways, and MCP client configuration.",
        body, ["quickstart", "docker", "compose", "stdio", "http", "sse", "gemini", "antigravity", "claude"],
    )

def _build_glossary_chapter(workflows_md: str) -> dict[str, Any]:
    raw = _md_section(workflows_md, "## Common Terms Glossary")
    cards = [f'<div class="doc-card"><dt>{_render_inline(m.group(1).strip())}</dt><dd>{_render_inline(m.group(2).strip())}</dd></div>'
             for m in re.finditer(r"^\s*-\s+\*\*([^*]+)\*\*:\s*(.+)$", raw, re.M)]
    return _make_chapter(
        "ch-glossary", 3, GROUPS[0], "Common Terms", "Common Terms",
        "Shared definitions for Diagnostic Recipes, Three-Tier ASCII Styles, Saved Destinations, Deadbolt, and Network Studio.",
        f'<h2 id="glossary-terms">Operational Terminology</h2><dl class="doc-cards">{"".join(cards)}</dl>',
        ["glossary", "terms", "deadbolt", "two-doorway", "saved destinations", "hysteresis", "studio"],
    )

def _build_arch_svg() -> str:
    boxes = [
        (18, 52, 178, 110, "--bg-elevated", "--border-strong", "Client & Operator", ["Remote Browser /web", "IDE & CLI (--stdio)", "LAN /sse & /lan/..."]),
        (18, 184, 178, 110, "--bg-elevated", "--status-ok", "Cron & Watchlist", ["watchlist.yaml", "robfig/cron/v3", "2-Tick Hysteresis"]),
        (226, 52, 186, 110, "--bg-surface", "--accent-primary", "Two-Doorway Router", ["/{PATH_SECRET}/mcp", "/lan/{TOKEN}/mcp", "Origin & Host Guard"]),
        (226, 184, 186, 110, "--bg-surface", "--status-warn", "Deadbolt & Guard", ["PASS_HASH (30m TTL)", "TargetGuard CIDR", "169.254/16 Block"]),
        (442, 52, 196, 242, "--bg-elevated", "--accent-primary", "38 Probe Engines", ["15 Core & Utility", "8 Active L2-L7 Probes", "8 Diagnostic Recipes", "7 Cron / Dest / Auth", "3-Tier ASCII + ECharts"]),
        (668, 52, 194, 242, "--bg-surface", "--status-ok", "WAL SQLite Archive", ["netutils_jobs.db", "30-Day Job Retention", "lan_devices Ledger", "cron_incidents Log", "saved_destinations"]),
    ]
    arrows = [(196, 107, 224, 107, "p"), (319, 162, 319, 182, "w"), (196, 239, 224, 239, "ok"), (412, 107, 440, 107, "p"), (412, 239, 440, 239, "w"), (638, 173, 666, 173, "ok")]
    cmap = {"p": "--accent-primary", "ok": "--status-ok", "w": "--status-warn"}
    defs = "".join(f'<marker id="arch-{k}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 1 1 L 9 5 L 1 9 z" fill="var({v})" /></marker>' for k, v in cmap.items())
    parts = [
        '<svg class="doc-arch-svg" viewBox="0 0 880 330" width="100%" role="img" aria-label="Client and Operator through Two-Doorway Router, Deadbolt and TargetGuard, 38 Probe Engines, to WAL SQLite netutils_jobs.db and Cron Watchlist" xmlns="http://www.w3.org/2000/svg">',
        f'<defs>{defs}</defs><rect x="2" y="2" width="876" height="326" rx="10" fill="var(--bg-surface)" stroke="var(--border-strong)" stroke-width="1.5" />',
        '<rect x="2" y="2" width="876" height="4" rx="2" fill="var(--accent-primary)" />',
        '<text class="arch-title" x="20" y="32" font-family="sans-serif" font-size="13" font-weight="700" fill="var(--text-primary)">Advanced Network Utilities — Request, Guard, Probe &amp; Archive Flow</text>',
    ]
    for x, y, w, h, fv, sv, title, lines in boxes:
        parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="var({fv})" stroke="var({sv})" stroke-width="1.5" />')
        parts.append(f'<text class="arch-title" x="{x+14}" y="{y+24}" font-family="sans-serif" font-size="12" font-weight="700" fill="var(--text-primary)">{_esc(title)}</text>')
        parts.extend(f'<text class="arch-sub" x="{x+14}" y="{y+46+idx*22}" font-family="monospace" font-size="10.5" fill="var(--text-secondary)">{_esc(ln)}</text>' for idx, ln in enumerate(lines))
    parts.extend(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="var({cmap[k]})" stroke-width="1.8" marker-end="url(#arch-{k})" />' for x1, y1, x2, y2, k in arrows)
    return "".join(parts) + "</svg>"

def _build_architecture_chapter() -> dict[str, Any]:
    html_str = "\n".join([
        '<h2 id="arch-doorways">Two-Doorway Server</h2>',
        '<p>Transport listeners split remote browser/MCP traffic from local LAN traffic: remote callers connect via <code>/{PATH_SECRET}/mcp</code> and <code>/web</code>, while local IDE and LAN clients use <code>/lan/{LAN_MCP_TOKEN}/mcp</code>, legacy <code>/sse</code>, or container <code>--stdio</code>.</p>',
        '<h2 id="arch-deadbolt">Thirty-Minute Passphrase Deadbolt &amp; TargetGuard</h2>',
        '<p>State-changing tools and high-load probes (<code>iperf3_probe</code>, <code>wan_speed_test</code>) fail closed until unlocked for 30 minutes via voice-normalized SHA-256 <code>PASS_HASH</code> verification using <code>crypto/subtle.ConstantTimeCompare</code>. Every hostname and IP passes through central <code>TargetGuard</code> CIDR filtering with an unconditional <code>169.254.0.0/16</code> metadata block.</p>',
        '<h2 id="arch-sqlite">WAL SQLite &amp; Cron Watchlist</h2>',
        '<p>Pure-Go <code>modernc.org/sqlite</code> persists every job run, <code>lan_devices</code> discovery timestamp, <code>saved_destinations</code> bookmark, and <code>cron_incidents</code> state transition in <code>netutils_jobs.db</code> with 30-day TTL pruning and <code>robfig/cron/v3</code> watchlist execution.</p>',
        '<h2 id="arch-diagram">Architecture Diagram</h2>',
        f'<figure class="doc-diagram-frame"><div class="doc-diagram-scroll">{_build_arch_svg()}</div><figcaption>Client/Operator &rarr; Doorways &rarr; Deadbolt/TargetGuard &rarr; 38 Probe Engines &rarr; WAL SQLite Archive &amp; Cron Watchlist</figcaption></figure>',
    ])
    return _make_chapter(
        "ch-architecture", 4, GROUPS[1], "Architecture and Data Flow", "Architecture",
        "Two-Doorway transport isolation, 30-minute Passphrase Deadbolt, TargetGuard CIDR filtering, and WAL SQLite pipeline.",
        html_str, ["architecture", "doorways", "deadbolt", "targetguard", "sqlite", "wal", "watchlist", "svg"],
    )

def _build_studio_chapter(studio_views: list[dict[str, Any]]) -> dict[str, Any]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for v in studio_views:
        grouped.setdefault(v["group"], []).append(v)
    rows = [
        f"<tr><td><strong>{_esc(grp)}</strong></td><td>{_esc(v['label'])} (<code>{_esc(v['id'])}</code>)</td>"
        f"<td><code>{_esc(v['mcpTool'])}</code></td><td>{_esc(', '.join(m['label'] for m in v['modes']))}</td><td>{_esc(v['targetHint'])}</td></tr>"
        for grp, items in grouped.items() for v in items
    ]
    shots = [
        ("../assets/studio-info-desktop.png", 2880, 1800, "1440x900@2x Info 32x8 tonal LED strip + vector path", "../demo/#tool=info"),
        ("../assets/studio-speed-trace-composite.png", 2880, 2232, "1440px WAN Speed bufferbloat + Traceroute inline whiskers", "../demo/#tool=wan-speed"),
        ("../assets/studio-foldable-mobile.png", 1362, 1086, "900px foldable Watcher + 390px mobile Info views", "../demo/#tool=watcher"),
    ]
    figs = "".join(
        f'<figure class="doc-figure-card"><a href="{_esc(href, True)}"><img src="{_esc(src, True)}" width="{w}" height="{h}" alt="{_esc(cap, True)}" loading="lazy" decoding="async" /></a>'
        f'<figcaption>{_esc(cap)} <a href="{_esc(href, True)}">Open Interactive View</a></figcaption></figure>'
        for src, w, h, cap, href in shots
    )
    html_str = (
        '<h2 id="studio-themes">OAW Themes &amp; Density</h2>'
        '<p>Network Studio (<code>/web</code>) ships with 4 synchronized design themes (<code>Pure White</code>, <code>Warm Paper</code>, <code>Dark</code>, <code>Dark Paper</code>) and <code>D2</code> Comfortable / <code>D3</code> Compact density modes inside a <code>100dvh</code> Master-Detail Split workbench.</p>'
        f'<h2 id="studio-views">All {len(studio_views)} Studio Views Across {len(grouped)} Rail Groups</h2>'
        f'<div class="doc-table-wrap"><table><thead><tr><th>Group</th><th>View</th><th>MCP Tool</th><th>Modes</th><th>Purpose</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
        f'<h2 id="studio-screenshots">Studio Viewport Captures</h2><div class="doc-section">{figs}</div>'
    )
    return _make_chapter(
        "ch-studio", 5, GROUPS[1], "Network Studio and Visuals", "Network Studio",
        "Complete guide to the 20-view Left Tool Rail, 4 synchronized design themes, D2/D3 density, ECharts waveforms, and viewport captures.",
        html_str, ["studio", "web", "themes", "d2", "d3", "echarts", "info", "watcher", "wan-speed", "screenshots"],
    )

def _parse_skills(repo_root: Path) -> list[dict[str, str]]:
    skills = []
    for sk_path in sorted((repo_root / "skills").glob("*/SKILL.md")):
        raw = sk_path.read_text(encoding="utf-8")
        fm = re.match(r"^---\s*\n([\s\S]*?)\n---\s*\n", raw)
        meta = {k.strip(): v.strip().strip("\"'") for line in (fm.group(1).splitlines() if fm else []) if ":" in line for k, v in [line.split(":", 1)]}
        skills.append({
            "name": meta.get("name", sk_path.parent.name),
            "description": _sanitize_public_text(meta.get("description", "")),
            "path": sk_path.relative_to(repo_root).as_posix(),
        })
    return skills

def _build_tools_chapter(mcp_tools: list[dict[str, Any]], repo_root: Path) -> dict[str, Any]:
    tool_cards = [
        f'<article class="doc-tool-card" data-tool-group="{_esc(t["groupSlug"], True)}" data-tool-name="{_esc(t["name"], True)}">'
        f'<h3><code>{_esc(t["name"])}</code></h3><p class="doc-tool-meta"><span>{_esc(t["category"])}</span> &middot; <span>{_esc(t["layer"])}</span> &middot; '
        f'<span>{"Read-only" if t["readOnly"] else "Deadbolt / Action"}</span></p><p>{_esc(t["description"])}</p></article>'
        for t in mcp_tools
    ]
    recipe_rows = "".join(f'<tr><td><code>{_esc(t["name"])}</code></td><td>{_esc(t["description"])}</td></tr>' for t in mcp_tools if t["groupSlug"] == "recipes")
    skills_rows = "".join(f'<tr><td><code>{_esc(s["name"])}</code></td><td>{_esc(s["description"])}</td><td><code>{_esc(s["path"])}</code></td></tr>' for s in _parse_skills(repo_root))
    html_str = (
        '<h2 id="tools-catalog">Interactive 38-Tool Catalog</h2><div id="docsToolFilterBar"></div>'
        f'<div id="docsToolGrid" class="doc-tool-grid">{"".join(tool_cards)}</div>'
        '<h2 id="tools-ascii-styles">Three-Tier ASCII Styles</h2>'
        '<div class="doc-table-wrap"><table><thead><tr><th>Style</th><th>Width / Budget</th><th>Best For</th></tr></thead><tbody>'
        '<tr><td><code>default</code></td><td>72 columns exact</td><td>Desktop chat, IDE terminals, and unfolded tablets</td></tr>'
        '<tr><td><code>quick</code> / <code>compact</code></td><td>&le; 40 columns (compact 30-col mobile tier)</td><td>Folded phones (390px) with zero line wrapping</td></tr>'
        '<tr><td><code>rich</code></td><td>76 columns boxed TUI</td><td>Wide terminals with hop ladders and sparklines</td></tr>'
        '<tr><td><code>json</code> (<code>summary</code>)</td><td>&lt; 18.5 KB wire cap</td><td>Structured diffs with FAIL/WARN rows sorted first</td></tr></tbody></table></div>'
        f'<h2 id="tools-recipes">Diagnostic Recipes</h2><div class="doc-table-wrap"><table><thead><tr><th>Recipe</th><th>Coordinated Diagnostic Scope</th></tr></thead><tbody>{recipe_rows}</tbody></table></div>'
        f'<h2 id="tools-skills">Bundled Agent Skills</h2><div class="doc-table-wrap"><table><thead><tr><th>Skill</th><th>Operational Focus</th><th>Source</th></tr></thead><tbody>{skills_rows}</tbody></table></div>'
    )
    return _make_chapter(
        "ch-tools", 6, GROUPS[2], "All 38 Diagnostic Tools, Recipes and Bundled Skills", "38 Tools & Skills",
        "Filterable catalog of all 38 MCP tools, Three-Tier ASCII formatting tiers, 8 Diagnostic Recipes, and 5 bundled skills.",
        html_str, ["tools", "38", "recipes", "skills", "ascii", "default", "compact", "summary", "json"],
    )

def _build_watcher_chapter() -> dict[str, Any]:
    html_str = "\n".join([
        '<h2 id="watcher-grouping">Node-Grouped Watchlist &amp; Assertions</h2>',
        '<p><code>watchlist.yaml</code> entries and synced <code>saved_destinations</code> (<code>dest_&lt;id&gt;</code>) group checks by server or site <code>node</code>. HTTP targets support strict assertions: <code>http_method</code>, <code>expected_status</code>, <code>min_tls_days</code>, <code>body_contains</code>, and <code>body_regex</code>, plus latency tracking across <code>24h</code>, <code>7d</code>, and <code>30d</code> timelines. Heavy bandwidth checks (<code>iperf3_probe</code>, <code>wan_speed_test</code>) are rejected from cron unless <code>allow_cron: true</code> is set.</p>',
        '<h2 id="watcher-hysteresis">Alerts After 2 Failed Checks</h2>',
        '<p>Alert hysteresis requires at least <code>2</code> consecutive non-OK ticks before flipping alert states, preventing transient single-packet jitter from firing false alarms. Every state transition (<code>OK &rarr; WARN</code>, <code>WARN &rarr; OK (Recovered)</code>) is recorded in SQLite <code>cron_incidents</code> and surfaced in <code>get_cron_status</code> and Watcher&apos;s Incident Log.</p>',
        '<h2 id="watcher-archive">30-Day Retained Archive &amp; LAN Device Ledger</h2>',
        '<p><code>netutils_jobs.db</code> opens readers with <code>?mode=ro</code> under WAL mode, retains manual and incident runs for <code>30d</code> (re-pullable via <code>get_job_report</code> and <code>render_run_digest</code>), down-ages healthy <code>*/5m</code> ticks across <code>7d &rarr; 30d</code>, reclaims space via an hourly TTL reaper + <code>PRAGMA incremental_vacuum</code> (capped by <code>--max-store-mb 256</code>), and tracks persistent <code>first_seen</code> / <code>last_seen</code> endpoints in the <code>lan_devices</code> LAN Device Ledger.</p>',
    ])
    return _make_chapter(
        "ch-watcher", 7, GROUPS[2], "Node-Grouped Watcher, HTTP Assertions and 30-Day Archive", "Watcher & Archive",
        "Watchlist node grouping, HTTP/TLS/body assertions, 2-check hysteresis, cron_incidents, and 30-day SQLite retention.",
        html_str, ["watcher", "watchlist.yaml", "assertions", "hysteresis", "archive", "sqlite", "lan_devices", "30-day"],
    )

def _build_security_chapter(repo_root: Path, used_ids: set[str]) -> dict[str, Any]:
    sec_path = repo_root / "SECURITY.md"
    sec_md = re.sub(r"^#\s+[^\n]+\n+", "", sec_path.read_text(encoding="utf-8")) if sec_path.is_file() else ""
    bind_html = (
        '<h2 id="sec-bind-modes">Bind Modes &amp; Runtime Hardening</h2>'
        '<p>Configure listener exposure via bind flags (<code>local</code>, <code>lan</code>, or <code>all</code> via <code>--http-addr</code>) paired with <code>PATH_SECRET</code>, <code>LAN_MCP_TOKEN</code>, and <code>PASS_HASH</code>. Container images run as unprivileged <code>USER netutils</code> with minimal <code>cap_net_raw+ep</code> set via <code>RUN --mount=type=bind</code> and external <code>GET /healthz</code> probes.</p>'
    )
    return _make_chapter(
        "ch-security", 8, GROUPS[2], "Deployment and Two-Doorway Security", "Security & Deploy",
        "Bind modes, 30-minute Passphrase Deadbolt, Two-Doorway isolation, TargetGuard SSRF protection, and container hardening.",
        bind_html + "\n" + (_md_to_html(sec_md, used_ids) if sec_md else ""),
        ["security", "bind", "deadbolt", "pass_hash", "targetguard", "ssrf", "csrf", "dns rebinding", "cap_net_raw"],
    )

def _build_workflows_chapter(workflows_md: str, used_ids: set[str]) -> dict[str, Any]:
    matches = list(re.finditer(r"(?m)^##\s+Workflow\s+(\d+):\s*(.+)$", workflows_md))
    parts: list[str] = []
    for idx, m in enumerate(matches):
        wf_id = f"wf-{int(m.group(1)):02d}"
        used_ids.add(wf_id)
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(workflows_md)
        parts.extend([f'<h2 id="{wf_id}">{_render_inline(m.group(2).strip())}</h2>', _md_to_html(workflows_md[m.end():end].strip(), used_ids, heading_shift=1)])
    return _make_chapter(
        "ch-workflows", 9, GROUPS[3], "Workflows and Operational Baseline", "Workflows",
        "End-to-end operational workflows WF-01 through WF-08 covering triage, LAN radar, Network Studio, cron, and skills.",
        "\n".join(parts), ["workflows", "wf-01", "wf-02", "wf-03", "wf-04", "wf-05", "wf-06", "wf-07", "wf-08"],
    )

def _build_changelog_chapter(changelog_md: str, readme_md: str, used_ids: set[str]) -> dict[str, Any]:
    parts: list[str] = []
    if "[2.4.0]" not in changelog_md:
        used_ids.add("rel-2-4-0")
        parts.extend(['<h2 id="rel-2-4-0">v2.4.0</h2>', _md_to_html(_md_section(readme_md, "## What's New in v2.4.0"), used_ids, heading_shift=1)])
    matches = list(re.finditer(r"(?m)^##\s+\[([^\]]+)\](.*)$", changelog_md))
    for idx, m in enumerate(matches):
        ver, rest = m.group(1).strip(), m.group(2).strip()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(changelog_md)
        body = re.sub(r"(?m)^\[[^\]]+\]:\s*https?://.*$", "", changelog_md[m.end():end]).strip()
        if ver.lower() == "unreleased" and not body:
            continue
        rel_id = "rel-" + re.sub(r"[^a-z0-9]+", "-", ver.lower()).strip("-")
        used_ids.add(rel_id)
        heading = ver if ver.lower() == "unreleased" else f"v{ver} {rest}".strip()
        parts.extend([f'<h2 id="{rel_id}">{_esc(heading)}</h2>', _md_to_html(body, used_ids, heading_shift=1)])
    return _make_chapter(
        "ch-changelog", 10, GROUPS[3], "Changelog and Release History", "Changelog",
        "Release history from v2.0.0 through v2.4.0 documenting Auto HTTP+HTTPS, Host-First Combobox, Wave 2 diagnostics, and Network Studio.",
        "\n".join(parts), ["changelog", "releases", "2.4.0", "2.3.0", "2.2.1", "2.2.0", "2.1.0", "2.0.0"],
    )

def compile_docs_payload(repo_root: Path, studio_views: list[dict[str, Any]] | None = None, mcp_tools: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Compile the unified 10-chapter grouped OAW Docs payload from repository sources."""
    views = studio_views if studio_views is not None else extract_studio_views(repo_root)
    tools = mcp_tools if mcp_tools is not None else extract_mcp_tools(repo_root)
    readme = (repo_root / "README.md").read_text(encoding="utf-8")
    workflows = (repo_root / "docs" / "WORKFLOWS.md").read_text(encoding="utf-8")
    changelog = (repo_root / "CHANGELOG.md").read_text(encoding="utf-8")
    vm = re.search(r"v(\d+\.\d+\.\d+)", readme.splitlines()[0])
    counts = {
        "chapters": 10, "mcpTools": len(tools), "studioViews": len(views),
        "diagnosticRecipes": sum(1 for t in tools if t["groupSlug"] == "recipes"),
        "bundledSkills": len(list((repo_root / "skills").glob("*/SKILL.md"))),
    }
    used_ids: set[str] = {"docsToolFilterBar", "docsToolGrid"}
    chapters = [
        _build_overview_chapter(readme, counts, used_ids), _build_quickstart_chapter(readme, used_ids),
        _build_glossary_chapter(workflows), _build_architecture_chapter(), _build_studio_chapter(views),
        _build_tools_chapter(tools, repo_root), _build_watcher_chapter(), _build_security_chapter(repo_root, used_ids),
        _build_workflows_chapter(workflows, used_ids), _build_changelog_chapter(changelog, readme, used_ids),
    ]
    return {"version": vm.group(1) if vm else "2.4.0", "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "groups": list(GROUPS), "counts": counts, "chapters": chapters}

def write_docs_data_js(payload: dict[str, Any], out_path: Path) -> str:
    """Serialize compiled docs payload to `window.NETUTILS_DOCS_DATA = <json>;\\n`."""
    serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    js_text = f"window.NETUTILS_DOCS_DATA = {serialized};\n"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(js_text, encoding="utf-8")
    return js_text
