#!/usr/bin/env python3
"""scripts/site_docs_compiler.py — Four-Layer 9-Guide OAW Docs Compiler (v2.7.0)."""
from __future__ import annotations

from datetime import datetime, timezone
import html
import json
from pathlib import Path
import re
import struct
from typing import Any

GROUPS = ["Why & First Run", "Workflows", "Architecture", "Reference"]

CHAPTER_SPECS: list[tuple[str, int, str, str, str, str, list[str]]] = [
    ("doc-overview", 1, GROUPS[0], "docs/OVERVIEW.md", "Overview",
     "Problem space, MCP + Network Studio workflow, and core v2.7.0 capabilities including the 4-tab User Profile drawer and OAW Pulse Community Stats.",
     ["overview", "v2.7.0", "studio", "recipes", "38 tools", "mcp", "passkeys", "user profile", "community stats", "oaw pulse", "telemetry"]),
    ("doc-concepts", 2, GROUPS[0], "docs/CONCEPTS.md", "Use Cases & Concepts",
     "Auto (HTTP + HTTPS) redirects, Three-Tier ASCII, Saved Destinations, Passphrase & Passkey Unlock.",
     ["concepts", "auto", "ascii", "saved destinations", "passphrase unlock", "passkeys", "deadbolt", "watcher"]),
    ("doc-quickstart", 3, GROUPS[0], "docs/QUICKSTART.md", "Quickstart & Clients",
     "Run a container or pure-Go binary in two minutes and wire Claude, Gemini, Cursor, or VS Code.",
     ["quickstart", "docker", "stdio", "claude", "gemini", "cursor", "vscode", "pass_hash"]),
    ("doc-everyday-workflows", 4, GROUPS[1], "docs/EVERYDAY_WORKFLOWS.md", "Everyday Workflows",
     "Website/TLS redirects, Split-DNS audits, 4-stage ping ladders, LAN Radar, Path Quality & MTU, WAN Lag Under Load & Watcher.",
     ["workflows", "diff_http", "diff_dns", "diff_ping", "lan_radar", "wan_speed", "lag under load", "bufferbloat", "cron"]),
    ("doc-studio-tour", 5, GROUPS[1], "docs/STUDIO_TOUR.md", "Studio & Card Guide",
     "Annotated 1440px, 900px, and 390px Studio captures, User Profile Slide-Over Drawer (4-tab Settings, Security, About, Newsfeed), OAW Pulse Community Stats, ASCII tiers, and practical metric callouts.",
     ["studio", "screenshots", "foldable", "mobile", "user profile", "slide-over drawer", "settings", "security", "about", "newsfeed", "community stats", "update available", "practical action", "echart", "combobox"]),
    ("doc-architecture", 6, GROUPS[2], "docs/ARCHITECTURE.md", "Architecture & Security",
     "Two-Doorway transport isolation, One-Tap Passkeys, Trusted Local IPs, Manual Deadbolt Hold, SSRF TargetGuard, SQLite history store & Go layout.",
     ["architecture", "security", "two-doorway", "deadbolt", "manual deadbolt hold", "passkeys", "trusted local ips", "targetguard", "sqlite", "svg"]),
    ("doc-deployment", 7, GROUPS[3], "docs/DEPLOYMENT.md", "Deployment & Watcher",
     "Hardened Compose, reverse proxy routing, trusted IPs/proxies, setcap binary, watchlist.yaml assertions & triage.",
     ["deployment", "compose", "synology", "nginx", "trusted-ips", "trusted-proxies", "watchlist", "assertions", "troubleshooting"]),
    ("doc-reference", 8, GROUPS[3], "docs/REFERENCE.md", "Tools & Reference",
     "Complete 38-tool MCP catalog, Three-Tier ASCII limits, CLI flags, env vars, ports & 5 skills.",
     ["reference", "38 tools", "flags", "env", "ports", "skills", "roadmap", "parquet", "tailscale", "wireguard"]),
    ("doc-changelog", 9, GROUPS[3], "CHANGELOG.md", "Changelog",
     "Release history from v2.0.0 through v2.7.0 documenting the 4-tab User Profile Slide-Over Drawer, OAW Pulse Community Stats, opt-in Anonymous Telemetry, Passkeys, Trusted Local IPs, Manual Deadbolt Hold, Studio & 38 MCP tools.",
     ["changelog", "releases", "2.7.0", "2.6.0", "2.5.1", "2.5.0", "2.4.0", "2.3.0", "2.2.1", "2.2.0", "2.1.0", "2.0.0"]),
]

ALIASES: dict[str, str] = {
    "ch-overview": "doc-overview", "overview": "doc-overview",
    "ch-concepts": "doc-concepts", "ch-glossary": "doc-concepts", "concepts": "doc-concepts",
    "ch-quickstart": "doc-quickstart", "quickstart": "doc-quickstart",
    "ch-workflows": "doc-everyday-workflows", "ch-everyday-workflows": "doc-everyday-workflows",
    "ch-studio": "doc-studio-tour", "ch-studio-tour": "doc-studio-tour",
    "ch-architecture": "doc-architecture", "ch-security": "doc-architecture",
    "ch-deployment": "doc-deployment", "ch-watcher": "doc-deployment",
    "ch-tools": "doc-reference", "ch-reference": "doc-reference",
    "ch-changelog": "doc-changelog",
}

DEMO_HASH_MAP = {
    "studio-info-desktop.png": "../demo/#tool=info",
    "studio-http-auto-desktop.png": "../demo/#tool=http-tls",
    "studio-combobox-desktop.png": "../demo/#tool=http-tls",
    "studio-traceroute-desktop.png": "../demo/#tool=path-autopsy",
    "studio-wanspeed-desktop.png": "../demo/#tool=wan-speed",
    "studio-watcher-desktop.png": "../demo/#tool=watcher",
    "studio-foldable-900.png": "../demo/#tool=watcher",
    "studio-mobile-390.png": "../demo/#tool=http-tls",
}

DOC_FILE_TO_ID = {
    "OVERVIEW.md": "doc-overview", "CONCEPTS.md": "doc-concepts", "QUICKSTART.md": "doc-quickstart",
    "EVERYDAY_WORKFLOWS.md": "doc-everyday-workflows", "STUDIO_TOUR.md": "doc-studio-tour",
    "ARCHITECTURE.md": "doc-architecture", "DEPLOYMENT.md": "doc-deployment",
    "REFERENCE.md": "doc-reference", "CHANGELOG.md": "doc-changelog",
}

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
_RFC1918_RE = re.compile(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?:/\d{1,2})?\b")
_LAN_RE = re.compile(r"(?<![a-z0-9-])([a-z0-9-]*)\.lan(?!\.example\b)\b", re.I)
_HEX_SVG_RE = re.compile(r"#[0-9a-fA-F]{3,8}\b")
_GITHUB_BLOB = "https://github.com/FrankXLT/mcp-adv-netutils/blob/main"


def _sanitize_public_text(text: str) -> str:
    out = (text or "").replace("192.168.0.0/16", "RFC1918 private subnets")
    out = out.replace("10.0.0.0/8", "RFC1918 Class-A subnets").replace("172.16.0.0/12", "RFC1918 Class-B subnets")
    out = _RFC1918_RE.sub("198.51.100.1", out)
    out = _LAN_RE.sub(lambda m: f"{m.group(1)}.internal" if m.group(1) else "local-only", out)
    out = re.sub(r"serenitycreek\.net", "example.net", out, flags=re.I)
    out = re.sub(r"\bQuiet\s+UI\b", "OAW Design", out, flags=re.I)
    out = re.sub(r"\bOperator\s+Studio\b", "Network Studio", out)
    return re.sub(r"\bplain[\s-]+english\b", "everyday", out, flags=re.I)


def _strip_html(raw_html: str) -> str:
    no_svg = re.sub(r"<svg[\s\S]*?</svg>", " ", raw_html or "")
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", no_svg))).strip()


def _slugify(text: str, used: set[str]) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "section"
    cand, idx = base, 2
    while cand in used:
        cand = f"{base}-{idx}"
        idx += 1
    used.add(cand)
    return cand


def _read_png_dims(assets_dir: Path, rel_name: str) -> tuple[int, int] | None:
    p = assets_dir / Path(rel_name).name
    if not p.is_file():
        return None
    data = p.read_bytes()[:24]
    if len(data) == 24 and data.startswith(b"\x89PNG\r\n\x1a\n") and data[12:16] == b"IHDR":
        return tuple(int(v) for v in struct.unpack(">II", data[16:24]))  # type: ignore[return-value]
    return None


def _rewrite_href(raw_url: str) -> tuple[str, bool]:
    u = raw_url.strip()
    if re.match(r"^(?:javascript|vbscript|data):", re.sub(r"[\x00-\x20\x7f]+", "", u), re.I):
        return "#", False
    if u.startswith(("http://", "https://", "mailto:", "#")):
        return u, u.startswith("http")
    clean = u.lstrip("./")
    if clean.startswith("docs/"):
        clean = clean[5:]
    base_part, _, frag = clean.partition("#")
    fname = Path(base_part).name
    if fname in DOC_FILE_TO_ID:
        return f"#{DOC_FILE_TO_ID[fname]}", False
    if clean in ("LICENSE", "ROADMAP.md", "SECURITY.md", "WORKFLOWS.md", "watchlist.yaml"):
        sub = f"docs/{clean}" if clean == "WORKFLOWS.md" else clean
        return f"{_GITHUB_BLOB}/{sub}" + (f"#{frag}" if frag else ""), True
    if base_part.startswith("skills/"):
        return f"{_GITHUB_BLOB}/{base_part}", True
    return u, False


def _render_inline(text: str) -> str:
    stashed: list[str] = []

    def _stash_code(m: re.Match[str]) -> str:
        stashed.append(f"<code>{html.escape(m.group(1), quote=False)}</code>")
        return f"\x00CODE{len(stashed) - 1}\x00"

    seg = html.escape(re.sub(r"`([^`]+)`", _stash_code, text), quote=False)
    seg = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", lambda m: _format_link(m.group(1), m.group(2)), seg)
    seg = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", seg)
    seg = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", seg)
    for idx, code_html in enumerate(stashed):
        seg = seg.replace(f"\x00CODE{idx}\x00", code_html)
    return seg


def _format_link(label_html: str, raw_href: str) -> str:
    unescaped = html.unescape(raw_href)
    if "\x00" in unescaped:
        return f"[{label_html}]({html.escape(unescaped, quote=True)})"
    href, ext = _rewrite_href(unescaped)
    extra = ' target="_blank" rel="noopener noreferrer"' if ext else ""
    return f'<a href="{html.escape(href, quote=True)}"{extra}>{label_html}</a>'


def _render_figure(assets_dir: Path, src: str, alt: str) -> str:
    name = Path(src.strip()).name
    dims = _read_png_dims(assets_dir, name)
    wh = f' width="{dims[0]}" height="{dims[1]}"' if dims else ""
    demo_link = DEMO_HASH_MAP.get(name, "../demo/")
    alt_esc = html.escape(alt.strip(), quote=True)
    return (
        '<figure class="doc-figure-card">'
        f'<img src="../assets/{html.escape(name, quote=True)}" alt="{alt_esc}"{wh} loading="lazy" />'
        f'<figcaption><span>{alt_esc}</span>'
        f'<a href="{html.escape(demo_link, quote=True)}">Open in Live Demo</a></figcaption></figure>'
    )


def _parse_svg_block(lines: list[str], start: int) -> tuple[str, int]:
    buf, idx = [lines[start]], start + 1
    while idx < len(lines) and "</svg>" not in lines[idx - 1]:
        buf.append(lines[idx])
        idx += 1
    raw_svg = "\n".join(buf)
    if _HEX_SVG_RE.search(raw_svg):
        raise ValueError(f"Raw hex literal forbidden inside SVG diagram near line {start + 1}")
    label_m = re.search(r'aria-label="([^"]+)"', raw_svg)
    cap = html.escape(label_m.group(1), quote=False) if label_m else "Architecture schematic"
    if 'class="' not in raw_svg:
        raw_svg = raw_svg.replace("<svg ", '<svg class="doc-arch-svg" ', 1)
    frame = (
        '<figure class="doc-diagram-frame">'
        f'<div class="doc-diagram-scroll" role="region" tabindex="0" aria-label="{html.escape(cap, quote=True)}">{raw_svg}</div>'
        f'<figcaption>{cap}</figcaption></figure>'
    )
    return frame, idx


def _render_summary_inline(summary_text: str) -> str:
    """Render <summary> text while preserving inline <code>...</code> spans without double-escaping."""
    code_tags: list[str] = []

    def _stash_html_code(m: re.Match[str]) -> str:
        code_tags.append(f"<code>{html.escape(html.unescape(m.group(1)), quote=False)}</code>")
        return f"\x00HCODE{len(code_tags) - 1}\x00"

    norm = re.sub(r"<code\b[^>]*>(.*?)</code>", _stash_html_code, summary_text, flags=re.I | re.S)
    rendered = _render_inline(norm)
    for idx, tag in enumerate(code_tags):
        rendered = rendered.replace(f"\x00HCODE{idx}\x00", tag)
    return rendered


def _parse_details_block(lines: list[str], start: int, used_ids: set[str], assets_dir: Path) -> tuple[str, int]:
    inner: list[str] = []
    idx, depth, summary_text, in_fence = start + 1, 1, "Details", False
    first_line = lines[start].strip()
    if (inline_sum := re.search(r"<summary(?:\s[^>]*)?>(.*?)</summary>", first_line, re.I)):
        summary_text = re.sub(r"</?h[1-6][^>]*>", "", inline_sum.group(1)).strip()
    if "</details>" in first_line:
        body = re.sub(r"</?details\b[^>]*>|<summary\b[^>]*>.*?</summary>", "", first_line, flags=re.I).strip()
        if body:
            inner.append(body)
        depth = 0
    while depth > 0 and idx < len(lines):
        stripped = lines[idx].strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
        elif not in_fence:
            if "<details" in stripped:
                depth += stripped.count("<details")
            if "</details>" in stripped:
                depth -= stripped.count("</details>")
                idx += 1
                if depth <= 0:
                    break
                inner.append(lines[idx - 1])
                continue
            if not any(x.strip() for x in inner) and (sm := re.match(r"^<summary(?:\s[^>]*)?>(.*)</summary>$", stripped, re.I)):
                summary_text = re.sub(r"</?h[1-6][^>]*>", "", sm.group(1)).strip()
                idx += 1
                continue
        inner.append(lines[idx])
        idx += 1
    body_html = _markdown_to_html("\n".join(inner), used_ids, assets_dir, drop_first_h1=False)
    return f'<details class="doc-details"><summary>{_render_summary_inline(summary_text)}</summary><div class="doc-details-body">{body_html}</div></details>', idx


def _parse_table(lines: list[str], start: int) -> tuple[str, int]:
    def _split_row(row: str) -> list[str]:
        inner = row.strip()
        if inner.startswith("|"):
            inner = inner[1:]
        if inner.endswith("|") and not inner.endswith("\\|"):
            inner = inner[:-1]
        return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", inner)]

    hdr, idx, rows = _split_row(lines[start]), start + 2, []
    while idx < len(lines) and lines[idx].strip().startswith("|"):
        rows.append(_split_row(lines[idx]))
        idx += 1
    ths = "".join(f"<th>{_render_inline(c)}</th>" for c in hdr)
    trs = "".join("<tr>" + "".join(f"<td>{_render_inline(c)}</td>" for c in (r + [""] * len(hdr))[:len(hdr)]) + "</tr>" for r in rows)
    return f'<div class="doc-table-wrap" role="region" tabindex="0" aria-label="Reference table"><table><thead><tr>{ths}</tr></thead><tbody>{trs}</tbody></table></div>', idx


def _parse_list(lines: list[str], start: int, ordered: bool) -> tuple[str, int]:
    tag, pat = ("ol", re.compile(r"^\s*\d+\.\s+(.*)$")) if ordered else ("ul", re.compile(r"^\s*[-*]\s+(.*)$"))
    items, idx = [], start
    while idx < len(lines):
        m = pat.match(lines[idx])
        if not m:
            break
        buf, idx = [m.group(1).strip()], idx + 1
        while idx < len(lines) and lines[idx].startswith("  ") and not pat.match(lines[idx]):
            buf.append(lines[idx].strip())
            idx += 1
        items.append(f"<li>{_render_inline(' '.join(buf))}</li>")
    return f"<{tag}>{''.join(items)}</{tag}>", idx


def _parse_blockquote(lines: list[str], start: int) -> tuple[str, int]:
    buf, idx = [], start
    while idx < len(lines) and lines[idx].lstrip().startswith(">"):
        buf.append(lines[idx].lstrip()[1:].lstrip())
        idx += 1
    raw = " ".join(buf).strip()
    is_action = "Practical action when it shifts:" in raw or raw.startswith("**Practical action")
    cls = "doc-callout is-action" if is_action else "doc-callout"
    return f'<aside class="{cls}"><p>{_render_inline(raw)}</p></aside>', idx


def _parse_fenced_code(lines: list[str], start: int) -> tuple[str, int]:
    lang = lines[start].strip()[3:].strip() or "text"
    idx, code_lines = start + 1, []
    while idx < len(lines) and not lines[idx].strip().startswith("```"):
        code_lines.append(lines[idx])
        idx += 1
    if idx < len(lines):
        idx += 1
    aria = "Terminal output card" if lang == "text" else f"{lang} snippet"
    escaped = html.escape("\n".join(code_lines), quote=False)
    return f'<pre class="doc-pre" role="region" tabindex="0" aria-label="{html.escape(aria, quote=True)}"><code class="language-{html.escape(lang, quote=True)}">{escaped}</code></pre>', idx


def _markdown_to_html(md_text: str, used_ids: set[str], assets_dir: Path, drop_first_h1: bool = True) -> str:
    lines, out, idx, seen_h1 = md_text.replace("\r\n", "\n").splitlines(), [], 0, False
    while idx < len(lines):
        line = lines[idx]
        s = line.strip()
        if not s or re.match(r"^(?:-{3,}|\*{3,}|_{3,}|<hr\s*/?>)$", s, re.I):
            idx += 1
            continue
        if s.startswith("<!--"):
            while idx < len(lines) and "-->" not in lines[idx]:
                idx += 1
            idx += 1
            continue
        if s.startswith("```"):
            blk, idx = _parse_fenced_code(lines, idx)
            out.append(blk)
        elif s.startswith("<svg"):
            blk, idx = _parse_svg_block(lines, idx)
            out.append(blk)
        elif s.startswith("<details"):
            blk, idx = _parse_details_block(lines, idx, used_ids, assets_dir)
            out.append(blk)
        elif (im := re.match(r"^!\[([^\]]*)\]\(([^)]+)\)$", s)):
            out.append(_render_figure(assets_dir, im.group(2), im.group(1)))
            idx += 1
        elif s.startswith("<"):
            for src, alt in re.findall(r'<img[^>]+src="([^"]+)"[^>]*alt="([^"]*)"', s):
                out.append(_render_figure(assets_dir, src, alt))
            idx += 1
        elif (hm := re.match(r"^(#{1,4})\s+(.*?)\s*#*\s*$", line)):
            lvl, raw_title = len(hm.group(1)), hm.group(2).strip()
            if lvl == 1 and drop_first_h1 and not seen_h1:
                seen_h1, idx = True, idx + 1
                continue
            lvl = max(2, min(4, lvl))
            hid = _slugify(raw_title, used_ids)
            out.append(f'<h{lvl} id="{hid}">{_render_inline(raw_title)}</h{lvl}>')
            idx += 1
        elif line.lstrip().startswith(">"):
            blk, idx = _parse_blockquote(lines, idx)
            out.append(blk)
        elif s.startswith("|") and idx + 1 < len(lines) and re.fullmatch(r"\|[\s:\-|]+\|", lines[idx + 1].strip()):
            blk, idx = _parse_table(lines, idx)
            out.append(blk)
        elif re.match(r"^\s*\d+\.\s+", line):
            blk, idx = _parse_list(lines, idx, True)
            out.append(blk)
        elif re.match(r"^\s*[-*]\s+", line):
            blk, idx = _parse_list(lines, idx, False)
            out.append(blk)
        else:
            para, idx = [s], idx + 1
            while idx < len(lines):
                nxt = lines[idx].strip()
                if not nxt or nxt.startswith(("#", "```", "<", ">", "|")) or re.match(r"^(?:-{3,}|\*{3,})$", nxt) or re.match(r"^\s*(?:\d+\.|[-*])\s+", lines[idx]):
                    break
                para.append(nxt)
                idx += 1
            out.append(f"<p>{_render_inline(' '.join(para))}</p>")
    return "\n".join(out)


def extract_studio_views(repo_root: Path) -> list[dict[str, Any]]:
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


def extract_mcp_tools(repo_root: Path) -> list[dict[str, Any]]:
    src = (repo_root / "internal" / "server" / "toolspecs.go").read_text(encoding="utf-8")
    gated = {"iperf3_probe", "wan_speed_test", "manage_cron_watchlist", "manage_saved_destinations", "wol_wake", "recipe_wake_verify"}
    tools: list[dict[str, Any]] = []
    for name, desc in re.findall(r'new(?:DNSQuery)?Tool\(\s*"([^"]+)"\s*,\s*"([^"]+)"', src):
        if name in _CORE_TOOLS:
            cat, slug = "Core & Utility", "core"
        elif name in _PROBE_TOOLS:
            cat, slug = "Active Probes", "probes"
        elif name in _RECIPE_TOOLS:
            cat, slug = "Diagnostic Recipes", "recipes"
        else:
            cat, slug = ("Digest, Cron, Destinations & Deadbolt", "manage") if name in _MANAGE_TOOLS else ("Core & Utility", "core")
        tools.append({
            "name": name, "description": _sanitize_public_text(desc), "category": cat, "groupSlug": slug,
            "layer": _TOOL_LAYERS.get(name, "Control" if slug == "manage" else "L7"),
            "readOnly": name not in _NON_READONLY, "deadboltGated": name in gated,
        })
    return tools


def compile_docs_payload(
    repo_root: Path,
    studio_views: list[dict[str, Any]] | None = None,
    mcp_tools: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    views = studio_views if studio_views is not None else extract_studio_views(repo_root)
    tools = mcp_tools if mcp_tools is not None else extract_mcp_tools(repo_root)
    assets_dir = repo_root / "site" / "assets"
    main_go = (repo_root / "main.go").read_text(encoding="utf-8")
    vm = re.search(r'defaultVersion\s*=\s*"([^"]+)"', main_go)
    version = vm.group(1) if vm else "2.7.0"

    chapters: list[dict[str, Any]] = []
    for cid, num, group, rel_src, short_title, summary, kw in CHAPTER_SPECS:
        raw_md = (repo_root / rel_src).read_text(encoding="utf-8")
        used_ids: set[str] = {cid}
        raw_html = _markdown_to_html(raw_md, used_ids, assets_dir, drop_first_h1=True)
        clean_html = _sanitize_public_text(raw_html)
        subs = [
            {"id": m.group(1), "title": t}
            for m in re.finditer(r'<h2\s+id="([^"]+)">([\s\S]*?)</h2>', clean_html)
            if (t := _strip_html(m.group(2)))
        ]
        h1_m = re.search(r"^#\s+(.+)$", raw_md, re.M)
        title = _sanitize_public_text(h1_m.group(1).strip()) if h1_m else short_title
        chapters.append({
            "id": cid, "num": num, "group": group, "title": title, "shortTitle": short_title,
            "kicker": f"{num:02d} · {group}", "summary": _sanitize_public_text(summary),
            "subsections": subs, "html": clean_html, "keywords": kw, "searchText": _strip_html(clean_html),
        })

    counts = {
        "chapters": len(chapters), "mcpTools": len(tools), "studioViews": len(views),
        "diagnosticRecipes": sum(1 for t in tools if t["groupSlug"] == "recipes"),
        "bundledSkills": len(list((repo_root / "skills").glob("*/SKILL.md"))),
    }
    return {
        "version": version,
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "groups": list(GROUPS),
        "aliases": ALIASES,
        "counts": counts,
        "chapters": chapters,
    }


def write_docs_data_js(payload: dict[str, Any], out_path: Path) -> str:
    serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    js_text = f"window.NETUTILS_DOCS_DATA = {serialized};\n"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(js_text, encoding="utf-8")
    return js_text


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    data = compile_docs_payload(root)
    write_docs_data_js(data, root / "site" / "docs" / "docs_data.js")
    print(f"Compiled {len(data['chapters'])} guides (v{data['version']}) -> site/docs/docs_data.js")
