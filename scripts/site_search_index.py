#!/usr/bin/env python3
"""
scripts/site_search_index.py — Scoped-First Search Index Builder.

Builds `search-index.json` compatible with both local `oaw_search.js` and the
OAW hub `FrankXLT.github.io`, indexing Overview sections, all 20 Demo views,
all 9 Four-Layer Docs guides + subsections, and all 38 MCP tools.
"""
from __future__ import annotations

import html
import json
from pathlib import Path
import re
from typing import Any

SITE_URL = "https://projects.oaworkbench.org/mcp-adv-netutils/"
PROJECT_SLUG = "mcp-adv-netutils"
PROJECT_TITLE = "Advanced Network Utils w/ MCP"
PILLAR = "projects"
INDEX_VERSION = "1.5.0"

_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "how",
    "in", "into", "is", "it", "of", "on", "or", "that", "the", "this", "to",
    "with", "your", "you", "all", "can", "per", "via", "vs",
})
_RFC1918_RE = re.compile(
    r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?:/\d{1,2})?\b"
)
_LAN_RE = re.compile(r"(?<![a-z0-9-])([a-z0-9-]*)\.lan(?!\.example\b)\b", re.I)


def _clean_text(raw: str) -> str:
    txt = re.sub(r"\s+", " ", html.unescape(raw or "")).strip()
    txt = _RFC1918_RE.sub("198.51.100.1", txt)
    txt = _LAN_RE.sub(lambda m: f"{m.group(1)}.internal" if m.group(1) else "local-only", txt)
    txt = re.sub(r"serenitycreek\.net", "example.net", txt, flags=re.I)
    return re.sub(r"\bplain[\s-]+english\b", "everyday", txt, flags=re.I)


def _truncate(text: str, limit: int = 180) -> str:
    clean = _clean_text(text)
    if len(clean) <= limit:
        return clean
    cut = clean[: limit - 3].rsplit(" ", 1)[0].rstrip(" ,;:-")
    return (cut or clean[: limit - 3]) + "..."


def _strip_html(raw_html: str) -> str:
    no_svg = re.sub(r"<svg[\s\S]*?</svg>", " ", raw_html or "")
    return _clean_text(re.sub(r"<[^>]+>", " ", no_svg))


def _tokenize(*parts: str, extra: list[str] | None = None, limit: int = 14) -> list[str]:
    seen: set[str] = set()
    tokens: list[str] = []
    for raw in list(extra or []) + list(parts):
        for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9._+-]{1,}", str(raw or "")):
            low = tok.lower().strip("._+-")
            if len(low) < 2 or low in _STOPWORDS or low in seen:
                continue
            seen.add(low)
            tokens.append(low)
            if len(tokens) >= limit:
                return tokens
    return tokens


def _make_entry(
    entry_id: str,
    title: str,
    section: str,
    category: str,
    path: str,
    summary: str,
    keywords: list[str],
    *,
    chapter_id: str | None = None,
    subsection_id: str | None = None,
    tool_id: str | None = None,
    tool_name: str | None = None,
) -> dict[str, Any]:
    rel_path = path if path.startswith("./") else f"./{path.lstrip('/')}"
    entry: dict[str, Any] = {
        "id": entry_id,
        "title": _clean_text(title),
        "pillar": PILLAR,
        "project": PROJECT_TITLE,
        "section": section,
        "category": _clean_text(category),
        "path": rel_path,
        "url": SITE_URL + rel_path[2:],
        "summary": _truncate(summary, 180),
        "keywords": keywords,
    }
    if chapter_id:
        entry["chapterId"] = chapter_id
    if subsection_id:
        entry["subsectionId"] = subsection_id
    if tool_id:
        entry["toolId"] = tool_id
    if tool_name:
        entry["tool_name"] = tool_name
    return entry


def _index_overview(repo_root: Path) -> list[dict[str, Any]]:
    index_path = repo_root / "site" / "index.html"
    lead = (
        "Pure-Go MCP server, 5-minute Cron Watcher, Saved Destinations, and 20-view "
        "Network Studio (/web) for L1-L7 diagnostics."
    )
    if index_path.is_file():
        raw = index_path.read_text(encoding="utf-8")
        m = re.search(r'<p class="portal-hero-subtitle">([\s\S]*?)</p>', raw)
        if m:
            lead = _strip_html(m.group(1))
    specs = [
        ("overview-home", "Advanced Network Utils w/ MCP — Overview", "Overview", "./", lead,
         ["overview", "mcp-adv-netutils", "38 tools", "20 views", "network studio", "cron"]),
        ("overview-studio-tour", "Network Studio Tour (/web & Live Demo)", "Studio Tour", "./#studio-tour",
         "Explore the 20-item Left Tool Rail, Joined 40px Command Bar, 32x8 Micro-LED strip, timing whiskers, and ECharts waveforms.",
         ["studio", "web", "demo", "echarts", "command bar", "micro-led", "whiskers"]),
        ("overview-quickstart", "Quickstart & Launch Modes (--stdio / --http / Compose)", "Quickstart", "./#quickstart",
         "Launch all 38 diagnostic tools via Docker --stdio, pure-Go --http binary, or Docker Compose with persistent /data SQLite storage.",
         ["quickstart", "stdio", "http", "docker", "compose", "install"]),
    ]
    return [_make_entry(eid, title, "Overview", cat, path, summary, kw) for eid, title, cat, path, summary, kw in specs]


def _index_demo_views(studio_views: list[dict[str, Any]]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for v in studio_views:
        vid = str(v.get("id") or "").strip()
        label = str(v.get("label") or vid).strip()
        grp = str(v.get("group") or "Network Studio").strip()
        hint = str(v.get("targetHint") or label).strip()
        mcp_tool = str(v.get("mcpTool") or "").strip()
        modes = [str(m.get("label") or "") for m in (v.get("modes") or [])]
        kw = _tokenize(label, grp, mcp_tool, hint, *modes, extra=["demo", vid])
        entries.append(_make_entry(
            f"demo-{vid}",
            f"{label} — Network Studio",
            "Demo",
            grp,
            f"./demo/#tool={vid}",
            f"{hint} (MCP: {mcp_tool})" if mcp_tool else hint,
            kw,
            tool_id=vid,
        ))
    return entries


def _subsection_snippets(ch_html: str) -> dict[str, str]:
    matches = list(re.finditer(r'<h2\s+id="([^"]+)"[^>]*>([\s\S]*?)</h2>', ch_html))
    snippets: dict[str, str] = {}
    for idx, m in enumerate(matches):
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(ch_html)
        snippets[m.group(1)] = _strip_html(ch_html[m.end():end])
    return snippets


def _index_docs_and_workflows(docs_payload: dict[str, Any]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for ch in docs_payload.get("chapters") or []:
        ch_id = str(ch.get("id") or "").strip()
        ch_title = str(ch.get("title") or ch_id).strip()
        ch_group = str(ch.get("group") or "Docs").strip()
        ch_summary = str(ch.get("summary") or ch_title).strip()
        ch_kw = _tokenize(ch_title, ch_group, ch_summary, extra=list(ch.get("keywords") or []) + ["docs"])
        entries.append(_make_entry(
            f"docs-{ch_id}", ch_title, "Docs", ch_group, f"./docs/#{ch_id}", ch_summary, ch_kw, chapter_id=ch_id,
        ))
        snippets = _subsection_snippets(str(ch.get("html") or ""))
        for sub in ch.get("subsections") or []:
            sub_id = str(sub.get("id") or "").strip()
            sub_title = str(sub.get("title") or sub_id).strip()
            if not sub_id or not sub_title:
                continue
            is_wf = sub_id.startswith("wf-")
            cat = "Workflows" if is_wf else ch_title
            snip = snippets.get(sub_id, "")
            summary = snip if snip else f"{ch_title} — {sub_title}"
            kw = _tokenize(sub_title, ch_title, snip[:240], extra=["workflow" if is_wf else "docs", sub_id])
            entries.append(_make_entry(
                f"docs-{sub_id}", sub_title, "Docs", cat, f"./docs/#{sub_id}", summary, kw,
                chapter_id=ch_id, subsection_id=sub_id,
            ))
    return entries


def _index_mcp_tools(mcp_tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for t in mcp_tools:
        name = str(t.get("name") or "").strip()
        cat = str(t.get("category") or "Core & Utility").strip()
        desc = str(t.get("description") or name).strip()
        layer = str(t.get("layer") or "").strip()
        ro_label = "read-only" if t.get("readOnly", True) else "action"
        kw = _tokenize(name, cat, layer, ro_label, desc, extra=["mcp", "tool", name])
        entries.append(_make_entry(
            f"tool-{name}",
            name,
            "Docs",
            cat,
            "./docs/#doc-reference",
            desc,
            kw,
            chapter_id="doc-reference",
            tool_id=name,
            tool_name=name,
        ))
    return entries


def build_search_index(
    repo_root: Path,
    docs_payload: dict[str, Any],
    studio_views: list[dict[str, Any]],
    mcp_tools: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build the Scoped-First `search-index.json` payload across Overview, Demo, Docs, Workflows, and Tools."""
    entries = (
        _index_overview(repo_root)
        + _index_demo_views(studio_views)
        + _index_docs_and_workflows(docs_payload)
        + _index_mcp_tools(mcp_tools)
    )
    return {
        "version": INDEX_VERSION,
        "project": PROJECT_SLUG,
        "project_title": PROJECT_TITLE,
        "projectTitle": PROJECT_TITLE,
        "site_url": SITE_URL,
        "pillar": PILLAR,
        "entries": entries,
    }


def write_search_index(index_payload: dict[str, Any], out_path: Path) -> str:
    """Write formatted `search-index.json` to `out_path` and return serialized JSON."""
    serialized = json.dumps(index_payload, ensure_ascii=False, indent=2) + "\n"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(serialized, encoding="utf-8")
    return serialized
