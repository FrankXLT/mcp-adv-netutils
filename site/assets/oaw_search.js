/* SPDX-License-Identifier: MIT */
/* Open Agentic Workbench — Scoped-First Ctrl+K Search (This Space Default, Lazy Federated Fetch, Safe DOM) */
(() => {
  const SVG_NS = "http://www.w3.org/2000/svg", FETCH_TIMEOUT_MS = 3500, MAX_RENDERED = 48;
  const SPACE_GROUPS = ["Overview", "Demo / Studio", "Docs", "Workflows", "MCP Tools"];
  const FEDERATED_SOURCES = [
    { url: "https://oaworkbench.org/search-index.json", label: "OAW Home" },
    { url: "https://projects.oaworkbench.org/search-index.json", label: "OAW Projects" },
    { url: "https://projects.oaworkbench.org/agy-nexus-mcp/search-index.json", label: "Antigravity Nexus" },
    { url: "https://projects.oaworkbench.org/quiet-ui-skills/search-index.json", label: "quiet-ui-skills" },
    { url: "https://learn.oaworkbench.org/search-index.json", label: "OAW Learn" },
    { url: "https://research.oaworkbench.org/search-index.json", label: "OAW Research" },
  ];
  const ALLOWED_ORIGINS = new Set(["https://oaworkbench.org", "https://projects.oaworkbench.org", "https://learn.oaworkbench.org", "https://research.oaworkbench.org"]);
  const manifestCache = new Map(), resolvedResults = new Map();
  const state = {
    dialog: null, input: null, clearBtn: null, statusEl: null, resultsEl: null,
    emptyEl: null, emptyMsgEl: null, expandBtn: null, scopeBtns: [],
    scope: "space", items: [], rendered: [], activeIdx: 0,
    settledScopes: new Set(), loadingScopes: new Set(), bound: false,
  };

  function el(tag, cls, text, attrs) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    if (attrs) for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null) n.setAttribute(k, String(v));
    return n;
  }

  function svgIcon(paths, size = 16) {
    const svg = document.createElementNS(SVG_NS, "svg");
    for (const [k, v] of [["width", size], ["height", size], ["viewBox", "0 0 16 16"], ["fill", "none"], ["aria-hidden", "true"]]) svg.setAttribute(k, String(v));
    for (const [tag, attrs] of paths) {
      const s = document.createElementNS(SVG_NS, tag);
      for (const [k, v] of Object.entries(attrs)) s.setAttribute(k, String(v));
      svg.appendChild(s);
    }
    return svg;
  }

  const reducedMotion = () => typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const normPath = (p) => String(p || "").replace(/\/index\.html$/i, "/");

  function isAllowedUrl(u, extraOrigin = "", baseProtocol = "") {
    if (!u || u.username || u.password) return false;
    const p = String(u.protocol || "").toLowerCase(), lp = String(window.location.protocol || "").toLowerCase();
    if (p === "file:") return lp === "file:" && (!baseProtocol || String(baseProtocol).toLowerCase() === "file:") && !u.host;
    if (p !== "https:" && !(p === "http:" && lp === "http:")) return false;
    return u.origin === window.location.origin || (Boolean(extraOrigin) && u.origin === extraOrigin) || ALLOWED_ORIGINS.has(u.origin);
  }

  function parseAllowedUrl(rawInput, baseHref = window.location.href, extraOrigin = "", baseProtocol = "") {
    if (typeof rawInput !== "string" || /[\u0000-\u001f\u007f]/.test(rawInput) || rawInput.includes("\\")) return null;
    const raw = rawInput.trim();
    if (!raw || raw.startsWith("\\\\") || /^\/[/\\]/.test(raw)) return null;
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw) && !/^(?:https?:\/\/|file:\/\/)/i.test(raw)) return null;
    try { const u = new URL(raw, baseHref); return isAllowedUrl(u, extraOrigin, baseProtocol) ? u : null; } catch (_err) { return null; }
  }

  const isSafeNavHref = (href) => Boolean(parseAllowedUrl(href, window.location.href, "", window.location.protocol));

  function resolveItemUrl(rawUrl, manifestUrl) {
    if (typeof rawUrl !== "string" && typeof rawUrl !== "number") return null;
    try {
      const base = new URL(manifestUrl, window.location.href);
      const r = parseAllowedUrl(String(rawUrl), base.href, base.origin !== "null" ? base.origin : "", base.protocol);
      if (!r) return null;
      const href = (r.origin === window.location.origin && r.protocol !== "file:") ? `${r.pathname}${r.search}${r.hash}` : r.href;
      return isSafeNavHref(href) ? { href, urlKey: `${r.origin}${normPath(r.pathname)}${r.search}${r.hash}` } : null;
    } catch (_err) { return null; }
  }

  function getLocalSource() {
    const attrUrl = document.getElementById("btnGlobalSearch")?.getAttribute("data-search-index") || "";
    const parsedAttr = attrUrl ? parseAllowedUrl(attrUrl, window.location.href) : null;
    const subRoute = /\/(?:demo|docs)(?:\/(?:index\.html)?)?$/i.test(window.location.pathname);
    let url = parsedAttr && parsedAttr.origin === window.location.origin ? parsedAttr.href : (subRoute ? "../search-index.json" : "./search-index.json");
    try { url = new URL(url, window.location.href).href; } catch (_err) {}
    return { url, label: document.querySelector(".oaw-pill-label")?.textContent?.trim() || "Advanced Network Utils w/ MCP", isLocal: true };
  }

  function getScopeSources(scope) {
    const local = getLocalSource();
    if (scope !== "all") return [local];
    const seen = new Set([local.url]), list = [local];
    for (const src of FEDERATED_SOURCES) if (!seen.has(src.url) && seen.add(src.url)) list.push({ ...src, isLocal: false });
    return list;
  }

  function resolveGroupName(entry, section, category, source, isLocal) {
    if (!isLocal) return source || "OAW";
    const secLow = section.toLowerCase(), catLow = category.toLowerCase();
    if (entry.tool_name || (entry.toolId && secLow === "docs") || String(entry.id || "").startsWith("tool-")) return "MCP Tools";
    if (catLow === "workflows" || String(entry.subsectionId || "").startsWith("wf-")) return "Workflows";
    if (secLow === "demo" || secLow === "studio" || String(entry.id || "").startsWith("demo-")) return "Demo / Studio";
    if (secLow === "overview" || String(entry.id || "").startsWith("overview-")) return "Overview";
    return "Docs";
  }

  function normalizeManifest(payload, manifestUrl, meta) {
    const rawList = Array.isArray(payload) ? payload : (payload?.entries || payload?.items || payload?.docs || payload?.pages || payload?.chapters || payload?.results || []);
    if (!Array.isArray(rawList)) return [];
    const rootSrc = (!Array.isArray(payload) && (payload?.projectTitle || payload?.project_title || payload?.project || payload?.title)) || meta.label;
    const items = [];
    for (const e of rawList) {
      if (!e || typeof e !== "object") continue;
      const urlInfo = resolveItemUrl(meta.isLocal ? (e.path || e.href || e.url) : (e.url || e.href || e.path), manifestUrl);
      const title = String(e.title || e.heading || e.name || e.label || "").trim();
      if (!urlInfo || !title) continue;
      const canonInfo = e.url && meta.isLocal ? resolveItemUrl(e.url, manifestUrl) : null;
      const summary = String(e.summary || e.description || e.excerpt || e.snippet || "").trim();
      const section = String(e.section || e.group || e.type || "").trim(), category = String(e.category || "").trim();
      const source = meta.isLocal ? String(e.project || rootSrc || "").trim() : meta.label;
      const kw = Array.isArray(e.keywords) ? e.keywords.join(" ") : String(e.keywords || e.tags || "");
      const body = String(e.plainText || e.body || e.content || "").trim();
      const spaceGroup = resolveGroupName(e, section, category, source, meta.isLocal);
      const badge = meta.isLocal ? (category && category !== spaceGroup ? category : section) : (category || section || source);
      items.push({
        title, summary, badge, source, spaceGroup, href: urlInfo.href,
        dedupKey: `${(canonInfo || urlInfo).urlKey}::${title.toLowerCase()}`, isLocal: Boolean(meta.isLocal),
        titleLow: title.toLowerCase(), metaLow: `${section} ${category} ${source} ${kw}`.toLowerCase(),
        summaryLow: summary.toLowerCase(), haystack: `${title} ${section} ${category} ${source} ${kw} ${summary} ${body}`.toLowerCase(),
      });
    }
    return items;
  }

  async function fetchManifest(source) {
    if (manifestCache.has(source.url)) return manifestCache.get(source.url);
    const task = (async () => {
      const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
      const timer = ctrl ? setTimeout(() => ctrl.abort(), FETCH_TIMEOUT_MS) : null;
      try {
        const res = await fetch(source.url, { signal: ctrl?.signal, headers: { Accept: "application/json" } });
        return res.ok ? { ok: true, url: source.url, items: normalizeManifest(await res.json(), source.url, source) } : { ok: false, url: source.url, items: [] };
      } catch (_err) {
        return { ok: false, url: source.url, items: [] };
      } finally { if (timer) clearTimeout(timer); }
    })();
    manifestCache.set(source.url, task);
    return task;
  }

  function rebuildScopeItems(scope) {
    const seen = new Set(), merged = [];
    for (const src of getScopeSources(scope)) {
      const res = resolvedResults.get(src.url);
      if (res?.items?.length) for (const item of res.items) if (!seen.has(item.dedupKey) && seen.add(item.dedupKey)) merged.push(item);
    }
    return merged;
  }

  async function loadScope(scope) {
    if (state.settledScopes.has(scope)) { state.items = rebuildScopeItems(scope); renderResults(); return; }
    state.loadingScopes.add(scope);
    renderResults();
    try {
      await Promise.allSettled(getScopeSources(scope).map((src) => fetchManifest(src).then((result) => {
        resolvedResults.set(src.url, result);
        if (state.scope === scope && (src.isLocal || (result.ok && result.items.length))) { state.items = rebuildScopeItems(scope); renderResults(); }
        return result;
      })));
    } catch (_err) { /* Degrade gracefully to cached entries */ }
    state.loadingScopes.delete(scope);
    state.settledScopes.add(scope);
    if (state.scope === scope) { state.items = rebuildScopeItems(scope); renderResults(); }
  }

  function scoreItems(items, rawQuery) {
    const q = String(rawQuery || "").trim().toLowerCase();
    if (!q) return items.map((item, idx) => ({ item, score: item.isLocal ? 10 : 0, idx }));
    const terms = q.split(/\s+/).filter(Boolean), scored = [];
    for (let i = 0; i < items.length; i += 1) {
      const item = items[i];
      if (!terms.every((t) => item.haystack.includes(t))) continue;
      let score = (item.isLocal ? 12 : 0) + (item.titleLow === q ? 120 : item.titleLow.startsWith(q) ? 80 : item.titleLow.includes(q) ? 50 : 0);
      for (const t of terms) { if (item.titleLow.includes(t)) score += 24; if (item.metaLow.includes(t)) score += 12; if (item.summaryLow.includes(t)) score += 6; }
      scored.push({ item, score, idx: i });
    }
    scored.sort((a, b) => (b.score - a.score) || (a.idx - b.idx));
    return scored;
  }

  function appendHighlightedText(parent, text, terms) {
    const raw = String(text || "");
    if (!raw || !terms.length) { parent.appendChild(document.createTextNode(raw)); return; }
    const low = raw.toLowerCase(), ranges = [];
    for (const t of terms) if (t) for (let pos = 0; (pos = low.indexOf(t, pos)) !== -1; pos += t.length) ranges.push([pos, pos + t.length]);
    if (!ranges.length) { parent.appendChild(document.createTextNode(raw)); return; }
    ranges.sort((a, b) => (a[0] - b[0]) || (b[1] - a[1]));
    const merged = [ranges[0]];
    for (let i = 1; i < ranges.length; i += 1) {
      const prev = merged[merged.length - 1];
      if (ranges[i][0] <= prev[1]) prev[1] = Math.max(prev[1], ranges[i][1]); else merged.push(ranges[i]);
    }
    let cursor = 0;
    for (const [start, end] of merged) {
      if (start > cursor) parent.appendChild(document.createTextNode(raw.slice(cursor, start)));
      parent.appendChild(el("mark", null, raw.slice(start, end)));
      cursor = end;
    }
    if (cursor < raw.length) parent.appendChild(document.createTextNode(raw.slice(cursor)));
  }

  function groupMatches(scored, scope) {
    const visible = scored.slice(0, MAX_RENDERED), groups = new Map();
    for (const { item } of visible) {
      const key = scope === "all" ? (item.isLocal ? `${item.source} · ${item.spaceGroup}` : item.source) : item.spaceGroup;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(item);
    }
    const orderedKeys = Array.from(groups.keys());
    if (scope !== "all") orderedKeys.sort((a, b) => (SPACE_GROUPS.indexOf(a) + 1 || 99) - (SPACE_GROUPS.indexOf(b) + 1 || 99));
    return { orderedKeys, groups, flatCount: visible.length };
  }

  function syncActiveItem(scrollIntoView = false) {
    if (!state.resultsEl || !state.input) return;
    const links = state.resultsEl.querySelectorAll("a.oaw-search-item");
    if (!links.length) { state.input.setAttribute("aria-expanded", "false"); state.input.removeAttribute("aria-activedescendant"); return; }
    state.activeIdx = ((state.activeIdx % links.length) + links.length) % links.length;
    state.input.setAttribute("aria-expanded", "true");
    links.forEach((link, idx) => { const sel = idx === state.activeIdx; link.setAttribute("aria-selected", String(sel)); link.classList.toggle("is-selected", sel); });
    const activeLink = links[state.activeIdx];
    if (activeLink) { state.input.setAttribute("aria-activedescendant", activeLink.id); if (scrollIntoView) activeLink.scrollIntoView({ block: "nearest" }); }
  }

  function updateStatusText(trimmed, totalMatches, shownCount, loading) {
    const scopePhrase = state.scope === "all" ? "across All OAW" : "in This Space";
    if (loading) { state.statusEl.setAttribute("aria-live", "off"); state.statusEl.textContent = state.scope === "all" ? "Loading All OAW indexes..." : "Loading space index..."; return; }
    state.statusEl.setAttribute("aria-live", "polite");
    if (!state.items.length && state.settledScopes.has(state.scope)) { state.statusEl.textContent = `0 matches ${scopePhrase} (index unavailable)`; return; }
    const baseTotal = trimmed ? totalMatches : state.items.length;
    const noun = trimmed ? (baseTotal === 1 ? "match" : "matches") : (baseTotal === 1 ? "entry" : "entries");
    state.statusEl.textContent = shownCount < baseTotal ? `Showing ${shownCount} of ${baseTotal} ${noun} ${scopePhrase}` : `${baseTotal} ${noun} ${scopePhrase}`;
  }

  function renderResults() {
    if (!state.dialog || !state.resultsEl || !state.statusEl || !state.emptyEl) return;
    const prevKey = state.rendered[state.activeIdx]?.dedupKey || "", trimmed = (state.input?.value || "").trim();
    const terms = trimmed ? trimmed.toLowerCase().split(/\s+/).filter(Boolean) : [];
    const scored = scoreItems(state.items, trimmed), { orderedKeys, groups, flatCount } = groupMatches(scored, state.scope);
    const loading = state.loadingScopes.has(state.scope) && !state.items.length, flatList = [], frag = document.createDocumentFragment();
    for (const grpName of orderedKeys) {
      frag.appendChild(el("li", "oaw-search-group-hdr", grpName, { role: "presentation" }));
      for (const item of groups.get(grpName)) {
        const idx = flatList.length;
        flatList.push(item);
        const li = el("li", null, null, { role: "none" }), top = el("div", "oaw-search-item-top");
        const link = el("a", "oaw-search-item", null, { id: `oawSearchOpt-${idx}`, role: "option", href: item.href, "aria-selected": "false" });
        const titleEl = el("span", "oaw-search-item-title");
        appendHighlightedText(titleEl, item.title, terms);
        top.appendChild(titleEl);
        if (item.badge) top.appendChild(el("span", "oaw-search-badge", item.badge));
        link.appendChild(top);
        if (item.summary) { const sumEl = el("span", "oaw-search-item-summary"); appendHighlightedText(sumEl, item.summary, terms); link.appendChild(sumEl); }
        li.appendChild(link);
        frag.appendChild(li);
      }
    }
    const keptIdx = prevKey ? flatList.findIndex((item) => item.dedupKey === prevKey) : -1;
    state.rendered = flatList; state.activeIdx = keptIdx >= 0 ? keptIdx : 0;
    state.resultsEl.replaceChildren(frag);
    state.resultsEl.hidden = flatCount === 0; state.emptyEl.hidden = flatCount > 0 || loading;
    updateStatusText(trimmed, scored.length, flatCount, loading);
    if (!flatCount && !loading && state.emptyMsgEl) {
      const scopePhrase = state.scope === "all" ? "across All OAW" : "in This Space";
      state.emptyMsgEl.textContent = !state.items.length ? `Search index unavailable ${scopePhrase}.` : (trimmed ? `No results matched "${trimmed}" ${scopePhrase}.` : `No entries available ${scopePhrase}.`);
      if (state.expandBtn) state.expandBtn.hidden = state.scope === "all" || !trimmed;
    }
    syncActiveItem(false);
  }

  function setScope(nextScope) {
    const scope = nextScope === "all" ? "all" : "space";
    state.scope = scope;
    state.scopeBtns.forEach((btn) => { const act = btn.getAttribute("data-search-scope") === scope; btn.setAttribute("aria-pressed", String(act)); btn.classList.toggle("is-active", act); });
    state.items = rebuildScopeItems(scope);
    loadScope(scope);
  }

  function syncTriggerState(isOpen) {
    const trigger = document.getElementById("btnGlobalSearch");
    if (trigger?.hasAttribute("aria-expanded")) trigger.setAttribute("aria-expanded", String(Boolean(isOpen)));
  }

  function navigateToHref(href) {
    if (!isSafeNavHref(href)) return;
    let targetUrl;
    try { targetUrl = new URL(href, window.location.href); } catch (_err) { return; }
    const sameRoute = targetUrl.origin === window.location.origin && normPath(targetUrl.pathname) === normPath(window.location.pathname) && targetUrl.search === window.location.search;
    const isDocsRoute = /\/docs\/?$/i.test(normPath(window.location.pathname));
    close();
    if (!sameRoute || !targetUrl.hash) { window.location.assign(targetUrl.href); return; }
    const hash = targetUrl.hash;
    if (isDocsRoute) {
      if (window.location.hash !== hash) { try { window.location.hash = hash; } catch (_e) { history.replaceState(null, "", hash); } }
      window.dispatchEvent(new CustomEvent("oaw:docs-navigate", { detail: { hash } }));
      return;
    }
    let id = hash.slice(1);
    try { id = decodeURIComponent(id); } catch (_err) {}
    requestAnimationFrame(() => {
      if (window.location.hash !== hash) { try { window.location.hash = hash; } catch (_e) { history.replaceState(null, "", hash); } }
      const targetEl = id ? document.getElementById(id) : null;
      if (targetEl) { targetEl.scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth", block: "start" }); if (!targetEl.hasAttribute("tabindex")) targetEl.setAttribute("tabindex", "-1"); targetEl.focus({ preventScroll: true }); }
    });
  }

  function attachLightDismissFallback(dialog) {
    if (typeof HTMLDialogElement !== "undefined" && "closedBy" in HTMLDialogElement.prototype) return;
    const out = (ev) => { const r = dialog.getBoundingClientRect(); return ev.clientX < r.left || ev.clientX > r.right || ev.clientY < r.top || ev.clientY > r.bottom; };
    let pressedOut = false, sawPointer = false;
    dialog.addEventListener("pointerdown", (ev) => { sawPointer = true; pressedOut = out(ev); });
    dialog.addEventListener("pointerup", (ev) => { if (pressedOut && out(ev)) close(); pressedOut = false; requestAnimationFrame(() => { sawPointer = false; }); });
    dialog.addEventListener("pointercancel", () => { pressedOut = false; sawPointer = false; });
    dialog.addEventListener("click", (ev) => { if (!sawPointer && ev.target === dialog && out(ev)) close(); });
  }

  function bindDialogEvents(dialog) {
    dialog.addEventListener("close", () => { if ("returnValue" in dialog) dialog.returnValue = ""; syncTriggerState(false); });
    attachLightDismissFallback(dialog);
    state.clearBtn.addEventListener("click", () => { state.input.value = ""; state.activeIdx = 0; state.clearBtn.setAttribute("data-empty", "true"); renderResults(); state.input.focus(); });
    state.dialog.querySelector(".oaw-search-close").addEventListener("click", close);
    state.scopeBtns.forEach((btn) => btn.addEventListener("click", () => { setScope(btn.getAttribute("data-search-scope")); state.input.focus(); }));
    state.expandBtn.addEventListener("click", () => { setScope("all"); state.input.focus(); });
    state.input.addEventListener("input", () => { state.activeIdx = 0; state.clearBtn.setAttribute("data-empty", state.input.value ? "false" : "true"); renderResults(); });
    state.input.addEventListener("keydown", (ev) => {
      if (ev.isComposing) return;
      if (ev.key === "Escape") { ev.preventDefault(); close(); return; }
      if (!state.rendered.length) return;
      if (ev.key === "ArrowDown" || ev.key === "ArrowUp") { ev.preventDefault(); state.activeIdx += ev.key === "ArrowDown" ? 1 : -1; syncActiveItem(true); }
      else if (ev.key === "Enter" && state.rendered[state.activeIdx]) { ev.preventDefault(); navigateToHref(state.rendered[state.activeIdx].href); }
    });
    state.resultsEl.addEventListener("focusin", (ev) => {
      const link = ev.target instanceof Element ? ev.target.closest("a.oaw-search-item") : null;
      const idx = link ? Array.prototype.indexOf.call(state.resultsEl.querySelectorAll("a.oaw-search-item"), link) : -1;
      if (idx >= 0) { state.activeIdx = idx; syncActiveItem(false); }
    });
    state.resultsEl.addEventListener("click", (ev) => {
      const link = (ev.target instanceof Element ? ev.target : ev.target?.parentElement)?.closest("a.oaw-search-item");
      if (!link) return;
      const href = link.getAttribute("href") || "";
      if (!isSafeNavHref(href)) { ev.preventDefault(); return; }
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey || ev.button !== 0) { close(); return; }
      ev.preventDefault(); navigateToHref(href);
    });
  }

  function ensureDialog() {
    if (state.dialog) return state.dialog;
    document.getElementById("oawSearchDialog")?.remove();
    const dialog = el("dialog", "oaw-search-dialog", null, { id: "oawSearchDialog", "aria-labelledby": "oawSearchDialogTitle", closedby: "any" });
    const title = el("h2", "oaw-sr-only", "Search This Space and Open Agentic Workbench", { id: "oawSearchDialogTitle" });
    const panel = el("div", "oaw-search-panel"), head = el("div", "oaw-search-head");
    const inputWrap = el("search", "oaw-search-input-wrap", null, { "aria-label": "Search documentation and tools" });
    const icon = el("span", "oaw-search-icon", null, { "aria-hidden": "true" });
    icon.appendChild(svgIcon([["circle", { cx: "7", cy: "7", r: "4.8", stroke: "currentColor", "stroke-width": "1.6" }], ["path", { d: "M10.8 10.8 14 14", stroke: "currentColor", "stroke-width": "1.7", "stroke-linecap": "round" }]]));
    const label = el("label", "oaw-sr-only", "Search query", { for: "oawSearchInput" });
    const input = el("input", "oaw-search-input", null, { id: "oawSearchInput", type: "search", autofocus: "", autocomplete: "off", spellcheck: "false", placeholder: "Search tools, docs, workflows, demo views...", role: "combobox", "aria-autocomplete": "list", "aria-expanded": "false", "aria-controls": "oawSearchResults" });
    const clearBtn = el("button", "oaw-search-clear", "Clear", { type: "button", id: "oawSearchClearBtn", "aria-label": "Clear search query", "data-empty": "true" });
    const closeBtn = el("button", "oaw-search-close", null, { type: "button", id: "oawSearchCloseBtn", "aria-label": "Close search" });
    closeBtn.appendChild(svgIcon([["path", { d: "M4 4l8 8M12 4l-8 8", stroke: "currentColor", "stroke-width": "1.7", "stroke-linecap": "round" }]]));
    inputWrap.append(icon, label, input, clearBtn, closeBtn);
    const scopeBar = el("div", "oaw-search-scope-bar"), scopeGroup = el("div", "oaw-search-scope-group", null, { role: "group", "aria-label": "Search scope" });
    const spaceBtn = el("button", "oaw-search-scope-btn is-active", "This Space", { type: "button", "data-search-scope": "space", "aria-pressed": "true" });
    const allBtn = el("button", "oaw-search-scope-btn", "All OAW", { type: "button", "data-search-scope": "all", "aria-pressed": "false" });
    scopeGroup.append(spaceBtn, allBtn);
    const statusEl = el("span", "oaw-search-count", "", { id: "oawSearchStatus", role: "status", "aria-live": "off" });
    scopeBar.append(scopeGroup, statusEl);
    head.append(inputWrap, scopeBar);
    const body = el("div", "oaw-search-body"), resultsEl = el("ul", "oaw-search-results", null, { id: "oawSearchResults", role: "listbox", "aria-label": "Search results" });
    const emptyEl = el("div", "oaw-search-empty", null, { id: "oawSearchEmpty", hidden: "" }), emptyMsgEl = el("p", "oaw-search-empty-msg", "", { id: "oawSearchEmptyMsg" });
    const expandBtn = el("button", "oaw-search-expand-btn", "Search All OAW", { type: "button", id: "oawSearchExpandScopeBtn", hidden: "" });
    emptyEl.append(emptyMsgEl, expandBtn);
    body.append(resultsEl, emptyEl);
    const foot = el("div", "oaw-search-foot");
    for (const [keys, desc] of [[["↑", "↓"], "navigate"], [["Enter"], "open"], [["Esc"], "close"]]) {
      const hint = el("span", "oaw-search-hint");
      for (const k of keys) hint.appendChild(el("kbd", null, k));
      hint.appendChild(document.createTextNode(` ${desc}`));
      foot.appendChild(hint);
    }
    panel.append(head, body, foot);
    dialog.append(title, panel);
    document.body.appendChild(dialog);
    Object.assign(state, { dialog, input, clearBtn, statusEl, resultsEl, emptyEl, emptyMsgEl, expandBtn, scopeBtns: [spaceBtn, allBtn] });
    bindDialogEvents(dialog);
    return dialog;
  }

  function open(opts = {}) {
    const dialog = ensureDialog();
    try { document.querySelectorAll("[popover]:popover-open").forEach((p) => { try { p.hidePopover(); } catch (_err) {} }); } catch (_err) {}
    if (opts && (opts.scope === "all" || opts.scope === "space")) state.scope = opts.scope;
    if (!(dialog.open || dialog.hasAttribute("open"))) {
      if (typeof dialog.showModal === "function") { try { dialog.showModal(); } catch (_err) { dialog.setAttribute("open", ""); } } else dialog.setAttribute("open", "");
      syncTriggerState(true);
    }
    if (typeof opts?.query === "string") { state.input.value = opts.query; state.activeIdx = 0; }
    state.clearBtn.setAttribute("data-empty", state.input.value ? "false" : "true");
    setScope(state.scope);
    requestAnimationFrame(() => { state.input?.focus(); if (state.input?.value) state.input.select(); });
  }

  function close() {
    const dialog = state.dialog;
    if (!dialog) return;
    if (dialog.open || dialog.hasAttribute("open")) {
      if (typeof dialog.close === "function") { try { dialog.close(); } catch (_err) { dialog.removeAttribute("open"); } }
      if (dialog.open || dialog.hasAttribute("open")) dialog.removeAttribute("open");
    }
    if ("returnValue" in dialog) dialog.returnValue = "";
    syncTriggerState(false);
  }

  const isSlashBlocked = (n) => n instanceof Element && (n.isContentEditable || Boolean(n.closest("input, textarea, select, dialog[open]")) || Boolean(n.closest("[contenteditable]") && n.closest("[contenteditable]").getAttribute("contenteditable") !== "false"));

  function init() {
    if (state.bound) return;
    state.bound = true;
    ensureDialog();
    document.addEventListener("click", (ev) => {
      if (!ev.defaultPrevented && (ev.target instanceof Element ? ev.target : ev.target?.parentElement)?.closest("#btnGlobalSearch")) { ev.preventDefault(); open(); }
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.defaultPrevented || ev.isComposing) return;
      if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && !ev.shiftKey && String(ev.key || "").toLowerCase() === "k") {
        if (state.dialog && (state.dialog.open || state.dialog.hasAttribute("open"))) { ev.preventDefault(); close(); return; }
        if (!document.querySelector("dialog[open]")) { ev.preventDefault(); open(); }
        return;
      }
      if (ev.key === "/" && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !document.querySelector("dialog[open]") && !isSlashBlocked(document.activeElement) && !isSlashBlocked(ev.target)) { ev.preventDefault(); open(); }
    });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init, { once: true });
  else init();

  window.OawSearch = { open, close };
})();
