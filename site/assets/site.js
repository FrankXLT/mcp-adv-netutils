/* SPDX-License-Identifier: MIT */
/* mcp-adv-netutils Public Site - 4-Theme Sync, Popovers, Quickstart, Client Tabs, Docs & Copy */
(() => {
  const OAW_THEME_KEYS = ["oaw_theme_v99", "quiet-ui-site-theme", "netutils_theme"];
  const THEME_EVENTS = ["oaw:theme-change", "v9-theme-changed", "netutils-theme-changed"];
  const THEMES = { white: { scheme: "light", bg: "#FFFFFF", label: "Pure White" }, paper: { scheme: "light", bg: "#F6F4EF", label: "Warm Paper" }, "dark-paper": { scheme: "dark", bg: "#141312", label: "Dark Paper" }, dark: { scheme: "dark", bg: "#090D16", label: "Dark" } };
  const QUICKSTARTS = {
    stdio: { cmd: "docker run -i --rm ghcr.io/frankxlt/mcp-adv-netutils:latest --stdio", caption: "Runs all 38 network check, utility, saved destination, and monitoring tools locally over --stdio — zero open ports or secrets required." },
    http: { cmd: "./mcp-adv-netutils --http --http-addr=:8000 --data-dir=./data", caption: "Starts Network Studio (/web), Saved Destinations, 30-day history, scheduled monitoring, and remote/LAN MCP doorways." },
    compose: { cmd: "docker compose up -d", caption: "Launches the single compact container with persistent /data history, scheduled monitoring, and Network Studio (/web)." },
  };
  const MCP_TOOL_CATALOG_META = { total: 38, featuredTool: "manage_saved_destinations", featuredDetail: "list | save | delete | run with TargetGuard validation and automatic dest_<id> cron watchlist synchronization" };
  const SVG_NS = "http://www.w3.org/2000/svg", copyTimers = new WeakMap();
  const byId = (id) => document.getElementById(id), mql = (q) => (typeof window.matchMedia === "function" ? window.matchMedia(q) : null);
  const darkMql = mql("(prefers-color-scheme: dark)"), reducedMql = mql("(prefers-reduced-motion: reduce)"), desktopMql = mql("(min-width: 900px)");
  let currentTheme = "white", lastCopyMsg = "";

  function mk(tag, cls, text, attrs, ns) {
    const n = ns ? document.createElementNS(ns, tag) : document.createElement(tag);
    if (cls) { if (ns) n.setAttribute("class", cls); else n.className = cls; }
    if (text !== undefined && text !== null) n.textContent = String(text);
    if (attrs) for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    return n;
  }

  function normalizeTheme(raw) {
    const k = String(raw || "").trim();
    return Object.hasOwn(THEMES, k) ? k : k === "system" ? (darkMql?.matches ? "dark" : "white") : null;
  }
  function readStoredTheme() {
    for (const key of OAW_THEME_KEYS) { try { const v = normalizeTheme(localStorage.getItem(key)); if (v) return v; } catch (_e) {} }
    return null;
  }
  function syncThemeUI(rawTheme) {
    const theme = normalizeTheme(rawTheme) || "white", meta = THEMES[theme];
    currentTheme = theme;
    document.documentElement.dataset.theme = theme;
    document.querySelector('meta[name="color-scheme"]')?.setAttribute("content", meta.scheme);
    document.querySelector('meta[name="theme-color"]')?.setAttribute("content", meta.bg);
    document.querySelectorAll("[data-theme-opt], .oaw-theme-opt").forEach((b) => {
      const act = (b.getAttribute("data-theme-opt") || b.dataset?.theme || "") === theme;
      b.setAttribute("aria-pressed", String(act)); b.classList.toggle("is-active", act);
    });
    document.querySelectorAll("#oawThemeIndicator, #oawThemeLabel, [data-theme-indicator], .oaw-theme-indicator").forEach((el) => { el.textContent = meta.label; el.setAttribute("data-theme", theme); });
    const themeBtn = byId("oawThemeBtn"), sel = byId("themeSelect");
    if (themeBtn) themeBtn.dataset.theme = theme;
    if (sel && sel.value !== theme) sel.value = theme;
    return theme;
  }
  function setTheme(rawTheme, persist = true) {
    const theme = syncThemeUI(rawTheme);
    if (persist) OAW_THEME_KEYS.forEach((k) => { try { localStorage.setItem(k, theme); } catch (_e) {} });
    THEME_EVENTS.forEach((name) => window.dispatchEvent(new CustomEvent(name, { detail: { theme } })));
    return theme;
  }
  function initThemeControls() {
    let urlTheme = null;
    try { urlTheme = normalizeTheme(new URLSearchParams(window.location.search).get("theme")); } catch (_e) {}
    setTheme(urlTheme || readStoredTheme() || normalizeTheme(document.documentElement.dataset.theme) || "white", Boolean(urlTheme));
    document.querySelectorAll("[data-theme-opt], .oaw-theme-opt").forEach((b) => b.addEventListener("click", () => setTheme(b.getAttribute("data-theme-opt") || b.dataset?.theme, true)));
    byId("themeSelect")?.addEventListener("change", (ev) => setTheme(ev.target.value, true));
    window.addEventListener("storage", (ev) => { if (ev.key === null || OAW_THEME_KEYS.includes(ev.key)) syncThemeUI(normalizeTheme(ev.newValue) || readStoredTheme() || "white"); });
    const onEv = (ev) => { const next = normalizeTheme(ev?.detail?.theme); if (next && next !== currentTheme) syncThemeUI(next); };
    THEME_EVENTS.forEach((name) => window.addEventListener(name, onEv));
  }

  function clearPopoverPosition(pop) {
    if (!pop) return;
    Object.assign(pop.style, { position: "", margin: "", inset: "", top: "", left: "" });
    pop.style.removeProperty("position-anchor");
  }
  function clampPopover(pop, trigger, alignRight) {
    if (!pop || !trigger) return;
    clearPopoverPosition(pop);
    const rect = pop.getBoundingClientRect(), trig = trigger.getBoundingClientRect(), pad = 8;
    const anchored = typeof CSS !== "undefined" && typeof CSS.supports === "function" && CSS.supports("position-area", "block-end");
    if (anchored && rect.right <= window.innerWidth - pad && rect.left >= pad && rect.bottom <= window.innerHeight - pad) return;
    const maxLeft = Math.max(pad, window.innerWidth - rect.width - pad), rawLeft = alignRight ? trig.right - rect.width : trig.left;
    const rawTop = Math.min(trig.bottom + 6, Math.max(pad, window.innerHeight - rect.height - pad));
    pop.style.setProperty("position-anchor", "none");
    Object.assign(pop.style, { position: "fixed", margin: "0", inset: "auto", top: `${Math.round(Math.max(pad, rawTop))}px`, left: `${Math.round(Math.min(Math.max(pad, rawLeft), maxLeft))}px` });
  }
  function initTopbarPopovers() {
    const nativeSupport = typeof HTMLElement !== "undefined" && Object.hasOwn(HTMLElement.prototype, "popover");
    const specs = [
      { popId: "oawContextPopover", btnId: "oawContextBtn", alignRight: false }, { popId: "oawPillarPopover", btnId: "btnPillarSwitcher", alignRight: true },
      { popId: "oawThemePopover", btnId: "oawThemeBtn", alignRight: true }, { popId: "oawUserPopover", btnId: "btnUserMenu", alignRight: true },
      { popId: "oawQuickstartPopover", btnId: "oawQuickstartBtn", alignRight: true },
    ];
    const entries = specs.map((s) => {
      const el = byId(s.popId), trigger = byId(s.btnId) || document.querySelector(`[popovertarget="${s.popId}"], [aria-controls="${s.popId}"]`);
      return el && trigger ? { ...s, el, trigger, isNative: nativeSupport && el.hasAttribute("popover") && trigger.hasAttribute("popovertarget"), usesHidden: el.hasAttribute("hidden") } : null;
    }).filter(Boolean);
    if (!entries.length) return;
    const isOpen = (e) => (e.isNative ? e.el.matches(":popover-open") : e.el.classList.contains("is-open"));
    const setOpen = (e, open) => {
      if (e.isNative) { try { if (!open && e.el.matches(":popover-open")) e.el.hidePopover(); } catch (_err) {} return; }
      e.el.classList.toggle("is-open", open); if (e.usesHidden) e.el.hidden = !open;
      e.trigger.setAttribute("aria-expanded", String(open));
      if (open) requestAnimationFrame(() => clampPopover(e.el, e.trigger, e.alignRight)); else clearPopoverPosition(e.el);
    };
    const closeAll = (except = null) => entries.forEach((e) => { if (e.el !== except) setOpen(e, false); });
    entries.forEach((e) => {
      if (!e.isNative) e.trigger.addEventListener("click", () => { const open = !isOpen(e); closeAll(open ? e.el : null); setOpen(e, open); });
      e.el.addEventListener("toggle", (ev) => { const open = ev.newState === "open"; e.trigger.setAttribute("aria-expanded", String(open)); if (open) requestAnimationFrame(() => clampPopover(e.el, e.trigger, e.alignRight)); else clearPopoverPosition(e.el); });
      e.el.addEventListener("click", (ev) => { const o = ev.target instanceof Element ? ev.target : ev.target?.parentElement; if (o?.closest("a[href]")) closeAll(null); });
    });
    document.addEventListener("keydown", (ev) => { if (ev.key !== "Escape") return; const open = entries.find(isOpen); if (open) { closeAll(null); requestAnimationFrame(() => open.trigger.focus({ preventScroll: true })); } });
    document.addEventListener("click", (ev) => { const p = typeof ev.composedPath === "function" ? ev.composedPath() : [ev.target]; if (!entries.some((e) => p.includes(e.el) || p.includes(e.trigger))) entries.forEach((e) => { if (!e.isNative) setOpen(e, false); }); });
    window.addEventListener("resize", () => entries.forEach((e) => { if (isOpen(e)) clampPopover(e.el, e.trigger, e.alignRight); }));
  }

  function initQuickstartSwitcher() {
    const cmdEl = byId("quickstart-cmd");
    if (!cmdEl) return;
    const capEl = byId("quickstartCaption"), boxEl = byId("quickstartBox");
    const setMode = (mode, src, scroll) => {
      const key = Object.hasOwn(QUICKSTARTS, mode) ? mode : "stdio", cfg = QUICKSTARTS[key];
      cmdEl.textContent = src?.dataset?.quickstartCmd || cfg.cmd;
      if (capEl) capEl.textContent = src?.dataset?.quickstartCaption || cfg.caption;
      document.querySelectorAll("[data-quickstart-mode]").forEach((b) => { const a = b.getAttribute("data-quickstart-mode") === key; b.setAttribute("aria-pressed", String(a)); if (b.classList.contains("hero-cmd-pill")) b.classList.toggle("is-selected", a); });
      if (scroll && boxEl) boxEl.scrollIntoView({ behavior: reducedMql?.matches ? "auto" : "smooth", block: "nearest" });
    };
    document.querySelectorAll("[data-quickstart-mode]").forEach((b) => b.addEventListener("click", () => setMode(b.getAttribute("data-quickstart-mode"), b, b.classList.contains("hero-cmd-pill"))));
  }
  function initClientTabs() {
    const tabs = Array.from(document.querySelectorAll(".ov-client-tab, [data-client-target]"));
    if (!tabs.length) return;
    const activate = (tab) => {
      const scope = tab.closest('[role="tablist"], .ov-client-tabs') || document, target = tab.getAttribute("data-client-target") || tab.getAttribute("aria-controls") || "";
      scope.querySelectorAll(".ov-client-tab, [data-client-target]").forEach((t) => {
        const active = t === tab, pId = t.getAttribute("data-client-target") || t.getAttribute("aria-controls");
        t.classList.toggle("is-active", active);
        if (t.hasAttribute("aria-selected") || t.getAttribute("role") === "tab") t.setAttribute("aria-selected", String(active));
        if (t.hasAttribute("aria-pressed")) t.setAttribute("aria-pressed", String(active));
        const panel = pId ? (byId(pId) || document.querySelector(`[data-client-panel="${pId}"]`)) : null;
        if (panel) { panel.hidden = pId !== target; panel.classList.toggle("is-active", pId === target); }
      });
    };
    tabs.forEach((tab) => {
      tab.addEventListener("click", () => activate(tab));
      tab.addEventListener("keydown", (ev) => {
        const grp = Array.from((tab.closest('[role="tablist"], .ov-client-tabs') || document).querySelectorAll(".ov-client-tab, [data-client-target]"));
        const idx = grp.indexOf(tab), n = ev.key === "ArrowRight" ? (idx + 1) % grp.length : ev.key === "ArrowLeft" ? (idx - 1 + grp.length) % grp.length : ev.key === "Home" ? 0 : ev.key === "End" ? grp.length - 1 : -1;
        if (n >= 0) { ev.preventDefault(); grp[n].focus(); activate(grp[n]); }
      });
    });
  }

  function reportCopy(button, ok) {
    if (!button) return;
    const sib = button.nextElementSibling, tip = sib?.getAttribute("role") === "status" ? sib : button.parentElement?.querySelector('[role="status"]');
    clearTimeout(copyTimers.get(button));
    button.removeAttribute("data-copied"); button.removeAttribute("data-failed");
    let msg = ok ? "Copied" : "Copy failed";
    if (msg === lastCopyMsg) msg += "\u00A0";
    lastCopyMsg = msg;
    if (tip) tip.textContent = ""; else if (!button.querySelector(".icon-check")) { if (!button.dataset.origLabel) button.dataset.origLabel = button.textContent || "Copy"; button.textContent = ok ? "Copied" : "Copy failed"; }
    void button.offsetWidth;
    button.setAttribute(ok ? "data-copied" : "data-failed", "true");
    requestAnimationFrame(() => { if (tip) tip.textContent = msg; });
    copyTimers.set(button, setTimeout(() => { button.removeAttribute("data-copied"); button.removeAttribute("data-failed"); if (tip) tip.textContent = ""; else if (button.dataset.origLabel) button.textContent = button.dataset.origLabel; }, 2000));
  }
  async function runCopyCommand(button, targetEl) {
    if (!button) return;
    const explicit = button.getAttribute("data-copy-text"), tId = button.getAttribute("commandfor") || button.getAttribute("data-copy-target") || "";
    const target = targetEl || (tId ? byId(tId) : null) || button.closest(".copy-box, .quickstart-box")?.querySelector("pre, code") || button.parentElement?.parentElement?.querySelector("pre, code");
    const text = String(explicit ?? (target ? (target.matches("input, textarea") ? target.value : (target.innerText || target.textContent || "")) : "")).trim();
    if (!text) return reportCopy(button, false);
    try { if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") throw new Error("no clipboard"); await navigator.clipboard.writeText(text); reportCopy(button, true); } catch (_e) { reportCopy(button, false); }
  }
  function initCopyCommands() {
    if (document.documentElement.dataset.netutilsCopyBound === "1") return;
    document.documentElement.dataset.netutilsCopyBound = "1";
    document.addEventListener("command", (ev) => { if (ev.command === "--copy") runCopyCommand(ev.source, ev.target); }, true);
    document.addEventListener("click", (ev) => {
      if (ev.defaultPrevented) return;
      const origin = ev.target instanceof Element ? ev.target : ev.target?.parentElement;
      const btn = origin?.closest('button[data-copy-target], button.btn-copy, button.copy-btn, button[command="--copy"]');
      if (!btn || (btn.getAttribute("command") === "--copy" && "CommandEvent" in window)) return;
      const tId = btn.getAttribute("data-copy-target") || btn.getAttribute("commandfor") || "";
      runCopyCommand(btn, tId ? byId(tId) : null);
    });
  }
  function enhanceCodeAndTables() {
    let seq = 0;
    const ico = (cls, d, tag = "path") => { const s = mk("svg", cls, null, { viewBox: "0 0 24 24", width: "16", height: "16", fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" }, SVG_NS); d.forEach((a) => s.appendChild(mk(tag, null, null, a, SVG_NS))); return s; };
    document.querySelectorAll(".docs-main pre, [data-doc-section] pre, .docs-prose pre, .copy-box pre, pre[data-copyable]").forEach((pre) => {
      if (pre.hasAttribute("data-no-copy") || (pre.classList.contains("ascii-preview") && !pre.hasAttribute("data-copyable") && !pre.closest(".copy-box"))) return;
      if (!pre.hasAttribute("tabindex")) pre.setAttribute("tabindex", "0");
      if (!pre.id) { seq += 1; pre.id = `site-code-${seq}`; }
      let box = pre.closest(".copy-box");
      if (!box) { box = mk("div", "copy-box"); pre.parentNode.insertBefore(box, pre); box.appendChild(pre); }
      if (box.querySelector(".copy-btn, .btn-copy")) return;
      const btn = mk("button", "copy-btn", null, { type: "button", command: "--copy", commandfor: pre.id, "aria-label": "Copy code block" });
      btn.append(ico("icon-copy", [{ d: "M11 9h9a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2v-9a2 2 0 0 1 2-2Z" }, { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" }]), ico("icon-check", [{ points: "20 6 9 17 4 12" }], "polyline"));
      const ctrl = mk("div", "copy-control"); ctrl.append(btn, mk("span", "copy-tip", "", { role: "status", "aria-live": "polite" })); box.appendChild(ctrl);
    });
    document.querySelectorAll(".docs-prose table, [data-doc-section] table").forEach((t) => {
      if (t.closest(".doc-table-wrap, .va-table-wrap")) return;
      const wrap = mk("div", "doc-table-wrap", null, { tabindex: "0", role: "region", "aria-label": "Reference table" }); t.parentNode.insertBefore(wrap, t); wrap.appendChild(t);
    });
  }

  function collectDocSections(tocList) {
    const sections = Array.from(document.querySelectorAll("[data-doc-section], .docs-chapter"));
    if (!sections.length) return { records: [], groupNodes: new Map() };
    const groupNodes = new Map(), existing = new Map();
    if (tocList) tocList.querySelectorAll("a[href^='#']").forEach((a) => existing.set(a.getAttribute("href"), a));
    let lastGroup = "";
    const records = sections.map((sec, idx) => {
      if (!sec.id) sec.id = `doc-section-${idx + 1}`;
      const slug = sec.getAttribute("data-slug") || sec.id.replace(/^doc-/, ""), group = (sec.getAttribute("data-doc-group") || sec.getAttribute("data-group") || "").trim();
      const title = sec.getAttribute("data-doc-title") || sec.querySelector(".docs-chapter-title, h2, h3")?.textContent.trim() || slug;
      let tocLink = existing.get(`#${sec.id}`) || existing.get(`#doc-${slug}`) || null, tocItemEl = tocLink ? tocLink.closest("li") : null;
      if (tocList && !existing.size) {
        if (group && group !== lastGroup) { lastGroup = group; const g = mk("li", "docs-toc-group-label", group, { "aria-hidden": "true" }); tocList.appendChild(g); groupNodes.set(group, g); }
        tocItemEl = mk("li", null, null, { "data-slug": slug }); tocLink = mk("a", "docs-toc-link", title, { href: `#${sec.id}` }); tocItemEl.appendChild(tocLink); tocList.appendChild(tocItemEl);
      }
      return { slug, anchorId: sec.id, title, group, sectionEl: sec, tocItemEl, tocLink, haystack: `${title} ${group} ${sec.getAttribute("data-keywords") || ""} ${slug} ${sec.textContent || ""}`.toLowerCase() };
    });
    return { records, groupNodes };
  }
  function syncDocsActiveUi(dom, records, state, slug) {
    if (!state.visible.length) { records.forEach((r) => r.tocLink?.removeAttribute("aria-current")); if (dom.pagerEl) dom.pagerEl.hidden = true; return; }
    const idx = Math.max(0, state.visible.findIndex((r) => r.slug === slug));
    state.activeSlug = state.visible[idx].slug;
    records.forEach((r) => { if (r.tocLink) { if (r.slug === state.activeSlug && !r.sectionEl.hidden) r.tocLink.setAttribute("aria-current", "true"); else r.tocLink.removeAttribute("aria-current"); } });
    if (dom.pagerEl) {
      const link = (dir, label, rec) => { const el = mk(rec ? "a" : "span", "docs-pager-link", null, { "data-dir": dir, ...(rec ? { href: `#${rec.anchorId}` } : { "aria-disabled": "true" }) }); el.append(mk("span", "docs-pager-label", label), mk("span", "docs-pager-title", rec ? rec.title : "None")); return el; };
      dom.pagerEl.hidden = false; dom.pagerEl.replaceChildren(link("prev", "Previous chapter", idx > 0 ? state.visible[idx - 1] : null), link("next", "Next chapter", idx < state.visible.length - 1 ? state.visible[idx + 1] : null));
    }
  }
  function applyDocsFilter(dom, records, groupNodes, state, rawVal) {
    const trimmed = String(rawVal || "").trim(), terms = trimmed ? trimmed.toLowerCase().split(/\s+/) : [], activeGroups = new Set();
    if (dom.clearBtn) dom.clearBtn.hidden = !trimmed.length;
    state.visible = [];
    records.forEach((r) => {
      const matched = !terms.length || terms.every((t) => r.haystack.includes(t));
      r.sectionEl.hidden = !matched; if (r.tocItemEl) r.tocItemEl.hidden = !matched;
      if (trimmed && matched) r.sectionEl.setAttribute("data-search-match", "true"); else r.sectionEl.removeAttribute("data-search-match");
      if (matched) { state.visible.push(r); if (r.group) activeGroups.add(r.group); }
    });
    groupNodes.forEach((el, grp) => { el.hidden = !activeGroups.has(grp); });
    if (dom.statusEl) dom.statusEl.textContent = trimmed ? `Showing ${state.visible.length} of ${records.length} sections for "${trimmed}"` : `Showing ${records.length} of ${records.length} sections`;
    if (dom.emptyState) { const empty = !state.visible.length; if (empty && dom.emptyQuery) dom.emptyQuery.textContent = trimmed || String(rawVal || ""); dom.emptyState.hidden = !empty; dom.emptyState.classList.toggle("hidden", !empty); }
    syncDocsActiveUi(dom, records, state, state.visible.some((r) => r.slug === state.activeSlug) ? state.activeSlug : (state.visible[0]?.slug || ""));
  }
  function jumpToDocAnchor(dom, records, groupNodes, state, hashStr, updateHash = true) {
    const id = String(hashStr || "").replace(/^#/, ""), rec = records.find((r) => r.anchorId === id || `doc-${r.slug}` === id);
    if (!rec) return;
    if (rec.sectionEl.hidden) { if (dom.searchInput) dom.searchInput.value = ""; applyDocsFilter(dom, records, groupNodes, state, ""); }
    state.lockUntil = Date.now() + 450; syncDocsActiveUi(dom, records, state, rec.slug);
    if (updateHash && location.hash !== `#${rec.anchorId}`) history.replaceState(null, "", `#${rec.anchorId}`);
    rec.sectionEl.scrollIntoView({ behavior: reducedMql?.matches ? "auto" : "smooth", block: "start" });
    if (dom.tocToggle && dom.tocNav && !desktopMql?.matches) { dom.tocNav.classList.remove("is-open"); dom.tocToggle.setAttribute("aria-expanded", "false"); }
  }
  function initDocsController() {
    if (window.NETUTILS_DOCS_DATA || byId("docsArticleHost")) return;
    const tocList = byId("docsTocList"), searchInput = byId("docsSearchInput"), { records, groupNodes } = collectDocSections(tocList);
    if (!records.length && !searchInput) return;
    const dom = { searchInput, clearBtn: byId("docsSearchClearBtn"), statusEl: byId("docsSearchStatus"), emptyState: byId("docsEmptyState"), emptyQuery: byId("docsEmptyQuery"), tocNav: byId("docsTocNav") || tocList?.closest("nav"), tocToggle: byId("docsTocToggle"), pagerEl: byId("docsPager") };
    const state = { visible: records.slice(), activeSlug: records[0]?.slug || "", lockUntil: 0 };
    const reset = () => { if (dom.searchInput) { dom.searchInput.value = ""; dom.searchInput.removeAttribute("aria-invalid"); dom.searchInput.focus(); } applyDocsFilter(dom, records, groupNodes, state, ""); };
    dom.searchInput?.addEventListener("input", () => applyDocsFilter(dom, records, groupNodes, state, dom.searchInput.value));
    dom.searchInput?.addEventListener("keydown", (ev) => { if (ev.key === "Escape" && dom.searchInput.value) { ev.preventDefault(); reset(); } });
    dom.clearBtn?.addEventListener("click", reset);
    document.addEventListener("click", (ev) => {
      const o = ev.target instanceof Element ? ev.target : ev.target?.parentElement;
      if (o?.closest("[data-docs-reset]")) { ev.preventDefault(); return reset(); }
      const href = o?.closest('a[href^="#"]')?.getAttribute("href") || "";
      if (href && records.some((r) => `#${r.anchorId}` === href || `#doc-${r.slug}` === href)) { ev.preventDefault(); jumpToDocAnchor(dom, records, groupNodes, state, href, true); }
    });
    if (dom.tocToggle && dom.tocNav) { dom.tocNav.dataset.collapsible = "true"; dom.tocToggle.setAttribute("aria-expanded", "false"); dom.tocToggle.addEventListener("click", () => { const open = !dom.tocNav.classList.contains("is-open"); dom.tocNav.classList.toggle("is-open", open); dom.tocToggle.setAttribute("aria-expanded", String(open)); }); }
    if ("IntersectionObserver" in window && records.length) {
      const vis = new Set(), io = new IntersectionObserver((items) => { items.forEach((it) => (it.isIntersecting ? vis.add(it.target) : vis.delete(it.target))); if (Date.now() < state.lockUntil || !vis.size) return; const hit = state.visible.find((r) => vis.has(r.sectionEl)); if (hit && hit.slug !== state.activeSlug) syncDocsActiveUi(dom, records, state, hit.slug); }, { rootMargin: "-18% 0px -62% 0px", threshold: [0, 0.1] });
      records.forEach((r) => io.observe(r.sectionEl));
    }
    window.addEventListener("hashchange", () => { if (location.hash) jumpToDocAnchor(dom, records, groupNodes, state, location.hash, false); });
    applyDocsFilter(dom, records, groupNodes, state, dom.searchInput ? dom.searchInput.value : "");
    if (location.hash) jumpToDocAnchor(dom, records, groupNodes, state, location.hash, false);
  }
  function initToolFilterBar() {
    if (window.NETUTILS_DOCS_DATA || byId("docsArticleHost")) return;
    const bar = byId("docsToolFilterBar");
    if (!bar) return;
    const statusEl = byId("docsToolFilterStatus"), sections = Array.from(document.querySelectorAll("#doc-tools [data-tool-section]")), buttons = Array.from(bar.querySelectorAll("[data-tool-filter]"));
    const totalRows = sections.reduce((sum, sec) => sum + sec.querySelectorAll("tbody tr").length, 0) || MCP_TOOL_CATALOG_META.total;
    const apply = (group) => {
      let visibleRows = 0;
      sections.forEach((s) => { const show = group === "all" || s.getAttribute("data-tool-section") === group; s.hidden = !show; if (show) visibleRows += s.querySelectorAll("tbody tr").length; });
      buttons.forEach((b) => { const active = b.getAttribute("data-tool-filter") === group; b.setAttribute("aria-pressed", String(active)); b.classList.toggle("is-selected", active); });
      if (statusEl) statusEl.textContent = `Showing ${visibleRows} of ${totalRows} registered MCP tools`;
    };
    buttons.forEach((b) => b.addEventListener("click", () => apply(b.getAttribute("data-tool-filter") || "all")));
    byId("docsSearchInput")?.addEventListener("input", () => { if (byId("docsSearchInput")?.value.trim()) apply("all"); });
    apply("all");
  }

  function initPulseFeedCollapse() {
    const wrap = byId("pulseFeedWrap"), feed = byId("siteOawPulse");
    if (!wrap || !feed) return;
    const collapse = () => { wrap.hidden = true; };
    if (feed.hidden) collapse();
    feed.addEventListener("pulse:offline", collapse);
    window.addEventListener("pulse:offline", collapse);
    if (typeof MutationObserver !== "undefined") {
      new MutationObserver(() => { if (feed.hidden) collapse(); }).observe(feed, { attributes: true, attributeFilter: ["hidden"] });
    }
    setTimeout(() => { if (typeof customElements === "undefined" || !customElements.get("oaw-pulse-feed") || feed.hidden) collapse(); }, 4500);
  }

  function boot() { initThemeControls(); initTopbarPopovers(); initQuickstartSwitcher(); initClientTabs(); initCopyCommands(); enhanceCodeAndTables(); initDocsController(); initToolFilterBar(); initPulseFeedCollapse(); }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot, { once: true }); else boot();
  window.NetutilsSite = { setTheme, getTheme: () => currentTheme, toolCatalog: MCP_TOOL_CATALOG_META };
})();
