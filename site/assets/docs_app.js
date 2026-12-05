/* SPDX-License-Identifier: MIT */
/* OAW Unified Docs Reader — 9-Guide Four-Layer Renderer, Tool Filter, Mobile Subbar Sheet & Deep Hash Router */
(() => {
  const SVG_NS = "http://www.w3.org/2000/svg";
  const TOOL_GROUPS = [
    ["all", "All"], ["core", "Core & Utility"], ["probes", "Active Probes"],
    ["recipes", "Diagnostic Recipes"], ["manage", "Digest, Cron & Auth"],
  ];
  const HASH_PREFIX_CHAPTER = [
    ["ov-", "doc-overview"], ["glossary-", "doc-concepts"], ["concepts-", "doc-concepts"],
    ["quickstart-", "doc-quickstart"], ["wf-", "doc-everyday-workflows"],
    ["studio-", "doc-studio-tour"], ["arch-", "doc-architecture"], ["sec-", "doc-architecture"],
    ["watcher-", "doc-deployment"], ["deploy-", "doc-deployment"],
    ["tools-", "doc-reference"], ["ref-", "doc-reference"], ["rel-", "doc-changelog"],
  ];
  const byId = (id) => document.getElementById(id);
  const reducedMotion = () => typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const desktopMql = typeof window.matchMedia === "function" ? window.matchMedia("(min-width: 960px)") : null;
  const copyTimers = new WeakMap();
  let codeSeq = 0;

  function mk(tag, cls, text, attrs) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    if (attrs) for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null) n.setAttribute(k, String(v));
    return n;
  }

  function svgIcon(cls, shapes) {
    const svg = document.createElementNS(SVG_NS, "svg");
    for (const [k, v] of [["class", cls], ["viewBox", "0 0 24 24"], ["width", "16"], ["height", "16"], ["fill", "none"], ["stroke", "currentColor"], ["stroke-width", "2"], ["stroke-linecap", "round"], ["stroke-linejoin", "round"], ["aria-hidden", "true"]]) svg.setAttribute(k, v);
    for (const [tag, attrs] of shapes) { const s = document.createElementNS(SVG_NS, tag); for (const [k, v] of Object.entries(attrs)) s.setAttribute(k, v); svg.appendChild(s); }
    return svg;
  }

  function sanitizeFragment(htmlStr) {
    const urlAttrs = new Set(["href", "xlink:href", "src", "srcset", "ping", "formaction", "action", "data", "poster"]);
    const isUnsafeUrl = (val) => /^(?:javascript|vbscript|data):/i.test(val.replace(/[\u0000-\u0020\u007f]+/g, ""));
    const tpl = document.createElement("template");
    tpl.innerHTML = String(htmlStr || "");
    for (const bad of tpl.content.querySelectorAll("script, iframe, object, embed, style, link, foreignObject, animate, animateTransform, animateMotion, set, use, base, meta, form")) bad.remove();
    const walker = document.createTreeWalker(tpl.content, NodeFilter.SHOW_ELEMENT);
    for (let el; (el = walker.nextNode()); ) {
      for (const attr of Array.from(el.attributes)) {
        const name = attr.name.toLowerCase();
        const unsafeUrl = urlAttrs.has(name) && (name === "srcset" ? attr.value.split(",").some(isUnsafeUrl) : name === "ping" ? attr.value.trim().split(/\s+/).some(isUnsafeUrl) : isUnsafeUrl(attr.value));
        if (name.startsWith("on") || name === "srcdoc" || name === "style" || unsafeUrl) el.removeAttribute(attr.name);
      }
    }
    return tpl.content;
  }

  function reportCopy(btn, ok) {
    const tip = btn.parentElement?.querySelector(".copy-tip");
    clearTimeout(copyTimers.get(btn));
    btn.removeAttribute("data-copied"); btn.removeAttribute("data-failed");
    btn.setAttribute(ok ? "data-copied" : "data-failed", "true");
    if (tip) tip.textContent = ok ? "Copied" : "Copy failed";
    copyTimers.set(btn, setTimeout(() => { btn.removeAttribute("data-copied"); btn.removeAttribute("data-failed"); if (tip) tip.textContent = ""; }, 1800));
  }

  async function runCopy(btn) {
    const pre = byId(btn?.getAttribute("commandfor") || "");
    const text = String(pre ? (pre.innerText || pre.textContent || "") : "").trim();
    if (!text) { reportCopy(btn, false); return; }
    try { if (!navigator.clipboard?.writeText) throw new Error("Clipboard unavailable"); await navigator.clipboard.writeText(text); reportCopy(btn, true); }
    catch (_err) { reportCopy(btn, false); }
  }

  function bindCopyHandler() {
    if (document.documentElement.dataset.netutilsCopyBound === "1") return;
    document.documentElement.dataset.netutilsCopyBound = "1";
    document.addEventListener("command", (ev) => { if (ev.command === "--copy" && ev.source) runCopy(ev.source); }, true);
    if (!("CommandEvent" in window)) {
      document.addEventListener("click", (ev) => {
        if (ev.defaultPrevented) return;
        const btn = (ev.target instanceof Element ? ev.target : ev.target?.parentElement)?.closest('button[command="--copy"]');
        if (btn) runCopy(btn);
      });
    }
  }

  function enhanceChapterDom(root) {
    for (const table of Array.from(root.querySelectorAll("table"))) {
      if (table.closest(".doc-table-wrap, .va-table-wrap")) continue;
      const wrap = mk("div", "doc-table-wrap", null, { tabindex: "0", role: "region", "aria-label": "Reference table" });
      table.parentNode.insertBefore(wrap, table); wrap.appendChild(table);
    }
    for (const pre of Array.from(root.querySelectorAll(".doc-pre, pre"))) {
      pre.classList.add("doc-pre");
      if (!pre.hasAttribute("tabindex")) pre.setAttribute("tabindex", "0");
      if (!pre.id) { codeSeq += 1; pre.id = `docs-pre-${codeSeq}`; }
      let box = pre.closest(".copy-box");
      if (!box) { box = mk("div", "copy-box"); pre.parentNode.insertBefore(box, pre); box.appendChild(pre); }
      if (box.querySelector(".copy-btn")) continue;
      const btn = mk("button", "copy-btn", null, { type: "button", command: "--copy", commandfor: pre.id, "aria-label": "Copy code block" });
      btn.append(
        svgIcon("icon-copy", [["path", { d: "M11 9h9a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2v-9a2 2 0 0 1 2-2Z" }], ["path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" }]]),
        svgIcon("icon-check", [["polyline", { points: "20 6 9 17 4 12" }]]),
      );
      const ctrl = mk("div", "copy-control");
      ctrl.append(btn, mk("span", "copy-tip", "", { role: "status", "aria-live": "polite" }));
      box.appendChild(ctrl);
    }
  }

  function initToolsFilterBar(root) {
    const bar = root.querySelector("#docsToolFilterBar"), grid = root.querySelector("#docsToolGrid");
    if (!bar || !grid) return;
    const cards = Array.from(grid.querySelectorAll(".doc-tool-card[data-tool-group]"));
    const counts = { all: cards.length, core: 0, probes: 0, recipes: 0, manage: 0 };
    for (const c of cards) { const g = c.getAttribute("data-tool-group") || ""; if (Object.hasOwn(counts, g)) counts[g] += 1; }
    bar.className = "doc-tool-filter-bar"; bar.setAttribute("role", "group"); bar.setAttribute("aria-label", "Filter 38 MCP tools by category");
    const chips = TOOL_GROUPS.map(([slug, label]) => mk("button", `doc-tool-chip${slug === "all" ? " is-active" : ""}`, `${label} (${counts[slug] || 0})`, { type: "button", "data-tool-filter": slug, "aria-pressed": slug === "all" ? "true" : "false" }));
    const status = mk("span", "oaw-search-count", `Showing ${cards.length} of ${cards.length} tools`, { id: "docsToolFilterStatus", role: "status", "aria-live": "polite" });
    bar.replaceChildren(...chips, status);
    const apply = (slug) => {
      let shown = 0;
      for (const card of cards) { const ok = slug === "all" || card.getAttribute("data-tool-group") === slug; card.hidden = !ok; if (ok) shown += 1; }
      for (const chip of chips) { const act = chip.getAttribute("data-tool-filter") === slug; chip.classList.toggle("is-active", act); chip.setAttribute("aria-pressed", String(act)); }
      status.textContent = `Showing ${shown} of ${cards.length} tools`;
    };
    chips.forEach((chip) => chip.addEventListener("click", () => apply(chip.getAttribute("data-tool-filter") || "all")));
  }

  function prepareChapters(data) {
    return (Array.isArray(data?.chapters) ? data.chapters : []).map((ch, idx) => {
      const subs = Array.isArray(ch.subsections) ? ch.subsections : [];
      const kw = Array.isArray(ch.keywords) ? ch.keywords.join(" ") : String(ch.keywords || "");
      const subText = subs.map((s) => `${s.id || ""} ${s.title || ""}`).join(" ");
      return {
        ...ch, id: String(ch.id || `ch-${idx + 1}`), num: ch.num ?? (idx + 1),
        group: String(ch.group || "Documentation"), title: String(ch.title || ch.id || `Chapter ${idx + 1}`),
        shortTitle: String(ch.shortTitle || ch.title || ch.id || `Chapter ${idx + 1}`), subsections: subs,
        haystack: `${ch.title || ""} ${ch.shortTitle || ""} ${ch.group || ""} ${ch.summary || ""} ${kw} ${subText} ${ch.searchText || ""}`.toLowerCase(),
      };
    });
  }

  function resolveHashTarget(chapters, rawHash, aliases) {
    let clean = String(rawHash || "").replace(/^#/, "").trim();
    try { clean = decodeURIComponent(clean); } catch (_err) {}
    if (!clean || !chapters.length) return null;
    const aliased = aliases && aliases[clean] ? String(aliases[clean]) : clean;
    const direct = chapters.find((ch) => ch.id === aliased || ch.id === clean);
    if (direct) return { chapter: direct, subId: null };
    for (const ch of chapters) if (ch.subsections.some((s) => s.id === clean)) return { chapter: ch, subId: clean };
    if (clean.startsWith("ch-")) {
      const legacy = chapters.find((ch) => ch.id === `doc-${clean.slice(3)}` || ch.id.includes(clean.slice(3)));
      if (legacy) return { chapter: legacy, subId: null };
    }
    const htmlMatch = chapters.find((ch) => String(ch.html || "").includes(`id="${clean}"`));
    if (htmlMatch) return { chapter: htmlMatch, subId: clean };
    for (const [prefix, cid] of HASH_PREFIX_CHAPTER) if (clean.startsWith(prefix)) { const ch = chapters.find((c) => c.id === cid); if (ch) return { chapter: ch, subId: clean }; }
    return null;
  }

  function buildTocContainer(listEl, chapters, groupsOrder) {
    if (!listEl) return [];
    const isUl = /^(UL|OL)$/i.test(String(listEl.tagName || "")), grouped = new Map();
    for (const g of groupsOrder) grouped.set(g, []);
    for (const ch of chapters) { if (!grouped.has(ch.group)) grouped.set(ch.group, []); grouped.get(ch.group).push(ch); }
    const frag = document.createDocumentFragment(), refs = [];
    for (const [groupName, items] of grouped.entries()) {
      if (!items.length) continue;
      const grpEl = mk(isUl ? "li" : "div", "docs-rail-group", null, { "data-group": groupName });
      if (isUl) grpEl.style.listStyle = "none";
      grpEl.appendChild(mk("div", "docs-rail-group-title", groupName));
      const chRefs = [];
      for (const ch of items) {
        const btn = mk("button", "docs-rail-item", `${String(ch.num).padStart(2, "0")} · ${ch.shortTitle}`, { type: "button", "data-chapter-id": ch.id });
        const subsWrap = mk("div", "docs-rail-subs", null, { "data-subs-for": ch.id, hidden: "" });
        const subLinks = ch.subsections.map((sub) => {
          const a = mk("a", "docs-rail-sub", sub.title, { href: `#${sub.id}`, "data-chapter-id": ch.id, "data-sub-id": sub.id });
          subsWrap.appendChild(a);
          return { id: sub.id, titleLow: String(sub.title || "").toLowerCase(), el: a };
        });
        grpEl.append(btn, subsWrap); chRefs.push({ ch, btn, subsWrap, subLinks });
      }
      frag.appendChild(grpEl); refs.push({ grpEl, chRefs });
    }
    listEl.replaceChildren(frag);
    return refs;
  }

  function bindModalSheet(dom) {
    const { tocDialog, menuBtn, closeBtn } = dom;
    if (!tocDialog) return () => {};
    tocDialog.setAttribute("closedby", "any");
    const isOpen = () => Boolean(tocDialog.open || tocDialog.hasAttribute("open"));
    const syncExp = (open) => menuBtn?.setAttribute("aria-expanded", String(Boolean(open)));
    const openDialog = () => {
      if (isOpen()) return;
      if (typeof tocDialog.showModal === "function") { try { tocDialog.showModal(); } catch (_e) { tocDialog.setAttribute("open", ""); } } else tocDialog.setAttribute("open", "");
      syncExp(true);
    };
    const closeDialog = () => {
      if (isOpen()) { if (typeof tocDialog.close === "function") { try { tocDialog.close(); } catch (_e) { tocDialog.removeAttribute("open"); } } if (isOpen()) tocDialog.removeAttribute("open"); }
      syncExp(false);
    };
    menuBtn?.addEventListener("click", () => (isOpen() ? closeDialog() : openDialog()));
    closeBtn?.addEventListener("click", closeDialog);
    tocDialog.addEventListener("close", () => syncExp(false));
    if (typeof HTMLDialogElement === "undefined" || !("closedBy" in HTMLDialogElement.prototype)) {
      const out = (ev) => { const r = tocDialog.getBoundingClientRect(); return ev.clientX < r.left || ev.clientX > r.right || ev.clientY < r.top || ev.clientY > r.bottom; };
      let pressedOut = false;
      tocDialog.addEventListener("pointerdown", (ev) => { pressedOut = out(ev); });
      tocDialog.addEventListener("pointerup", (ev) => { if (pressedOut && out(ev)) closeDialog(); pressedOut = false; });
      tocDialog.addEventListener("pointercancel", () => { pressedOut = false; });
    }
    desktopMql?.addEventListener?.("change", (ev) => { if (ev.matches) closeDialog(); });
    syncExp(isOpen());
    return closeDialog;
  }

  function syncTocTrees(railTrees, state) {
    const visibleIds = new Set(state.visible.map((c) => c.id));
    for (const { grpEl, chRefs } of railTrees) {
      let grpVisible = false;
      for (const { ch, btn, subsWrap, subLinks } of chRefs) {
        const chMatch = visibleIds.has(ch.id), isActive = ch.id === state.activeId;
        btn.hidden = !chMatch; btn.classList.toggle("is-active", isActive);
        if (isActive) btn.setAttribute("aria-current", "page"); else btn.removeAttribute("aria-current");
        if (chMatch) grpVisible = true;
        let anySubMatch = false;
        for (const sub of subLinks) {
          const subMatch = !state.terms.length || state.terms.every((t) => sub.titleLow.includes(t) || sub.id.toLowerCase().includes(t));
          sub.el.hidden = !chMatch || (state.terms.length > 0 && !subMatch && !isActive);
          if (subMatch) anySubMatch = true;
          const subAct = isActive && sub.id === state.activeSubId;
          sub.el.classList.toggle("is-active", subAct);
          if (subAct) sub.el.setAttribute("aria-current", "location"); else sub.el.removeAttribute("aria-current");
        }
        subsWrap.hidden = !chMatch || !subLinks.length || (!isActive && (!state.terms.length || !anySubMatch));
      }
      grpEl.hidden = !grpVisible;
    }
  }

  function renderPagerDom(pagerEl, visible, activeCh, onSelect) {
    if (!pagerEl) return;
    if (!visible.length || !activeCh) { pagerEl.hidden = true; return; }
    const idx = visible.findIndex((c) => c.id === activeCh.id);
    const prev = idx > 0 ? visible[idx - 1] : null, next = idx >= 0 && idx < visible.length - 1 ? visible[idx + 1] : null;
    const makeBtn = (dir, label, ch) => {
      const b = mk("button", "docs-pager-link", null, { type: "button", "data-dir": dir, ...(ch ? { "data-chapter-id": ch.id } : { disabled: "", "aria-disabled": "true" }) });
      if (dir === "prev") b.style.textAlign = "start";
      b.append(mk("span", "docs-pager-label", label), mk("span", "docs-pager-title", ch ? `${String(ch.num).padStart(2, "0")} · ${ch.title}` : "None"));
      if (ch) b.addEventListener("click", () => onSelect(ch.id, null, { updateHash: true, scrollTop: true }));
      return b;
    };
    pagerEl.hidden = false;
    pagerEl.replaceChildren(makeBtn("prev", "Previous chapter", prev), makeBtn("next", "Next chapter", next));
  }

  function renderChapterDom(dom, ch, visible, onSelect) {
    if (!ch) {
      dom.articleHost.hidden = true;
      if (dom.currentTitleEl) dom.currentTitleEl.textContent = "No matching chapters";
      renderPagerDom(dom.pagerEl, visible, null, onSelect);
      return;
    }
    dom.articleHost.hidden = false;
    const section = mk("section", "docs-chapter doc-section", null, { id: ch.id, tabindex: "-1" }), header = mk("header", "docs-hero");
    if (ch.kicker) header.appendChild(mk("span", "docs-kicker", ch.kicker));
    header.appendChild(mk("h2", "docs-title", ch.title));
    if (ch.summary) header.appendChild(mk("p", "docs-lead", ch.summary));
    const body = mk("div", "docs-prose");
    body.appendChild(sanitizeFragment(ch.html || ""));
    enhanceChapterDom(body);
    section.append(header, body);
    dom.articleHost.replaceChildren(section);
    if (ch.id === "doc-reference" || ch.id === "ch-tools") initToolsFilterBar(section);
    if (dom.currentTitleEl) dom.currentTitleEl.textContent = `${String(ch.num).padStart(2, "0")} · ${ch.shortTitle}`;
    renderPagerDom(dom.pagerEl, visible, ch, onSelect);
  }

  function createReader(dom, chapters, groupsOrder, aliases) {
    const state = { visible: chapters.slice(), activeId: chapters[0]?.id || "", activeSubId: "", terms: [] };
    const railTrees = [...buildTocContainer(dom.tocList, chapters, groupsOrder), ...buildTocContainer(dom.modalList, chapters, groupsOrder)];
    const scrollMainTop = () => {
      window.scrollTo({ top: 0, behavior: "auto" });
      if (typeof requestAnimationFrame === "function") requestAnimationFrame(() => window.scrollTo({ top: 0, behavior: "auto" }));
    };

    function selectChapter(chapterId, subId = null, opts = {}) {
      const ch = chapters.find((c) => c.id === chapterId) || state.visible[0] || chapters[0];
      if (!ch) return false;
      const changed = state.activeId !== ch.id || dom.articleHost.firstElementChild?.id !== ch.id;
      state.activeId = ch.id; state.activeSubId = subId || "";
      if (changed) renderChapterDom(dom, ch, state.visible, selectChapter);
      syncTocTrees(railTrees, state);
      dom.closeTocDialog();
      const targetHash = `#${subId || ch.id}`;
      if (opts.updateHash && window.location.hash !== targetHash) history.replaceState(null, "", targetHash);
      if (subId) { const subEl = byId(subId); if (subEl) { subEl.scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth", block: "start" }); return true; } }
      if (opts.scrollTop) scrollMainTop();
      return true;
    }

    function applyFilter(rawQuery) {
      const trimmed = String(rawQuery || "").trim();
      state.terms = trimmed ? trimmed.toLowerCase().split(/\s+/).filter(Boolean) : [];
      state.visible = state.terms.length ? chapters.filter((ch) => state.terms.every((t) => ch.haystack.includes(t))) : chapters.slice();
      if (dom.clearBtn) dom.clearBtn.hidden = !trimmed;
      if (dom.statusEl) dom.statusEl.textContent = !trimmed ? `${chapters.length} chapters` : (state.visible.length ? `${state.visible.length} of ${chapters.length} chapters` : "0 matching chapters");
      if (dom.emptyState) {
        const empty = state.visible.length === 0;
        if (empty && dom.emptyQuery) dom.emptyQuery.textContent = trimmed;
        dom.emptyState.hidden = !empty; dom.emptyState.classList.toggle("hidden", !empty);
      }
      if (!state.visible.length) { state.activeSubId = ""; renderChapterDom(dom, null, state.visible, selectChapter); syncTocTrees(railTrees, state); return; }
      const kept = state.visible.find((c) => c.id === state.activeId);
      if (!kept) selectChapter(state.visible[0].id, null, { updateHash: false, scrollTop: false });
      else { if (dom.articleHost.hidden) renderChapterDom(dom, kept, state.visible, selectChapter); else renderPagerDom(dom.pagerEl, state.visible, kept, selectChapter); syncTocTrees(railTrees, state); }
    }

    function navigateHash(rawHash, updateHash = false) {
      const hit = resolveHashTarget(chapters, rawHash, aliases);
      if (!hit) return false;
      if (!state.visible.some((c) => c.id === hit.chapter.id)) { if (dom.searchInput) dom.searchInput.value = ""; applyFilter(""); }
      return selectChapter(hit.chapter.id, hit.subId, { updateHash, scrollTop: !hit.subId });
    }

    return { selectChapter, applyFilter, navigateHash, getState: () => ({ activeId: state.activeId, activeSubId: state.activeSubId, visible: state.visible.length, total: chapters.length }) };
  }

  function bindReaderEvents(dom, reader) {
    const resetSearch = (focus = true) => { if (dom.searchInput) { dom.searchInput.value = ""; if (focus) dom.searchInput.focus(); } reader.applyFilter(""); };
    dom.searchInput?.addEventListener("input", () => reader.applyFilter(dom.searchInput.value));
    dom.searchInput?.addEventListener("keydown", (ev) => { if (ev.key === "Escape" && dom.searchInput.value) { ev.preventDefault(); resetSearch(true); } });
    dom.clearBtn?.addEventListener("click", () => resetSearch(true));
    document.addEventListener("click", (ev) => {
      if (ev.defaultPrevented) return;
      const origin = ev.target instanceof Element ? ev.target : ev.target?.parentElement;
      if (!origin) return;
      if (origin.closest("#docsResetSearchBtn, [data-docs-reset]")) { ev.preventDefault(); resetSearch(true); return; }
      const chBtn = origin.closest(".docs-rail-item[data-chapter-id]");
      if (chBtn) { ev.preventDefault(); reader.selectChapter(chBtn.getAttribute("data-chapter-id"), null, { updateHash: true, scrollTop: true }); return; }
      const subLink = origin.closest("a.docs-rail-sub[data-chapter-id]");
      if (subLink) { ev.preventDefault(); reader.selectChapter(subLink.getAttribute("data-chapter-id"), subLink.getAttribute("data-sub-id"), { updateHash: true, scrollTop: false }); return; }
      const hashLink = origin.closest('#docsArticleHost a[href^="#"], #docsEmptyState a[href^="#"]');
      if (hashLink && reader.navigateHash(hashLink.getAttribute("href"), true)) ev.preventDefault();
    });
    window.addEventListener("hashchange", () => { if (window.location.hash.length > 1) reader.navigateHash(window.location.hash, false); });
    window.addEventListener("oaw:docs-navigate", (ev) => { if (ev?.detail?.hash) reader.navigateHash(ev.detail.hash, true); });
  }

  function boot() {
    bindCopyHandler();
    const articleHost = byId("docsArticleHost");
    if (!articleHost) return;
    const data = window.NETUTILS_DOCS_DATA, chapters = prepareChapters(data), currentTitleEl = byId("docsCurrentChapterTitle");
    if (!chapters.length) {
      if (currentTitleEl) currentTitleEl.textContent = "Documentation unavailable";
      if (!articleHost.children.length) articleHost.replaceChildren(mk("div", "doc-callout", "Documentation payload (NETUTILS_DOCS_DATA) is unavailable. Rebuild static docs assets or check docs_data.js.", { "data-tone": "warn" }));
      return;
    }
    if (byId("docsVersion") && data.version) byId("docsVersion").textContent = String(data.version);
    if (byId("docsGeneratedAt") && data.generatedAt) byId("docsGeneratedAt").textContent = String(data.generatedAt);
    const heroMeta = byId("docsHeroMeta");
    if (heroMeta && data.version && !heroMeta.children.length) heroMeta.textContent = `v${data.version} · ${chapters.length} Chapters`;
    const dom = {
      mainEl: articleHost.closest("main"), articleHost, tocList: byId("docsTocList"), modalList: byId("docsTocModalList"),
      tocDialog: byId("docsTocDialog"), menuBtn: byId("docsMobileMenuBtn") || byId("docsTocToggle") || byId("docsTocToggleBtn"),
      closeBtn: byId("docsTocCloseBtn"), currentTitleEl, searchInput: byId("docsSearchInput"), clearBtn: byId("docsSearchClearBtn"),
      statusEl: byId("docsSearchStatus"), emptyState: byId("docsEmptyState"), emptyQuery: byId("docsEmptyQuery"),
      pagerEl: byId("docsPager") || articleHost.insertAdjacentElement("afterend", mk("nav", "docs-pager", null, { id: "docsPager", "aria-label": "Chapter navigation" })),
    };
    dom.closeTocDialog = bindModalSheet(dom);
    const reader = createReader(dom, chapters, Array.isArray(data.groups) ? data.groups : [], data.aliases || {});
    bindReaderEvents(dom, reader);
    reader.applyFilter(dom.searchInput ? dom.searchInput.value : "");
    if (!window.location.hash || !reader.navigateHash(window.location.hash, false)) reader.selectChapter(chapters[0].id, null, { updateHash: false, scrollTop: false });
    window.NetutilsDocsApp = { selectChapter: reader.selectChapter, applyFilter: reader.applyFilter, navigateHash: reader.navigateHash, getState: reader.getState };
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot, { once: true });
  else boot();
})();
