(function (globalScope) {
  "use strict";

  const state = { spec: null, overviewSpec: null, activeTabId: "", onPivot: null, bindDialogDismiss: null, wired: false, lastFocus: null };
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  };

  function formatHumanTTL(seconds) {
    const raw = Number(seconds);
    if (!Number.isFinite(raw) || raw < 0) return "—";
    const s = Math.round(raw);
    if (s < 60) return s + "s";
    const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    if (d > 0) return d + "d " + h + "h (" + s + "s)";
    if (h > 0) return h + "h " + m + "m (" + s + "s)";
    return m + "m (" + s + "s)";
  }

  function formatUnixTS(unixSec) {
    const n = Number(unixSec);
    if (!Number.isFinite(n) || n <= 0) return "—";
    const ms = n > 1e12 ? n : n * 1000;
    return new Date(ms).toISOString().replace("T", " ").slice(0, 19) + " UTC";
  }

  function safeHttpUrl(val) {
    const s = String(val || "").trim();
    if (!/^https?:\/\//i.test(s)) return "";
    try {
      const u = new URL(s);
      return (u.protocol === "http:" || u.protocol === "https:") ? u.href : "";
    } catch (_) {
      return "";
    }
  }

  function normalizeTabs(spec) {
    const tabs = [];
    if (Array.isArray(spec.tabs) && spec.tabs.length) {
      spec.tabs.forEach((t, idx) => {
        if (t && typeof t === "object") {
          tabs.push({
            id: String(t.id || ("tab-" + idx)),
            label: String(t.label || "Details"),
            narrative: t.narrative ? String(t.narrative) : "",
            rows: Array.isArray(t.rows) ? t.rows : [],
            services: Array.isArray(t.services) ? t.services : [],
            raw: Boolean(t.raw)
          });
        }
      });
    } else {
      const ovRows = Array.isArray(spec.overviewRows) ? spec.overviewRows : (Array.isArray(spec.overview) ? spec.overview : []);
      const detRows = Array.isArray(spec.detailRows) ? spec.detailRows : (Array.isArray(spec.details) ? spec.details : []);
      tabs.push({ id: "overview", label: "Overview", narrative: spec.narrative ? String(spec.narrative) : "", rows: ovRows, services: [] });
      if (detRows.length) tabs.push({ id: "details", label: "Details", rows: detRows, services: [] });
    }
    if (!tabs.some((t) => t.id === "raw" || t.raw)) {
      tabs.push({ id: "raw", label: "Raw", rows: [], services: [], raw: true });
    }
    return tabs;
  }

  function appendBreakableText(parent, raw) {
    const str = String(raw || "");
    parent.replaceChildren();
    if (!/^https?:\/\//i.test(str) && !str.includes("/")) { parent.textContent = str; return; }
    const parts = str.split(/(https?:\/\/|\/[^\s/?#]*|\?[^\s#]*|#\S*|\.[^.\s/?#]+)/g).filter(Boolean);
    parts.forEach((part, idx) => {
      if (idx > 0) parent.appendChild(document.createElement("wbr"));
      parent.appendChild(document.createTextNode(part));
    });
  }

  function renderValueNode(val) {
    if (val instanceof Node) return val;
    const str = val === null || val === undefined || val === "" ? "—" : String(val);
    const href = safeHttpUrl(str);
    if (href) {
      const a = el("a", "");
      appendBreakableText(a, str);
      a.href = href; a.target = "_blank"; a.rel = "noopener noreferrer";
      return a;
    }
    if (/^https?:\/\//i.test(str)) {
      const span = el("span", "");
      appendBreakableText(span, str);
      return span;
    }
    return document.createTextNode(str);
  }

  function renderKvList(rows) {
    const dl = el("dl", "inspector-kv-list");
    rows.forEach((pair) => {
      if (!Array.isArray(pair) || pair.length < 2) return;
      const dt = el("dt", "inspector-kv-key", pair[0]), dd = el("dd", "inspector-kv-val");
      dd.appendChild(renderValueNode(pair[1]));
      dl.append(dt, dd);
    });
    return dl;
  }

  function renderServicesList(services) {
    const wrap = el("div", "tool-ledger-host");
    if (!services.length) {
      wrap.appendChild(el("p", "va-field-hint", "No advertised UPnP or Bonjour services reported."));
      return wrap;
    }
    services.forEach((svc) => {
      const card = el("div", "quick-probe-card"), hdr = el("div", "card-header-row");
      const proto = el("span", "type-badge", String(svc.protocol || "SVC").toUpperCase());
      const title = el("strong", "", svc.friendly_name || svc.name || svc.service_type || "Service");
      hdr.append(title, proto);
      const rows = [];
      if (svc.service_type) rows.push(["Type", svc.service_type]);
      if (svc.host || svc.ip) rows.push(["Endpoint", [svc.ip, svc.port ? String(svc.port) : ""].filter(Boolean).join(":") || svc.host]);
      if (svc.manufacturer || svc.model_name) rows.push(["Device", [svc.manufacturer, svc.model_name].filter(Boolean).join(" · ")]);
      if (svc.server) rows.push(["Server", svc.server]);
      if (svc.presentation_url) rows.push(["Web UI", svc.presentation_url]);
      else if (svc.location) rows.push(["Location", svc.location]);
      if (svc.info) rows.push(["Info", svc.info]);
      card.append(hdr, renderKvList(rows));
      wrap.appendChild(card);
    });
    return wrap;
  }

  function renderTabBody(bodyEl, tab, spec) {
    const frag = document.createDocumentFragment();
    if (tab.raw) {
      const pre = el("pre", "modal-meta");
      const rawPayload = spec.rawData !== undefined ? spec.rawData : (spec.raw !== undefined ? spec.raw : spec);
      pre.textContent = JSON.stringify(rawPayload, null, 2);
      frag.appendChild(pre);
    } else {
      const narrative = tab.id === "overview" ? (tab.narrative || (spec && spec.narrative) || "") : "";
      if (narrative) frag.appendChild(el("p", "inspector-narrative", narrative));
      if (tab.rows && tab.rows.length) frag.appendChild(renderKvList(tab.rows));
      if (tab.services && tab.services.length) frag.appendChild(renderServicesList(tab.services));
      if (!narrative && (!tab.rows || !tab.rows.length) && (!tab.services || !tab.services.length)) {
        frag.appendChild(el("p", "va-field-hint", "No additional fields recorded."));
      }
    }
    bodyEl.replaceChildren(frag);
  }

  function buildPivotSpecs(spec) {
    const out = [];
    if (spec.pivotTarget) out.push(["ping", "Ping"], ["traceroute", "Trace"], ["port-scan", "Scan Ports"], ["whois", "Whois"]);
    if (spec.pivotMAC) out.push(["wol", "Wake on LAN"]);
    if (spec.pivotCIDR) out.push(["ip-calc", "Split CIDR"], ["subnet-scan", "Subnet Scan"]);
    if (spec.pivotTarget || spec.pivotMAC) out.push(["save", "Save Destination"]);
    return out;
  }

  function renderPivotBar(barEl, spec) {
    const pivots = buildPivotSpecs(spec);
    barEl.replaceChildren();
    barEl.hidden = pivots.length === 0;
    pivots.forEach(([action, label]) => {
      const btn = el("button", "va-btn va-btn-secondary va-btn-xs", label);
      btn.type = "button";
      btn.setAttribute("data-pivot", action);
      btn.addEventListener("click", () => {
        const sheet = $("inspectorSheet");
        if (sheet && sheet.open && typeof sheet.close === "function") sheet.close();
        if (typeof state.onPivot === "function") state.onPivot(action, spec);
      });
      barEl.appendChild(btn);
    });
  }

  function renderIntoTargets(tabsEl, bodyEl, pivotEl, spec, tabs) {
    if (!tabsEl || !bodyEl || !pivotEl) return;
    const activeId = tabs.some((t) => t.id === state.activeTabId) ? state.activeTabId : tabs[0].id;
    state.activeTabId = activeId;
    tabsEl.replaceChildren();
    tabs.forEach((tab) => {
      const active = tab.id === activeId;
      const btn = el("button", "va-tb-btn va-seg-btn" + (active ? " is-active" : ""), tab.label);
      btn.type = "button";
      btn.setAttribute("role", "tab");
      btn.setAttribute("data-inspector-tab", tab.id);
      btn.setAttribute("aria-selected", active ? "true" : "false");
      btn.addEventListener("click", () => {
        state.activeTabId = tab.id;
        tabsEl.querySelectorAll("[data-inspector-tab]").forEach((b) => {
          const on = b.getAttribute("data-inspector-tab") === tab.id;
          b.setAttribute("aria-selected", on ? "true" : "false");
          b.classList.toggle("is-active", on);
        });
        renderTabBody(bodyEl, tab, spec);
      });
      tabsEl.appendChild(btn);
    });
    const current = tabs.find((t) => t.id === activeId) || tabs[0];
    renderTabBody(bodyEl, current, spec);
    renderPivotBar(pivotEl, spec);
  }

  function renderActiveTab(tabs) {
    if (!state.spec) return;
    const list = tabs || normalizeTabs(state.spec);
    renderIntoTargets($("inspectorTabs"), $("inspectorBody"), $("inspectorPivotBar"), state.spec, list);
  }

  function clearRowSelection() {
    document.querySelectorAll("#runResultTableWrap tr.is-selected, #runToolLedgerHost tr.is-selected").forEach((tr) => tr.classList.remove("is-selected"));
  }

  function clearOverview() {
    state.overviewSpec = null;
    const pane = $("rowInspectorPane");
    if (pane && pane.dataset.overview === "1") {
      state.spec = null;
      pane.hidden = true;
      delete pane.dataset.overview;
      pane.removeAttribute("data-full-height");
      if ($("inspectorBody")) $("inspectorBody").replaceChildren();
      if ($("inspectorPivotBar")) $("inspectorPivotBar").replaceChildren();
    }
  }

  function openOverview(specInput, _opts) {
    const spec = specInput && typeof specInput === "object" ? Object.assign({ isOverview: true }, specInput) : null;
    state.overviewSpec = spec;
    const pane = $("rowInspectorPane"), sheet = $("inspectorSheet"), cardHidden = Boolean($("checkResultCard") && $("checkResultCard").hidden);
    if (!spec) {
      if (pane && pane.dataset.overview === "1") {
        state.spec = null; pane.hidden = true; delete pane.dataset.overview; pane.removeAttribute("data-full-height");
        if ($("inspectorBody")) $("inspectorBody").replaceChildren();
        if ($("inspectorPivotBar")) $("inspectorPivotBar").replaceChildren();
      }
      return;
    }
    if ((globalScope.innerWidth || 1200) < 900 || !pane || cardHidden) return;
    if (sheet && sheet.open && typeof sheet.close === "function") sheet.close();
    state.spec = spec;
    const tabs = normalizeTabs(spec);
    state.activeTabId = tabs.some((t) => t.id === "overview") ? "overview" : tabs[0].id;
    state.lastFocus = null;
    pane.dataset.overview = spec.isOverview ? "1" : "0";
    if ($("inspectorCloseBtn")) $("inspectorCloseBtn").hidden = Boolean(spec.isOverview);
    if ($("inspectorTitle")) appendBreakableText($("inspectorTitle"), spec.title || "Overview");
    if ($("inspectorSubtitle")) appendBreakableText($("inspectorSubtitle"), spec.subtitle || "");
    if (spec.fullHeight) pane.setAttribute("data-full-height", "true");
    else pane.removeAttribute("data-full-height");
    renderActiveTab(tabs);
    pane.hidden = false;
  }

  function open(specInput, _opts) {
    const spec = specInput && typeof specInput === "object" ? specInput : null;
    if (!spec) return close();
    const pane = $("rowInspectorPane"), sheet = $("inspectorSheet"), mount = $("inspectorSheetMount"), cardHidden = Boolean($("checkResultCard") && $("checkResultCard").hidden);
    const active = document.activeElement;
    if (active && (!pane || !pane.contains(active)) && (!sheet || !sheet.contains(active))) state.lastFocus = active;
    state.spec = spec;
    const tabs = normalizeTabs(spec);
    state.activeTabId = tabs[0].id;

    if ((globalScope.innerWidth || 1200) >= 900 && pane && !cardHidden) {
      if (sheet && sheet.open && typeof sheet.close === "function") sheet.close();
      pane.dataset.overview = "0";
      if ($("inspectorCloseBtn")) $("inspectorCloseBtn").hidden = false;
      if ($("inspectorTitle")) appendBreakableText($("inspectorTitle"), spec.title || "Row Inspector");
      if ($("inspectorSubtitle")) appendBreakableText($("inspectorSubtitle"), spec.subtitle || "");
      renderActiveTab(tabs);
      if (spec.fullHeight || spec.kind === "lan-device") pane.setAttribute("data-full-height", "true");
      else pane.removeAttribute("data-full-height");
      pane.hidden = false;
      return;
    }

    if (pane) { pane.hidden = true; pane.dataset.overview = "0"; pane.removeAttribute("data-full-height"); }
    if (!sheet || !mount) return;
    if ($("inspectorSheetTitle")) appendBreakableText($("inspectorSheetTitle"), spec.title || "Row Details");
    const card = el("div", "inspector-sheet-card"), sub = el("p", "inspector-subtitle");
    appendBreakableText(sub, spec.subtitle || "");
    const tBar = el("div", "va-toolbar-joined va-tb-group va-segmented inspector-tabs");
    tBar.setAttribute("role", "tablist"); tBar.setAttribute("aria-label", "Inspector Tabs");
    const bEl = el("div", "inspector-body"), pEl = el("div", "inspector-pivot-bar");
    card.append(sub, tBar, bEl, pEl);
    sub.hidden = !spec.subtitle;
    mount.replaceChildren(card);
    renderIntoTargets(tBar, bEl, pEl, spec, tabs);
    sheet.returnValue = "";
    if (typeof sheet.showModal === "function") {
      if (!sheet.open) sheet.showModal();
    } else sheet.setAttribute("open", "");
  }

  function close() {
    clearRowSelection();
    const pane = $("rowInspectorPane"), sheet = $("inspectorSheet"), mount = $("inspectorSheetMount"), splitBody = $("workspaceSplitBody");
    const wasOpen = Boolean((pane && !pane.hidden) || (sheet && (sheet.open || sheet.hasAttribute("open"))));
    const desktop = (globalScope.innerWidth || 1200) >= 900;
    const focusTarget = wasOpen && state.lastFocus && typeof state.lastFocus.focus === "function" && document.contains(state.lastFocus) ? state.lastFocus : null;
    if (mount) mount.replaceChildren();
    if (sheet && (sheet.open || sheet.hasAttribute("open"))) {
      if (typeof sheet.close === "function") sheet.close(); else sheet.removeAttribute("open");
    }
    if (desktop && splitBody && splitBody.dataset.view === "split" && state.overviewSpec && (!pane || pane.dataset.overview !== "1")) {
      openOverview(state.overviewSpec);
      if (focusTarget) focusTarget.focus({ preventScroll: true });
      return;
    }
    state.spec = null;
    if (pane) { pane.hidden = true; delete pane.dataset.overview; pane.removeAttribute("data-full-height"); }
    if ($("inspectorBody")) $("inspectorBody").replaceChildren();
    if ($("inspectorPivotBar")) $("inspectorPivotBar").replaceChildren();
    if ($("inspectorCloseBtn")) $("inspectorCloseBtn").hidden = false;
    if (focusTarget) focusTarget.focus({ preventScroll: true });
    state.lastFocus = null;
  }

  function init(opts) {
    const cfg = opts || {};
    state.onPivot = typeof cfg.onPivot === "function" ? cfg.onPivot : null;
    state.bindDialogDismiss = typeof cfg.bindDialogDismiss === "function" ? cfg.bindDialogDismiss : null;
    if (state.wired) return;
    state.wired = true;
    if ($("inspectorCloseBtn")) $("inspectorCloseBtn").addEventListener("click", close);
    if ($("inspectorSheetCloseBtn")) $("inspectorSheetCloseBtn").addEventListener("click", close);
    const sheet = $("inspectorSheet");
    if (sheet) {
      if (state.bindDialogDismiss) state.bindDialogDismiss(sheet);
      sheet.addEventListener("close", () => {
        clearRowSelection();
        if ($("inspectorSheetMount")) $("inspectorSheetMount").replaceChildren();
        if ((globalScope.innerWidth || 1200) < 900) { state.spec = null; state.lastFocus = null; }
      });
    }
    globalScope.addEventListener("resize", () => {
      const pane = $("rowInspectorPane"), splitBody = $("workspaceSplitBody"), desktop = (globalScope.innerWidth || 1200) >= 900;
      if (!desktop && pane && !pane.hidden) close();
      else if (desktop && pane && pane.hidden && splitBody && splitBody.dataset.view === "split" && state.overviewSpec) openOverview(state.overviewSpec);
    });
  }

  const api = { init, open, openOverview, clearOverview, close, formatHumanTTL, formatUnixTS };
  globalScope.NetUtilsInspector = api;
  globalScope.NetutilsInspector = api;
})(typeof window !== "undefined" ? window : globalThis);
