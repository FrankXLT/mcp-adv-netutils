(function (globalScope) {
  "use strict";

  const MAX_PULSE_ITEMS = 6;
  const KPI_IDS = ["statChecksValue", "statChecksSub", "statPassRateValue", "statWatcherUptimeValue", "statWatcherUptimeSub", "statDevicesValue", "statDevicesSub"];
  const state = { mode: "locked", locked: true, deadboltEnabled: true, demoSnapshot: null, apiFetch: null, statsSeq: 0, pulseSeq: 0, bound: false };
  const $ = (id) => document.getElementById(id);
  const isStaticDemo = () => globalScope.NETUTILS_STATIC_DEMO === true;
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  };

  function setMetric(id, text, metricState) {
    const n = $(id);
    if (!n) return;
    n.textContent = text == null ? "—" : String(text);
    if (metricState) n.setAttribute("data-state", metricState);
    else n.removeAttribute("data-state");
  }

  const formatCount = (v) => { const n = Number(v || 0); return Number.isFinite(n) ? Math.round(n).toLocaleString() : "0"; };
  const formatPct = (v) => (v === null || v === undefined || v === "" || !Number.isFinite(Number(v))) ? "—" : Number(Number(v).toFixed(1)) + "%";

  function formatShortDate(raw) {
    const s = String(raw || "").trim();
    if (!s) return "";
    const ms = Date.parse(s);
    if (!Number.isFinite(ms)) return s.slice(0, 10);
    try { return new Date(ms).toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" }); } catch (_) { return s.slice(0, 10); }
  }

  function safeUrl(raw) {
    const s = String(raw || "").trim();
    if (!s) return "";
    if (/^(\/(?!\/)|\.\/|\.\.\/)/.test(s)) return s;
    try { const u = new URL(s); return u.protocol === "https:" || u.protocol === "http:" ? u.href : ""; } catch (_) { return ""; }
  }

  async function callApi(url, opts) {
    const fn = state.apiFetch || (globalScope.NetUtilsStudio && globalScope.NetUtilsStudio.apiFetch);
    if (typeof fn === "function") return fn(url, opts);
    const cfg = opts || {};
    const res = await globalScope.fetch(url, { method: cfg.method || "GET", headers: { Accept: "application/json" }, credentials: "same-origin" });
    const raw = await res.text();
    let data = {};
    if (raw) { try { data = JSON.parse(raw); } catch (_) { data = { raw }; } }
    return { res, data };
  }

  function renderStatsList(listId, items, emptyText, buildRow) {
    const listEl = $(listId);
    if (!listEl) return;
    const rows = Array.isArray(items) ? items : [], frag = document.createDocumentFragment();
    if (rows.length === 0) frag.appendChild(el("li", "stats-empty-hint", emptyText));
    else rows.forEach((item) => frag.appendChild(buildRow(item || {})));
    listEl.replaceChildren(frag);
  }

  function clearRedacted() {
    state.statsSeq += 1;
    const root = $("statsMetricsRoot"), note = $("statsRedactedNote");
    if (root) root.hidden = true;
    if (note) { note.hidden = false; note.textContent = "Diagnostic statistics are hidden while Network Studio is locked."; }
    setMetric("statsWindowBadge", "Locked", "fault");
    KPI_IDS.forEach((id) => setMetric(id, "—", null));
    ["statsTopToolsList", "statsProblemTargetsList"].forEach((id) => { const n = $(id); if (n) n.replaceChildren(); });
  }

  function renderStatsUnavailable() {
    const root = $("statsMetricsRoot"), note = $("statsRedactedNote");
    if (note) note.hidden = true;
    if (root) root.hidden = false;
    setMetric("statsWindowBadge", "Unavailable", "warn");
    KPI_IDS.forEach((id) => setMetric(id, "—", null));
    renderStatsList("statsTopToolsList", [], "Diagnostic stats unavailable.", () => el("li"));
    renderStatsList("statsProblemTargetsList", [], "Problem target stats unavailable.", () => el("li"));
  }

  function renderStatsData(data, isDemo) {
    const d = data && typeof data === "object" ? data : {}, root = $("statsMetricsRoot"), note = $("statsRedactedNote");
    if (note) note.hidden = true;
    if (root) root.hidden = false;

    const total = Number(d.total || 0), ok = Number(d.ok || 0), warn = Number(d.warn || 0), fail = Number(d.fail || 0);
    const passPct = d.pass_rate_pct, u24 = d.watcher_uptime_24h_pct, u30 = d.watcher_uptime_30d_pct;
    const dev = d.devices && typeof d.devices === "object" ? d.devices : {};

    setMetric("statsWindowBadge", isDemo ? "Sample · 30d" : (d.empty ? "No store" : "30d local"), isDemo || d.empty ? "warn" : "ok");
    setMetric("statChecksValue", formatCount(total), null);
    setMetric("statChecksSub", `${formatCount(ok)} OK · ${formatCount(warn)} WARN · ${formatCount(fail)} FAIL`, null);

    const passState = total > 0 && Number.isFinite(Number(passPct)) ? (Number(passPct) >= 95 ? "ok" : Number(passPct) >= 80 ? "warn" : "fault") : null;
    setMetric("statPassRateValue", total > 0 ? formatPct(passPct) : "—", passState);

    const u24State = u24 != null && Number.isFinite(Number(u24)) ? (Number(u24) >= 99 ? "ok" : Number(u24) >= 90 ? "warn" : "fault") : null;
    setMetric("statWatcherUptimeValue", formatPct(u24), u24State);
    setMetric("statWatcherUptimeSub", u30 != null ? `30d: ${formatPct(u30)}` : "30d: —", null);

    setMetric("statDevicesValue", formatCount(dev.total), null);
    setMetric("statDevicesSub", `${formatCount(dev.physical)} physical · ${formatCount(dev.containers_vms)} VMs/containers`, null);

    renderStatsList("statsTopToolsList", d.top_tools, "No diagnostic runs recorded in the last 30 days.", (item) => {
      const row = el("li", "stats-breakdown-row");
      row.append(el("span", "stats-breakdown-name", item.tool || "unknown"), el("span", "stats-breakdown-meta", `${formatCount(item.total)} runs · ${Math.round(Number(item.avg_ms || 0))} ms`));
      return row;
    });
    renderStatsList("statsProblemTargetsList", d.top_problem_targets, "No problem targets in the last 30 days.", (item) => {
      const row = el("li", "stats-breakdown-row"), fc = Number(item.fail_count || 0), wc = Number(item.warn_count || 0);
      const meta = el("span", "stats-breakdown-meta", `${formatCount(fc)} fail · ${formatCount(wc)} warn`);
      meta.setAttribute("data-state", fc > 0 ? "fault" : "warn");
      row.append(el("span", "stats-breakdown-name", item.target || "unknown"), meta);
      return row;
    });
  }

  function changelogFallbackItems() {
    const entries = globalScope.NetUtilsChangelog && Array.isArray(globalScope.NetUtilsChangelog.ENTRIES) ? globalScope.NetUtilsChangelog.ENTRIES : [];
    return entries.slice(0, MAX_PULSE_ITEMS).map((entry) => ({
      kind: "release",
      version: entry && entry.version ? String(entry.version) : "",
      title: entry && entry.title ? String(entry.title) : "Release",
      summary: Array.isArray(entry && entry.highlights) && entry.highlights.length > 0 ? String(entry.highlights[0]) : ""
    }));
  }

  function renderPulseItems(items, statusText) {
    const statusEl = $("pulseStatusNote"), listEl = $("pulseFeedList");
    if (statusEl) statusEl.textContent = statusText || "";
    if (!listEl) return;
    const rows = Array.isArray(items) ? items.slice(0, MAX_PULSE_ITEMS) : [], frag = document.createDocumentFragment();
    if (rows.length === 0) { frag.appendChild(el("li", "pulse-empty", "No release or roadmap updates available.")); listEl.replaceChildren(frag); return; }
    rows.forEach((item) => {
      const it = item || {}, card = el("li", "pulse-feed-item"), head = el("div", "pulse-feed-item-head");
      const ver = String(it.version || "").trim(), vLabel = ver ? (ver.startsWith("v") ? ver : "v" + ver) : "", kind = String(it.kind || "").trim();
      const badgeCls = kind === "release" && vLabel ? "pulse-feed-badge pulse-feed-ver" : "pulse-feed-badge";
      const badge = el("span", badgeCls, kind && vLabel ? `${kind} · ${vLabel}` : (vLabel || kind || "release"));
      if (kind) badge.setAttribute("data-kind", kind.toLowerCase());
      head.appendChild(badge);
      const dateStr = formatShortDate(it.published_at || it.updated_at);
      if (dateStr) head.appendChild(el("span", "pulse-feed-date", dateStr));
      const href = safeUrl(it.url), titleText = it.title || vLabel || "Release update";
      const titleNode = href ? el("a", "pulse-feed-title", titleText, { href, target: "_blank", rel: "noopener noreferrer" }) : el("div", "pulse-feed-title", titleText);
      card.append(head, titleNode);
      if (it.summary) card.appendChild(el("p", "pulse-feed-summary", it.summary));
      frag.appendChild(card);
    });
    listEl.replaceChildren(frag);
  }

  function updatePulseBadge(data) {
    const badge = $("pulseUpdateBadge");
    if (!badge) return;
    const d = data && typeof data === "object" ? data : {}, behind = Math.max(0, Number(d.releases_behind || 0)), show = behind > 0 || d.update_available === true;
    badge.hidden = !show;
    if (!show) { badge.removeAttribute("title"); badge.removeAttribute("aria-label"); return; }
    const latest = String(d.latest_version || "").trim(), vText = latest ? (latest.startsWith("v") ? latest : "v" + latest) : "";
    const detail = vText ? `Update Available: ${vText}${behind > 0 ? ` (${behind} behind)` : ""}` : "Update Available";
    badge.textContent = "Update Available";
    badge.setAttribute("title", detail);
    badge.setAttribute("aria-label", detail);
  }

  async function refreshStats(opts) {
    const cfg = opts || {};
    if (cfg.demoSnapshot && typeof cfg.demoSnapshot === "object") state.demoSnapshot = cfg.demoSnapshot;
    if (cfg.deadboltEnabled !== undefined) state.deadboltEnabled = Boolean(cfg.deadboltEnabled);
    const demo = cfg.mode === "demo" || (cfg.mode === undefined && state.mode === "demo") || isStaticDemo();
    const locked = !demo && (cfg.locked !== undefined ? Boolean(cfg.locked) : (cfg.mode ? cfg.mode === "locked" : state.locked));
    state.mode = demo ? "demo" : (locked ? "locked" : "live");
    state.locked = locked;

    if (demo) {
      state.statsSeq += 1;
      const stats = ((cfg.demoSnapshot || state.demoSnapshot) || {}).diagnostic_stats || null;
      renderStatsData(stats, true);
      return stats;
    }
    if (locked && state.deadboltEnabled) { clearRedacted(); return null; }

    const seq = ++state.statsSeq;
    try {
      const r = await callApi("./api/stats", { method: "GET", skipAuthRedirect: true });
      if (seq !== state.statsSeq || (state.locked && state.deadboltEnabled) || state.mode === "demo" || isStaticDemo()) return null;
      if (!r || !r.res || !r.res.ok || !r.data || typeof r.data !== "object") {
        if (r && r.res && (r.res.status === 401 || r.res.status === 403)) clearRedacted();
        else renderStatsUnavailable();
        return null;
      }
      if (r.data.redacted === true || r.data.locked === true) { clearRedacted(); return null; }
      renderStatsData(r.data, false);
      return r.data;
    } catch (_) {
      if (seq === state.statsSeq && !(state.locked && state.deadboltEnabled)) renderStatsUnavailable();
      return null;
    }
  }

  async function refreshPulse(opts) {
    const cfg = opts || {}, seq = ++state.pulseSeq;
    if (isStaticDemo()) {
      updatePulseBadge(null);
      renderPulseItems(changelogFallbackItems(), "Embedded release notes (static demo)");
      return null;
    }
    const btn = $("pulseRefreshBtn");
    if (btn) { btn.disabled = true; btn.setAttribute("aria-busy", "true"); }
    try {
      const r = await callApi(cfg.force === true ? "./api/pulse?refresh=1" : "./api/pulse", { method: "GET", skipAuthRedirect: true });
      if (seq !== state.pulseSeq) return null;
      if (!r || !r.res || !r.res.ok || !r.data || typeof r.data !== "object") {
        updatePulseBadge(null);
        renderPulseItems(changelogFallbackItems(), "Offline · embedded release notes");
        return null;
      }
      updatePulseBadge(r.data);
      const items = Array.isArray(r.data.items) && r.data.items.length > 0 ? r.data.items : changelogFallbackItems();
      const statusText = r.data.offline && r.data.stale ? "Offline · showing cached Pulse feed"
        : r.data.offline ? "Offline · embedded release notes"
          : r.data.checked_at ? `Synced · ${formatShortDate(r.data.checked_at)}` : "OAW Pulse";
      renderPulseItems(items, statusText);
      return r.data;
    } catch (_) {
      if (seq === state.pulseSeq) { updatePulseBadge(null); renderPulseItems(changelogFallbackItems(), "Offline · embedded release notes"); }
      return null;
    } finally {
      if (btn && seq === state.pulseSeq) { btn.disabled = false; btn.removeAttribute("aria-busy"); }
    }
  }

  function setLocked(locked, deadboltEnabled) {
    if (deadboltEnabled !== undefined) state.deadboltEnabled = Boolean(deadboltEnabled);
    state.locked = Boolean(locked);
    if (!isStaticDemo() && state.mode !== "demo") state.mode = state.locked ? "locked" : "live";
    if (state.locked && state.deadboltEnabled && state.mode !== "demo" && !isStaticDemo()) clearRedacted();
  }

  function setDemoSnapshot(snapshot) {
    state.demoSnapshot = snapshot && typeof snapshot === "object" ? snapshot : null;
    if (state.mode === "demo" || isStaticDemo()) renderStatsData(state.demoSnapshot ? state.demoSnapshot.diagnostic_stats : null, true);
    return state.demoSnapshot;
  }

  function init(opts) {
    const cfg = opts || {};
    if (typeof cfg.apiFetch === "function") state.apiFetch = cfg.apiFetch;
    if (cfg.deadboltEnabled !== undefined) state.deadboltEnabled = Boolean(cfg.deadboltEnabled);
    if (cfg.demoSnapshot && typeof cfg.demoSnapshot === "object") state.demoSnapshot = cfg.demoSnapshot;
    const demo = cfg.mode === "demo" || isStaticDemo();
    state.locked = !demo && (cfg.locked !== undefined ? Boolean(cfg.locked) : cfg.mode !== "live");
    state.mode = demo ? "demo" : (state.locked ? "locked" : "live");
    if (!state.bound) {
      state.bound = true;
      const btn = $("pulseRefreshBtn");
      if (btn) btn.addEventListener("click", () => refreshPulse({ mode: state.mode, force: true }));
    }
    if (demo && state.demoSnapshot) renderStatsData(state.demoSnapshot.diagnostic_stats, true);
    else if (state.locked && state.deadboltEnabled) clearRedacted();
    return globalScope.NetUtilsNewsStats;
  }

  globalScope.NetUtilsNewsStats = { init, refreshStats, refreshPulse, setLocked, setDemoSnapshot, clearRedacted };
})(typeof window !== "undefined" ? window : globalThis);
