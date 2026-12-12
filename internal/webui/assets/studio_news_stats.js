(function (globalScope) {
  "use strict";

  const MAX_PULSE_ITEMS = 6, MAX_CHANNELS = 4;
  const DEFAULT_UPGRADE_CMD = "docker pull ghcr.io/frankxlt/mcp-adv-netutils:latest";
  const STANDBY_METRICS_MSG = "No public aggregate metrics recorded yet — opt in under Settings to contribute anonymous app telemetry.";
  const DEFAULT_CHANNELS = [
    { id: "github_release", name: "GitHub Release", target: "FrankXLT/mcp-adv-netutils", url: "https://github.com/FrankXLT/mcp-adv-netutils/releases", status: "unknown" },
    { id: "ghcr", name: "Multi-Arch GHCR", target: "ghcr.io/frankxlt/mcp-adv-netutils", url: "https://github.com/FrankXLT/mcp-adv-netutils/pkgs/container/mcp-adv-netutils", status: "unknown" },
    { id: "mcp_registry", name: "Official MCP Registry", target: "io.github.FrankXLT/mcp-adv-netutils", url: "https://registry.modelcontextprotocol.io", status: "unknown" },
    { id: "oaw_pages", name: "OAW Pages Showcase", target: "projects.oaworkbench.org/mcp-adv-netutils", url: "https://projects.oaworkbench.org/mcp-adv-netutils/", status: "unknown" }
  ];
  const state = {
    mode: "locked", locked: true, deadboltEnabled: true, version: "", telemetryOptIn: false,
    apiFetch: null, onRefreshPulse: null, lastPulse: null, hasFetched: false, pulseSeq: 0, copyTimer: 0, bound: false
  };

  const $ = (id) => document.getElementById(id);
  const changelogApi = () => globalScope.StudioChangelog || globalScope.NetUtilsChangelog || {};
  const changelogEntries = () => { const c = changelogApi(); return typeof c.entries === "function" ? c.entries() : (Array.isArray(c.ENTRIES) ? c.ENTRIES : []); };
  const installedVer = (d) => String((d && d.current_version) || state.version || changelogApi().VERSION || "2.7.0").trim() || "2.7.0";
  const fmtVer = (v) => { const s = String(v || "").trim(); return s ? (s.startsWith("v") ? s : "v" + s) : ""; };
  const isStaticDemo = () => globalScope.NETUTILS_STATIC_DEMO === true;
  const isDemoMode = () => {
    try { return state.mode === "demo" || isStaticDemo() || Boolean(globalScope.location && String(globalScope.location.search || "").includes("demo=1")); }
    catch (_) { return state.mode === "demo" || isStaticDemo(); }
  };

  function el(tag, cls, text, attrs) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    if (attrs && typeof attrs === "object") Object.entries(attrs).forEach(([k, v]) => { if (v != null && v !== "") n.setAttribute(k, String(v)); });
    return n;
  }

  function setBadge(id, text, badgeState) {
    const n = $(id);
    if (!n) return;
    n.textContent = text == null ? "" : String(text);
    if (badgeState) n.setAttribute("data-state", badgeState);
    else n.removeAttribute("data-state");
  }

  function setText(id, text) { const n = $(id); if (n) n.textContent = text == null ? "" : String(text); }

  function safeHttpsUrl(raw) {
    const s = String(raw || "").trim();
    if (!s) return "";
    try { const u = new URL(s); return u.protocol === "https:" ? u.href : ""; } catch (_) { return ""; }
  }

  function formatShortDate(raw) {
    const s = String(raw || "").trim(), ms = Date.parse(s);
    if (!s) return "";
    if (!Number.isFinite(ms)) return s.slice(0, 10);
    try { return new Date(ms).toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" }); } catch (_) { return s.slice(0, 10); }
  }

  function statusToState(raw) {
    const s = String(raw || "").trim().toLowerCase();
    if (["passing", "ok", "healthy", "synced", "shipped", "active"].includes(s)) return "ok";
    if (["failed", "fault", "error", "degraded"].includes(s)) return "fault";
    if (["running", "warn", "version_drift", "mirror_lag", "pending", "drift"].includes(s)) return "warn";
    return "muted";
  }

  const formatPipelineStatus = (raw) => ({
    passing: "Pipeline Passing", ok: "Pipeline Passing", failed: "Pipeline Degraded", fault: "Pipeline Degraded",
    running: "Pipeline Running", version_drift: "Version Drift", mirror_lag: "Mirror Lag"
  }[String(raw || "").trim().toLowerCase()] || "Standby");

  const formatChannelStatus = (raw) => {
    const s = String(raw || "").trim().toLowerCase();
    return (!s || s === "unknown" || s === "unreported") ? "Standby" : s.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
  };

  const formatMetricLabel = (key) => String(key || "metric").replace(/[_-]+/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());

  function changelogFallbackItems() {
    return changelogEntries().slice(0, MAX_PULSE_ITEMS).map((e) => ({
      kind: "release", version: e && e.version ? String(e.version) : "", title: e && e.title ? String(e.title) : "Release",
      summary: Array.isArray(e && e.highlights) && e.highlights.length > 0 ? String(e.highlights[0]) : ""
    }));
  }

  function buildFallbackPulse(staleOverride) {
    const ver = installedVer(null);
    return {
      current_version: ver, latest_version: ver, releases_behind: 0, update_available: false,
      offline: true, stale: Boolean(staleOverride), telemetry_opt_in: Boolean(state.telemetryOptIn),
      metrics_available: false, metrics: [], pipeline_available: false,
      channels: DEFAULT_CHANNELS.slice(), items: changelogFallbackItems(), upgrade_command: DEFAULT_UPGRADE_CMD
    };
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

  function syncTelemetryChip(optInOverride) {
    if (optInOverride !== undefined) state.telemetryOptIn = Boolean(optInOverride);
    if (isDemoMode()) setBadge("pulseTelemetryChip", "Demo Read-Only", "muted");
    else if (state.telemetryOptIn) setBadge("pulseTelemetryChip", "Opt-In Active", "ok");
    else setBadge("pulseTelemetryChip", "Local-Only", "muted");
  }

  function renderAboutChangelog() {
    const listEl = $("aboutChangelogList");
    if (!listEl) return;
    const frag = document.createDocumentFragment();
    changelogEntries().forEach((entry, idx) => {
      const cur = idx === 0, card = el(cur ? "article" : "details", cur ? "changelog-entry is-current" : "changelog-entry");
      if (cur) card.setAttribute("data-current", "true");
      const head = el(cur ? "div" : "summary", "changelog-entry-head");
      head.append(el("span", "changelog-entry-ver", fmtVer(entry && entry.version)), el("span", "changelog-entry-title", (entry && entry.title) || ""));
      if (!cur) head.appendChild(el("span", "changelog-entry-chevron", "▾"));
      const ul = el("ul", "changelog-highlights");
      (Array.isArray(entry && entry.highlights) ? entry.highlights : []).forEach((line) => ul.appendChild(el("li", "", line)));
      card.append(head, ul);
      frag.appendChild(card);
    });
    listEl.replaceChildren(frag);
    listEl.dataset.rendered = "true";
  }

  function renderAboutHeader(data, checkedManually) {
    const d = data || buildFallbackPulse(false), inst = installedVer(d), latest = String(d.latest_version || inst).trim() || inst;
    const hasUpdate = d.update_available === true || Number(d.releases_behind || 0) > 0, offline = Boolean(d.offline);
    setText("aboutInstalledVer", fmtVer(inst));
    setText("aboutLatestVer", fmtVer(latest));
    setBadge("aboutVersionBadge", offline ? "Offline" : (hasUpdate ? "Update Available" : "Up to Date"), offline ? "muted" : (hasUpdate ? "warn" : "ok"));
    const cmdEl = $("aboutUpgradeCmd"), cmd = String(d.upgrade_command || DEFAULT_UPGRADE_CMD).trim() || DEFAULT_UPGRADE_CMD;
    if (cmdEl) { if (cmdEl.tagName === "INPUT" || cmdEl.tagName === "TEXTAREA") cmdEl.value = cmd; else cmdEl.textContent = cmd; }
    if (checkedManually) {
      setText("aboutUpdateStatusNote", offline ? `Offline · embedded ${fmtVer(inst)}` : (hasUpdate ? `Update available: ${fmtVer(latest)}` : `Checked just now · Up to date (${fmtVer(latest)})`));
    } else {
      setText("aboutUpdateStatusNote", offline ? `Offline · embedded ${fmtVer(inst)}` : (hasUpdate ? `Update available: ${fmtVer(latest)}` : `OAW Pulse Live · Latest release ${fmtVer(latest)}`));
    }
  }

  function renderReleaseCard(data) {
    const d = data || buildFallbackPulse(false), inst = installedVer(d), latest = String(d.latest_version || inst).trim() || inst;
    const hasUpdate = d.update_available === true || Number(d.releases_behind || 0) > 0, offline = Boolean(d.offline);
    setText("newsReleaseTitle", `Live Release ${fmtVer(latest)}`);
    setBadge("newsReleaseBadge", offline ? "Offline Fallback" : (hasUpdate ? "Update Available" : "Current"), offline ? "muted" : (hasUpdate ? "warn" : "ok"));
    setText("newsReleaseMeta", `${offline ? (d.stale ? "Cached" : "Offline Fallback") : "OAW Pulse Live"} · ${formatShortDate(d.checked_at) || (offline ? "Embedded" : "Just now")}`);

    const listEl = $("newsReleaseHighlights");
    if (!listEl) return;
    const entries = changelogEntries();
    const relItem = (Array.isArray(d.items) ? d.items : []).find((it) => String(it && it.kind).toLowerCase() === "release");
    const matched = entries.find((e) => String(e && e.version) === latest.replace(/^v/, "")) || entries[0];
    const bullets = [];
    if (relItem && relItem.summary) bullets.push(String(relItem.summary));
    if (matched && Array.isArray(matched.highlights)) matched.highlights.forEach((h) => { if (bullets.length < 3 && h && !bullets.includes(String(h))) bullets.push(String(h)); });
    const frag = document.createDocumentFragment();
    (bullets.length ? bullets.slice(0, 3) : [`Installed ${fmtVer(inst)}`]).forEach((line) => frag.appendChild(el("li", "news-release-bullet", line)));
    listEl.replaceChildren(frag);
  }

  function renderCommunityCard(data) {
    const d = data || buildFallbackPulse(false), offline = Boolean(d.offline), p = d.pipeline_available && d.pipeline ? d.pipeline : null;
    if (d.telemetry_opt_in !== undefined) state.telemetryOptIn = Boolean(d.telemetry_opt_in);
    syncTelemetryChip(state.telemetryOptIn);
    setBadge("pulseHealthBadge", p ? formatPipelineStatus(p.overall_status) : (offline ? "Offline" : "Standby"), p ? statusToState(p.overall_status) : "muted");

    const pipeRow = $("pulsePipelineRow");
    if (pipeRow) {
      const frag = document.createDocumentFragment();
      if (p) {
        const nodes = Array.isArray(p.dags) && p.dags[0] && Array.isArray(p.dags[0].nodes) ? p.dags[0].nodes : [];
        const node = nodes.find((n) => n && (n.version || n.git_sha_short));
        if (node && node.version) frag.appendChild(el("span", "pulse-pipe-pill", fmtVer(node.version)));
        if (node && node.git_sha_short) frag.appendChild(el("span", "pulse-pipe-sha", node.git_sha_short));
        const st = String(p.overall_status || "").trim().toLowerCase(), active = ["passing", "ok", "failed", "fault", "running", "version_drift", "mirror_lag"].includes(st);
        frag.appendChild(el("span", "pulse-pipe-count", active ? `${Number(p.passing || 0)}/${Number(p.total_nodes || 0)} nodes passing` : "Pipeline awaiting next probe"));
      } else {
        frag.appendChild(el("span", "pulse-standby-note", offline ? "Upstream pipeline unreachable — offline mode." : "Upstream pipeline on standby."));
      }
      pipeRow.replaceChildren(frag);
    }

    const chList = $("pulseChannelsList");
    if (chList) {
      const channels = Array.isArray(d.channels) && d.channels.length > 0 ? d.channels : DEFAULT_CHANNELS;
      const frag = document.createDocumentFragment();
      channels.slice(0, MAX_CHANNELS).forEach((ch) => {
        const row = el("li", "pulse-channel-row"), href = safeHttpsUrl(ch && ch.url);
        const targetNode = href ? el("a", "pulse-channel-target", (ch && ch.target) || href, { href, target: "_blank", rel: "noopener noreferrer" }) : el("span", "pulse-channel-target", (ch && ch.target) || "");
        row.append(el("span", "pulse-channel-name", (ch && ch.name) || "Channel"), targetNode, el("span", "pulse-channel-status", formatChannelStatus(ch && ch.status), { "data-state": statusToState(ch && ch.status) }));
        frag.appendChild(row);
      });
      chList.replaceChildren(frag);
    }

    const metricsRow = $("pulseMetricsRow");
    if (metricsRow) {
      const frag = document.createDocumentFragment();
      if (d.metrics_available && Array.isArray(d.metrics) && d.metrics.length > 0) {
        d.metrics.slice(0, 4).forEach((m) => {
          const val = Number.isFinite(Number(m && m.metric_value)) ? Math.round(Number(m.metric_value)).toLocaleString() : "0";
          const tile = el("div", "pulse-metric-pill");
          tile.append(el("span", "pulse-metric-key", formatMetricLabel(m && m.metric_key)), el("strong", "pulse-metric-val", val));
          frag.appendChild(tile);
        });
      } else frag.appendChild(el("p", "pulse-standby-note", STANDBY_METRICS_MSG));
      metricsRow.replaceChildren(frag);
    }
  }

  function renderFeedCard(data) {
    const d = data || buildFallbackPulse(false), offline = Boolean(d.offline), stale = Boolean(d.stale);
    setBadge("pulseSourceBadge", offline ? (stale ? "Cached" : "Offline Fallback") : "OAW Pulse Live", offline ? (stale ? "warn" : "muted") : "ok");
    const updatedStr = formatShortDate(d.checked_at);
    setText("pulseUpdatedMeta", updatedStr ? `Updated ${updatedStr}` : (offline ? "Updated Offline" : "Updated just now"));
    setText("pulseStatusNote", offline && stale ? "Offline · showing cached Pulse feed" : (offline ? "Offline · embedded release notes" : (updatedStr ? `OAW Pulse Live · ${updatedStr}` : "OAW Pulse Live")));

    const badge = $("pulseUpdateBadge");
    if (badge) {
      const show = d.update_available === true || Number(d.releases_behind || 0) > 0;
      badge.hidden = !show;
      if (show) badge.textContent = "Update Available";
    }

    const listEl = $("pulseFeedList");
    if (!listEl) return;
    const rows = Array.isArray(d.items) && d.items.length > 0 ? d.items.slice(0, MAX_PULSE_ITEMS) : changelogFallbackItems();
    const frag = document.createDocumentFragment();
    if (!rows.length) { frag.appendChild(el("li", "pulse-empty", "No release or roadmap updates available.")); listEl.replaceChildren(frag); return; }
    rows.forEach((it) => {
      const item = it || {}, card = el("li", "pulse-feed-item"), head = el("div", "pulse-feed-item-head");
      const kind = String(item.kind || "release").trim(), verLabel = fmtVer(item.version);
      head.appendChild(el("span", verLabel ? "pulse-feed-badge pulse-feed-ver" : "pulse-feed-badge", verLabel ? `${kind} · ${verLabel}` : kind, { "data-kind": kind.toLowerCase() }));
      const dateStr = formatShortDate(item.published_at || item.updated_at);
      if (dateStr) head.appendChild(el("span", "pulse-feed-date", dateStr));
      const href = safeHttpsUrl(item.url), titleText = item.title || verLabel || "Release update";
      card.append(head, href ? el("a", "pulse-feed-title", titleText, { href, target: "_blank", rel: "noopener noreferrer" }) : el("div", "pulse-feed-title", titleText));
      if (item.summary) card.appendChild(el("p", "pulse-feed-summary", item.summary));
      frag.appendChild(card);
    });
    listEl.replaceChildren(frag);
  }

  function renderAllCards(data, checkedManually) {
    state.lastPulse = data;
    renderAboutHeader(data, checkedManually);
    renderReleaseCard(data);
    renderCommunityCard(data);
    renderFeedCard(data);
  }

  function setBusyButtons(busy) {
    const refreshBtn = $("pulseRefreshBtn"), checkBtn = $("aboutCheckUpdatesBtn");
    if (refreshBtn) { refreshBtn.disabled = busy; if (busy) refreshBtn.setAttribute("aria-busy", "true"); else refreshBtn.removeAttribute("aria-busy"); }
    if (checkBtn) {
      if (busy) {
        if (!checkBtn.dataset.origLabel) checkBtn.dataset.origLabel = checkBtn.textContent || "Check for Updates";
        checkBtn.disabled = true; checkBtn.setAttribute("aria-busy", "true"); checkBtn.textContent = "Checking...";
      } else {
        checkBtn.disabled = false; checkBtn.removeAttribute("aria-busy");
        if (checkBtn.dataset.origLabel) checkBtn.textContent = checkBtn.dataset.origLabel;
      }
    }
  }

  async function refresh(opts) {
    const cfg = opts || {}, seq = ++state.pulseSeq, force = cfg.force === true;
    const manual = Boolean(cfg.source === "about" || cfg.source === "newsfeed" || force);
    if (isStaticDemo()) { const fb = buildFallbackPulse(false); state.hasFetched = true; renderAllCards(fb, manual); return fb; }
    setBusyButtons(true);
    try {
      const r = await callApi(force ? "./api/pulse?refresh=1" : "./api/pulse", { method: "GET", skipAuthRedirect: true });
      if (seq !== state.pulseSeq) return null;
      const ok = Boolean(r && r.res && r.res.ok && r.data && typeof r.data === "object");
      const payload = ok ? r.data : buildFallbackPulse(false);
      state.hasFetched = true;
      renderAllCards(payload, manual);
      if (ok && typeof state.onRefreshPulse === "function") state.onRefreshPulse(payload);
      return payload;
    } catch (_) {
      if (seq !== state.pulseSeq) return null;
      const fb = buildFallbackPulse(false);
      state.hasFetched = true;
      renderAllCards(fb, manual);
      return fb;
    } finally {
      if (seq === state.pulseSeq) setBusyButtons(false);
    }
  }

  async function copyUpgradeCommand() {
    const cmdEl = $("aboutUpgradeCmd");
    const cmd = (cmdEl && ("value" in cmdEl && (cmdEl.tagName === "INPUT" || cmdEl.tagName === "TEXTAREA") ? cmdEl.value : cmdEl.textContent)) || DEFAULT_UPGRADE_CMD;
    try { if (globalScope.navigator?.clipboard?.writeText) await globalScope.navigator.clipboard.writeText(String(cmd).trim()); } catch (_) { /* ignore */ }
    const fb = $("aboutUpgradeCopyFeedback"), btn = $("aboutCopyUpgradeBtn");
    if (fb) { fb.textContent = "Copied"; fb.hidden = false; }
    else if (btn) { if (!btn.dataset.origLabel) btn.dataset.origLabel = btn.textContent || "Copy"; btn.textContent = "Copied"; }
    if (state.copyTimer) globalScope.clearTimeout(state.copyTimer);
    state.copyTimer = globalScope.setTimeout(() => {
      if (fb) { fb.textContent = ""; fb.hidden = true; }
      else if (btn && btn.dataset.origLabel) btn.textContent = btn.dataset.origLabel;
    }, 1800);
  }

  function onDrawerTabChange(tabName) {
    const tab = String(tabName || "").trim().toLowerCase();
    syncTelemetryChip(state.telemetryOptIn);
    if (tab === "about") {
      renderAboutChangelog();
      renderAboutHeader(state.lastPulse || buildFallbackPulse(false), false);
      if (!state.hasFetched) refresh();
    } else if (tab === "news" || tab === "newsfeed") {
      if (!state.hasFetched) refresh();
      else renderAllCards(state.lastPulse || buildFallbackPulse(false), false);
    }
  }

  function bindEvents() {
    if (state.bound) return;
    state.bound = true;
    const on = (id, fn) => { const n = $(id); if (n) n.addEventListener("click", fn); };
    on("pulseRefreshBtn", () => refresh({ force: true, source: "newsfeed" }));
    on("aboutCheckUpdatesBtn", () => refresh({ force: true, source: "about" }));
    on("aboutCopyUpgradeBtn", () => copyUpgradeCommand());
  }

  function init(opts) {
    const cfg = opts || {};
    if (typeof cfg.apiFetch === "function") state.apiFetch = cfg.apiFetch;
    if (typeof cfg.onRefreshPulse === "function") state.onRefreshPulse = cfg.onRefreshPulse;
    if (cfg.version) state.version = String(cfg.version);
    if (cfg.deadboltEnabled !== undefined) state.deadboltEnabled = Boolean(cfg.deadboltEnabled);
    if (cfg.telemetryOptIn !== undefined) state.telemetryOptIn = Boolean(cfg.telemetryOptIn);
    const demo = cfg.mode === "demo" || isDemoMode();
    state.locked = !demo && (cfg.locked !== undefined ? Boolean(cfg.locked) : cfg.mode === "locked");
    state.mode = demo ? "demo" : (state.locked ? "locked" : "live");
    bindEvents();
    renderAboutChangelog();
    renderAllCards(state.lastPulse || buildFallbackPulse(false), false);
    if (cfg.autoFetch === true) refresh();
    return globalScope.StudioNewsStats;
  }

  const api = {
    init, refresh, refreshPulse: refresh, syncTelemetryChip, onDrawerTabChange, renderAboutChangelog,
    setLocked: (locked, deadbolt) => { if (deadbolt !== undefined) state.deadboltEnabled = Boolean(deadbolt); state.locked = Boolean(locked); if (!isDemoMode()) state.mode = state.locked ? "locked" : "live"; },
    setDemoSnapshot: () => null
  };

  globalScope.StudioNewsStats = api;
  globalScope.NetUtilsNewsStats = api;
})(typeof window !== "undefined" ? window : globalThis);
