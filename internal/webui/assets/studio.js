(function (globalScope) {
  "use strict";
  const THEME_KEY = "netutils_theme", DENSITY_KEY = "netutils_density";
  const OAW_THEME_KEYS = ["oaw_theme_v99", "quiet-ui-site-theme", THEME_KEY], THEMES = { white: 1, paper: 1, dark: 1, "dark-paper": 1 };
  const activeMcpTool = (id, optMode) => { const m = optMode !== undefined ? optMode : ($("cmdModeSelect") ? $("cmdModeSelect").value : ""); return (id === "wol" && m === "wol_only") ? "wol_wake" : id === "ping" ? (m === "tcp" ? "tcp_port_scan" : m === "http" ? "http_ping" : "ping") : (getToolMeta(id).mcpTool || id); };
  const TOOL_EXTRA = { "local-network": { lan: 1, optional: 1 }, "subnet-scan": { lan: 1 }, traceroute: { trace: 1 }, "path-autopsy": { trace: 1 }, "geo-ping": { geo: 1 }, iperf3: { iperf: 1 }, "wan-speed": { wan: 1, optional: 1 }, "port-scan": { ports: 1 }, upnp: { optional: 1 }, bonjour: { optional: 1 }, "http-tls": { httpCompare: 1 }, wol: { mac: 1, optional: 1 }, "ip-calc": { ipCalc: 1, optional: 1 } };
  const BACKEND_LABELS = { network_info: "Network Info", ip_subnet_calc: "IP Calculator", recipe_diff_ping: "Multi-Point Ping", ping: "Ping", recipe_path_autopsy: "Path Quality & MTU", mtr_path_quality: "MTR Path Quality", traceroute: "Traceroute", mtu_path_probe: "Path MTU Probe", geo_ping: "Geo-Ping", iperf3_probe: "iPerf3 Probe", wan_speed_test: "WAN Speed", recipe_diff_http: "Website & TLS", http_ping: "HTTP Timing", tls_certificate_check: "TLS Certificate", recipe_diff_dns: "Split DNS", split_dns_audit: "Split DNS Audit", resolve_hostname: "System DNS", local_dns_query: "DNS Lookup", remote_dns_query: "DoH Lookup", dns_reverse_batch: "Reverse PTR", whois_query: "Whois", tcp_port_scan: "Port Scanner", recipe_host_card: "Host Card", snmp_switch_port: "Switch Port", mac_vendor_lookup: "MAC Vendor", recipe_wake_verify: "Wake & Verify", wol_wake: "Wake on LAN", recipe_lan_radar: "Local Network", recipe_diff_snapshot: "Baseline Diff", arp_neighbor_sweep: "ARP Sweep", mdns_ssdp_discover: "Service Discovery", render_run_digest: "Run Digest" };
  const clampInt = (v, min, max, fb) => { const n = parseInt(v, 10); return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fb; };
  const SUBNET_PREFILL_TOOLS = new Set(["local-network", "subnet-scan", "ip-calc"]);
  const state = {
    mode: "locked", deadboltEnabled: true, activeTool: "info", viewMode: "split", desktopViewMode: "split", narrowViewMode: "list", userViewMode: false,
    lanSegment: "all", historyRange: "30d", userSelectedRange: false, demoSnapshot: null, demoJobsById: {}, lastRun: null, infoPayload: null, infoProbeInFlight: false,
    destinationsLoaded: false, liveJobSeq: 0, wsReqSeq: 0, lanData: { physical: [], virtual: [] }, snapshotDiff: null, savedBaseline: null, lastSummary: null,
    autoFilledTarget: "", runningRuns: new Map(), toolOutcomes: new Map(), authSeq: 0, lastAuthStatus: null, telemetryOptIn: false, bootTelemetrySent: false
  };
  const $ = (id) => document.getElementById(id), on = (id, ev, fn) => { const n = $(id); if (n) n.addEventListener(ev, fn); };
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined && text !== null) n.textContent = String(text); return n; };
  const chartsApi = () => globalScope.NetUtilsCharts || globalScope.NetutilsCharts || null, resultsApi = () => globalScope.NetUtilsResults || globalScope.NetutilsResults || null;
  const destsApi = () => globalScope.NetUtilsDestinations || globalScope.NetutilsDestinations || globalScope.StudioDestinations || null;
  const railApi = () => globalScope.NetUtilsRail || null, inspectorApi = () => globalScope.NetUtilsInspector || null;
  const homeViewsApi = () => globalScope.NetUtilsHomeViews || globalScope.NetutilsHomeViews || null, progressApi = () => globalScope.NetUtilsStudioProgress || null;
  const targetComboApi = () => globalScope.NetUtilsTargetCombobox || globalScope.NetutilsTargetCombobox;
  const isDiscoverTool = (id) => id === "upnp" || id === "bonjour";
  const normalizeTarget = (raw) => (destsApi() && destsApi().normalizeTargetInput ? destsApi().normalizeTargetInput(raw) : String(raw || "").trim());
  const normalizeCompare = (raw) => (destsApi() && destsApi().normalizeCompareTargets ? destsApi().normalizeCompareTargets(raw) : String(raw || "").split(/[,\s]+/).map((s) => s.trim()).filter(Boolean));
  const getToolMeta = (id) => Object.assign({ id, label: BACKEND_LABELS[id] || id || "Check", placeholder: "Hostname or IP", modes: [], hasCommandBar: id !== "info" && id !== "watcher" }, TOOL_EXTRA[id] || {}, (railApi() && railApi().getToolMeta ? railApi().getToolMeta(id) : null) || {});
  const getCheckLabel = (id) => BACKEND_LABELS[id] || getToolMeta(id).label || id || "Check";
  const announce = (msg) => { const l = $("a11yAnnouncer"); if (l && msg) { l.textContent = ""; globalScope.setTimeout(() => { l.textContent = String(msg); }, 20); } };
  function getStore() { try { return globalScope.localStorage; } catch (_) { return null; } }
  function storeVal(k, v) { try { const s = getStore(); if (!s) return ""; if (v === undefined) return s.getItem(k) || ""; if (v) s.setItem(k, v); else s.removeItem(k); } catch (_) {} return ""; }
  const CALM_STATUS = { OK: "Healthy", HEALTHY: "Healthy", FAIL: "Failed", FAILED: "Failed", ERROR: "Error", WARN: "Warning", WARNING: "Warning", RUNNING: "Running", CANCELLED: "Cancelled", PENDING: "Pending", UNPOLLED: "Pending", IDLE: "Ready" };
  const badgeVariant = (raw) => { const s = String(raw || "").trim().replace(/^\[|\]$/g, ""); return /^(OK|UP|HEALTHY|PASS|MATCH|UNLOCKED|OPEN)$/i.test(s) ? "nominal" : /^(WARN|WARNING|DEGRADED|RUNNING|DEMO)$/i.test(s) ? "warn" : /^(FAIL|FAILED|ERROR|DOWN|ALERT|LOCKED|MISMATCH)$/i.test(s) ? "fault" : /^(CANCELLED|PENDING|UNPOLLED)$/i.test(s) ? "muted" : "nominal"; };
  const setStatusPill = (p, txt, st) => { if (!p) return; const raw = String(txt || "Ready").trim().replace(/^\[|\]$/g, ""); p.textContent = p.id === "deadboltPill" ? raw.toUpperCase() : (CALM_STATUS[raw.toUpperCase()] || raw); p.setAttribute("data-variant", "status"); p.setAttribute("data-state", st || badgeVariant(raw)); };
  const fmtTime = (iso) => { const ms = iso ? Date.parse(iso) : NaN; return Number.isFinite(ms) ? new Date(ms).toISOString().replace("T", " ").slice(0, 16) + "Z" : (iso || "—"); };
  const fmtMsText = (ms) => { const n = Number(ms); return !Number.isFinite(n) ? "—" : n >= 1000 ? (n / 1000).toFixed(2) + " s" : (n >= 10 ? n.toFixed(1) : n.toFixed(2)) + " ms"; };
  const syncValidity = (inp, msg) => { if (!inp) return true; const errId = inp.getAttribute("data-error"), err = errId ? $(errId) : null; inp.setCustomValidity(msg || ""); inp.setAttribute("aria-invalid", msg ? "true" : "false"); if (errId) { const cur = (inp.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean); if (!cur.includes(errId)) inp.setAttribute("aria-describedby", cur.concat(errId).join(" ")); } if (err) err.textContent = msg || ""; return !msg; };
  const wireRequired = (inp, msg) => { if (!inp) return; inp.addEventListener("input", () => { if (!inp.required || inp.value.trim()) syncValidity(inp, ""); }); inp.addEventListener("blur", (ev) => { if (ev.relatedTarget && ev.relatedTarget.closest && ev.relatedTarget.closest("#targetSuggestPopover")) return; if (inp.required && !inp.value.trim()) syncValidity(inp, msg); }); };
  const wireSegmented = (id, attr, fn) => { const g = $(id); if (g) g.addEventListener("click", (ev) => { const b = ev.target.closest("[" + attr + "]"); if (!b) return; g.querySelectorAll("[" + attr + "]").forEach((x) => { const act = x === b; x.setAttribute("aria-pressed", act ? "true" : "false"); x.classList.toggle("is-active", act); }); fn(b.getAttribute(attr)); }); };
  function readSyncedTheme() { for (let i = 0; i < OAW_THEME_KEYS.length; i += 1) { const v = storeVal(OAW_THEME_KEYS[i]); if (THEMES[v] === 1) return v; } return ""; }
  function syncThemeDom(theme) { const next = THEMES[theme] === 1 ? theme : "white"; document.documentElement.dataset.theme = next; const meta = document.querySelector('meta[name="color-scheme"]'); if (meta) meta.setAttribute("content", next === "dark" || next === "dark-paper" ? "dark" : "light"); document.querySelectorAll("[data-theme-opt]").forEach((b) => { const act = b.getAttribute("data-theme-opt") === next; b.setAttribute("aria-pressed", act ? "true" : "false"); b.classList.toggle("is-active", act); }); return next; }
  function applyTheme(theme) { const next = syncThemeDom(theme); OAW_THEME_KEYS.forEach((k) => storeVal(k, next)); if (typeof globalScope.CustomEvent === "function") ["netutils-theme-changed", "oaw:theme-change"].forEach((ev) => globalScope.dispatchEvent(new globalScope.CustomEvent(ev, { detail: { theme: next } }))); }
  function applyDensity(density) { const next = density === "d3" ? "d3" : "d2"; document.documentElement.dataset.density = next; document.querySelectorAll("#densityToggle [data-density-opt], #densityToggle [data-density]").forEach((b) => { const act = (b.getAttribute("data-density-opt") || b.getAttribute("data-density")) === next; b.setAttribute("aria-pressed", act ? "true" : "false"); b.classList.toggle("is-active", act); }); storeVal(DENSITY_KEY, next); }
  const isNativePopover = () => typeof HTMLElement !== "undefined" && Object.hasOwn(HTMLElement.prototype, "popover");
  const clearPopoverPos = (pop) => { if (!pop) return; Object.assign(pop.style, { position: "", margin: "", inset: "", top: "", left: "" }); pop.style.removeProperty("position-anchor"); };
  function clampPopover(btn, pop, alignEnd) {
    if (!pop || !btn) return; clearPopoverPos(pop); const rect = pop.getBoundingClientRect(), trig = btn.getBoundingClientRect(), pad = 8, vw = globalScope.innerWidth || 1024, vh = globalScope.innerHeight || 768;
    if (typeof globalScope.CSS !== "undefined" && typeof globalScope.CSS.supports === "function" && globalScope.CSS.supports("position-area", "block-end") && rect.right <= vw - pad && rect.left >= pad && rect.bottom <= vh - pad && rect.top >= pad) return;
    const rawTop = trig.bottom + 6 + rect.height <= vh - pad ? trig.bottom + 6 : Math.max(pad, trig.top - rect.height - 6), rawLeft = alignEnd ? trig.right - rect.width : trig.left;
    pop.style.setProperty("position-anchor", "none"); Object.assign(pop.style, { position: "fixed", margin: "0", inset: "auto", top: Math.round(Math.min(Math.max(pad, rawTop), Math.max(pad, vh - rect.height - pad))) + "px", left: Math.round(Math.min(Math.max(pad, rawLeft), Math.max(pad, vw - rect.width - pad))) + "px" });
  }
  function closePopover(btnId, popId) { const pop = $(popId), btn = $(btnId); if (!pop) return; if (isNativePopover()) { try { if (pop.matches(":popover-open")) pop.hidePopover(); } catch (_) {} return; } pop.classList.remove("is-open"); clearPopoverPos(pop); if (btn) btn.setAttribute("aria-expanded", "false"); }
  const closeAllPopovers = () => { closePopover("demoBadgeBtn", "demoModePopover"); };
  const cleanTelemetry = (raw, allowColon) => String(raw || "").toLowerCase().replace(allowColon ? /[^a-z0-9_:]/g : /[^a-z0-9_]/g, "_").replace(/_+/g, "_").replace(/^_+|_+$/g, "").slice(0, 64);
  const studioTelemetry = globalScope.NetutilsStudioTelemetry = {
    isEnabled: () => state.mode === "live" && state.telemetryOptIn === true, setOptIn: (val) => { state.telemetryOptIn = Boolean(val); },
    ping(eventType, targetId) { if (!studioTelemetry.isEnabled() || typeof globalScope.fetch !== "function") return; const ev = cleanTelemetry(eventType, false), tid = cleanTelemetry(targetId, true); if (ev && tid) globalScope.fetch("./api/telemetry", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ event_type: ev, target_id: tid }), keepalive: true, credentials: "same-origin" }).catch(() => {}); }
  };
  async function apiFetch(url, opts) {
    const cfg = opts || {}, headers = { Accept: "application/json" }, req = { method: cfg.method || "GET", headers, credentials: "same-origin" }; if (cfg.signal) req.signal = cfg.signal;
    if (cfg.bodyObj !== undefined) { headers["Content-Type"] = "application/json"; req.body = JSON.stringify(cfg.bodyObj); }
    const res = await globalScope.fetch(url, req), raw = await res.text(); let data = {}; if (raw) { try { data = JSON.parse(raw); } catch (_) { data = { raw }; } }
    if ((res.status === 401 || res.status === 403) && !cfg.skipAuthRedirect && state.mode === "live") enterLockedMode("Session expired. Enter your passphrase or use a passkey."); return { res, data };
  }
  function abortAllRunning() { state.runningRuns.forEach((e) => { try { e.controller.abort(); } catch (_) {} if (e.timerId) globalScope.clearInterval(e.timerId); }); state.runningRuns.clear(); if (railApi()) railApi().setRunningTools(new Set()); }
  function purgeLockedDOM() {
    if (railApi()) { if (railApi().closeDrawer) railApi().closeDrawer(); if (railApi().closeOptionsPopover) railApi().closeOptionsPopover(); } if (inspectorApi()) inspectorApi().close();
    ["railDrawer", "inspectorSheet", "jobDrawer", "savedDestsDialog"].forEach((id) => { const d = $(id); if (d && (d.open || d.hasAttribute("open"))) { if (typeof d.close === "function") d.close(); else d.removeAttribute("open"); } });
    ["runToolLedgerHost", "watchlistBody", "incidentLogBody", "jobArchiveBody", "infoPathStrip", "infoQuickProbes", "infoSubnetGrid", "infoInterfacesWrap", "runResultTableHead", "runResultTableBody"].forEach((id) => { if ($(id)) $(id).replaceChildren(); });
    ["targetInput", "webEndpointInput", "httpCompareInput", "wakeMacInput", "discoverFilterInput"].forEach((id) => { if ($(id)) $(id).value = ""; }); state.autoFilledTarget = ""; targetComboApi()?.resetWebOverrides?.();
    if ($("runToolLedgerHost")) $("runToolLedgerHost").hidden = true; if ($("snapshotDiffPanel")) $("snapshotDiffPanel").hidden = true;
    globalScope.NetUtilsPasskeys?.clearRendered?.(); if (!globalScope.NetUtilsProfile) $("trustedIPsList")?.replaceChildren();
  }
  function setStudioModeUI(mode, deadboltEnabled) {
    state.mode = mode; state.deadboltEnabled = Boolean(deadboltEnabled);
    if (mode === "locked") {
      Object.assign(state, { destinationsLoaded: false, lastRun: null, infoPayload: null, infoProbeInFlight: false, lanData: { physical: [], virtual: [] }, snapshotDiff: null, savedBaseline: null, lastSummary: null });
      state.liveJobSeq += 1; state.wsReqSeq += 1; state.toolOutcomes.clear(); abortAllRunning(); closeAllPopovers();
      if (progressApi()) { progressApi().cancelSurface("main", true); progressApi().cancelSurface("drawer", true); }
      purgeLockedDOM();
    } else if (mode !== "demo") closePopover("demoBadgeBtn", "demoModePopover");
    if (destsApi()) destsApi().setMode(mode); targetComboApi()?.setMode(mode);
    $("lockGateSection").hidden = mode !== "locked"; $("studioMain").hidden = mode === "locked";
    if ($("deadboltPill")) $("deadboltPill").hidden = mode === "demo"; if ($("demoBadgeBtn")) $("demoBadgeBtn").hidden = mode !== "demo";
    if ($("railToggleBtn")) $("railToggleBtn").hidden = mode === "locked";
    const isStaticDemo = Boolean(globalScope.NETUTILS_STATIC_DEMO === true), cfg = mode === "demo" ? ["DEMO", "warn"] : mode === "locked" ? ["LOCKED", "fault"] : state.deadboltEnabled ? ["UNLOCKED", "ok"] : ["OPEN", "ok"];
    setStatusPill($("deadboltPill"), cfg[0], cfg[1]); globalScope.NetUtilsProfile?.syncMode?.(mode, state.deadboltEnabled);
    if ($("exitDemoLink") && mode === "demo" && isStaticDemo) { $("exitDemoLink").textContent = "Back to Overview"; $("exitDemoLink").setAttribute("href", "../"); }
  }
  const applyAuthStatus = (status) => { if (!status || typeof status !== "object") return; if (status.telemetry_opt_in !== undefined) state.telemetryOptIn = Boolean(status.telemetry_opt_in); state.lastAuthStatus = status; globalScope.NetUtilsPasskeys?.applyStatusPayload?.(status); globalScope.NetUtilsProfile?.applyStatusPayload?.(status); };
  async function syncAuthStatus(expectMode) { const seq = ++state.authSeq; try { const r = await apiFetch("./api/status", { skipAuthRedirect: true }); if (seq !== state.authSeq || state.mode !== expectMode || !r.res.ok || !r.data || (expectMode === "live" && r.data.locked === true)) return; if (expectMode === "live") setStudioModeUI("live", r.data.enabled !== false && r.data.deadbolt_enabled !== false && r.data.unlock_method !== "open"); applyAuthStatus(r.data); } catch (_) {} }
  function enterLockedMode(msg, statusData) {
    state.authSeq += 1; state.bootTelemetrySent = false; setStudioModeUI("locked", true); if (!msg && $("unlockForm")) $("unlockForm").reset(); syncValidity($("passphraseInput"), msg || ""); announce(msg || "Network studio locked.");
    if (statusData) return applyAuthStatus(statusData); applyAuthStatus(Object.assign({}, state.lastAuthStatus || {}, { locked: true, mode: "locked", unlock_method: "locked" })); syncAuthStatus("locked");
  }
  function renderSummary(summary) {
    const s = summary || state.lastSummary || {}; state.lastSummary = s;
    const total = Number(s.total_targets ?? 0), hasSched = s.cron_health_pct !== null && s.cron_health_pct !== undefined && total > 0, pct = Number(s.cron_health_pct), clamped = hasSched && Number.isFinite(pct) ? Math.max(0, Math.min(100, pct)) : 0;
    $("kpiUptimeVal").textContent = hasSched ? clamped.toFixed(1) + "%" : "—"; $("kpiUptimeProgress").setAttribute("aria-valuenow", String(Math.round(clamped))); $("kpiUptimeBar").setAttribute("width", String(clamped));
    const card = $("kpiUptimeCard"); if (card) { if (hasSched) card.setAttribute("data-state", clamped >= 95 ? "ok" : clamped >= 80 ? "warn" : "fault"); else card.removeAttribute("data-state"); }
    $("kpiUptimeMeta").textContent = hasSched ? ((s.healthy_targets ?? 0) + " of " + total + " targets healthy") : "No scheduled checks yet";
    const alerts = Number(s.active_alerts ?? 0), dests = destsApi() ? destsApi().getDestinations() : []; $("kpiProblemsVal").textContent = String(alerts); $("kpiProblemsMeta").textContent = alerts > 0 ? "Targets needing attention" : "All targets healthy";
    $("kpiDestinationsVal").textContent = String(state.destinationsLoaded ? dests.length : Number(s.saved_destinations ?? 0)); $("kpiDestinationsMeta").textContent = state.destinationsLoaded ? (dests.filter((d) => d.pinned).length + " pinned · " + dests.filter((d) => d.monitor_enabled).length + " monitored") : "Saved check targets";
    const usedMb = Number(s.archive_mb), maxMb = Number(s.archive_max_mb), jobCount = Number(s.retained_jobs ?? 0), retDays = Number(s.retention_days);
    $("kpiHistorySizeVal").textContent = Number.isFinite(usedMb) ? (maxMb > 0 ? usedMb.toFixed(1) + " MB of " + Math.round(maxMb) + " MB" : usedMb.toFixed(1) + " MB") : "—";
    $("kpiHistorySizeMeta").textContent = jobCount + (jobCount === 1 ? " saved run" : " saved runs") + (Number.isFinite(retDays) && retDays > 0 ? " (" + Math.round(retDays) + "d limit)" : "");
  }
  const renderTableRows = (tbodyEl, items, rowSpec) => resultsApi().renderTableRows(tbodyEl, items, rowSpec);
  const bindDialogDismiss = (dlg) => resultsApi().bindDialogDismiss(dlg);
  function upsertBaselineOption(id, selectNow) {
    const sel = $("baselineSelect"), clean = String(id || "").trim(); if (!sel || !clean || clean === "custom" || clean === "current") return;
    if (!Array.from(sel.options).some((o) => o.value === clean)) { const o = document.createElement("option"); o.value = clean; o.textContent = clean; sel.insertBefore(o, sel.lastElementChild); }
    if (selectNow || !sel.value) { sel.value = clean; if ($("customBaselineWrap")) $("customBaselineWrap").hidden = sel.value !== "custom"; }
  }
  const getSelectedBaseline = () => { const sel = $("baselineSelect"); return !sel ? "" : sel.value === "custom" ? ($("baselineInput") ? $("baselineInput").value.trim() : "") : sel.value; };
  const deriveLanCidr = () => { const re = /^(?:\d{1,3}\.){3}\d{1,3}\/(?:[0-9]|[12]\d|3[0-2])$/, lq = ($("lanFilterInput") ? $("lanFilterInput").value : "").trim(), tq = ($("targetInput") ? $("targetInput").value : "").trim(); return re.test(lq) ? lq : (re.test(tq) ? tq : ""); };
  function ingestLanData(lan) { const src = lan || {}; state.lanData = { physical: Array.isArray(src.physical) ? src.physical : [], virtual: Array.isArray(src.virtual) ? src.virtual : [] }; if (src.snapshot_diff) state.snapshotDiff = src.snapshot_diff; upsertBaselineOption(src.baseline_id, false); }
  function renderSnapshotDiff(diff) {
    const d = diff || {}; state.snapshotDiff = d; $("snapshotDiffPanel").hidden = false; upsertBaselineOption(d.baseline_id, false); upsertBaselineOption(d.current_id, false); $("snapshotDiffMeta").textContent = (d.baseline_id || "baseline") + " → " + (d.current_id || "current");
    [["diffAddedList", "diffAddedCount", d.added], ["diffRemovedList", "diffRemovedCount", d.removed], ["diffChangedList", "diffChangedCount", d.changed]].forEach(([lId, cId, raw]) => {
      const list = Array.isArray(raw) ? raw : [], frag = document.createDocumentFragment(); $(cId).textContent = String(list.length);
      if (!list.length) frag.appendChild(el("li", "diff-item-empty", "None")); else list.forEach((item) => frag.appendChild(el("li", "diff-item", typeof item === "string" ? item : JSON.stringify(item))));
      $(lId).replaceChildren(frag);
    });
  }
  const syncHistoryRangeUI = (range) => document.querySelectorAll("#historyRangeGroup [data-range]").forEach((b) => b.setAttribute("aria-pressed", b.getAttribute("data-range") === range ? "true" : "false"));
  const plainHysteresis = (raw) => { const s = String(raw || "").trim(), l = s.toLowerCase(); return !s || /^0\/2\b/.test(l) ? "Healthy" : /^1\/2\b/.test(l) ? "1/2 failed" : (/^2\/2\b/.test(l) || l === "alert active") ? "Alerting" : s; };
  function renderHistory(cronData, jobsOverride) {
    const cron = cronData || {}, jobs = Array.isArray(jobsOverride) ? jobsOverride : (Array.isArray(cron.jobs) ? cron.jobs : []), ts = Array.isArray(cron.timeseries) ? cron.timeseries : [], wl = Array.isArray(cron.watchlist) ? cron.watchlist : [];
    const sampleCount = Number(cron.summary && cron.summary.sample_count ? cron.summary.sample_count : (ts.reduce((a, b) => a + Number(b.total_count || 0), 0) || jobs.length));
    $("historyWarmupBanner").hidden = !(Boolean(cron.warmup) || sampleCount < 10);
    $("historyWarmupText").textContent = sampleCount + (sampleCount === 1 ? " check run" : " check runs") + (wl.length === 0 ? " saved — enable scheduled monitoring on any destination for continuous uptime tracking." : " saved — multi-day uptime trends build as daily history is recorded.");
    $("historySampleMeta").textContent = sampleCount + (sampleCount === 1 ? " check" : " checks") + " · " + state.historyRange;
    if (chartsApi() && chartsApi().renderHistoryTimeline) chartsApi().renderHistoryTimeline($("historyTimelineHost"), ts);
    const note = ($("historyTimelineHost") && $("historyTimelineHost").dataset ? $("historyTimelineHost").dataset.scaleNote || "" : "").trim();
    if ($("historyScaleNote")) { $("historyScaleNote").hidden = !note; $("historyScaleNote").textContent = note; }
    $("watchlistEmptyState").hidden = wl.length > 0; $("watchlistTableWrap").hidden = wl.length === 0;
    const wApi = globalScope.NetUtilsWatcher || globalScope.NetutilsWatcher;
    if (wApi && typeof wApi.renderNodeGroupedWatchlist === "function") wApi.renderNodeGroupedWatchlist($("watchlistBody"), wl, { getCheckLabel, setStatusPill, plainHysteresis, fmtTime });
    else renderTableRows($("watchlistBody"), wl, (w) => { const pill = el("span", "va-pill", String(w.health || "PENDING").toUpperCase()); setStatusPill(pill, pill.textContent); return { cells: [["Destination", w.target], ["Check", getCheckLabel(w.check)], ["Status", pill], ["Uptime & Trend", plainHysteresis(w.hysteresis)], ["Avg / Peak Time", (w.avg_ms != null ? Number(w.avg_ms).toFixed(1) : "—") + " / " + (w.max_ms != null ? Number(w.max_ms).toFixed(1) : "—") + " ms", "tabular-nums"], ["Last Checked", fmtTime(w.last_tick), "tabular-nums"]] }; });
    if (wApi && typeof wApi.renderIncidentLog === "function") wApi.renderIncidentLog(cron, { getCheckLabel, renderTableRows, openJobDrawer: (jid) => { if (resultsApi()) resultsApi().openJobDrawer(jid); }, fmtTime });
    $("jobArchiveEmpty").hidden = jobs.length > 0; $("jobArchiveTableWrap").hidden = jobs.length === 0;
    renderTableRows($("jobArchiveBody"), jobs, (job) => { const pill = el("span", "va-pill", String(job.status || "OK").toUpperCase()), jid = job.job_id || ""; setStatusPill(pill, pill.textContent); return { jobId: jid, onClick: jid ? () => { if (resultsApi()) resultsApi().openJobDrawer(jid); } : null, cells: [["Check", getCheckLabel(job.tool)], ["Destination", job.target], ["Status", pill], ["Summary", job.summary || "—"], ["Recorded", fmtTime(job.created_at), "tabular-nums"]] }; });
    $("jobArchiveCount").textContent = jobs.length + (jobs.length === 1 ? " run" : " runs");
  }
  function syncInspectorOverview(viewMode, narrow) {
    const insp = inspectorApi(), pane = $("rowInspectorPane"); if (!insp) return;
    if (narrow || viewMode !== "split") { if (pane && pane.dataset.overview === "1" && typeof insp.close === "function") insp.close(); return; }
    if (!(pane && !pane.hidden && pane.dataset.overview === "0") && state.lastRun && typeof insp.openOverview === "function") {
      const vis = globalScope.NetUtilsVisuals || globalScope.NetutilsVisuals, s = vis && typeof vis.buildDefaultOverviewSpec === "function" ? vis.buildDefaultOverviewSpec(state.lastRun) : null;
      if (s) insp.openOverview({ isOverview: true, title: s.title, subtitle: s.subtitle, overviewRows: s.overview || [], detailRows: s.details || [], rawData: s.raw !== undefined ? s.raw : state.lastRun });
    }
  }
  const isStandaloneChart = (t) => { const c = chartsApi(); return Boolean(c && typeof c.isStandaloneChartTool === "function" ? c.isStandaloneChartTool(t) : (t === "ping" || t === "render_run_digest" || t === "iperf3_probe" || t === "wan_speed_test")); };
  const applyViewDom = (next) => { state.viewMode = next; if ($("workspaceSplitBody")) $("workspaceSplitBody").setAttribute("data-view", next); document.querySelectorAll("#viewModeGroup [data-view-mode]").forEach((b) => { const act = b.getAttribute("data-view-mode") === next; b.classList.toggle("is-active", act); b.setAttribute("aria-pressed", act ? "true" : "false"); }); };
  function setViewMode(mode, force) {
    const charts = chartsApi(), mcp = activeMcpTool(state.activeTool), narrow = (globalScope.innerWidth || 1200) < 900;
    const splitBtn = document.querySelector('#viewModeGroup [data-view-mode="split"]'), chartBtn = document.querySelector('#viewModeGroup [data-view-mode="chart"]');
    const isChartFree = Boolean(charts && typeof charts.isChartFreeTool === "function" ? charts.isChartFreeTool(mcp) : (mcp === "whois_query" || mcp === "wol_wake" || mcp === "ip_subnet_calc")), hasStandaloneChart = isStandaloneChart(mcp);
    if (splitBtn) splitBtn.hidden = narrow; if (chartBtn) chartBtn.hidden = !hasStandaloneChart; if ($("viewModeGroup")) $("viewModeGroup").hidden = isChartFree;
    if (force && !isChartFree && mode) { if (narrow) { if (mode !== "split") state.narrowViewMode = mode; } else state.desktopViewMode = mode; }
    let next = isChartFree ? "list" : (mode || (narrow ? (state.narrowViewMode || "list") : (state.desktopViewMode || "split")));
    if (!isChartFree && !hasStandaloneChart && next === "chart") { next = narrow ? "list" : "split"; if (!narrow) state.desktopViewMode = "split"; }
    if (narrow && next === "split") next = "list"; applyViewDom(next); syncInspectorOverview(next, narrow); if (charts && charts.refreshAll) charts.refreshAll();
  }
  function renderInfoPanel(infoObj) { state.infoPayload = infoObj || null; if (homeViewsApi() && homeViewsApi().renderInfoDashboard) homeViewsApi().renderInfoDashboard(infoObj, { onRefresh: (cidr) => loadLiveInfo(cidr), onSubnetChange: (cidr) => loadLiveInfo(cidr), onPivot: handleInspectorPivot }); if (resultsApi() && resultsApi().updateTelemetryFooter) resultsApi().updateTelemetryFooter(infoObj, null, "info"); }
  async function loadLiveInfo(subnetCidr) {
    if (state.mode === "demo") { const s = state.demoSnapshot && state.demoSnapshot.tool_samples && state.demoSnapshot.tool_samples.info; if (s) renderInfoPanel(s); return; }
    if (state.mode === "live") { const r = await apiFetch("./api/info" + (subnetCidr ? "?subnet_cidr=" + encodeURIComponent(subnetCidr) : "")); if (r.res.ok) renderInfoPanel(r.data); }
  }
  const detectedSubnet24 = () => { const p = state.infoPayload, d = (p && p.data && !p.host) ? p.data : p; return (d && d.subnet_24 && d.subnet_24.cidr) || ""; };
  async function ensureLiveSubnetPrefill() {
    if (state.mode !== "live" || state.infoPayload || state.infoProbeInFlight) return;
    state.infoProbeInFlight = true;
    try { const r = await apiFetch("./api/info?include_wan=0&run_quick_probes=false"); if (r.res.ok && r.data && state.mode === "live") { if (!state.infoPayload) state.infoPayload = r.data; const cidr = detectedSubnet24(), tEl = $("targetInput"); if (cidr && SUBNET_PREFILL_TOOLS.has(state.activeTool) && tEl && document.activeElement !== tEl && (!tEl.value.trim() || tEl.value.trim() === state.autoFilledTarget)) { tEl.value = cidr; state.autoFilledTarget = cidr; syncValidity(tEl, ""); } } } catch (_) {} finally { state.infoProbeInFlight = false; }
  }
  function resolveToolDefaultTarget(toolId, meta) {
    if (state.mode === "demo") { const dt = state.demoSnapshot && state.demoSnapshot.default_targets; return (dt && ((meta.mcpTool && dt[meta.mcpTool]) || dt[toolId])) || meta.defaultTarget || ""; }
    return SUBNET_PREFILL_TOOLS.has(toolId) ? detectedSubnet24() : "";
  }
  function syncActiveRunUI() {
    const active = state.runningRuns.get(state.activeTool), btn = $("runCheckBtn"), lbl = $("runCheckLabel"), timer = $("cmdRunTimer"), card = $("runProgressCard");
    if (btn) btn.setAttribute("aria-busy", "false");
    if (!active) { if (lbl) lbl.textContent = getToolMeta(state.activeTool).runButtonLabel || "Run Check"; if (timer) timer.hidden = true; if (card && (!progressApi() || !progressApi().isActive || !progressApi().isActive("main"))) card.hidden = true; return; }
    const elapsed = ((Date.now() - active.startMs) / 1000).toFixed(1) + "s", setTxt = (id, v) => { if ($(id)) $(id).textContent = v; };
    if (lbl) lbl.textContent = "Stop"; if (timer) { timer.hidden = false; timer.textContent = elapsed; } if (card) card.hidden = false;
    setTxt("runProgressLabel", "Running " + getToolMeta(state.activeTool).label); setTxt("runProgressHint", progressApi() ? progressApi().describeCheckHint(active.toolName, active.target) : "Running check…"); setTxt("runProgressTimer", elapsed);
  }
  function syncSchemeAndOptions(toolId, modeVal) {
    const s = targetComboApi()?.syncSchemeControls(toolId, modeVal), row = $("cmdExtraRow"), anyOpen = row ? Array.from(row.children).some((c) => !c.hidden) : false;
    if (row) row.hidden = !anyOpen; if ($("cmdOptionsBtn")) $("cmdOptionsBtn").hidden = !anyOpen; return s;
  }
  function syncToolInputs(toolId) {
    const meta = getToolMeta(toolId), modeSel = $("cmdModeSelect"), targetEl = $("targetInput"), isDiscover = isDiscoverTool(toolId);
    if (modeSel) { const modes = Array.isArray(meta.modes) ? meta.modes : [], frag = document.createDocumentFragment(); modes.forEach((m) => { const o = document.createElement("option"); o.value = m.value; o.textContent = m.label; frag.appendChild(o); }); modeSel.replaceChildren(frag); modeSel.hidden = modes.length === 0; }
    if ($("saveCurrentDestBtn")) $("saveCurrentDestBtn").hidden = isDiscover || meta.allowSavedDest === false; if ($("discoverFilterInput")) $("discoverFilterInput").hidden = !isDiscover;
    if (targetEl) {
      targetEl.hidden = isDiscover;
      if (isDiscover) { targetEl.required = false; syncValidity(targetEl, ""); } else {
        targetEl.placeholder = meta.placeholder || "Hostname or IP";
        if (/^https?:\/\//i.test(targetEl.value.trim())) targetComboApi()?.decomposeTargetInput(() => { state.autoFilledTarget = ""; });
        const defTgt = resolveToolDefaultTarget(toolId, meta), cur = targetEl.value.trim();
        if (!cur || cur === state.autoFilledTarget) { targetEl.value = defTgt; state.autoFilledTarget = defTgt; targetComboApi()?.resetWebOverrides?.(); }
        if (state.mode === "live" && SUBNET_PREFILL_TOOLS.has(toolId) && !state.infoPayload) ensureLiveSubnetPrefill();
        targetEl.required = !meta.optional && !(meta.mac && $("wakeMacInput") && $("wakeMacInput").value.trim()); syncValidity(targetEl, "");
      }
    }
    [["portsWrap", "ports"], ["traceMaxHopsWrap", "trace"], ["wakeMacWrap", "mac"], ["ipCalcOptsWrap", "ipCalc"], ["lanOptsWrap", "lan"], ["httpCompareWrap", "httpCompare"], ["geoPingOptsWrap", "geo"], ["iperfOptsWrap", "iperf"], ["wanSpeedOptsWrap", "wan"]].forEach(([id, k]) => { if ($(id)) $(id).hidden = !(meta && meta[k]); });
    syncSchemeAndOptions(toolId, modeSel ? modeSel.value : "");
    if ($("customPortsWrap")) $("customPortsWrap").hidden = !meta.ports || (($("portsPresetSelect") && $("portsPresetSelect").value !== "custom") && (!modeSel || modeSel.value !== "custom"));
    if ($("customBaselineWrap")) $("customBaselineWrap").hidden = !$("baselineSelect") || $("baselineSelect").value !== "custom";
    if ($("cmdMaxHopsInput") && !$("cmdMaxHopsInput").value) $("cmdMaxHopsInput").value = "30";
  }
  function selectTool(toolId, opts) {
    const meta = getToolMeta(toolId), id = meta.id || "info", hasCmd = id !== "info" && id !== "watcher", skipAuto = Boolean(opts && opts.skipAutoDemo);
    state.activeTool = id; state.lastRun = null;
    if ($("discoverFilterInput")) { $("discoverFilterInput").value = ""; globalScope.StudioDiscoverViews?.setDiscoverFilterQuery?.(""); }
    if (railApi()) { railApi().setActive(id); if (railApi().closeOptionsPopover) railApi().closeOptionsPopover(); }
    if (inspectorApi()) { if (inspectorApi().clearOverview) inspectorApi().clearOverview(); inspectorApi().close(); }
    if (globalScope.location.hash !== "#tool=" + id && globalScope.history && globalScope.history.replaceState) { try { globalScope.history.replaceState(null, "", "#tool=" + encodeURIComponent(id)); } catch (_) {} }
    $("pinnedBarCard").hidden = !hasCmd; $("commandBarCard").hidden = !hasCmd; $("infoViewSection").hidden = id !== "info"; $("watcherViewSection").hidden = id !== "watcher"; $("checkResultCard").hidden = !hasCmd;
    if (id === "info") { if (!(opts && opts.skipAutoLoad)) { if (state.mode === "demo") renderInfoPanel(state.demoSnapshot && state.demoSnapshot.tool_samples && state.demoSnapshot.tool_samples.info); else loadLiveInfo(); } }
    else if (id === "watcher") { if (state.mode === "demo") applyDemoRange(state.historyRange); else loadLiveWorkspace(); if (chartsApi() && chartsApi().refreshInContainer) chartsApi().refreshInContainer($("watcherViewSection")); if (resultsApi() && resultsApi().updateTelemetryFooter) resultsApi().updateTelemetryFooter(null, null, "watcher"); }
    else {
      syncToolInputs(id); syncActiveRunUI(); setViewMode();
      if (!skipAuto) {
        if (state.mode === "demo") { const sample = (state.demoSnapshot && state.demoSnapshot.tool_samples && state.demoSnapshot.tool_samples[id]) || buildDemoOutcome(buildToolRequest(id).tool, isDiscoverTool(id) ? "" : normalizeTarget($("targetInput").value)); if (sample && resultsApi()) resultsApi().renderOutcome(sample, true); }
        else if (state.toolOutcomes.has(id) && resultsApi()) resultsApi().renderOutcome(state.toolOutcomes.get(id), true);
        else if (resultsApi() && resultsApi().clearMainOutcome) resultsApi().clearMainOutcome(id);
      }
    }
    studioTelemetry.ping("page_view", "studio:view:" + id);
    if (opts && opts.focusTarget && hasCmd) { const f = isDiscoverTool(id) ? $("discoverFilterInput") : $("targetInput"); if (f) f.focus(); }
  }
  function ensureRunSurfaceVisible(tool) {
    if (tool === "network_info") { if (state.activeTool !== "info") selectTool("info", { skipAutoDemo: true, skipAutoLoad: true }); return "info"; }
    const compat = { "subnet-scan": { recipe_lan_radar: 1 }, bonjour: { mdns_ssdp_discover: 1 }, ping: { ping: 1, tcp_port_scan: 1, http_ping: 1 } };
    if (compat[state.activeTool] && compat[state.activeTool][tool]) return state.activeTool;
    const targetTool = railApi() && railApi().resolveToolIdForMCP ? railApi().resolveToolIdForMCP(tool) : (state.activeTool === "info" || state.activeTool === "watcher" ? "ping" : state.activeTool);
    if (state.activeTool === "info" || state.activeTool === "watcher" || (targetTool && targetTool !== state.activeTool)) selectTool(targetTool || "ping", { skipAutoDemo: true });
    return state.activeTool;
  }
  function parseTlsTarget(raw, ep) {
    const combo = targetComboApi(), pObj = combo ? combo.parseTargetComponents(raw) : null;
    if (pObj && pObj.host) return { domain: pObj.host, port: Number(pObj.port) || (ep ? combo.parseEndpointPort(ep) : 443) };
    const auth = String(raw || "").trim().replace(/^https?:\/\//i, "").split(/[/?#]/)[0], hp = auth.includes("@") ? auth.slice(auth.lastIndexOf("@") + 1) : auth;
    const m = hp.match(/^\[([^\]]+)\](?::(\d+))?$/) || ((hp.match(/:/g) || []).length === 1 ? hp.match(/^([^:]+):(\d+)$/) : null), p = m ? parseInt(m[2] || "", 10) : 0;
    return { domain: m ? m[1] : hp, port: p > 0 && p <= 65535 ? p : 443 };
  }
  function buildToolRequest(toolId) {
    const combo = targetComboApi(); combo?.decomposeTargetInput(() => { state.autoFilledTarget = ""; });
    const mode = $("cmdModeSelect") ? $("cmdModeSelect").value : "", t = isDiscoverTool(toolId) ? "" : normalizeTarget($("targetInput") ? $("targetInput").value : ""), isMac = /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i, hops = clampInt($("cmdMaxHopsInput") && $("cmdMaxHopsInput").value, 1, 30, 30);
    const scheme = combo ? combo.getWebScheme() : "https", ep = combo ? combo.getWebEndpoint() : "", webUrl = combo ? combo.composeWebUrl(t, scheme, ep) : t;
    const lanCidr = t || deriveLanCidr(), baseCidr = lanCidr ? { cidr: lanCidr } : {}, mac = ($("wakeMacInput") ? $("wakeMacInput").value : "").trim() || (isMac.test(t) ? t : "");
    const preset = $("portsPresetSelect") ? $("portsPresetSelect").value : "", ports = (preset === "custom" || mode === "custom") ? $("customPortsInput").value.trim() : (preset || mode || "common");
    const cmp = normalizeCompare($("httpCompareInput") ? $("httpCompareInput").value : ""), sup = ($("ipSupernetInput") ? $("ipSupernetInput").value : "").split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
    const superCidrs = sup.length ? sup : (mode === "supernet" && t ? t.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean) : []);
    const ipArgs = {}; if (t && mode !== "supernet") ipArgs.cidr = t; if (superCidrs.length) ipArgs.supernet_cidrs = superCidrs;
    const sp = parseInt(($("ipSplitPrefixInput") && $("ipSplitPrefixInput").value) || "", 10), sc = parseInt(($("ipSubnetsCountInput") && $("ipSubnetsCountInput").value) || "", 10);
    if (sp > 0) ipArgs.split_prefix = sp; if (sc > 0) ipArgs.subnets_count = sc;
    const geoLocs = (($("geoLocationInput") && $("geoLocationInput").value.trim()) || "").split(/\s*[,+]\s*/).filter(Boolean), rawRegion = ($("geoRegionSelect") && $("geoRegionSelect").value) || "world";
    const geoArgs = { target: t, type: mode || "ping", region: rawRegion === "custom" ? (geoLocs.length ? "" : "world") : rawRegion, limit: clampInt($("geoLimitInput") && $("geoLimitInput").value, 1, 16, 6) };
    if (geoLocs.length) geoArgs.locations = geoLocs;
    if (toolId === "geo-ping" && mode === "http") {
      geoArgs.protocol = scheme.toUpperCase();
      if (ep) { const pm = ep.match(/^:?(\d{1,5})(?:([/?#].*))?$/); let restPath = ep; if (pm) { const pNum = parseInt(pm[1], 10); if (pNum >= 1 && pNum <= 65535) geoArgs.port = pNum; restPath = pm[2] || ""; } if (restPath) geoArgs.path = restPath.startsWith("/") ? restPath : "/" + restPath; }
    }
    const ipfProto = mode.startsWith("udp") ? "udp" : "tcp", ipfArgs = { target: t, protocol: ipfProto, reverse: mode.endsWith("_down"), port: clampInt($("iperfPortInput") && $("iperfPortInput").value, 1, 65535, 5201), duration_seconds: clampInt($("iperfDurationInput") && $("iperfDurationInput").value, 1, 15, 5), parallel: clampInt($("iperfParallelInput") && $("iperfParallelInput").value, 1, 8, 1) };
    if (ipfProto === "udp") ipfArgs.bandwidth_mbps = clampInt($("iperfBandwidthInput") && $("iperfBandwidthInput").value, 1, 1000, 10);
    const wanArgs = { duration_seconds: mode === "quick" ? 4 : mode === "deep" ? 10 : clampInt($("wanDurationInput") && $("wanDurationInput").value, 2, 12, 4), parallel: clampInt($("wanParallelInput") && $("wanParallelInput").value, 1, 6, 3) };
    if (t) wanArgs.target = t; if ($("wanProbeUrlInput") && $("wanProbeUrlInput").value.trim()) wanArgs.probe_url = $("wanProbeUrlInput").value.trim();
    const map = {
      traceroute: { tool: "traceroute", target: t, args: { target: t, protocol: mode || "auto", max_hops: hops } }, "path-autopsy": { tool: "recipe_path_autopsy", target: t, args: { target: t, max_hops: hops } },
      ping: mode === "tcp" ? { tool: "tcp_port_scan", target: t, args: { target: t, ports: "80,443" } } : mode === "http" ? { tool: "http_ping", target: t, args: { url: webUrl } } : { tool: "ping", target: t, args: { target: t } },
      "multi-ping": { tool: "recipe_diff_ping", target: t, args: { target: t } }, "geo-ping": { tool: "geo_ping", target: t, args: geoArgs },
      iperf3: { tool: "iperf3_probe", target: t, args: ipfArgs }, "wan-speed": { tool: "wan_speed_test", target: t, args: wanArgs },
      dns: { tool: mode === "AUTO_REMOTE" ? "remote_dns_query" : "local_dns_query", target: t, args: { domain: t, record_type: mode === "AUTO_REMOTE" ? "AUTO" : (mode || "AUTO") } },
      "local-network": mode === "arp_passive" || mode === "arp_active" ? { tool: "arp_neighbor_sweep", target: lanCidr, args: Object.assign({ active_probe: mode === "arp_active", resolve_ptr: true }, baseCidr) } : { tool: "recipe_lan_radar", target: lanCidr, args: Object.assign({ active_arp: true, resolve_ptr: true, discover_services: true, tcp_probe: Boolean(lanCidr), netbios: true }, baseCidr) },
      "subnet-scan": { tool: "recipe_lan_radar", target: t, args: { cidr: t, active_arp: mode === "tcp_fused", resolve_ptr: true, discover_services: true, tcp_probe: true, netbios: true } },
      "port-scan": { tool: "tcp_port_scan", target: t, args: { target: t, ports: ports || "common" } },
      upnp: { tool: "mdns_ssdp_discover", target: "", args: { protocol: mode || "ssdp" } }, bonjour: { tool: "mdns_ssdp_discover", target: "", args: { protocol: mode || "mdns" } },
      "split-dns": { tool: mode === "audit" ? "split_dns_audit" : "recipe_diff_dns", target: t, args: { domain: t } },
      "http-tls": mode === "tls_only" ? { tool: "tls_certificate_check", target: t, args: parseTlsTarget(t, ep) } : mode === "http_only" ? { tool: "http_ping", target: t, args: { url: webUrl } } : cmp.length ? { tool: "recipe_diff_http", target: t, args: { url: webUrl, compare_urls: cmp } } : (mode === "https_tls" || mode === "http_diff") ? { tool: "recipe_diff_http", target: t, args: { url: webUrl } } : { tool: "recipe_diff_http", target: t, args: { url: combo ? combo.composeWebUrl(t, "https", ep).replace(/^https:\/\//i, "") : t, auto_scheme: true } },
      whois: { tool: "whois_query", target: t, args: { domain: t } }, "ip-calc": { tool: "ip_subnet_calc", target: mode === "supernet" ? "" : (t || sup.join(", ")), args: ipArgs },
      wol: mode === "wol_only" ? { tool: "wol_wake", target: mac || t, args: { mac: mac || t } } : { tool: "recipe_wake_verify", target: (!isMac.test(t) ? t : "") || mac, args: Object.assign({ mac }, t && !isMac.test(t) ? { target: t } : {}) }
    };
    return map[toolId] || { tool: toolId, target: t, args: t ? { target: t } : {} };
  }
  function buildDemoOutcome(tool, target, extra) {
    const snap = state.demoSnapshot || {}, jobs = (snap.cron && snap.cron.jobs) || [], tgt = target || (extra && extra.mac) || (snap.default_targets && snap.default_targets[tool]) || "";
    const tpl = (tool === "recipe_diff_ping" && snap.default_run) || (snap.tool_runs && snap.tool_runs[tool]) || jobs.find((j) => j.tool === tool) || snap.default_run || {};
    return { job_id: "job-demo-" + Date.now().toString(36), tool, target: tgt, status: tpl.status || "OK", duration_ms: tpl.duration_ms || 14, summary: tpl.summary || (getCheckLabel(tool) + (tgt ? " completed for " + tgt : "") + "."), created_at: new Date().toISOString(), expires_at: tpl.expires_at || "2026-12-26T23:00:00Z", waterfall: tpl.waterfall, whiskers: tpl.whiskers, tls_health: tpl.tls_health, dns_comparisons: tpl.dns_comparisons, data: tpl.data, lan_inventory: tool === "recipe_lan_radar" ? snap.lan_inventory : null, snapshot_diff: tool === "recipe_diff_snapshot" && snap.lan_inventory ? snap.lan_inventory.snapshot_diff : null };
  }
  const clearRunSubBadges = () => { ["runResultProto", "runResultCount"].forEach((id) => { const n = $(id); if (n) { n.textContent = ""; n.hidden = true; } }); };
  function failActiveRun(msg, seq, opts) {
    if (seq != null && seq !== state.liveJobSeq) return; const txt = msg || "Check failed."; state.lastRun = null; state.toolOutcomes.delete(state.activeTool); clearRunSubBadges();
    if (resultsApi() && resultsApi().renderFailureOutcome) resultsApi().renderFailureOutcome(txt, state.activeTool, $("targetInput")?.value, opts);
    else { setStatusPill($("runStatusBadge"), "Failed", "fault"); if ($("runResultDuration")) $("runResultDuration").textContent = "—"; if ($("runResultSummary")) $("runResultSummary").textContent = txt; }
    announce(txt);
  }
  function setCalmCancelled(surface, runSeq) {
    if (surface === "drawer") { if ($("jobDrawerSummary")) $("jobDrawerSummary").textContent = "Run cancelled by user."; return announce("Run cancelled by user."); }
    if (runSeq != null && runSeq !== state.liveJobSeq) return; state.liveJobSeq += 1; clearRunSubBadges(); setStatusPill($("runStatusBadge"), "Cancelled", "muted");
    if ($("runResultDuration")) $("runResultDuration").textContent = "Cancelled"; if ($("runResultSummary")) $("runResultSummary").textContent = "Run cancelled by user."; announce("Run cancelled by user.");
  }
  function finishToolRun(toolId, expectedEntry) {
    const entry = state.runningRuns.get(toolId); if (!entry || (expectedEntry && entry !== expectedEntry)) return;
    if (entry.timerId) globalScope.clearInterval(entry.timerId); state.runningRuns.delete(toolId);
    if (railApi()) railApi().setRunningTools(new Set(state.runningRuns.keys())); if (state.activeTool === toolId) syncActiveRunUI();
  }
  async function executeRun(payload, opts) {
    const toolId = (opts && opts.toolId) || state.activeTool, skipStore = Boolean(opts && opts.skipStoreOutcome), canRecord = !skipStore && Boolean(payload && payload.target) && !isDiscoverTool(toolId) && state.activeTool !== "info" && state.activeTool !== "watcher";
    state.liveJobSeq += 1; if (progressApi() && typeof progressApi().cancelSurface === "function") progressApi().cancelSurface("main", true);
    if (state.mode === "demo") {
      const out = buildDemoOutcome(payload.tool, payload.target, payload.args); state.demoJobsById[out.job_id] = out;
      if (!skipStore) { state.toolOutcomes.set(toolId, out); if (state.activeTool === toolId && resultsApi()) resultsApi().renderOutcome(out, true); }
      if (canRecord) targetComboApi()?.recordRecentTarget(payload.target, payload.tool); announce("Completed " + getCheckLabel(payload.tool) + "."); return out;
    }
    if (state.mode !== "live") return null; const existing = state.runningRuns.get(toolId); if (existing) { try { existing.controller.abort(); } catch (_) {} finishToolRun(toolId, existing); }
    const isRecipe = String((payload && payload.tool) || "").startsWith("recipe_"); studioTelemetry.ping("page_view", isRecipe ? "studio:action:recipe_run" : "studio:action:tool_run");
    const controller = typeof globalScope.AbortController === "function" ? new globalScope.AbortController() : { signal: undefined, abort() {} };
    const startMs = Date.now(), entry = { controller, startMs, toolName: payload.tool, target: payload.target, timerId: 0 };
    entry.timerId = globalScope.setInterval(() => { if (state.activeTool !== toolId) return; const t = ((Date.now() - startMs) / 1000).toFixed(1) + "s"; if ($("cmdRunTimer")) $("cmdRunTimer").textContent = t; if ($("runProgressTimer")) $("runProgressTimer").textContent = t; }, 100);
    state.runningRuns.set(toolId, entry); if (railApi()) railApi().setRunningTools(new Set(state.runningRuns.keys())); if (state.activeTool === toolId) { syncActiveRunUI(); clearRunSubBadges(); setStatusPill($("runStatusBadge"), "Running", "warn"); } announce("Running " + getCheckLabel(payload.tool) + "...");
    try {
      const r = await apiFetch("./api/run", { method: "POST", bodyObj: Object.assign({ style: "json" }, payload), signal: controller.signal });
      if (state.mode !== "live" || state.runningRuns.get(toolId) !== entry) return null;
      if (controller.signal && controller.signal.aborted) { if (state.activeTool === toolId) setCalmCancelled("main"); return null; }
      if (!r.res.ok) { state.toolOutcomes.delete(toolId); if (state.activeTool === toolId) failActiveRun((r.data && (r.data.error || r.data.message)) || "Check failed."); return null; }
      if (!skipStore) { state.toolOutcomes.set(toolId, r.data); if (state.activeTool === toolId && resultsApi()) resultsApi().renderOutcome(r.data, true); }
      if (canRecord) targetComboApi()?.recordRecentTarget(payload.target, payload.tool); announce("Completed " + getCheckLabel(payload.tool) + "."); loadLiveWorkspace(); return r.data;
    } catch (err) {
      if (state.mode !== "live" || state.runningRuns.get(toolId) !== entry) return null;
      if (err && err.name === "AbortError") { if (state.activeTool === toolId) setCalmCancelled("main"); return null; } state.toolOutcomes.delete(toolId); if (state.activeTool === toolId) failActiveRun("Network error while running check."); return null;
    } finally { finishToolRun(toolId, entry); }
  }
  function applyDemoRange(range) {
    const snap = state.demoSnapshot; if (!snap || !snap.cron) return;
    const tsMap = snap.cron.timeseries_by_range || {}, ts = Array.isArray(tsMap[range]) ? tsMap[range] : (snap.cron.timeseries || []);
    const refMs = Date.parse(snap.generated_at || "2026-11-26T23:00:00Z"), maxAge = (range === "24h" ? 1 : range === "7d" ? 7 : 30) * 86400000;
    const jobs = (snap.cron.jobs || []).filter((j) => { const t = Date.parse(j.created_at || ""); return !Number.isFinite(t) || !Number.isFinite(refMs) || (refMs - t) <= maxAge; });
    renderHistory({ warmup: snap.cron.warmup, strip: snap.cron.strip, watchlist: snap.cron.watchlist, incident_log: snap.cron.incident_log, recent_incidents: snap.cron.recent_incidents, timeseries: ts, summary: snap.summary }, jobs);
  }
  async function loadLiveWorkspace() {
    const wsSeq = ++state.wsReqSeq;
    const [cronPair, jobsPair] = await Promise.all([apiFetch("./api/cron?period=30d&range=" + encodeURIComponent(state.userSelectedRange ? state.historyRange : "auto")), apiFetch("./api/jobs"), destsApi() ? destsApi().refresh() : Promise.resolve()]);
    if (wsSeq !== state.wsReqSeq || state.mode !== "live") return;
    const cronRes = cronPair.data || {}, jobsRes = jobsPair.data, jobs = Array.isArray(jobsRes) ? jobsRes : (jobsRes && Array.isArray(jobsRes.jobs) ? jobsRes.jobs : (cronRes.jobs || []));
    if (cronRes.range && !state.userSelectedRange) { state.historyRange = cronRes.range; syncHistoryRangeUI(state.historyRange); }
    renderSummary(cronRes.summary || (jobsRes && jobsRes.summary) || { retained_jobs: jobs.length }); renderHistory(cronRes, jobs);
    if (cronRes.lan_inventory) ingestLanData(cronRes.lan_inventory);
  }
  function handleInspectorPivot(action, spec) {
    const s = spec || {};
    if (action === "save") { if (destsApi()) destsApi().openAddModal({ name: s.defaultName || s.pivotTarget || "", target: s.pivotTarget || "", mac: s.pivotMAC || "" }); return; }
    if (action === "wol") { selectTool("wol"); state.autoFilledTarget = ""; if ($("targetInput") && s.pivotTarget) $("targetInput").value = s.pivotTarget; if ($("wakeMacInput") && s.pivotMAC) $("wakeMacInput").value = s.pivotMAC; syncToolInputs("wol"); if ($("wakeMacInput") && !$("wakeMacInput").value.trim()) $("wakeMacInput").focus(); else executeRun(buildToolRequest("wol"), { toolId: "wol" }); return; }
    selectTool(action); state.autoFilledTarget = ""; const tgt = (action === "ip-calc" || action === "subnet-scan") ? (s.pivotCIDR || s.pivotTarget) : s.pivotTarget;
    if ($("targetInput") && tgt) $("targetInput").value = tgt; executeRun(buildToolRequest(action), { toolId: action });
  }
  const unlockErrorMsg = (r) => (r && (r.res.status === 429 || r.data.locked_out)) ? "Too many failed attempts. Try again shortly." : "Invalid passphrase.";
  async function syncBootTelemetry(rawData) {
    if (state.mode !== "live" || state.bootTelemetrySent) return;
    if (rawData && rawData.telemetry_opt_in !== undefined) { state.bootTelemetrySent = true; studioTelemetry.ping("page_view", "studio:boot"); return; }
    try { const p = globalScope.NetUtilsProfile?.refreshProfile ? await globalScope.NetUtilsProfile.refreshProfile() : (await apiFetch("./api/profile", { skipAuthRedirect: true })).data; if (p && p.telemetry_opt_in !== undefined) state.telemetryOptIn = Boolean(p.telemetry_opt_in); if (state.mode === "live" && !state.bootTelemetrySent) { state.bootTelemetrySent = true; studioTelemetry.ping("page_view", "studio:boot"); } } catch (_) {}
  }
  function enterLiveWorkspace(raw) {
    const rawData = (raw && raw.res && raw.data !== undefined) ? raw.data : (raw || null), hasFullStatus = Boolean(rawData && rawData.passkeys_eligible !== undefined && rawData.passkey_count !== undefined);
    const deadbolt = rawData ? (rawData.enabled !== false && rawData.deadbolt_enabled !== false && rawData.unlock_method !== "open") : state.deadboltEnabled;
    if ($("targetInput") && $("targetInput").value.trim() === state.autoFilledTarget) $("targetInput").value = "";
    state.autoFilledTarget = ""; setStudioModeUI("live", deadbolt); if (rawData) applyAuthStatus(rawData); if (!hasFullStatus) syncAuthStatus("live"); syncBootTelemetry(rawData);
    const startTool = initialToolFromHash(); loadLiveWorkspace(); selectTool(startTool); if (startTool !== "info") ensureLiveSubnetPrefill();
  }
  async function handleUnlockSubmit(ev) {
    ev.preventDefault(); const passInput = $("passphraseInput"), candidate = passInput.value.trim(), btn = $("unlockSubmitBtn");
    if (!syncValidity(passInput, candidate ? "" : "Enter the passphrase.")) return passInput.focus(); btn.setAttribute("aria-busy", "true");
    try {
      const r = await apiFetch("./api/unlock", { method: "POST", bodyObj: { passphrase: candidate }, skipAuthRedirect: true });
      if (!r.res.ok || r.data.locked === true) { const msg = unlockErrorMsg(r); syncValidity(passInput, msg); announce(msg); return passInput.focus(); }
      if ($("unlockForm")) $("unlockForm").reset(); syncValidity(passInput, ""); announce("Network studio unlocked."); enterLiveWorkspace(r.data);
    } catch (_) { syncValidity(passInput, "Unable to reach studio unlock endpoint."); } finally { btn.setAttribute("aria-busy", "false"); }
  }
  function bindCommandAndLanEvents() {
    const syncModeSideEffects = (ev) => {
      const src = ev && ev.target ? ev.target.id : "", mode = $("cmdModeSelect") ? $("cmdModeSelect").value : "";
      if (state.activeTool === "port-scan" && src === "cmdModeSelect") { if ($("portsPresetSelect")) $("portsPresetSelect").value = ""; if ($("customPortsWrap")) $("customPortsWrap").hidden = mode !== "custom"; } else if ($("customPortsWrap")) $("customPortsWrap").hidden = (!$("portsPresetSelect") || $("portsPresetSelect").value !== "custom") && mode !== "custom";
      syncSchemeAndOptions(state.activeTool, mode); if (state.activeTool === "wol" || state.activeTool === "ping") setViewMode();
    };
    on("portsPresetSelect", "change", syncModeSideEffects); on("cmdModeSelect", "change", syncModeSideEffects); on("baselineSelect", "change", () => { if ($("customBaselineWrap")) $("customBaselineWrap").hidden = $("baselineSelect").value !== "custom"; });
    on("wakeMacInput", "input", () => syncToolInputs(state.activeTool)); on("targetInput", "input", () => { state.autoFilledTarget = ""; }); on("webEndpointInput", "input", () => syncValidity($("webEndpointInput"), "")); on("discoverFilterInput", "input", () => { globalScope.StudioDiscoverViews?.setDiscoverFilterQuery?.($("discoverFilterInput").value); });
    const stopActive = () => { const cur = state.runningRuns.get(state.activeTool); if (!cur) return false; try { cur.controller.abort(); } catch (_) {} finishToolRun(state.activeTool, cur); setCalmCancelled("main"); return true; }; on("runCancelBtn", "click", stopActive);
    on("checkForm", "submit", (ev) => {
      ev.preventDefault(); if (stopActive()) return;
      const toolId = state.activeTool, targetEl = $("targetInput"), cmpEl = $("httpCompareInput"), macEl = $("wakeMacInput"), epEl = $("webEndpointInput"), combo = targetComboApi(), mode = $("cmdModeSelect") ? $("cmdModeSelect").value : "", hasSupernet = toolId === "ip-calc" && $("ipSupernetInput") && $("ipSupernetInput").value.trim() !== "";
      if (targetEl && !isDiscoverTool(toolId) && targetEl.value) { const norm = normalizeTarget(targetEl.value); if (norm !== targetEl.value) { targetEl.value = norm; if (state.autoFilledTarget && norm !== state.autoFilledTarget) state.autoFilledTarget = ""; } }
      if (cmpEl && toolId === "http-tls" && cmpEl.value.trim()) cmpEl.value = normalizeCompare(cmpEl.value).join(", ");
      const failVal = (inp, msg) => { syncValidity(inp, msg); combo?.closePopover?.(); if (inp && inp !== targetEl) { const pop = $("cmdOptionsPopover"); if (pop && (!pop.matches || !pop.matches(":popover-open"))) { try { pop.showPopover?.(); } catch (_) { pop.classList.add("is-open"); } } if (!inp.getAttribute("data-error")) resultsApi()?.renderFailureOutcome?.(msg, toolId, targetEl?.value || inp.value, { validation: true }); } announce(msg); if (inp) { inp.dataset.quietFocus = "1"; inp.focus(); delete inp.dataset.quietFocus; } };
      if (targetEl && targetEl.required && !hasSupernet && !targetEl.value.trim()) return failVal(targetEl, "Enter a destination host or IP.");
      if (targetEl && targetEl.required) syncValidity(targetEl, "");
      if (toolId === "wol" && macEl && macEl.value.trim() && !/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(macEl.value.trim())) return failVal(macEl, "Enter a valid MAC address (XX:XX:XX:XX:XX:XX).");
      if (macEl) syncValidity(macEl, "");
      const epRaw = (epEl && combo?.isHttpCapable?.(toolId, mode)) ? epEl.value.trim() : "";
      if ((/^:/.test(epRaw) || /^\d/.test(epRaw)) && !/^:?(?:[1-9]\d{0,3}|[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d{2}|655[0-2]\d|6553[0-5])(?:$|[/?#])/.test(epRaw)) return failVal(epEl, "Enter a valid port (1–65535) and optional /path.");
      if (epEl) syncValidity(epEl, ""); combo?.closePopover?.(); executeRun(buildToolRequest(toolId), { toolId });
    });
    on("saveCurrentDestBtn", "click", () => {
      if (!destsApi()) return; const combo = targetComboApi(), mode = $("cmdModeSelect") ? $("cmdModeSelect").value : ""; combo?.decomposeTargetInput(() => { state.autoFilledTarget = ""; });
      const t = normalizeTarget($("targetInput") ? $("targetInput").value : ""), scheme = combo ? combo.getWebScheme() : "https", ep = combo ? combo.getWebEndpoint() : "";
      const destTarget = combo && combo.isHttpCapable(state.activeTool, mode) && (scheme === "http" || Boolean(ep)) ? combo.composeWebUrl(t, scheme, ep) : t;
      destsApi().openAddModal({ name: t || destTarget, target: destTarget, mac: ($("wakeMacInput") && $("wakeMacInput").value.trim()) || "", default_check: buildToolRequest(state.activeTool).tool });
    });
    on("saveSnapshotBtn", "click", async () => {
      const snapId = "snap-" + new Date().toISOString().replace(/[-:TZ.]/g, "").slice(0, 14), cidr = deriveLanCidr();
      if (state.mode === "demo") { state.savedBaseline = { id: snapId }; upsertBaselineOption(snapId, true); return announce("Saved network baseline " + snapId + "."); }
      const out = await executeRun({ tool: "recipe_diff_snapshot", target: cidr, baseline: snapId, args: cidr ? { save_as: snapId, cidr } : { save_as: snapId } }, { toolId: "snapshot", skipStoreOutcome: true });
      if (out && out.snapshot_diff) { const savedId = out.snapshot_diff.current_id || out.snapshot_diff.baseline_id || snapId; state.savedBaseline = { id: savedId }; upsertBaselineOption(savedId, true); }
    });
    on("diffSnapshotBtn", "click", async () => {
      const chosen = getSelectedBaseline(), baseline = chosen || (state.savedBaseline && state.savedBaseline.id) || "", cidr = deriveLanCidr();
      if (state.mode === "demo" && state.demoSnapshot && state.demoSnapshot.lan_inventory) { const baseDiff = state.demoSnapshot.lan_inventory.snapshot_diff || {}; renderSnapshotDiff(chosen && chosen !== baseDiff.baseline_id ? Object.assign({}, baseDiff, { baseline_id: chosen }) : baseDiff); return refreshLanView(); }
      if (!baseline) { $("snapshotDiffPanel").hidden = false; $("snapshotDiffMeta").textContent = "No baseline saved yet — click Save Baseline first."; return; }
      const out = await executeRun({ tool: "recipe_diff_snapshot", target: cidr, baseline, args: cidr ? { cidr } : undefined }, { toolId: "snapshot", skipStoreOutcome: true });
      if (out) { renderSnapshotDiff(out.snapshot_diff || out.data || out); refreshLanView(); }
    });
    on("lanFilterInput", "input", refreshLanView);
    on("lanClearFiltersBtn", "click", () => { if ($("lanFilterInput")) $("lanFilterInput").value = ""; state.lanSegment = "all"; document.querySelectorAll("#lanSegmentGroup [data-segment]").forEach((b) => b.setAttribute("aria-pressed", b.getAttribute("data-segment") === "all" ? "true" : "false")); refreshLanView(); });
  }
  const refreshLanView = () => { const t = state.lastRun && state.lastRun.tool; if ((state.activeTool === "local-network" || state.activeTool === "subnet-scan") && (t === "recipe_lan_radar" || t === "arp_neighbor_sweep" || t === "subnet_scan") && resultsApi()) resultsApi().renderOutcome(state.lastRun, true, { keepInspector: true }); };
  function wirePopoverPair(btnId, popId, alignEnd) {
    const btn = $(btnId), pop = $(popId); if (!btn || !pop) return;
    const isNative = isNativePopover(), isOpen = () => (isNative ? pop.matches(":popover-open") : pop.classList.contains("is-open")), clamp = () => clampPopover(btn, pop, alignEnd);
    if (!isNative) { btn.addEventListener("click", () => { const open = !isOpen(); pop.classList.toggle("is-open", open); btn.setAttribute("aria-expanded", String(open)); if (open) clamp(); else clearPopoverPos(pop); }); document.addEventListener("click", (ev) => { const p = typeof ev.composedPath === "function" ? ev.composedPath() : [ev.target]; if (isOpen() && !p.includes(pop) && !p.includes(btn)) closePopover(btnId, popId); }); }
    pop.addEventListener("toggle", (ev) => { const open = ev.newState === "open"; btn.setAttribute("aria-expanded", String(open)); if (open) globalScope.requestAnimationFrame(clamp); else clearPopoverPos(pop); });
    document.addEventListener("keydown", (ev) => { if (ev.key === "Escape" && isOpen()) { if (!isNative) closePopover(btnId, popId); globalScope.requestAnimationFrame(() => btn.focus({ preventScroll: true })); } }); globalScope.addEventListener("resize", () => { if (isOpen()) clamp(); });
  }
  function initAppearanceControls() {
    on("themeOptionGroup", "click", (ev) => { const opt = ev.target.closest("[data-theme-opt]"); if (opt) applyTheme(opt.getAttribute("data-theme-opt")); });
    on("densityToggle", "click", (ev) => { const opt = ev.target.closest("[data-density-opt], [data-density]"); if (opt) applyDensity(opt.getAttribute("data-density-opt") || opt.getAttribute("data-density")); });
    wirePopoverPair("demoBadgeBtn", "demoModePopover", false);
    globalScope.addEventListener("storage", (ev) => { if (ev.key === null || OAW_THEME_KEYS.indexOf(ev.key) >= 0) syncThemeDom((ev.newValue && THEMES[ev.newValue] === 1) ? ev.newValue : (readSyncedTheme() || "white")); if (ev.key === null || ev.key === DENSITY_KEY) applyDensity(storeVal(DENSITY_KEY) || "d2"); });
    const onThemeEvent = (ev) => { const next = ev && ev.detail && ev.detail.theme; if (THEMES[next] === 1 && next !== document.documentElement.dataset.theme) syncThemeDom(next); }; ["netutils-theme-changed", "oaw:theme-change", "v9-theme-changed"].forEach((name) => globalScope.addEventListener(name, onThemeEvent));
  }
  function exitDemoMode(ev) {
    if (ev) ev.preventDefault(); closeAllPopovers(); globalScope.NetUtilsProfile?.closeDrawer?.(); if (globalScope.NETUTILS_STATIC_DEMO === true) return globalScope.location.assign("../");
    const u = new URL(globalScope.location.href); if (u.searchParams.has("demo")) { u.searchParams.delete("demo"); return globalScope.location.assign("./" + u.search + u.hash); }
    apiFetch("./api/status", { skipAuthRedirect: true }).then((r) => { if (!r.res.ok || r.data.locked === true) enterLockedMode("", r.res.ok ? r.data : null); else enterLiveWorkspace(r.data); }).catch(() => globalScope.location.assign("./"));
  }
  function bindGlobalEvents() {
    initAppearanceControls(); wireSegmented("viewModeGroup", "data-view-mode", (m) => { state.userViewMode = true; setViewMode(m, true); });
    wireSegmented("lanSegmentGroup", "data-segment", (seg) => { state.lanSegment = seg; refreshLanView(); }); wireSegmented("historyRangeGroup", "data-range", (r) => { state.userSelectedRange = true; state.historyRange = r; if (state.mode === "demo") applyDemoRange(r); else loadLiveWorkspace(); });
    wireRequired($("passphraseInput"), "Enter the passphrase."); wireRequired($("targetInput"), "Enter a destination host or IP."); on("unlockForm", "submit", handleUnlockSubmit); on("exitDemoLink", "click", exitDemoMode);
    globalScope.addEventListener("netutils:unlocked", (ev) => { if (state.mode !== "live") enterLiveWorkspace((ev && ev.detail) || null); });
    const jumpWatcher = (secId) => { selectTool("watcher"); globalScope.requestAnimationFrame(() => { if (resultsApi()) resultsApi().focusTargetSection($(secId)); }); };
    on("kpiUptimeCard", "click", () => jumpWatcher("cronHealthCard")); on("kpiProblemsCard", "click", () => jumpWatcher("cronHealthCard")); on("kpiHistoryCard", "click", () => jumpWatcher("jobArchiveCard"));
    on("kpiDestinationsCard", "click", () => { closeAllPopovers(); if (destsApi()) { if (!destsApi().getDestinations().length) destsApi().openEditor({}); else destsApi().openManager(); } });
    on("archiveRunCheckBtn", "click", () => selectTool("ping", { focusTarget: true })); on("refreshHistoryBtn", "click", () => { if (state.mode === "demo") applyDemoRange(state.historyRange); else loadLiveWorkspace(); announce("History refreshed."); });
    document.addEventListener("click", (ev) => { const vb = ev.target.closest('[data-qe-view="chart"]'); if (vb && chartsApi() && chartsApi().refreshInContainer) chartsApi().refreshInContainer(vb.closest(".va-figure-card")); });
    globalScope.addEventListener("resize", () => setViewMode()); globalScope.addEventListener("hashchange", () => { if (state.mode !== "locked") selectTool(initialToolFromHash()); });
  }
  function initialToolFromHash() { const m = String(globalScope.location.hash || "").match(/tool=([a-z0-9-]+)/i); return m && ((railApi() && railApi().byId && railApi().byId[m[1]]) || TOOL_EXTRA[m[1]] || m[1] === "info" || m[1] === "watcher") ? m[1] : "info"; }
  function hydrateDemoSnapshot(snap) {
    state.demoSnapshot = snap || {}; if (snap.banner && $("demoBannerText")) $("demoBannerText").textContent = snap.banner; setStudioModeUI("demo", false); globalScope.NetUtilsPasskeys?.applyStatusPayload?.({ mode: "demo", locked: false }); globalScope.NetUtilsProfile?.setDemoSnapshot?.(snap);
    targetComboApi()?.setServerRecents(Array.isArray(snap && snap.recent_targets) ? snap.recent_targets : []); if (destsApi()) destsApi().setDestinations(snap.destinations || []); renderSummary(snap.summary); if (snap.lan_inventory) ingestLanData(snap.lan_inventory);
    if (!state.userSelectedRange) { state.historyRange = (snap && snap.cron && snap.cron.warmup) ? "24h" : ((snap && snap.cron && snap.cron.range) || "30d"); syncHistoryRangeUI(state.historyRange); } applyDemoRange(state.historyRange); selectTool(initialToolFromHash());
  }
  function scrubUrlPassphrase() { const u = new URLSearchParams(globalScope.location.search), p = u.has("passphrase") ? (u.get("passphrase") || "").trim() : ""; if (u.has("passphrase")) { u.delete("passphrase"); const qs = u.toString(), nxt = globalScope.location.pathname + (qs ? "?" + qs : "") + (globalScope.location.hash || ""); if (globalScope.history && typeof globalScope.history.replaceState === "function") { try { globalScope.history.replaceState(null, "", nxt); } catch (_) {} } } return { urlParams: u, urlPassphrase: p }; }
  async function init() {
    const { urlParams, urlPassphrase } = scrubUrlPassphrase(), qTheme = urlParams.get("theme");
    syncThemeDom((THEMES[qTheme] === 1 ? qTheme : "") || readSyncedTheme() || document.documentElement.dataset.theme || "white"); applyDensity(storeVal(DENSITY_KEY) || document.documentElement.dataset.density || "d2");
    globalScope.NetUtilsStudio = { apiFetch, setCalmCancelled, applyTheme, applyDensity, selectTool, ensureRunSurfaceVisible }; if (railApi()) railApi().init({ onSelect: selectTool, bindDialogDismiss }); if (inspectorApi()) inspectorApi().init({ bindDialogDismiss, onPivot: handleInspectorPivot });
    if (resultsApi()) resultsApi().init({
      getCheckLabel, renderTableRows, setStatusPill, badgeVariant, fmtTime, fmtMsText, bindDialogDismiss, ingestLanData, renderSnapshotDiff, ensureRunSurfaceVisible, renderInfoOutcome: renderInfoPanel,
      getActiveTool: () => state.activeTool, getInfoPayload: () => state.infoPayload, getWatcherSummary: () => state.lastSummary,
      getLanState: () => ({ segment: state.lanSegment, query: ($("lanFilterInput") ? $("lanFilterInput").value : "").trim(), snapshotDiff: state.snapshotDiff, lanData: state.lanData }),
      onMainRunRendered: (run, opts) => { if (!run) { state.lastRun = null; return; } state.lastRun = run; state.liveJobSeq += 1; const narrow = (globalScope.innerWidth || 1200) < 900; if (state.viewMode === "chart" && !isStandaloneChart(run.tool)) { const next = narrow ? "list" : "split"; if (narrow) state.narrowViewMode = next; else state.desktopViewMode = next; applyViewDom(next); } if (!(opts && opts.keepInspector)) syncInspectorOverview(state.viewMode, narrow); },
      loadJobById: async (jobId) => { if (state.mode === "demo") { const list = (state.demoSnapshot && state.demoSnapshot.cron && state.demoSnapshot.cron.jobs) || []; return state.demoJobsById[jobId] || list.find((i) => i.job_id === jobId) || state.demoSnapshot.default_run; } const r = await apiFetch("./api/jobs/" + encodeURIComponent(jobId) + "?style=json"); return r.res.ok ? r.data : null; },
      runAgainForCompare: async (past, runOpts) => { if (state.mode === "demo") { const f = buildDemoOutcome(past.tool, past.target); f.duration_ms = Math.max(1, Math.round(Number(past.duration_ms || 14) * 0.85)); return f; } try { const r = await apiFetch("./api/run", { method: "POST", bodyObj: { tool: past.tool, target: past.target, style: "json" }, signal: runOpts && runOpts.signal }); return r.res.ok ? r.data : null; } catch (err) { if (err && err.name === "AbortError") return null; throw err; } }
    });
    if (destsApi()) destsApi().init({
      apiFetch, announce, getCheckLabel, renderTableRows, wireRequired, syncValidity, bindDialogDismiss, runDemoTool: buildDemoOutcome,
      getCheckCatalog: () => Object.keys(BACKEND_LABELS).map((id) => ({ id, label: BACKEND_LABELS[id], groupLabel: "Checks", allowSavedDest: id !== "render_run_digest" && id !== "iperf3_probe" && id !== "wan_speed_test" })),
      onBeforeRun: (tool, target, isAsync) => { if (state.runningRuns.size) { abortAllRunning(); syncActiveRunUI(); } const runSeq = ++state.liveJobSeq; if (resultsApi()) resultsApi().beginRunFocus(tool, target, isAsync); return runSeq; },
      onRunCancelled: (runSeq, surface) => { if (surface !== "drawer" && (runSeq == null || runSeq === state.liveJobSeq)) state.liveJobSeq += 1; }, onFocusSection: (sec) => { if (resultsApi()) resultsApi().focusTargetSection(sec); }, onLiveWorkspaceRefresh: () => { if (state.mode === "live") loadLiveWorkspace(); },
      onSelectPinned: (d) => { const chk = d.default_check || "recipe_diff_ping", tid = ensureRunSurfaceVisible(chk), combo = targetComboApi(), isHttp = chk === "http_ping" || chk === "recipe_diff_http"; state.autoFilledTarget = ""; if ($("targetInput") && tid !== "info") { $("targetInput").value = d.target || ""; if (combo && !combo.decomposeTargetInput(() => { state.autoFilledTarget = ""; })) combo.resetWebOverrides?.(); syncSchemeAndOptions(tid, $("cmdModeSelect") ? $("cmdModeSelect").value : ""); } const rawTgt = String(d.target || "").trim(), bare = normalizeTarget(($("targetInput") && tid !== "info" ? $("targetInput").value : "") || rawTgt), ep = combo ? combo.getWebEndpoint() : ""; const url = isHttp ? (rawTgt.includes("://") ? normalizeTarget(rawTgt) : (chk === "recipe_diff_http" ? (combo ? combo.composeWebUrl(bare, "https", ep).replace(/^https:\/\//i, "") : bare) : (combo ? combo.composeWebUrl(bare, combo.getWebScheme(), ep) : bare))) : ""; executeRun({ tool: chk, target: bare, args: isHttp ? Object.assign({ url }, chk === "recipe_diff_http" && !rawTgt.includes("://") ? { auto_scheme: true } : {}, d.mac ? { mac: d.mac } : {}) : (d.mac ? { mac: d.mac } : undefined) }, { toolId: tid }); },
      onSelectWakeMac: (d) => { if ($("wakeMacInput")) $("wakeMacInput").value = d.mac || ""; if ($("targetInput") && !$("targetInput").value.trim()) $("targetInput").value = d.target || ""; announce("Selected MAC for " + d.name + "."); },
      onShowOutcome: (out, dest, runSeq) => { if (runSeq != null && runSeq !== state.liveJobSeq) return; if (resultsApi()) resultsApi().renderOutcome(out, true); }, onRunError: (msg, runSeq) => failActiveRun(msg, runSeq), onDestinationsChanged: () => { state.destinationsLoaded = true; renderSummary(state.lastSummary); }
    });
    targetComboApi()?.init({ getToolId: () => state.activeTool, getCheckLabel, getDestinations: () => (destsApi() ? destsApi().getDestinations() : []), isAutoFilled: () => Boolean(state.autoFilledTarget && $("targetInput") && $("targetInput").value.trim() === state.autoFilledTarget), onClearAutoFilled: () => { state.autoFilledTarget = ""; }, onSelect: () => { state.autoFilledTarget = ""; syncValidity($("targetInput"), ""); syncSchemeAndOptions(state.activeTool, $("cmdModeSelect") ? $("cmdModeSelect").value : ""); }, onDecompose: () => { state.autoFilledTarget = ""; syncValidity($("targetInput"), ""); syncSchemeAndOptions(state.activeTool, $("cmdModeSelect") ? $("cmdModeSelect").value : ""); } });
    globalScope.NetUtilsPasskeys?.init?.({ apiFetch, mode: state.mode, onUnlocked: (data) => enterLiveWorkspace(data || null) });
    globalScope.NetUtilsProfile?.init?.({ apiFetch, mode: state.mode, deadboltEnabled: state.deadboltEnabled, announce, onLocked: () => enterLockedMode("Studio locked. Unlock to resume."), onExitDemo: () => exitDemoMode() });
    bindCommandAndLanEvents(); bindGlobalEvents();
    if (urlParams.get("demo") === "1" || globalScope.NETUTILS_STATIC_DEMO === true) { const pre = globalScope.__DEMO_SNAPSHOT__ || globalScope.NETUTILS_DEMO_SNAPSHOT; if (pre) return hydrateDemoSnapshot(pre); try { let res = await globalScope.fetch("./api/demo_snapshot", { headers: { Accept: "application/json" } }); if (!res.ok) res = await globalScope.fetch("./demo_snapshots/demo_snapshot.json", { headers: { Accept: "application/json" } }); hydrateDemoSnapshot(await res.json()); } catch (_) { announce("Unable to load sample workspace data."); } return; }
    try { let r = await apiFetch("./api/status", { skipAuthRedirect: true }); const initStatus = r.res.ok ? r.data : null; if (r.res.ok && r.data.locked === true && urlPassphrase) { r = await apiFetch("./api/unlock", { method: "POST", bodyObj: { passphrase: urlPassphrase }, skipAuthRedirect: true }); if (!r.res.ok || r.data.locked === true) return enterLockedMode(unlockErrorMsg(r), initStatus); } if (!r.res.ok || r.data.locked === true) return enterLockedMode("", (r.res.ok && r.data) || initStatus); enterLiveWorkspace(r.data); } catch (_) { enterLockedMode(""); }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})(typeof window !== "undefined" ? window : globalThis);
