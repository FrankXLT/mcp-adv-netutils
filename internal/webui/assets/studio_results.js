(function (globalScope) {
  "use strict";

  const state = { deps: null, drawerJob: null, drawerReqSeq: 0, scrollOpSeq: 0, focusHighlightEl: null };
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined && text !== null) n.textContent = String(text); return n; };
  const visualsApi = () => globalScope.NetUtilsVisuals || globalScope.NetutilsVisuals || null;
  const inspectorApi = () => globalScope.NetUtilsInspector || globalScope.NetutilsInspector || null;
  const progressApi = () => globalScope.NetUtilsStudioProgress || null;
  const isAborted = (err, token) => Boolean((state.deps && state.deps.isAbortError && state.deps.isAbortError(err, token)) || (progressApi() && progressApi().isAbortError(err, token)) || (err && err.name === "AbortError") || (token && token.signal && token.signal.aborted));
  const cellText = (c) => (c && typeof c === "object" && "pill" in c ? String(c.pill) : (c instanceof Node ? (c.textContent || "") : String(c ?? "—")));
  const renderCellNode = (c) => { if (!c || typeof c !== "object" || !("pill" in c)) return c; const sp = el("span", "va-pill", c.pill); sp.setAttribute("data-variant", "status"); sp.setAttribute("data-state", c.state || "nominal"); return sp; };
  const rowIsSilent = (r) => Array.isArray(r) && r.some((c) => c && typeof c === "object" && c.state === "muted" && String(c.pill || "").includes("Silent"));
  const fmtDuration = (ms) => { const v = visualsApi(); return v && typeof v.fmtMs === "function" ? v.fmtMs(ms) : (state.deps ? state.deps.fmtMsText(ms) : "—"); };
  const plural = (n, word) => n + " " + word + (n === 1 ? "" : "s");
  const outcomeDurationMs = (run) => { const r = run || {}; return Number(r.elapsed_ms) > 0 ? Number(r.elapsed_ms) : Number(r.duration_ms || 0); };
  const isTraceTool = (t) => t === "traceroute" || t === "mtr_path_quality" || t === "recipe_path_autopsy";
  const nonAuto = (v) => { const s = String(v || "").trim(); return s && !/^auto$/i.test(s) ? s : ""; };
  const cleanTarget = (tool, target) => { const t = String(target || "").trim(); return (!t || ((tool === "mdns_ssdp_discover" || tool === "bonjour" || tool === "upnp" || tool === "discover") && /^(mdns|ssdp|both)$/i.test(t))) ? "" : t; };
  const normTraceProto = (d) => { const raw = nonAuto(d.probe_mode) || nonAuto(d.mtr && d.mtr.probe_mode) || nonAuto(d.traceroute && d.traceroute.probe_mode) || nonAuto(d.protocol) || nonAuto(d.traceroute && d.traceroute.protocol) || nonAuto(d.mtr && d.mtr.protocol) || nonAuto(d.mtu && d.mtu.probe_mode); return !raw ? "" : /icmp/i.test(raw) ? "ICMP" : /tcp/i.test(raw) ? "TCP" : /udp/i.test(raw) ? "UDP" : raw.toUpperCase(); };
  function finalHopRtt(hops) {
    const avgArr = (a) => { const v = Array.isArray(a) ? a.map(Number).filter((n) => Number.isFinite(n) && n > 0) : []; return v.length ? v.reduce((x, y) => x + y, 0) / v.length : 0; };
    for (let i = Array.isArray(hops) ? hops.length - 1 : -1; i >= 0; i -= 1) {
      const h = hops[i]; if (!h || h.silent || h.timed_out || h.ip === "*" || Number(h.loss_pct) >= 100) continue;
      const v = Number(h.avg_ms ?? h.avg_rtt_ms ?? h.avgMs ?? h.last_ms ?? 0) || (typeof h.rtt_ms === "number" ? h.rtt_ms : avgArr(h.rtt_ms));
      if (Number.isFinite(v) && v > 0) return v;
      const r = Array.isArray(h.responders) && h.responders.slice().reverse().find((x) => x && (Number(x.avg_rtt_ms ?? x.avg_ms) > 0 || avgArr(x.probe_rtts) > 0));
      if (r) return Number(r.avg_rtt_ms ?? r.avg_ms) > 0 ? Number(r.avg_rtt_ms ?? r.avg_ms) : avgArr(r.probe_rtts);
    }
    return 0;
  }
  function setRunStatusBadge(rawStatus) {
    const badge = $("runStatusBadge"); if (!badge) return;
    const s = String(rawStatus || "").trim().toUpperCase();
    const [label, tone] = /^(OK|MATCH|PASS|HEALTHY)$/.test(s) ? ["Healthy", "ok"] : /^(WARN|WARNING)$/.test(s) ? ["Warning", "warn"] : /^(FAIL|ERROR|ERR)$/.test(s) ? ["Failed", "fault"] : s === "RUNNING" ? ["Running", "nominal"] : s === "CANCELLED" ? ["Cancelled", "muted"] : ["Ready", "nominal"];
    badge.textContent = label; badge.setAttribute("data-variant", "status"); badge.setAttribute("data-state", tone);
  }
  function computeRunVerdictMeta(run) {
    const r = run || {}, d = r.data && typeof r.data === "object" ? r.data : {}, lan = r.lan_inventory || d;
    if (r.tool === "geo_ping") {
      const probes = Array.isArray(d.probes) ? d.probes : [], total = d.probe_count != null ? Number(d.probe_count) : probes.length;
      const reach = d.reachable_count != null ? Number(d.reachable_count) : probes.filter((p) => p && !p.error && Number(p.loss_pct || 0) < 100).length;
      return { proto: String(d.type || "PING").toUpperCase(), count: reach + "/" + total + " probes" };
    }
    if (r.tool === "iperf3_probe") {
      const rate = Number(d.throughput_mbps || d.received_mbps || d.sent_mbps || 0), ipfProto = String(d.protocol || "TCP").toUpperCase();
      return { proto: d.direction ? String(d.direction).toUpperCase() : "", count: (rate > 0 ? rate.toFixed(1) + " Mbps" : "—") + " · " + ipfProto };
    }
    if (r.tool === "recipe_diff_http" && (d.protocol_summary || d.verdict)) {
      return { proto: String(d.protocol_summary || (r.tls_health && r.tls_health.protocol) || ""), count: String(d.verdict || plural(Array.isArray(d.endpoints) ? d.endpoints.length : 0, "endpoint")) };
    }
    if (r.tool === "wan_speed_test") {
      const dl = Number(d.download_mbps || 0), ul = Number(d.upload_mbps || 0);
      return { proto: "", count: (d.bufferbloat_grade ? "Grade " + d.bufferbloat_grade + " · " : "") + (dl > 0 ? dl.toFixed(1) : "—") + "/" + (ul > 0 ? ul.toFixed(1) : "—") + " Mbps" };
    }
    const protoRaw = isTraceTool(r.tool) ? normTraceProto(d) : (nonAuto(d.probe_mode) || nonAuto(d.protocol) || (r.tls_health && r.tls_health.protocol) || (d.tcp_probe ? "TCP" : "") || "");
    const hops = d.hops || (d.mtr && d.mtr.hops) || (d.traceroute && d.traceroute.hops);
    let count = "";
    if (Array.isArray(hops) && hops.length) { const rtt = isTraceTool(r.tool) ? finalHopRtt(hops) : 0; count = plural(hops.length, "hop") + (rtt > 0 ? " · " + fmtDuration(rtt) : ""); }
    else if (r.tool === "tcp_port_scan" || d.open_count != null || Array.isArray(d.open_ports)) { const oc = d.open_count != null ? Number(d.open_count) : (Array.isArray(d.open_ports) ? d.open_ports.length : 0); if (oc > 0 || d.open_count != null) count = oc + " open"; }
    else if (Array.isArray(d.answer) && d.answer.length) count = plural(d.answer.length, "record");
    else if (Array.isArray(r.dns_comparisons) && r.dns_comparisons.length) count = plural(r.dns_comparisons.length, "resolver");
    else if (Array.isArray(d.record_timings) && d.record_timings.length) count = plural(d.record_timings.length, "record");
    else if (Array.isArray(d.hosts) || Array.isArray(d.neighbors) || r.lan_inventory || Array.isArray(d.physical) || Array.isArray(d.virtual) || d.total_count != null) { const hc = Array.isArray(d.hosts) ? d.hosts.length : (Array.isArray(d.neighbors) ? d.neighbors.length : ((Array.isArray(lan.physical) || Array.isArray(lan.virtual)) ? (lan.physical || []).length + (lan.virtual || []).length : Number(d.total_count || 0))); if (hc > 0) count = plural(hc, "host"); }
    else if (Array.isArray(d.services) && d.services.length) count = plural(d.services.length, "service");
    else if (d.packets_sent != null || d.requests_sent != null || (Array.isArray(d.results) && d.results.length)) { const pc = Number(d.packets_sent ?? d.requests_sent ?? (Array.isArray(d.results) ? d.results.length : 0)); if (pc > 0) count = plural(pc, "probe"); }
    else if (Array.isArray(d.endpoints) && d.endpoints.length) count = plural(d.endpoints.length, "endpoint");
    return { proto: protoRaw ? String(protoRaw).toUpperCase() : "", count };
  }
  function applyVerdictMeta(proto, count) { const pEl = $("runResultProto"), cEl = $("runResultCount"); if (pEl) { pEl.textContent = proto || ""; pEl.hidden = !proto; } if (cEl) { cEl.textContent = count || ""; cEl.hidden = !count; } }
  function markSelectedRow(tr) { document.querySelectorAll("#runResultTableWrap tr.is-selected, #runToolLedgerHost tr.is-selected").forEach((r) => r.classList.remove("is-selected")); if (tr) tr.classList.add("is-selected"); }
  function scrollIntoViewAsync(targetEl, blockMode) {
    if (!targetEl || typeof targetEl.scrollIntoView !== "function") return Promise.resolve();
    const reduced = globalScope.matchMedia && globalScope.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const res = targetEl.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: blockMode || "nearest" });
    if (res && typeof res.then === "function") return res;
    return new Promise((resolve) => { let t; const fin = () => { clearTimeout(t); globalScope.removeEventListener("scrollend", fin); globalScope.removeEventListener("scroll", onS); resolve(); }, onS = () => { clearTimeout(t); t = globalScope.setTimeout(fin, 110); }; globalScope.addEventListener("scrollend", fin, { once: true }); globalScope.addEventListener("scroll", onS, { passive: true }); t = globalScope.setTimeout(fin, 110); });
  }
  async function focusTargetSection(targetEl, highlightEl) {
    if (!targetEl) return;
    const seq = ++state.scrollOpSeq, rect = targetEl.getBoundingClientRect();
    await scrollIntoViewAsync(targetEl, (rect.top < 64 || rect.bottom > (globalScope.innerHeight || 900)) ? "start" : "nearest");
    if (seq !== state.scrollOpSeq) return;
    if (typeof targetEl.focus === "function") targetEl.focus({ preventScroll: true });
    const hl = highlightEl || targetEl;
    if (state.focusHighlightEl && state.focusHighlightEl !== hl) state.focusHighlightEl.classList.remove("is-focus-highlight");
    state.focusHighlightEl = hl; hl.classList.add("is-focus-highlight");
    globalScope.setTimeout(() => { if (seq === state.scrollOpSeq || state.focusHighlightEl !== hl) { hl.classList.remove("is-focus-highlight"); if (state.focusHighlightEl === hl) state.focusHighlightEl = null; } }, 1200);
  }
  function beginRunFocus(tool, targetLabel, isAsync) {
    const ensureSurface = (state.deps && state.deps.ensureRunSurfaceVisible) || (globalScope.NetUtilsStudio && globalScope.NetUtilsStudio.ensureRunSurfaceVisible);
    if (typeof ensureSurface === "function") ensureSurface(tool);
    const card = $(tool === "network_info" ? "infoViewSection" : "checkResultCard");
    if (isAsync && state.deps && tool !== "network_info") {
      clearMainVisualsAndTable(globalScope.NetUtilsCharts || globalScope.NetutilsCharts, inspectorApi());
      const tLbl = cleanTarget(tool, targetLabel);
      setRunStatusBadge("RUNNING"); $("runResultCheckName").textContent = state.deps.getCheckLabel(tool);
      $("runResultTarget").textContent = tLbl || "Local"; applyVerdictMeta("", "");
      $("runResultDuration").textContent = "Running…"; $("runResultSummary").textContent = "Running " + state.deps.getCheckLabel(tool) + (tLbl ? " for " + tLbl : "") + "…";
    }
    focusTargetSection(card, card);
  }
  function renderTlsStrip(stripEl, tls) {
    if (!stripEl) return;
    if (!tls || typeof tls !== "object") { stripEl.hidden = true; stripEl.replaceChildren(); return; }
    const days = Number(tls.days_remaining ?? 0), expired = Boolean(tls.is_expired || days < 0), valid = Boolean(tls.valid) && Boolean(tls.hostname_match);
    const pillState = expired || !valid ? "fault" : days <= 14 ? "warn" : "nominal", pillLabel = expired ? "TLS Expired" : !valid ? "TLS Attention" : days <= 14 ? "TLS Expiring Soon" : "TLS Valid";
    const pill = el("span", "va-pill", pillLabel + (expired ? "" : " · " + days + "d left")); pill.setAttribute("data-variant", "status"); pill.setAttribute("data-state", pillState);
    const addMeta = (k, v) => { const w = el("span", "tls-meta-item"); w.append(el("strong", "", k + ": "), document.createTextNode(String(v || "—"))); return w; };
    const kids = [pill, addMeta("Host", tls.subject), addMeta("Issuer", tls.issuer)];
    if (tls.protocol || tls.cipher) kids.push(addMeta("Protocol", [tls.protocol, tls.cipher].filter(Boolean).join(" ")));
    if (tls.not_after) kids.push(addMeta("Expires", String(tls.not_after).replace("T", " ").slice(0, 16) + "Z"));
    kids.push(addMeta("Name Match", tls.hostname_match ? "Verified" : "Mismatch"));
    stripEl.replaceChildren.apply(stripEl, kids); stripEl.hidden = false;
  }
  function renderStructuredTable(wrapEl, tblSpec) {
    if (!wrapEl) return;
    if (!tblSpec || !Array.isArray(tblSpec.headers) || !tblSpec.headers.length || !Array.isArray(tblSpec.rows) || !tblSpec.rows.length) { wrapEl.replaceChildren(); wrapEl.hidden = true; return; }
    const tbl = el("table", "va-data-table"), thead = document.createElement("thead"), hr = document.createElement("tr"), tbody = document.createElement("tbody");
    tblSpec.headers.forEach((h) => hr.appendChild(el("th", "", h))); thead.appendChild(hr);
    const rowFn = state.deps && typeof state.deps.renderTableRows === "function" ? state.deps.renderTableRows : renderTableRows;
    rowFn(tbody, tblSpec.rows, (r) => ({ rowClass: rowIsSilent(r) ? "hop-silent-row" : "", cells: tblSpec.headers.map((h, i) => [h, renderCellNode(r[i] ?? "—"), i > 0 ? "tabular-nums" : ""]) }));
    tbl.append(thead, tbody); wrapEl.replaceChildren(tbl); wrapEl.hidden = false;
  }
  function renderDnsTable(wrapEl, rows) {
    if (!wrapEl) return;
    if (!Array.isArray(rows) || !rows.length) { wrapEl.replaceChildren(); return; }
    const tbl = el("table", "va-data-table"), thead = document.createElement("thead"), hr = document.createElement("tr"), tbody = document.createElement("tbody");
    ["Resolver", "Latency", "Answers", "Consensus"].forEach((h) => hr.appendChild(el("th", "", h))); thead.appendChild(hr);
    state.deps.renderTableRows(tbody, rows, (r) => {
      const st = String(r.status || "OK").toUpperCase(), pill = el("span", "va-pill", st);
      state.deps.setStatusPill(pill, st, state.deps.badgeVariant(st));
      return { cells: [["Resolver", r.resolver], ["Latency", r.latency_ms > 0 ? state.deps.fmtMsText(r.latency_ms) : "—", "tabular-nums"], ["Answers", Array.isArray(r.answers) && r.answers.length ? r.answers.join(", ") : "None", "tabular-nums"], ["Consensus", pill]] };
    });
    tbl.append(thead, tbody); wrapEl.replaceChildren(tbl);
  }
  function buildFallbackFacts(run) {
    const tv = globalScope.NetutilsToolViews, facts = [], tgt = cleanTarget(run && run.tool, run && run.target);
    if (run && run.data && typeof run.data === "object" && !Array.isArray(run.data)) {
      Object.keys(run.data).slice(0, 8).forEach((k) => facts.push([tv ? tv.humanizeKey(k) : k.replace(/_/g, " "), tv ? tv.formatValueHuman(run.data[k]) : String(run.data[k] ?? "—")]));
    }
    return facts.length ? facts : [["Status", run.status || "OK"], ["Target", tgt || "Local"], ["Duration", fmtDuration(outcomeDurationMs(run))]];
  }
  function buildExportData(run, toolView) {
    const checkName = state.deps.getCheckLabel(run.tool), tv = globalScope.NetutilsToolViews, tgt = cleanTarget(run.tool, run.target);
    let headers = ["Metric", "Value"], rows = [], displayRows = null;
    if (toolView && toolView.table && Array.isArray(toolView.table.headers) && toolView.table.headers.length && Array.isArray(toolView.table.rows) && toolView.table.rows.length) {
      headers = toolView.table.headers.slice(); displayRows = toolView.table.rows; rows = toolView.table.rows.map((r) => r.map(cellText));
    } else if (Array.isArray(run.whiskers) && run.whiskers.length) {
      headers = ["Segment / Hop", "Min (ms)", "Avg (ms)", "Max (ms)", "Loss / State"];
      rows = run.whiskers.map((w) => {
        const lp = Number(w.lossPct ?? w.loss ?? 0), silent = Boolean(w.silent), fmt = (v) => (silent || lp >= 100 || !(Number(v) > 0) ? "—" : Number(v).toFixed(2));
        return [w.label, fmt(w.minMs ?? w.min), fmt(w.avgMs ?? w.avg), fmt(w.maxMs ?? w.max), silent ? "Silent transit (*)" : lp.toFixed(1) + "%"];
      });
    } else if (run.tool !== "recipe_diff_ping" && Array.isArray(run.waterfall) && run.waterfall.length) {
      headers = ["Phase", "Start (ms)", "Duration (ms)", "End (ms)"];
      rows = run.waterfall.map((p) => { const s = Number(p.startMs ?? 0), d = Number(p.durationMs ?? 0); return [p.label, s.toFixed(2), d.toFixed(2), (s + d).toFixed(2)]; });
    } else if (Array.isArray(run.dns_comparisons) && run.dns_comparisons.length) {
      headers = ["Resolver", "Latency (ms)", "Answers", "Status"];
      rows = run.dns_comparisons.map((d) => [d.resolver, d.latency_ms > 0 ? Number(d.latency_ms).toFixed(2) : "—", (d.answers || []).join(", ") || "None", d.status || "OK"]);
    } else if (run.tls_health) {
      const t = run.tls_health;
      rows = [["Subject", t.subject || "—"], ["Issuer", t.issuer || "—"], ["Days Remaining", String(t.days_remaining ?? "—")], ["Protocol", t.protocol || "—"], ["Cipher", t.cipher || "—"], ["Hostname Match", t.hostname_match ? "Yes" : "No"]];
    } else if (toolView && Array.isArray(toolView.summaryFacts) && toolView.summaryFacts.length) rows = toolView.summaryFacts.map(([k, v]) => [String(k), cellText(v)]);
    else if (run.data && typeof run.data === "object") Object.keys(run.data).slice(0, 16).forEach((k) => rows.push([tv ? tv.humanizeKey(k) : k.replace(/_/g, " "), tv ? tv.formatValueHuman(run.data[k]) : String(run.data[k] ?? "—")]));
    if (!rows.length) rows = [["Check", checkName], ["Target", tgt || "Local"], ["Status", run.status || "OK"], ["Summary", run.summary || "—"]];
    const clean = (c) => String(c ?? "—").replace(/[\r\n\t]+/g, " ");
    const tsv = [headers.join("\t")].concat(rows.map((r) => r.map(clean).join("\t"))).join("\n");
    const md = ["### " + checkName + " — " + (tgt || "Local"), "**Status:** " + (run.status || "OK") + " | **Duration:** " + fmtDuration(outcomeDurationMs(run)), "", run.summary || "", "", "| " + headers.join(" | ") + " |", "| " + headers.map(() => "---").join(" | ") + " |"].concat(rows.map((r) => "| " + r.map(clean).join(" | ") + " |")).join("\n");
    return { headers, rows, displayRows: displayRows || rows, markdown: md, tsv };
  }
  function renderFactsList(dlEl, facts) {
    if (!dlEl) return;
    if (!Array.isArray(facts) || !facts.length) { dlEl.replaceChildren(); dlEl.hidden = true; return; }
    const frag = document.createDocumentFragment();
    facts.forEach(([k, v]) => {
      const box = el("div", "fact-item"), dd = el("dd", ""), valNode = renderCellNode(v);
      if (valNode instanceof Node) dd.appendChild(valNode); else dd.textContent = String(valNode ?? "—");
      box.append(el("dt", "", k), dd); frag.appendChild(box);
    });
    dlEl.replaceChildren(frag); dlEl.hidden = false;
  }
  function ensureGridPanel(id, cls, buildKids) {
    let wrap = $(id);
    if (wrap || !$("runChartsGrid")) return wrap || null;
    wrap = el("div", cls); wrap.id = id; wrap.hidden = true;
    if (typeof buildKids === "function") buildKids(wrap);
    $("runChartsGrid").insertBefore(wrap, $("runSummaryVisual") || null);
    return wrap;
  }
  function inspectToolVisual(run, toolView, hasW, hasF, hasD) {
    const hasRich = hasW || hasF || hasD, t = run && run.tool;
    const hasChart = Boolean(toolView && toolView.chart && Array.isArray(toolView.chart.rows) && toolView.chart.rows.length);
    const hasTable = Boolean(toolView && toolView.table && Array.isArray(toolView.table.rows) && toolView.table.rows.length);
    const allowTableWithRich = Boolean(hasTable && ((t === "recipe_diff_http" && toolView.table.rows.length >= 2) || t === "recipe_path_autopsy" || t === "mtr_path_quality" || t === "traceroute"));
    const showChart = !hasRich && hasChart, showTable = hasTable && (!hasRich || allowTableWithRich);
    return { showChart, showTable, hasToolVisual: showChart || showTable, title: showChart ? toolView.chart.title : (t === "recipe_diff_http" ? "Endpoint Comparison" : (state.deps.getCheckLabel(t) + " Details")) };
  }
  function renderMainLedger(run) {
    const ledgerHost = $("runToolLedgerHost"), tableWrap = $("runResultTableWrap"), hv = globalScope.NetUtilsHomeViews, w2 = globalScope.NetUtilsWave2Views || globalScope.NetutilsWave2Views, insp = inspectorApi();
    if ($("lanEmptyState")) $("lanEmptyState").hidden = true;
    if (!ledgerHost) return false;
    const onRowInspect = (spec) => { if (insp && typeof insp.open === "function") insp.open(spec); };
    if (w2 && typeof w2.canRenderWave2 === "function" && w2.canRenderWave2(run && run.tool)) {
      const show = w2.renderWave2Ledger(ledgerHost, run, { fmtTime: state.deps && state.deps.fmtTime, onRowInspect }) === true || ledgerHost.children.length > 0;
      ledgerHost.hidden = !show; if (tableWrap) tableWrap.hidden = show; return Boolean(show);
    }
    if (hv && typeof hv.renderToolLedger === "function") {
      const lanState = state.deps && typeof state.deps.getLanState === "function" ? state.deps.getLanState() : undefined;
      const show = hv.renderToolLedger(ledgerHost, run, { onRowInspect, lanState }) === true || ledgerHost.children.length > 0;
      ledgerHost.hidden = !show; if (tableWrap) tableWrap.hidden = show; return Boolean(show);
    }
    ledgerHost.replaceChildren(); ledgerHost.hidden = true; if (tableWrap) tableWrap.hidden = false;
    return false;
  }
  function updateTelemetryFooter(run, tvMod, toolIdOverride) {
    const metricsEl = $("telemetryMetrics"), metaEl = $("telemetryMeta"), tv = tvMod || globalScope.NetUtilsToolViews || globalScope.NetutilsToolViews;
    if (!metricsEl) return;
    const tid = toolIdOverride || (state.deps && state.deps.getActiveTool ? state.deps.getActiveTool() : (run && run.tool));
    const inf = state.deps && state.deps.getInfoPayload ? state.deps.getInfoPayload() : null, ws = state.deps && state.deps.getWatcherSummary ? state.deps.getWatcherSummary() : null;
    const footer = tv && typeof tv.computeTelemetryFooter === "function" ? tv.computeTelemetryFooter(tid, run, inf, ws) : null;
    const rawItems = footer && (Array.isArray(footer.metrics) ? footer.metrics : footer.items), r = run || {};
    const items = rawItems && rawItems.length ? rawItems : [{ label: "Check", value: state.deps ? state.deps.getCheckLabel(r.tool || tid) : (tid || "Info") }, { label: "Status", value: String(r.status || "OK").toUpperCase() }, { label: "Duration", value: fmtDuration(outcomeDurationMs(r)) }];
    const frag = document.createDocumentFragment();
    items.forEach((item) => { const w = el("span", "telemetry-metric"); if (item.state) w.setAttribute("data-state", item.state); w.append(el("span", "telemetry-metric-label", item.label || ""), el("span", "telemetry-metric-val", item.value ?? "—")); frag.appendChild(w); });
    metricsEl.replaceChildren(frag);
    if (metaEl) metaEl.textContent = (footer && footer.meta) || (r.created_at && state.deps ? state.deps.fmtTime(r.created_at) : "");
  }
  function setDrawerSwitchMode(card, mode) {
    if (!card) return;
    const tbl = mode === "table", cp = card.querySelector(".va-card-chart-panel"), tp = card.querySelector(".va-card-table-panel");
    if (cp) cp.hidden = tbl; if (tp) { if (tbl) tp.removeAttribute("hidden"); else tp.setAttribute("hidden", "until-found"); }
    card.querySelectorAll("[data-qe-view]").forEach((b) => { const a = (b.getAttribute("data-qe-view") === "table") === tbl; b.classList.toggle("is-active", a); b.setAttribute("aria-pressed", String(a)); });
  }
  function renderDrawerCharts(run, charts, toolView, exp) {
    const card = $("jobDrawerResultCard"), host = $("jobDrawerChartsHost"), ledger = $("jobDrawerLedgerHost"), ch = charts || globalScope.NetUtilsCharts || globalScope.NetutilsCharts;
    const w2 = globalScope.NetUtilsWave2Views || globalScope.NetutilsWave2Views, w2c = globalScope.NetUtilsChartsWave2;
    const sw = card && card.querySelector(".va-chart-table-switch"), chartPanel = card && card.querySelector(".va-card-chart-panel"), tablePanel = card && card.querySelector(".va-card-table-panel");
    if (ch && host && typeof ch.disposeHost === "function") host.querySelectorAll(".echart-host").forEach((elHost) => ch.disposeHost(elHost));
    if (ch && typeof ch.disposeByPrefix === "function") ch.disposeByPrefix("drawer");
    if (host) host.replaceChildren(); if (ledger) delete ledger.dataset.wave2Chart;
    if ($("jobDrawerFacts")) { $("jobDrawerFacts").replaceChildren(); $("jobDrawerFacts").hidden = true; }
    if (chartPanel) chartPanel.querySelectorAll(".facts-grid").forEach((fg) => { fg.replaceChildren(); fg.hidden = true; });
    const isW2Chart = Boolean(w2c && typeof w2c.isWave2StandaloneChart === "function" && w2c.isWave2StandaloneChart(run && run.tool));
    const isW2Ledger = Boolean(w2 && typeof w2.canRenderWave2 === "function" && w2.canRenderWave2(run && run.tool));
    const drawerOpts = { readOnly: true, archive: true, isArchive: true, fmtTime: state.deps && state.deps.fmtTime, onRowInspect: () => {}, deps: state.deps, toolView };
    if (run && (run.tool === "ping" || isW2Chart)) {
      if (sw) sw.hidden = false; setDrawerSwitchMode(card, "chart");
      if (run.tool === "ping") {
        if (ledger) { ledger.replaceChildren(); ledger.hidden = true; }
        if (host && ch && typeof ch.renderPingWaveform === "function") { const b = el("div", "chart-panel"), h = el("div", "echart-host"); b.append(el("h3", "chart-title", "Ping Packet Latency"), h); host.appendChild(b); ch.renderPingWaveform(h, run, "drawer"); }
      } else {
        if (w2c && typeof w2c.renderWave2Charts === "function") w2c.renderWave2Charts("drawer", run, ch && ch._helpers);
        if (ledger) { if (isW2Ledger) { const show = w2.renderWave2Ledger(ledger, run, drawerOpts) === true || ledger.children.length > 0; if (show) ledger.dataset.wave2Chart = "1"; ledger.hidden = !show; } else { ledger.replaceChildren(); ledger.hidden = true; } }
      }
      return;
    }
    if (sw) sw.hidden = true; if (chartPanel) chartPanel.hidden = true; if (tablePanel) tablePanel.hidden = true;
    if ($("jobDrawerTlsStrip")) { $("jobDrawerTlsStrip").replaceChildren(); $("jobDrawerTlsStrip").hidden = true; }
    if (!ledger) return; ledger.replaceChildren(); ledger.hidden = false;
    const shv = globalScope.StudioHomeViews, nhv = globalScope.NetUtilsHomeViews || globalScope.NetutilsHomeViews || null;
    const archiveFn = (shv && typeof shv.renderArchiveLedger === "function" && shv.renderArchiveLedger) || (nhv && typeof nhv.renderArchiveLedger === "function" && nhv.renderArchiveLedger) || null;
    const richFn = (shv && (shv.renderToolLedger || shv.renderRichLedger)) || (nhv && (nhv.renderToolLedger || nhv.renderRichLedger)) || null;
    let handled = Boolean(isW2Ledger && w2.renderWave2Ledger(ledger, run, drawerOpts));
    if (!handled && archiveFn) handled = archiveFn(ledger, run, drawerOpts) === true || ledger.children.length > 0;
    if (!handled && typeof richFn === "function") handled = richFn(ledger, run, drawerOpts) === true || ledger.children.length > 0;
    if (!handled && exp) { const wrap = el("div", "va-table-scroll va-table-wrap"); wrap.setAttribute("role", "region"); wrap.setAttribute("aria-label", "Archived Check Data"); wrap.tabIndex = 0; renderStructuredTable(wrap, { headers: exp.headers, rows: exp.displayRows || exp.rows }); if (!wrap.hidden) ledger.appendChild(wrap); }
    if (run && run.tls_health && !ledger.querySelector(".tls-health-strip")) { const tlsEl = el("div", "tls-health-strip"); renderTlsStrip(tlsEl, run.tls_health); if (!tlsEl.hidden) ledger.prepend(tlsEl); }
    ledger.hidden = ledger.children.length === 0;
  }
  function renderMainToolSection(run, charts, hasW, hasF, hasD, toolView, hasMainLedger, standaloneChart, hasOverview) {
    const toolWrap = ensureGridPanel("runToolChartWrap", "chart-panel", (w) => {
      const t = el("h3", "chart-title"); t.id = "runToolChartTitle";
      const ch = el("div", "echart-host"); ch.id = "runToolChartHost"; ch.setAttribute("role", "img");
      const tw = el("div", "va-table-scroll va-table-wrap"); tw.id = "runToolTableWrap"; tw.setAttribute("role", "region"); tw.setAttribute("tabindex", "0");
      w.append(t, ch, tw);
    }), lanWrap = ensureGridPanel("runLanVisualWrap", "chart-panel lan-visual-panel");
    const tv = inspectToolVisual(run, toolView, hasW, hasF, hasD), hv = globalScope.NetUtilsHomeViews || globalScope.NetutilsHomeViews;
    const isLan = Boolean(run && (run.tool === "recipe_lan_radar" || run.tool === "arp_neighbor_sweep" || run.tool === "subnet_scan"));
    const chartFree = Boolean(charts && typeof charts.isChartFreeTool === "function" && charts.isChartFreeTool(run.tool));
    if (isLan && lanWrap && hv && typeof hv.renderLanVisualPanel === "function") {
      hv.renderLanVisualPanel(lanWrap, run, { onRowInspect: (spec) => { const insp = inspectorApi(); if (insp && typeof insp.open === "function") insp.open(spec); }, infoData: state.deps && state.deps.getInfoPayload ? state.deps.getInfoPayload() : null });
      lanWrap.hidden = false;
    } else if (lanWrap) { lanWrap.hidden = true; lanWrap.replaceChildren(); }
    if (toolWrap) {
      const titleEl = $("runToolChartTitle"), chartHost = $("runToolChartHost"), tblWrap = $("runToolTableWrap"), showTable = !isLan && !chartFree && !standaloneChart && Boolean(tv.showTable && !hasMainLedger);
      toolWrap.hidden = !showTable;
      if (titleEl && showTable) titleEl.textContent = tv.title;
      if (chartHost) { if (charts && charts.disposeHost) charts.disposeHost(chartHost); chartHost.replaceChildren(); chartHost.hidden = true; }
      if (tblWrap) { if (showTable) renderStructuredTable(tblWrap, toolView.table); else { tblWrap.replaceChildren(); tblWrap.hidden = true; } }
    }
    const hideSummary = Boolean(standaloneChart || hasW || hasF || hasD || hasMainLedger || hasOverview || (toolWrap && !toolWrap.hidden) || isLan || chartFree);
    const facts = !hideSummary ? (toolView && toolView.summaryFacts && toolView.summaryFacts.length ? toolView.summaryFacts : buildFallbackFacts(run)) : [];
    $("runSummaryVisual").hidden = facts.length === 0;
    if (facts.length) { $("runVisualEmptyText").hidden = true; renderFactsList($("runFactsGrid"), facts); }
    else renderFactsList($("runFactsGrid"), []);
  }
  function buildFallbackRowInspectSpec(run, exp, rowIdx, rawRow) {
    const d = run && run.data && typeof run.data === "object" ? run.data : {};
    if (run.tool === "ping" && Array.isArray(d.results) && d.results[rowIdx]) {
      const pkt = d.results[rowIdx], seq = pkt.sequence ?? (rowIdx + 1), ok = Boolean(pkt.success);
      return { kind: "ping-packet", title: "Packet #" + seq, subtitle: [run.target || d.target || "Target", ok ? "Reply" : (pkt.error || "Timed Out")].join(" · "), overviewRows: [["Sequence", String(seq)], ["Status", ok ? "Reply" : (pkt.error || "Timed Out")], ["Round-Trip", ok && pkt.response_time_ms > 0 ? fmtDuration(pkt.response_time_ms) : "—"], ["TTL", pkt.ttl > 0 ? String(pkt.ttl) : "—"], ["Target", run.target || d.target || "—"], ["Resolved IP", d.resolved_ip || "—"]], rawData: pkt, pivotTarget: run.target || "" };
    }
    if (!Array.isArray(rawRow) || rawRow.length < 2 || exp.headers.length < 2) return null;
    const first = cellText(rawRow[0]);
    return first && first !== "—" ? { kind: "table-row", title: first, subtitle: state.deps ? state.deps.getCheckLabel(run.tool) : (run.tool || "Result"), overviewRows: exp.headers.map((h, i) => [h, cellText(rawRow[i])]), rawData: rawRow } : null;
  }
  function renderOutcome(runData, isMainCard, opts) {
    const run = runData || {}, charts = globalScope.NetUtilsCharts || globalScope.NetutilsCharts, keepInspector = Boolean(opts && typeof opts === "object" ? opts.keepInspector : opts);
    if (isMainCard && state.deps && typeof state.deps.ensureRunSurfaceVisible === "function") state.deps.ensureRunSurfaceVisible(run.tool);
    if (isMainCard && run.tool === "network_info" && state.deps && typeof state.deps.renderInfoOutcome === "function") return state.deps.renderInfoOutcome(run);
    const tvMod = globalScope.NetUtilsToolViews || globalScope.NetutilsToolViews, toolView = tvMod && typeof tvMod.buildToolView === "function" ? tvMod.buildToolView(run, state.deps) : null;
    if (isMainCard) {
      if ($("runFailureState")) $("runFailureState").hidden = true;
      state.deps.onMainRunRendered(run, { keepInspector }); setRunStatusBadge(run.status);
      $("runResultCheckName").textContent = state.deps.getCheckLabel(run.tool); $("runResultTarget").textContent = cleanTarget(run.tool, run.target) || "Local";
      const meta = computeRunVerdictMeta(run); applyVerdictMeta(meta.proto, meta.count);
      $("runResultDuration").textContent = fmtDuration(outcomeDurationMs(run));
      $("runResultSummary").textContent = String(run.summary || "Check completed.").replace(/^\[[A-Z]+\]\s*/i, "") || "Check completed.";
    }
    if (isMainCard || run.tool === "ping") renderTlsStrip($(isMainCard ? "tlsHealthStrip" : "jobDrawerTlsStrip"), run.tls_health);
    const hasW = Array.isArray(run.whiskers) && run.whiskers.length > 0, hasF = run.tool !== "recipe_diff_ping" && Array.isArray(run.waterfall) && run.waterfall.length > 0;
    const hasD = (Array.isArray(run.data && run.data.record_timings) && run.data.record_timings.length > 0) || (Array.isArray(run.dns_comparisons) && run.dns_comparisons.length > 0);
    const w2c = globalScope.NetUtilsChartsWave2, isW2Chart = Boolean(w2c && typeof w2c.isWave2StandaloneChart === "function" && w2c.isWave2StandaloneChart(run.tool));
    const exp = buildExportData(run, toolView), isDrawerArchive = !isMainCard && run.tool !== "ping" && !isW2Chart;
    let hasMainLedger = false;
    if (isMainCard) {
      if (run.lan_inventory || run.physical || run.virtual) state.deps.ingestLanData(run.lan_inventory || run);
      hasMainLedger = renderMainLedger(run);
      const st = String(run.status || "").toUpperCase(), hasToolRows = Boolean(toolView && toolView.table && toolView.table.rows && toolView.table.rows.length);
      if ((st === "FAIL" || st === "ERROR") && !hasW && !hasF && !hasD && !run.tls_health && !hasMainLedger && !hasToolRows) {
        renderFailureOutcome(String(run.summary || "Check failed.").replace(/^\[[A-Z]+\]\s*/i, ""), run.tool, run.target);
        state.deps.onMainRunRendered(null, { keepInspector: true }); return;
      }
      if ($("snapshotDiffPanel")) { if (run.snapshot_diff || run.added || run.removed || run.changed) state.deps.renderSnapshotDiff(run.snapshot_diff || run); else $("snapshotDiffPanel").hidden = true; }
      const standaloneChart = isW2Chart || Boolean(charts && typeof charts.isStandaloneChartTool === "function" && charts.isStandaloneChartTool(run.tool));
      if (charts && typeof charts.renderOutcomeCharts === "function") {
        charts.renderOutcomeCharts("run", run);
        if ($("runDnsTableWrap")) { if (standaloneChart && hasD) renderDnsTable($("runDnsTableWrap"), run.dns_comparisons); else $("runDnsTableWrap").replaceChildren(); }
      } else if (isW2Chart && w2c && typeof w2c.renderWave2Charts === "function") {
        w2c.renderWave2Charts("run", run, charts && charts._helpers);
      } else {
        $("runWhiskersWrap").hidden = !hasW; $("runWaterfallWrap").hidden = !hasF; $("runDnsWrap").hidden = !hasD;
        if (charts) {
          if (hasW) charts.renderWhiskers($("runWhiskersHost"), run.whiskers); else charts.disposeHost($("runWhiskersHost"));
          if (hasF) charts.renderWaterfall($("runWaterfallHost"), run.waterfall); else charts.disposeHost($("runWaterfallHost"));
          if (hasD) { charts.renderDnsComparison($("runDnsHost"), run.dns_comparisons); renderDnsTable($("runDnsTableWrap"), run.dns_comparisons); } else { charts.disposeHost($("runDnsHost")); $("runDnsTableWrap").replaceChildren(); }
        }
      }
      const V = visualsApi(), insp = inspectorApi(), overviewSpec = !standaloneChart && V && typeof V.buildDefaultOverviewSpec === "function" ? V.buildDefaultOverviewSpec(run) : null;
      renderMainToolSection(run, charts, hasW, hasF, hasD, toolView, hasMainLedger, standaloneChart, Boolean(overviewSpec));
      if (!keepInspector && insp) {
        const splitBody = $("workspaceSplitBody"), isDesktop = (globalScope.innerWidth || 1200) >= 900;
        if (!standaloneChart && isDesktop && splitBody && splitBody.dataset.view === "split" && overviewSpec && typeof insp.openOverview === "function") insp.openOverview(overviewSpec);
        else { if (typeof insp.clearOverview === "function") insp.clearOverview(); if (typeof insp.close === "function") insp.close(); }
      }
      updateTelemetryFooter(run, tvMod);
    } else renderDrawerCharts(run, charts, toolView, exp);
    const thead = $(isMainCard ? "runResultTableHead" : "jobDrawerTableHead"), tbody = $(isMainCard ? "runResultTableBody" : "jobDrawerTableBody");
    if (isDrawerArchive) { if (thead) thead.replaceChildren(); if (tbody) tbody.replaceChildren(); }
    else if (thead && tbody) {
      const hr = document.createElement("tr"); exp.headers.forEach((h) => hr.appendChild(el("th", "", h))); thead.replaceChildren(hr);
      const insp = inspectorApi();
      state.deps.renderTableRows(tbody, exp.displayRows || exp.rows, (r, idx) => {
        const inspectSpec = isMainCard && !hasMainLedger ? buildFallbackRowInspectSpec(run, exp, idx, r) : null;
        return { rowClass: rowIsSilent(r) ? "hop-silent-row" : "", cells: exp.headers.map((h, i) => [h, renderCellNode(r[i]), i > 0 ? "tabular-nums" : ""]), onClick: inspectSpec && insp && typeof insp.open === "function" ? (tr) => { markSelectedRow(tr); insp.open(inspectSpec); } : null };
      });
    }
    const ps = $(isMainCard ? "runExportPayload" : "jobDrawerExportPayload");
    if (ps) ps.textContent = JSON.stringify({ markdown: exp.markdown, tsv: exp.tsv });
  }
  function renderCompareDiff(pastJob, freshJob) {
    const pAvg = outcomeDurationMs(pastJob), fAvg = outcomeDurationMs(freshJob), delta = fAvg - pAvg, badge = $("jobDrawerCompareDelta");
    badge.textContent = (delta <= 0 ? "" : "+") + delta.toFixed(1) + " ms (" + (freshJob.status || "OK") + ")"; badge.setAttribute("data-state", delta <= 0 ? "nominal" : "warn");
    const rows = [["Status", pastJob.status || "OK", freshJob.status || "OK", pastJob.status === freshJob.status ? "Unchanged" : pastJob.status + " → " + freshJob.status], ["Duration", state.deps.fmtMsText(pAvg), state.deps.fmtMsText(fAvg), (delta <= 0 ? "" : "+") + delta.toFixed(1) + " ms"]];
    if (Array.isArray(pastJob.whiskers) && Array.isArray(freshJob.whiskers)) {
      pastJob.whiskers.forEach((pw, idx) => {
        const fw = freshJob.whiskers[idx]; if (!fw) return;
        const pLoss = Number(pw.lossPct ?? pw.loss ?? 0), fLoss = Number(fw.lossPct ?? fw.loss ?? 0), pVal = Number(pw.avgMs ?? pw.avg ?? 0), fVal = Number(fw.avgMs ?? fw.avg ?? 0);
        const pMiss = pw.silent || pLoss >= 100 || !(pVal > 0), fMiss = fw.silent || fLoss >= 100 || !(fVal > 0);
        rows.push([pw.label, pw.silent ? "Silent" : (pMiss ? "—" : pVal.toFixed(2) + " ms"), fw.silent ? "Silent" : (fMiss ? "—" : fVal.toFixed(2) + " ms"), (pMiss || fMiss) ? "—" : ((fVal - pVal <= 0 ? "" : "+") + (fVal - pVal).toFixed(2) + " ms")]);
      });
    }
    state.deps.renderTableRows($("jobDrawerCompareBody"), rows, (r) => ({ cells: [["Item", r[0]], ["Past Run", r[1], "tabular-nums"], ["Fresh Run", r[2], "tabular-nums"], ["Change", el("span", String(r[3]).startsWith("-") ? "delta-better" : (String(r[3]).startsWith("+") ? "delta-worse" : ""), r[3]), "tabular-nums"]] }));
    $("jobDrawerComparePanel").hidden = false;
  }
  async function openJobDrawer(jobId) {
    if (!jobId) return;
    const api = progressApi(); if (api && typeof api.cancelSurface === "function") api.cancelSurface("drawer", true);
    const seq = ++state.drawerReqSeq, j = await state.deps.loadJobById(jobId);
    if (seq !== state.drawerReqSeq || !j) return;
    const ch = globalScope.NetUtilsCharts || globalScope.NetutilsCharts, w2c = globalScope.NetUtilsChartsWave2;
    const isStandalone = j.tool === "ping" || Boolean(ch && typeof ch.isStandaloneChartTool === "function" && ch.isStandaloneChartTool(j.tool)) || Boolean(w2c && typeof w2c.isWave2StandaloneChart === "function" && w2c.isWave2StandaloneChart(j.tool));
    state.drawerJob = j; $("jobDrawerTitle").textContent = state.deps.getCheckLabel(j.tool) + " — " + (cleanTarget(j.tool, j.target) || "Local");
    $("jobDrawerMeta").textContent = [j.job_id || jobId, j.status || "OK", state.deps.fmtMsText(outcomeDurationMs(j)), "Recorded " + state.deps.fmtTime(j.created_at), "Retained until " + state.deps.fmtTime(j.expires_at)].join(" · ");
    $("jobDrawerSummary").textContent = j.summary || "Archived check report."; $("jobDrawerComparePanel").hidden = true; $("jobDrawerRunAgainBtn").setAttribute("aria-busy", "false");
    setDrawerSwitchMode($("jobDrawerResultCard"), "chart");
    const dlg = $("jobDrawer"); if (dlg) { dlg.returnValue = ""; if (typeof dlg.showModal === "function") { if (!dlg.open) dlg.showModal(); } else dlg.setAttribute("open", ""); }
    renderOutcome(j, false);
    if (isStandalone && dlg && ch && typeof ch.refreshInContainer === "function") ch.refreshInContainer(dlg);
  }
  async function handleRunAgain() {
    const past = state.drawerJob, dlg = $("jobDrawer");
    if (!past || !dlg || !dlg.open) return;
    const seq = ++state.drawerReqSeq, btn = $("jobDrawerRunAgainBtn"), api = progressApi();
    const prog = api && typeof api.beginRun === "function" ? api.beginRun({ surface: "drawer", tool: past.tool, target: past.target, label: "Re-running " + state.deps.getCheckLabel(past.tool), hint: api.describeCheckHint(past.tool, past.target), triggerBtn: btn, runningLabel: "Running…", onCancel: () => { if (seq === state.drawerReqSeq) state.drawerReqSeq += 1; } }) : null;
    if (!prog) btn.setAttribute("aria-busy", "true");
    try {
      const fresh = await state.deps.runAgainForCompare(past, { signal: prog ? prog.signal : undefined });
      if (!isAborted(null, prog) && seq === state.drawerReqSeq && dlg.open && state.drawerJob && state.drawerJob.job_id === past.job_id && fresh) renderCompareDiff(past, fresh);
    } catch (err) {
      if (!isAborted(err, prog) && $("jobDrawerSummary")) $("jobDrawerSummary").textContent = "Unable to complete fresh comparison check.";
    } finally {
      if (prog) prog.finish(); else if (seq === state.drawerReqSeq || !dlg.open) btn.setAttribute("aria-busy", "false");
    }
  }
  function renderTableRows(tbodyEl, items, rowSpec) {
    const frag = document.createDocumentFragment();
    for (let i = 0; i < items.length; i += 1) {
      const spec = rowSpec(items[i], i), tr = document.createElement("tr");
      if (spec.rowClass) tr.className = spec.rowClass;
      if (spec.jobId) tr.setAttribute("data-job-id", spec.jobId);
      if (typeof spec.onClick === "function") {
        tr.tabIndex = 0;
        tr.addEventListener("click", (ev) => { if (!ev.target.closest("button, a")) spec.onClick(tr); });
        tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); spec.onClick(tr); } });
      }
      for (let c = 0; c < spec.cells.length; c += 1) {
        const [label, content, cls] = spec.cells[c], td = el("td", cls || ""); td.setAttribute("data-label", label);
        if (content instanceof Node) td.appendChild(content); else td.textContent = String(content ?? "—");
        tr.appendChild(td);
      }
      frag.appendChild(tr);
    }
    tbodyEl.replaceChildren(frag);
  }
  function makeSvgBar(rttMs) {
    const NS = "http://www.w3.org/2000/svg", svg = document.createElementNS(NS, "svg"), bg = document.createElementNS(NS, "rect"), fill = document.createElementNS(NS, "rect");
    svg.setAttribute("class", "va-inline-bar-svg"); svg.setAttribute("viewBox", "0 0 100 8"); svg.setAttribute("preserveAspectRatio", "none"); svg.setAttribute("aria-hidden", "true");
    bg.setAttribute("class", "va-inline-bar-bg"); bg.setAttribute("width", "100"); bg.setAttribute("height", "8"); bg.setAttribute("rx", "4");
    fill.setAttribute("class", "va-inline-bar-fill"); fill.setAttribute("data-state", Number(rttMs || 0) > 4 ? "warn" : "ok"); fill.setAttribute("width", String(Math.max(8, Math.min(100, Math.round((Number(rttMs || 0) / 5) * 100))))); fill.setAttribute("height", "8"); fill.setAttribute("rx", "4");
    svg.append(bg, fill); return svg;
  }
  function bindDialogDismiss(dlg) {
    if (!dlg) return; dlg.addEventListener("close", () => { dlg.returnValue = ""; });
    if ("closedBy" in HTMLDialogElement.prototype || dlg.dataset.quietClosedBy === "1") return;
    dlg.dataset.quietClosedBy = "1"; let pressedOut = false;
    const outside = (ev) => { if (ev.target !== dlg || (ev.button != null && ev.button !== 0)) return false; const r = dlg.getBoundingClientRect(); return ev.clientX < r.left || ev.clientX > r.right || ev.clientY < r.top || ev.clientY > r.bottom; };
    dlg.addEventListener("pointerdown", (ev) => { pressedOut = outside(ev); }); dlg.addEventListener("pointercancel", () => { pressedOut = false; }); dlg.addEventListener("pointerup", (ev) => { if (pressedOut && outside(ev)) dlg.close(); pressedOut = false; });
  }
  function clearMainVisualsAndTable(ch, insp) {
    const charts = ch || globalScope.NetUtilsCharts || globalScope.NetutilsCharts, inspector = insp || inspectorApi();
    if (charts && charts.disposeByPrefix) charts.disposeByPrefix("run");
    if (inspector && typeof inspector.clearOverview === "function") inspector.clearOverview();
    if (inspector && typeof inspector.close === "function") inspector.close();
    markSelectedRow(null);
    ["runWhiskersWrap", "runWaterfallWrap", "runDnsWrap", "runToolChartWrap", "runLanVisualWrap", "runSummaryVisual", "snapshotDiffPanel", "tlsHealthStrip", "runToolLedgerHost", "lanEmptyState", "runFailureState"].forEach((id) => { if ($(id)) $(id).hidden = true; });
    ["runToolLedgerHost", "runResultTableHead", "runResultTableBody", "runDnsTableWrap", "runFactsGrid"].forEach((id) => { if ($(id)) $(id).replaceChildren(); });
    if ($("runResultTableWrap")) $("runResultTableWrap").hidden = false;
    if ($("runExportPayload")) $("runExportPayload").textContent = JSON.stringify({ markdown: "", tsv: "" });
    const copyStatus = $("checkResultCard") ? $("checkResultCard").querySelector(".va-copy-status") : null;
    if (copyStatus) { copyStatus.classList.remove("is-visible", "is-error"); copyStatus.textContent = ""; }
  }
  function clearMainOutcome(toolId) {
    clearMainVisualsAndTable(globalScope.NetUtilsCharts || globalScope.NetutilsCharts, inspectorApi());
    if ($("runFailureMessage")) $("runFailureMessage").textContent = "";
    setRunStatusBadge(""); $("runResultCheckName").textContent = state.deps.getCheckLabel(toolId); $("runResultTarget").textContent = "";
    applyVerdictMeta("", ""); $("runResultDuration").textContent = "—"; $("runResultSummary").textContent = "Ready — enter a destination and run check.";
    updateTelemetryFooter(null, null, toolId);
  }
  function renderFailureOutcome(msg, toolId, targetLabel, opts) {
    clearMainVisualsAndTable(globalScope.NetUtilsCharts || globalScope.NetutilsCharts, inspectorApi());
    if ($("runResultTableWrap")) $("runResultTableWrap").hidden = true;
    const isVal = Boolean((opts && (opts.validation || opts.isValidation)) || /^(enter a |please enter |invalid (target|host|ip|url|port|cidr|domain)|target .*required)/i.test(String(msg || "").trim()));
    if ($("runFailureState")) $("runFailureState").hidden = false;
    if ($("runFailureTitle")) $("runFailureTitle").textContent = (opts && opts.title) || (isVal ? "Invalid target" : "Check failed");
    if ($("runFailureMessage")) $("runFailureMessage").textContent = msg || "Unable to complete check.";
    setRunStatusBadge("FAIL"); if ($("runResultCheckName")) $("runResultCheckName").textContent = state.deps ? state.deps.getCheckLabel(toolId) : (toolId || "Check");
    if ($("runResultTarget")) $("runResultTarget").textContent = cleanTarget(toolId, targetLabel) || "—"; applyVerdictMeta("", "");
    if ($("runResultDuration")) $("runResultDuration").textContent = "—"; if ($("runResultSummary")) $("runResultSummary").textContent = msg || "Check failed.";
    updateTelemetryFooter({ tool: toolId, target: targetLabel, status: "FAIL" }, null, toolId);
  }
  function init(deps) {
    state.deps = deps; const dlg = $("jobDrawer"), card = $("jobDrawerResultCard"), sw = card && card.querySelector(".va-chart-table-switch");
    [$("jobDrawerCloseBtn"), $("jobDrawerDoneBtn")].forEach((b) => { if (b) b.addEventListener("click", () => dlg.close()); });
    $("jobDrawerRunAgainBtn").addEventListener("click", handleRunAgain); bindDialogDismiss(dlg);
    if (sw) sw.addEventListener("click", (ev) => { const b = ev.target.closest("[data-qe-view]"), lh = $("jobDrawerLedgerHost"); if (b && lh && lh.dataset.wave2Chart === "1") lh.hidden = b.getAttribute("data-qe-view") === "table"; });
    if (card) card.addEventListener("beforematch", () => { const lh = $("jobDrawerLedgerHost"); if (lh && lh.dataset.wave2Chart === "1") lh.hidden = true; });
    if (dlg) dlg.addEventListener("close", () => {
      const api = progressApi(); if (api && typeof api.cancelSurface === "function") api.cancelSurface("drawer", true); state.drawerReqSeq += 1; state.drawerJob = null;
      const ch = globalScope.NetUtilsCharts || globalScope.NetutilsCharts, host = $("jobDrawerChartsHost"), lh = $("jobDrawerLedgerHost");
      if (ch && host && typeof ch.disposeHost === "function") host.querySelectorAll(".echart-host").forEach((elHost) => ch.disposeHost(elHost));
      if (lh) { delete lh.dataset.wave2Chart; lh.replaceChildren(); lh.hidden = true; }
      $("jobDrawerRunAgainBtn").setAttribute("aria-busy", "false");
    });
  }
  const resApi = { init, renderOutcome, renderFailureOutcome, clearMainOutcome, openJobDrawer, focusTargetSection, beginRunFocus, renderTableRows, makeSvgBar, bindDialogDismiss, outcomeDurationMs, updateTelemetryFooter };
  globalScope.NetutilsResults = resApi; globalScope.NetUtilsResults = resApi;
})(typeof window !== "undefined" ? window : globalThis);
