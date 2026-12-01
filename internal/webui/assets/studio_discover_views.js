(function (globalScope) {
  "use strict";

  const state = { wiredFilter: false, filterQuery: "", groupByHost: false, activeDiscover: null, hostStates: typeof WeakMap === "function" ? new WeakMap() : null };
  const $ = (id) => document.getElementById(id);
  const V = () => globalScope.NetUtilsVisuals || globalScope.NetutilsVisuals || null;
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined && text !== null) n.textContent = String(text); return n; };
  const toArr = (v) => (Array.isArray(v) ? v : []);
  const numPos = (v) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? n : 0; };
  const maxScale = (vals) => Math.max(1, vals.reduce((m, v) => Math.max(m, numPos(v)), 0));
  const fmtMs = (ms) => { const n = Number(ms); return (!Number.isFinite(n) || n <= 0) ? "—" : (n >= 100 ? Math.round(n) : n >= 10 ? n.toFixed(1) : n.toFixed(2)) + " ms"; };
  const rttTier = (ms) => (ms <= 20 ? "fast" : ms <= 80 ? "warn" : "high");
  const makeRttBadge = (ms) => { const n = Number(ms); if (!Number.isFinite(n) || n <= 0) return el("span", "card-meta", "—"); const b = el("span", "rtt-badge", fmtMs(n)); b.setAttribute("data-tier", rttTier(n)); return b; };
  const makeTypeBadge = (txt) => el("span", "type-badge", String(txt || "—").toUpperCase());
  const makeQuietStatus = (txt, tone) => { const vis = V(); if (vis && typeof vis.makeQuietStatus === "function") return vis.makeQuietStatus(txt, tone); const sp = el("span", "quiet-status-dot", String(txt || "")); sp.setAttribute("data-state", tone || "muted"); return sp; };
  const timingTone = (rtt, loss, st) => (loss >= 20 || /fail|err|down|closed|expired/i.test(String(st || "")) ? "fault" : (loss > 0 || rtt > 80 || /warn|filt|split|local|public/i.test(String(st || "")) ? "warn" : ""));
  const lossNode = (lp) => (lp > 0 ? makeQuietStatus(lp.toFixed(1) + "%", lp >= 20 ? "fault" : "warn") : el("span", "card-meta tabular-nums", "0%"));

  function buildTimingCellFallback(spec) {
    const td = el("td", "inline-timing-cell num-cell"); td.setAttribute("data-label", spec.colLabel || "Timing");
    const wrap = el("div", "inline-timing-wrap"); if (spec.tone) wrap.setAttribute("data-tone", spec.tone);
    const sc = Math.max(1, Number(spec.scaleMax || 10)), min = spec.fromZero ? 0 : numPos(spec.min), avg = Math.max(min, numPos(spec.avg)), max = Math.max(avg, numPos(spec.max));
    const xPos = (v) => (2 + Math.min(1, Math.max(0, v / sc)) * 68).toFixed(1), NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg"), mk = (tag, attrs) => { const n = document.createElementNS(NS, tag); Object.keys(attrs).forEach((k) => n.setAttribute(k, String(attrs[k]))); return n; };
    svg.setAttribute("class", "inline-timing-svg"); svg.setAttribute("viewBox", "0 0 72 14"); svg.setAttribute("aria-hidden", "true");
    svg.appendChild(mk("line", { class: "inline-timing-track", x1: 2, y1: 7, x2: 70, y2: 7 }));
    if (max > 0) svg.append(mk("line", { class: "inline-timing-bar", x1: xPos(min), y1: 7, x2: xPos(Math.max(max, min + sc * 0.02)), y2: 7 }), mk("circle", { class: "inline-timing-dot", cx: xPos(avg), cy: 7, r: 2.5 }));
    wrap.appendChild(svg); if (spec.showText) wrap.appendChild(el("span", "rtt-badge", spec.text || fmtMs(avg))); td.appendChild(wrap);
    return td;
  }

  function appendTimingCell(tr, spec) {
    const vis = V(), node = vis && typeof vis.buildTimingCell === "function" ? vis.buildTimingCell(spec) : buildTimingCellFallback(spec);
    if (node && node.tagName === "TD") tr.appendChild(node); else appendCell(tr, spec.colLabel || "Timing", node, "inline-timing-cell num-cell");
  }
  function inspectSpec(spec, opts) {
    if (opts && typeof opts.onRowInspect === "function") return opts.onRowInspect(spec);
    if (globalScope.NetUtilsInspector && typeof globalScope.NetUtilsInspector.open === "function") return globalScope.NetUtilsInspector.open(spec);
  }
  function makeTableShell(ariaLabel, headers, tbody, numCols) {
    const wrap = el("div", "va-table-scroll va-table-wrap"), tbl = el("table", "va-data-table"), thead = document.createElement("thead"), hr = document.createElement("tr");
    wrap.setAttribute("role", "region"); wrap.setAttribute("aria-label", ariaLabel); wrap.tabIndex = 0;
    headers.forEach((h, idx) => hr.appendChild(el("th", numCols && numCols.includes(idx) ? "num-col" : "", h)));
    thead.appendChild(hr); tbl.append(thead, tbody); wrap.appendChild(tbl);
    return wrap;
  }
  function appendCell(tr, label, content, cls) {
    const td = el("td", cls || ""); td.setAttribute("data-label", label);
    if (content instanceof Node) td.appendChild(content); else td.textContent = String(content ?? "—");
    tr.appendChild(td);
  }
  const appendCells = (tr, cols) => cols.forEach(([l, c, cls]) => appendCell(tr, l, c, cls));
  function makeMetaStrip(pairs) {
    const bar = el("div", "tls-health-strip");
    pairs.forEach(([k, v]) => { const sp = el("span", "tls-meta-item"); sp.append(el("strong", "", k + ": "), v instanceof Node ? v : document.createTextNode(String(v ?? "—"))); bar.appendChild(sp); });
    return bar;
  }
  const makeEllipsisSpan = (cls, text, titleText) => { const sp = el("span", cls ? cls + " cell-host-ellipsis" : "cell-host-ellipsis", text); if (titleText || text) sp.title = String(titleText || text); return sp; };
  function makeClickableRow(onClick) {
    const tr = document.createElement("tr"); tr.tabIndex = 0;
    const go = () => { const host = tr.closest(".tool-ledger-host, .va-ledger-host, table"); if (host) host.querySelectorAll("tr.is-selected").forEach((r) => r.classList.remove("is-selected")); tr.classList.add("is-selected"); onClick(); };
    tr.addEventListener("click", (ev) => { if (!ev.target.closest("button, a")) go(); });
    tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); go(); } });
    return tr;
  }
  function mountLedgerTable(ledgerHost, label, headers, numCols, rows, opts, buildRow) {
    const tbody = document.createElement("tbody");
    rows.forEach((item, idx) => {
      const spec = buildRow(item, idx), tr = makeClickableRow(() => inspectSpec(spec.inspect, opts));
      if (spec.rowClass) tr.className = spec.rowClass;
      appendCells(tr, spec.cells);
      if (spec.timing) appendTimingCell(tr, spec.timing);
      if (spec.tailCells) appendCells(tr, spec.tailCells);
      tbody.appendChild(tr);
    });
    const tbl = makeTableShell(label, headers, tbody, numCols);
    if (ledgerHost) ledgerHost.replaceChildren(tbl);
    return tbl;
  }
  function getHostState(hostEl) {
    if (!hostEl || !state.hostStates) return { portFilter: "open", portRunKey: "", groupByHost: false };
    let hs = state.hostStates.get(hostEl);
    if (!hs) { hs = { portFilter: "open", portRunKey: "", groupByHost: false }; state.hostStates.set(hostEl, hs); }
    return hs;
  }

  function unescapeDNSSD(raw) {
    let s = String(raw == null ? "" : raw);
    if (s.endsWith(".")) {
      let bs = 0;
      for (let k = s.length - 2; k >= 0 && s[k] === "\\"; k -= 1) bs += 1;
      if (bs % 2 === 0) s = s.slice(0, -1);
    }
    if (!s.includes("\\")) return s;
    const bytes = [], enc = typeof TextEncoder !== "undefined" ? new TextEncoder() : null;
    const pushSeg = (seg) => {
      if (!seg) return;
      if (enc) enc.encode(seg).forEach((b) => bytes.push(b));
      else for (let j = 0; j < seg.length; j += 1) bytes.push(seg.charCodeAt(j) & 0xff);
    };
    let start = 0;
    for (let i = 0; i < s.length; i += 1) {
      if (s[i] !== "\\") continue;
      pushSeg(s.slice(start, i));
      const dec = s.slice(i + 1, i + 4);
      if (/^\d{3}$/.test(dec) && Number(dec) <= 255) { bytes.push(Number(dec)); i += 3; }
      else if (i + 1 < s.length) { pushSeg(s[i + 1]); i += 1; }
      else pushSeg("\\");
      start = i + 1;
    }
    pushSeg(s.slice(start));
    return typeof TextDecoder !== "undefined"
      ? new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(bytes))
      : bytes.map((b) => String.fromCharCode(b)).join("");
  }

  const isUuidLike = (val) => /^(?:uuid:\s*)?\{?(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})\}?$/i.test(String(val || "").trim());
  function parseTxtFields(s) {
    const out = {};
    if (s && s.txt && typeof s.txt === "object" && !Array.isArray(s.txt)) {
      Object.keys(s.txt).forEach((k) => { out[k.toLowerCase()] = unescapeDNSSD(s.txt[k]); });
    }
    const rawList = toArr(s && s.info_fields).length ? toArr(s.info_fields) : (s && s.info ? String(s.info).split(/\s*[|\n]\s*/) : []);
    rawList.forEach((item) => {
      const idx = String(item || "").indexOf("=");
      if (idx > 0) { const k = item.slice(0, idx).trim().toLowerCase(), v = unescapeDNSSD(item.slice(idx + 1).trim()); if (k && v && !out[k]) out[k] = v; }
    });
    return out;
  }
  function resolveServiceName(s) {
    const txt = parseTxtFields(s);
    const candidates = [s.friendly_name, txt.fn, txt.dn, txt.ty, txt.md, txt.model, s.model_name, s.name];
    let fallback = "";
    for (let i = 0; i < candidates.length; i += 1) {
      const val = unescapeDNSSD(candidates[i] || "").trim();
      if (!val) continue;
      if (!isUuidLike(val)) return val;
      if (!fallback) fallback = val;
    }
    return fallback || unescapeDNSSD(s.service_type || s.server || "") || "—";
  }
  function dedupeServices(list) {
    const seen = new Set(), out = [];
    list.forEach((s) => {
      if (!s || typeof s !== "object") return;
      const key = [String(s.protocol || "").trim().toLowerCase(), String(s.service_type || "").trim().toLowerCase(), unescapeDNSSD(s.name || s.friendly_name || "").trim().toLowerCase(), String(s.ip || "").trim().toLowerCase(), String(s.port || "")].join("|");
      if (!seen.has(key)) { seen.add(key); out.push(s); }
    });
    return out;
  }
  function matchesDiscoverQuery(s, q) {
    if (!q) return true;
    const fields = [s.friendly_name, s.name, unescapeDNSSD(s.friendly_name || ""), unescapeDNSSD(s.name || ""), s.service_type, s.ip, s.host, s.port != null ? String(s.port) : "", s.model_name, s.manufacturer, s.info, s.location];
    return fields.filter(Boolean).join(" ").toLowerCase().includes(q);
  }
  function wireDiscoverFilterInput() {
    if (state.wiredFilter) return;
    const inp = $("discoverFilterInput"); if (!inp) return;
    state.wiredFilter = true;
    const onChange = () => setDiscoverFilterQuery(inp.value);
    inp.addEventListener("input", onChange); inp.addEventListener("search", onChange);
  }
  function setDiscoverFilterQuery(query) {
    state.filterQuery = String(query == null ? "" : query);
    const inp = $("discoverFilterInput"); if (inp && inp.value !== state.filterQuery) inp.value = state.filterQuery;
    const active = state.activeDiscover;
    if (active && active.host && active.host.isConnected) renderDiscoverLedger(active.host, active.outcome, active.opts);
  }
  function setDiscoverGroupByHost(enabled, hostEl) {
    const next = Boolean(enabled);
    if (hostEl && hostEl !== (state.activeDiscover && state.activeDiscover.host)) {
      const hs = getHostState(hostEl); hs.groupByHost = next;
      if (hs.discoverOutcome) renderDiscoverLedger(hostEl, hs.discoverOutcome, hs.discoverOpts);
      return;
    }
    state.groupByHost = next;
    const active = state.activeDiscover;
    if (active && active.host && active.host.isConnected) renderDiscoverLedger(active.host, active.outcome, active.opts);
  }

  function buildServiceRowSpec(s, showProto) {
    const svcName = resolveServiceName(s), cleanRawName = unescapeDNSSD(s.name || ""), hostModel = [s.host, s.model_name].filter(Boolean).join(" · ") || "—";
    const proto = String(s.protocol || "SVC").toUpperCase(), endpoint = [s.ip, s.port ? String(s.port) : ""].filter(Boolean).join(":") || "—";
    const cells = showProto ? [["Protocol", makeQuietStatus(proto, "ok")]] : [];
    cells.push(["Service", makeEllipsisSpan("", svcName, [svcName, s.service_type].filter(Boolean).join(" · "))], ["Host / Model", makeEllipsisSpan("", hostModel, hostModel)], ["Endpoint", endpoint, "num-cell tabular-nums"]);
    return {
      inspect: {
        kind: "service", title: svcName, subtitle: [proto, s.ip, s.port].filter(Boolean).join(" · "),
        overviewRows: [["Protocol", proto], ["Name", cleanRawName || "—"], ["Service Type", s.service_type || "—"], ["Host / IP", [s.host, s.ip].filter(Boolean).join(" · ") || "—"], ["Port", s.port ? String(s.port) : "—"]],
        detailRows: [["Friendly Name", unescapeDNSSD(s.friendly_name || "") || svcName], ["Manufacturer", s.manufacturer || "—"], ["Model", s.model_name || "—"], ["Server", s.server || "—"], ["Location", s.location || "—"], ["Presentation URL", s.presentation_url || "—"], ["Info", s.info || "—"]],
        rawData: s, pivotTarget: s.ip || s.host || "", defaultName: svcName
      },
      cells
    };
  }

  function renderDiscoverLedger(ledgerHost, outcome, opts) {
    wireDiscoverFilterInput();
    const d = (outcome && outcome.data) || {}, rawSvcs = toArr(d.services);
    if (!rawSvcs.length) return false;
    const deduped = dedupeServices(rawSvcs), isArchive = Boolean(opts && opts.isArchive), hs = getHostState(ledgerHost);
    if (isArchive) { hs.discoverOutcome = outcome; hs.discoverOpts = opts; } else state.activeDiscover = { host: ledgerHost, outcome, opts };
    const protos = new Set(deduped.map((s) => String(s.protocol || d.protocol || "").trim().toLowerCase()).filter(Boolean)), showProto = protos.size > 1;
    const rawQ = isArchive ? "" : (state.filterQuery || ($("discoverFilterInput") ? $("discoverFilterInput").value : ""));
    const q = String(rawQ || "").trim().toLowerCase(), filtered = deduped.filter((s) => matchesDiscoverQuery(s, q)), groupByHost = isArchive ? hs.groupByHost : state.groupByHost;
    const toolbar = el("div", "discover-toolbar-row"), countTxt = q ? (filtered.length + " of " + deduped.length + " services") : (deduped.length + (deduped.length === 1 ? " service" : " services"));
    toolbar.appendChild(el("span", "card-meta tabular-nums", countTxt));
    const grpBtn = el("button", "discover-group-toggle" + (groupByHost ? " is-active" : ""), "Group by Host");
    grpBtn.type = "button"; grpBtn.setAttribute("aria-pressed", groupByHost ? "true" : "false");
    grpBtn.addEventListener("click", () => setDiscoverGroupByHost(!groupByHost, isArchive ? ledgerHost : null));
    toolbar.appendChild(grpBtn);
    const headers = showProto ? ["Protocol", "Service", "Host / Model", "Endpoint"] : ["Service", "Host / Model", "Endpoint"], numCols = showProto ? [3] : [2], frag = document.createDocumentFragment();
    frag.appendChild(toolbar);
    if (!filtered.length) frag.appendChild(el("p", "va-field-hint", "No discovered services match the current filter."));
    else if (groupByHost) {
      const groups = new Map();
      filtered.forEach((s) => { const k = s.ip || s.host || "Unknown Host"; if (!groups.has(k)) groups.set(k, []); groups.get(k).push(s); });
      groups.forEach((list, hostKey) => {
        const det = el("details", "lan-group-section hairline-section"), sum = el("summary", "lan-group-header card-header-row"); det.open = true;
        const hostTitle = [list[0].host, list[0].ip].filter((v, i, a) => v && a.indexOf(v) === i).join(" · ") || hostKey;
        sum.append(el("span", "va-kicker", hostTitle), el("span", "card-meta tabular-nums", list.length + (list.length === 1 ? " service" : " services")));
        det.append(sum, mountLedgerTable(null, hostTitle, headers, numCols, list, opts, (s) => buildServiceRowSpec(s, showProto)));
        frag.appendChild(det);
      });
    } else frag.appendChild(mountLedgerTable(null, "Discovered Services", headers, numCols, filtered, opts, (s) => buildServiceRowSpec(s, showProto)));
    ledgerHost.replaceChildren(frag);
    return true;
  }

  function renderSubnetScanLedger(ledgerHost, outcome, opts) {
    const d = (outcome && outcome.data) || {}, hosts = toArr(d.hosts).length ? toArr(d.hosts) : (toArr(d.subnet_scans).length ? toArr(d.subnet_scans) : toArr(d.results));
    if (!hosts.length) return false;
    const scaleMax = maxScale(hosts.map((h) => h.rtt_ms ?? h.latency_ms));
    mountLedgerTable(ledgerHost, "Subnet Scan Results", ["IP", "Hostname", "Ports", "RTT", "Timing", "Note"], [3, 4], hosts, opts, (h) => {
      const rtt = numPos(h.rtt_ms ?? h.latency_ms), openP = toArr(h.open_ports), refP = toArr(h.refused_ports);
      const portsTxt = openP.length ? openP.join(", ") : (refP.length ? refP.length + " RST" : "—"), note = h.note || h.liveness_via || h.method || (h.alive === false ? "Unreachable" : "—");
      return {
        inspect: { kind: "lan-device", title: h.hostname || h.ip || "Host", subtitle: h.ip || "", overviewRows: [["IP", h.ip || "—"], ["Hostname", h.hostname || "—"], ["Open Ports", openP.join(", ") || "None"], ["RTT", fmtMs(rtt)], ["Liveness", note]], rawData: h, pivotTarget: h.ip || "", defaultName: h.hostname || h.ip },
        cells: [["IP", h.ip || "—", "tabular-nums"], ["Hostname", makeEllipsisSpan("", h.hostname || "—", h.hostname || "")], ["Ports", makeEllipsisSpan("tabular-nums", portsTxt, portsTxt)], ["RTT", makeRttBadge(rtt), "num-cell tabular-nums"]],
        timing: { min: 0, max: rtt, avg: rtt, fromZero: true, scaleMax, showText: false, tone: timingTone(rtt, 0, h.alive === false ? "fail" : ""), colLabel: "Timing" },
        tailCells: [["Note", makeEllipsisSpan("card-meta", note, note)]]
      };
    });
    return true;
  }

  function renderPortScanLedger(ledgerHost, outcome, opts) {
    const d = (outcome && outcome.data) || {}, raw = toArr(d.ports).length ? toArr(d.ports) : toArr(d.open_ports);
    if (!raw.length) return false;
    const order = { open: 0, filtered: 1, closed: 2 };
    const sorted = raw.map((item) => (typeof item === "number" ? { port: item, state: "open" } : Object.assign({}, item))).sort((a, b) => {
      const sa = order[String(a.state || "open").toLowerCase()] ?? 3, sb = order[String(b.state || "open").toLowerCase()] ?? 3;
      return sa !== sb ? sa - sb : (Number(a.port) || 0) - (Number(b.port) || 0);
    });
    const openCount = sorted.filter((p) => String(p.state || "open").toLowerCase() === "open").length, hs = getHostState(ledgerHost);
    const runKey = [outcome.job_id, outcome.created_at, d.timestamp, d.target || outcome.target, sorted.length, openCount].join("|");
    if (hs.portRunKey !== runKey) { hs.portRunKey = runKey; hs.portFilter = openCount > 0 ? "open" : "all"; }
    const filterMode = hs.portFilter === "all" ? "all" : "open";
    const visible = filterMode === "open" ? sorted.filter((p) => String(p.state || "open").toLowerCase() === "open") : sorted;
    const toolbar = el("div", "discover-toolbar-row"), grp = el("div", "port-open-filter-group");
    toolbar.appendChild(el("span", "card-meta tabular-nums", openCount + " open · " + sorted.length + " scanned"));
    grp.setAttribute("role", "group"); grp.setAttribute("aria-label", "Port state filter");
    [["open", "Open (" + openCount + ")"], ["all", "All (" + sorted.length + ")"]].forEach(([mode, lbl]) => {
      const act = filterMode === mode, btn = el("button", "va-tb-btn va-seg-btn" + (act ? " is-active" : ""), lbl);
      btn.type = "button"; btn.setAttribute("data-port-filter", mode); btn.setAttribute("aria-pressed", act ? "true" : "false");
      btn.addEventListener("click", () => { if (hs.portFilter !== mode) { hs.portFilter = mode; renderPortScanLedger(ledgerHost, outcome, opts); } });
      grp.appendChild(btn);
    });
    toolbar.appendChild(grp);
    const rowBanner = (p) => String(p.banner || p.product || p.version || "").trim(), showBanner = visible.some((p) => Boolean(rowBanner(p)));
    const scaleMax = maxScale(visible.map((p) => p.rtt_ms ?? p.latency_ms)), headers = showBanner ? ["Port", "Service", "Proto", "State", "RTT", "Timing", "Banner"] : ["Port", "Service", "Proto", "State", "RTT", "Timing"];
    const frag = document.createDocumentFragment(); frag.appendChild(toolbar);
    if (!visible.length) frag.appendChild(el("p", "va-field-hint", "No open ports found. Switch to All to inspect filtered or closed ports."));
    else frag.appendChild(mountLedgerTable(null, "Port Scan Results", headers, [0, 4, 5], visible, opts, (p) => {
      const st = String(p.state || "open").toLowerCase(), isClosed = st === "closed", titleState = st.charAt(0).toUpperCase() + st.slice(1);
      const rtt = numPos(p.rtt_ms ?? p.latency_ms), proto = String(p.protocol || p.proto || "TCP").toUpperCase(), banner = rowBanner(p);
      const badge = makeQuietStatus(titleState, isClosed ? "muted" : (st === "filtered" ? "warn" : "ok"));
      if (isClosed) badge.classList.add("port-state-closed");
      return {
        rowClass: isClosed ? "port-row-closed" : "",
        inspect: { kind: "port", title: "Port " + p.port + (p.service ? " (" + p.service + ")" : ""), subtitle: d.target || outcome.target || "Target", overviewRows: [["Target", d.target || outcome.target || "—"], ["IP", d.ip || "—"], ["Port", String(p.port)], ["Protocol", proto], ["Service", p.service || "—"], ["State", titleState], ["RTT", fmtMs(rtt)], ["Banner", banner || "—"]], rawData: p, pivotTarget: d.ip || d.target || outcome.target },
        cells: [["Port", String(p.port), "num-cell tabular-nums"], ["Service", p.service || "—"], ["Proto", proto, "tabular-nums"], ["State", badge], ["RTT", makeRttBadge(rtt), "num-cell tabular-nums"]],
        timing: { min: 0, max: rtt, avg: rtt, fromZero: true, scaleMax, showText: false, tone: isClosed ? "muted" : timingTone(rtt, 0, st), colLabel: "Timing" },
        tailCells: showBanner ? [["Banner", makeEllipsisSpan("card-meta", banner || "—", banner || "")]] : undefined
      };
    }));
    ledgerHost.replaceChildren(frag);
    return true;
  }

  function renderDiscoverOrPortLedger(ledgerHost, outcome, opts) {
    const t = outcome && outcome.tool;
    if (t === "mdns_ssdp_discover") return renderDiscoverLedger(ledgerHost, outcome, opts);
    if (t === "subnet_scan") return renderSubnetScanLedger(ledgerHost, outcome, opts);
    return renderPortScanLedger(ledgerHost, outcome, opts);
  }

  const helpers = { $, V, el, toArr, numPos, maxScale, fmtMs, rttTier, makeRttBadge, makeTypeBadge, makeQuietStatus, timingTone, lossNode, appendTimingCell, inspectSpec, makeTableShell, appendCell, appendCells, makeMetaStrip, makeEllipsisSpan, makeClickableRow, mountLedgerTable };
  const api = { renderDiscoverOrPortLedger, renderDiscoverLedger, renderPortScanLedger, renderSubnetScanLedger, setDiscoverFilterQuery, setDiscoverGroupByHost, unescapeDNSSD, helpers };
  globalScope.StudioDiscoverViews = api;
  globalScope.NetUtilsDiscoverViews = api;
  globalScope.renderDiscoverOrPortLedger = renderDiscoverOrPortLedger;
})(typeof window !== "undefined" ? window : globalThis);
