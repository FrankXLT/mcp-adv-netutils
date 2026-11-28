(function (globalScope) {
  "use strict";
  const state = { infoOpts: null, wiredInfo: false, infoData: null };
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
    const td = el("td", "inline-timing-cell"); td.setAttribute("data-label", spec.colLabel || "Timing");
    const wrap = el("div", "inline-timing-wrap"); if (spec.tone) wrap.setAttribute("data-tone", spec.tone);
    const sc = Math.max(1, Number(spec.scaleMax || 10)), min = numPos(spec.min), avg = Math.max(min, numPos(spec.avg)), max = Math.max(avg, numPos(spec.max));
    const xPos = (v) => (2 + Math.min(1, Math.max(0, v / sc)) * 68).toFixed(1), NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg"), mk = (tag, attrs) => { const n = document.createElementNS(NS, tag); Object.keys(attrs).forEach((k) => n.setAttribute(k, String(attrs[k]))); return n; };
    svg.setAttribute("class", "inline-timing-svg"); svg.setAttribute("viewBox", "0 0 72 14"); svg.setAttribute("aria-hidden", "true");
    svg.appendChild(mk("line", { class: "inline-timing-track", x1: 2, y1: 7, x2: 70, y2: 7 }));
    if (max > 0) svg.append(mk("line", { class: "inline-timing-bar", x1: xPos(min), y1: 7, x2: xPos(Math.max(max, min + sc * 0.02)), y2: 7 }), mk("circle", { class: "inline-timing-dot", cx: xPos(avg), cy: 7, r: 2.5 }));
    wrap.appendChild(svg);
    if (spec.showText) wrap.appendChild(el("span", "rtt-badge", spec.text || fmtMs(avg)));
    td.appendChild(wrap);
    return td;
  }
  function appendTimingCell(tr, spec) {
    const vis = V(), node = vis && typeof vis.buildTimingCell === "function" ? vis.buildTimingCell(spec) : buildTimingCellFallback(spec);
    if (node && node.tagName === "TD") tr.appendChild(node); else appendCell(tr, spec.colLabel || "Timing", node, "inline-timing-cell num-cell");
  }
  function classifySubnetLedFallback(dotObj, optRole) {
    const dot = dotObj && typeof dotObj === "object" ? dotObj : {}, role = String(optRole || dot.role || dot.category || "").toLowerCase();
    const ring = role === "gateway" || role === "self" ? role : "", st = String(dot.status || "").toLowerCase();
    if (dot.reachable === false || dot.up === false || dot.alive === false || dot.fault === true || dot.unreachable === true || /fail|down|err|fault|unreachable/.test(st)) return { led: "fault", ring };
    const rtt = Number(dot.rtt_ms), hasRtt = Number.isFinite(rtt) && rtt > 0, occupied = dot.occupied !== undefined ? Boolean(dot.occupied) : Boolean(role || dot.mac || dot.hostname || hasRtt);
    if (!occupied && !role) return { led: "", ring };
    if (/warn|slow/.test(st)) return { led: "warn", ring };
    if (hasRtt) return { led: rtt < 1 ? "teal-4" : rtt <= 15 ? "teal-3" : rtt <= 45 ? "teal-2" : rtt <= 80 ? "teal-1" : "warn", ring };
    return { led: role === "gateway" ? "teal-4" : role === "self" ? "teal-3" : "teal-2", ring };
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
  const makeMetaStrip = (pairs) => { const bar = el("div", "tls-health-strip"); pairs.forEach(([k, v]) => { const sp = el("span", "tls-meta-item"); sp.append(el("strong", "", k + ": "), document.createTextNode(v)); bar.appendChild(sp); }); return bar; };
  const dotInspectSpec = (dot, role, oct, cidr, fullHeight) => ({
    kind: fullHeight ? "lan-device" : "subnet-dot", fullHeight: Boolean(fullHeight), title: dot.hostname || dot.ip, subtitle: [dot.ip, cidr].filter(Boolean).join(" · "),
    overviewRows: [["IP Address", dot.ip], ["Octet", "." + oct], ["Category", dot.category || role || "Active Host"], ["Hostname", dot.hostname || "—"], ["MAC Address", dot.mac || "—"], ["Vendor", dot.vendor || "—"], ["RTT", fmtMs(dot.rtt_ms)]],
    tabs: fullHeight ? [{ id: "general", label: "General", rows: [["IP Address", dot.ip], ["Octet", "." + oct], ["Category", dot.category || role || "Active"], ["Hostname", dot.hostname || "—"], ["Vendor", dot.vendor || "—"]] }] : undefined,
    rawData: dot, pivotTarget: dot.ip, pivotMAC: dot.mac || "", defaultName: dot.hostname || dot.ip
  });
  const makeEllipsisSpan = (cls, text, titleText) => { const sp = el("span", cls ? cls + " cell-host-ellipsis" : "cell-host-ellipsis", text); if (titleText || text) sp.title = String(titleText || text); return sp; };
  function makeClickableRow(onClick) {
    const tr = document.createElement("tr"); tr.tabIndex = 0;
    const go = () => { const host = tr.closest(".tool-ledger-host, table"); if (host) host.querySelectorAll("tr.is-selected").forEach((r) => r.classList.remove("is-selected")); tr.classList.add("is-selected"); onClick(); };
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
  const cidrToSlash24 = (raw) => { const m = String(raw || "").trim().match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\/(\d{1,2})$/); return m && Number(m[2]) <= 24 ? m[1] + ".0/24" : ""; };

  function wireInfoControls() {
    if (state.wiredInfo) return;
    state.wiredInfo = true;
    const refBtn = $("infoRefreshBtn"), sel = $("infoSubnetSelect");
    if (refBtn) refBtn.addEventListener("click", () => { if (state.infoOpts && state.infoOpts.onRefresh) state.infoOpts.onRefresh(sel ? sel.value : ""); });
    if (sel) sel.addEventListener("change", () => { if (state.infoOpts && state.infoOpts.onSubnetChange) state.infoOpts.onSubnetChange(sel.value); });
  }
  function renderInfoPath(strip, d) {
    if (!strip) return;
    const vis = V(); if (vis && typeof vis.renderVectorPathSchematic === "function") return vis.renderVectorPathSchematic(strip, d, fmtMs);
    const host = d.host || {}, gw = d.default_gateway || {}, wan = d.wan || {}, dns = toArr(d.dns_servers);
    const addNode = (lbl, val, extra) => { const box = el("div", "info-path-node"); box.append(el("span", "info-path-label", lbl), el("span", "info-path-val", val)); if (extra) box.appendChild(extra); return box; };
    const gwExtra = gw.reachable && gw.rtt_ms > 0 ? makeRttBadge(gw.rtt_ms) : null, wanSub = wan.asn || wan.org ? el("span", "card-meta", [wan.asn, wan.org].filter(Boolean).join(" ")) : null;
    strip.replaceChildren(addNode("Host", [host.hostname || "localhost", [host.os, host.arch].filter(Boolean).join("/")].filter(Boolean).join(" · ")), el("span", "info-path-arrow", "→"), addNode("Default Gateway", [gw.ip || "none", gw.interface].filter(Boolean).join(" · "), gwExtra), el("span", "info-path-arrow", "→"), addNode("DNS Resolvers", dns.join(", ") || "System"), el("span", "info-path-arrow", "→"), addNode("Public WAN", wan.skipped ? "Lookup skipped" : (wan.public_ip || "Unavailable"), wanSub));
  }
  function renderInfoProbes(host, dOrProbes) {
    if (!host) return;
    const vis = V(); if (vis && typeof vis.renderQuietProbes === "function") return vis.renderQuietProbes(host, dOrProbes);
    const probes = Array.isArray(dOrProbes) ? dOrProbes : toArr(dOrProbes && dOrProbes.quick_probes);
    if (!probes.length) { host.replaceChildren(el("p", "va-field-hint", "Quick reachability checks unavailable or skipped.")); return; }
    const frag = document.createDocumentFragment();
    probes.forEach((p) => {
      const ok = /reach|ok|up/i.test(String(p.status || "")), val = p.rtt_ms > 0 ? fmtMs(p.rtt_ms) : (p.status || "—");
      const item = el("span", "quiet-pulse-item", (p.label || p.target || "Probe") + " · " + val);
      item.setAttribute("data-state", ok ? (p.rtt_ms > 80 ? "warn" : "ok") : "fault");
      item.title = [p.target, p.detail || p.status].filter(Boolean).join(" · ");
      frag.appendChild(item);
    });
    host.replaceChildren(frag);
  }
  function buildSubnetDotsFrag(s24, onActivate) {
    const activeMap = new Map(), frag = document.createDocumentFragment(), vis = V(), bm = String(s24.cidr || "").match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\./), base = bm ? bm[1] + "." : "";
    toArr(s24.active_hosts).forEach((h) => activeMap.set(Number(h.octet), h));
    for (let oct = 0; oct < 256; oct += 1) {
      const dot = activeMap.get(oct), cell = el("div", "subnet-dot");
      cell.setAttribute("role", "gridcell"); cell.tabIndex = oct === (s24.self_octet != null ? Number(s24.self_octet) : 1) ? 0 : -1;
      const role = (oct === s24.gateway_octet || (dot && /gateway/i.test(dot.category || ""))) ? "gateway"
        : (oct === s24.self_octet || (dot && /self/i.test(dot.category || ""))) ? "self"
        : (dot && /server|nas|router|infra/i.test(dot.category || "")) ? "server"
        : (dot && /laa|virtual|container|vm|docker|routed/i.test(dot.category || "")) ? "routed" : (dot ? "iot" : "");
      const cls = (vis && typeof vis.classifySubnetLed === "function" ? vis.classifySubnetLed(dot, role, oct, s24) : null) || classifySubnetLedFallback(dot, role);
      if (cls.led) cell.dataset.led = cls.led; else delete cell.dataset.led;
      if (cls.ring) cell.dataset.ring = cls.ring; else delete cell.dataset.ring;
      const ip = (dot && dot.ip) || (base ? base + oct : "." + oct), roleLbl = role === "gateway" ? "Gateway" : role === "self" ? "This Host" : role === "server" ? "Server" : role === "routed" ? "Routed / Virtual" : dot ? "Host" : "Available";
      const lbl = dot ? ["." + oct + " (" + ip + ")", dot.hostname, roleLbl, dot.rtt_ms > 0 ? fmtMs(dot.rtt_ms) : ""].filter(Boolean).join(" · ") : ("." + oct + " (" + ip + ") — Available");
      cell.setAttribute("aria-label", lbl); cell.title = lbl;
      if (dot && onActivate) { const go = () => onActivate(dot, role, oct); cell.addEventListener("click", go); cell.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); go(); } }); }
      frag.appendChild(cell);
    }
    return frag;
  }
  function bindSubnetGridNav(grid) {
    if (!grid || grid.dataset.gridNavBound) return;
    grid.dataset.gridNavBound = "1";
    grid.addEventListener("keydown", (ev) => {
      const cells = Array.from(grid.children), cur = ev.target.closest(".subnet-dot"), idx = cur ? cells.indexOf(cur) : -1;
      const delta = ev.key === "ArrowRight" ? 1 : ev.key === "ArrowLeft" ? -1 : ev.key === "ArrowDown" ? 32 : ev.key === "ArrowUp" ? -32 : 0;
      if (!delta || idx < 0 || idx + delta < 0 || idx + delta >= cells.length) return;
      ev.preventDefault(); cur.tabIndex = -1; cells[idx + delta].tabIndex = 0; cells[idx + delta].focus();
    });
  }
  function renderSubnetMatrix(d, opts) {
    const sel = $("infoSubnetSelect"), grid = $("infoSubnetGrid"), s24 = d.subnet_24 || {}, cidrs = [];
    if (s24.cidr) cidrs.push(s24.cidr);
    toArr(d.interfaces).forEach((ifc) => toArr(ifc.cidrs).concat(ifc.primary_cidr ? [ifc.primary_cidr] : []).forEach((c) => { const n = cidrToSlash24(c); if (n && !cidrs.includes(n)) cidrs.push(n); }));
    if (sel) {
      const sf = document.createDocumentFragment();
      (cidrs.length ? cidrs : ["192.0.2.0/24"]).forEach((c) => { const o = document.createElement("option"); o.value = c; o.textContent = c; sf.appendChild(o); });
      sel.replaceChildren(sf); if (s24.cidr) sel.value = s24.cidr;
    }
    if (!grid) return;
    bindSubnetGridNav(grid);
    grid.replaceChildren(buildSubnetDotsFrag(s24, (dot, role, oct) => {
      if (opts && typeof opts.onSelectDot === "function") opts.onSelectDot(dot, s24);
      inspectSpec(dotInspectSpec(dot, role, oct, s24.cidr, false), opts);
    }));
  }
  function renderInfoDashboard(outcomeOrData, opts) {
    const d = (outcomeOrData && outcomeOrData.data && !outcomeOrData.host) ? outcomeOrData.data : (outcomeOrData || {});
    state.infoOpts = opts || state.infoOpts; state.infoData = d; wireInfoControls();
    renderInfoPath($("infoPathStrip"), d); renderInfoProbes($("infoQuickProbes"), d); renderSubnetMatrix(d, state.infoOpts);
    const ifcWrap = $("infoInterfacesWrap"); if (!ifcWrap) return;
    const ifcs = toArr(d.interfaces), dns = toArr(d.dns_servers), hdr = el("div", "card-header-row");
    hdr.append(el("h2", "card-title", "Interfaces & DNS"), el("span", "card-meta tabular-nums", [ifcs.length + " interfaces", dns.length ? "DNS: " + dns.join(", ") : ""].filter(Boolean).join(" · ")));
    ifcWrap.classList.add("hairline-section");
    const tbl = mountLedgerTable(null, "Network Interfaces", ["Interface", "Status", "IP / CIDR", "MAC", "MTU"], [4], ifcs, state.infoOpts, (ifc) => ({
      inspect: { kind: "interface", title: "Interface " + (ifc.name || "—"), subtitle: ifc.primary_cidr || ifc.primary_ipv4 || "Local NIC", overviewRows: [["Interface", ifc.name], ["Status", ifc.up ? "Up" : "Down"], ["Primary IPv4", ifc.primary_ipv4 || "—"], ["Primary CIDR", ifc.primary_cidr || "—"], ["MAC Address", ifc.mac || "—"], ["MTU", String(ifc.mtu || 0)], ["All CIDRs", toArr(ifc.cidrs).join(", ") || "—"]], rawData: ifc, pivotCIDR: ifc.primary_cidr || "" },
      cells: [["Interface", ifc.name || "—"], ["Status", makeQuietStatus(ifc.up ? "Up" : "Down", ifc.up ? "ok" : "fault")], ["IP / CIDR", ifc.primary_cidr || toArr(ifc.cidrs).join(", ") || "—", "tabular-nums"], ["MAC", ifc.mac || "—", "tabular-nums"], ["MTU", String(ifc.mtu || "—"), "num-cell tabular-nums"]]
    }));
    ifcWrap.replaceChildren(hdr, tbl);
  }

  function renderTraceLedger(ledgerHost, outcome, opts) {
    const d = outcome.data || {}, hops = toArr(d.hops).length ? toArr(d.hops) : (d.mtr && toArr(d.mtr.hops).length ? toArr(d.mtr.hops) : toArr(d.traceroute && d.traceroute.hops));
    if (!hops.length) return false;
    const isSilent = (h) => Boolean(h.silent) || Boolean(h.timed_out) || !h.ip || h.ip === "*" || (Number(h.loss_pct || 0) >= 100 && !(Number(h.avg_ms ?? h.avg_rtt_ms ?? 0) > 0));
    const allRtts = hops.flatMap((h) => [h.best_ms, h.avg_ms, h.avg_rtt_ms, h.worst_ms, ...toArr(h.rtt_ms), ...toArr(h.responders).flatMap((r) => [r.avg_rtt_ms, r.avg_ms, ...toArr(r.probe_rtts)])]);
    const scaleMax = maxScale(allRtts), tbody = document.createElement("tbody");
    for (let i = 0; i < hops.length; i += 1) {
      if (isSilent(hops[i])) {
        let j = i; while (j + 1 < hops.length && isSilent(hops[j + 1])) j += 1;
        const hiddenRows = [], cnt = j - i + 1, h1 = hops[i].hop ?? (i + 1), h2 = hops[j].hop ?? (j + 1);
        const toggleRow = el("tr", "hop-silent-row"), td = document.createElement("td"), btn = el("button", "va-btn va-btn-ghost va-btn-xs", cnt + (cnt === 1 ? " silent transit hop (" + h1 + ")" : " silent transit hops (" + h1 + "–" + h2 + ")") + " — Expand");
        td.colSpan = 8; btn.type = "button"; btn.setAttribute("aria-expanded", "false"); td.appendChild(btn); toggleRow.appendChild(td); tbody.appendChild(toggleRow);
        for (let k = i; k <= j; k += 1) {
          const sh = hops[k], sr = el("tr", "hop-silent-row"); sr.hidden = true;
          appendCells(sr, [["Hop", String(sh.hop ?? (k + 1)), "tabular-nums"], ["Host / IP", el("span", "card-meta", "*")], ["P1", el("span", "card-meta tabular-nums", "*"), "num-cell"], ["P2", el("span", "card-meta tabular-nums", "*"), "num-cell"], ["P3", el("span", "card-meta tabular-nums", "*"), "num-cell"], ["Avg", el("span", "card-meta tabular-nums", "—"), "num-cell"], ["Loss", el("span", "card-meta tabular-nums", "100%"), "num-cell"]]);
          appendTimingCell(sr, { min: 0, avg: 0, max: 0, scaleMax, showText: false, tone: "muted", colLabel: "Timing" });
          hiddenRows.push(sr); tbody.appendChild(sr);
        }
        btn.addEventListener("click", () => { const open = btn.getAttribute("aria-expanded") !== "true"; btn.setAttribute("aria-expanded", open ? "true" : "false"); btn.textContent = cnt + (cnt === 1 ? " silent transit hop (" + h1 + ")" : " silent transit hops (" + h1 + "–" + h2 + ")") + (open ? " — Collapse" : " — Expand"); hiddenRows.forEach((r) => { r.hidden = !open; }); });
        i = j; continue;
      }
      const h = hops[i], resps = toArr(h.responders).length ? toArr(h.responders) : [{ ip: h.ip, hostname: h.hostname, probe_rtts: h.rtt_ms, avg_rtt_ms: h.avg_rtt_ms ?? h.avg_ms }];
      resps.forEach((resp, rIdx) => {
        const samples = toArr(resp.probe_rtts).length ? toArr(resp.probe_rtts) : toArr(h.rtt_ms), valid = samples.map(numPos).filter((v) => v > 0);
        const avg = numPos(resp.avg_rtt_ms ?? resp.avg_ms ?? h.avg_rtt_ms ?? h.avg_ms) || (valid.length ? valid.reduce((a, b) => a + b, 0) / valid.length : 0);
        const probes = toArr(h.probes), loss = h.loss_pct != null ? Number(h.loss_pct) : (probes.length ? Math.round(100 * probes.filter((p) => p && p.timed_out).length / probes.length) : (h.timed_out ? 100 : 0));
        const rawMin = resps.length > 1 && valid.length ? Math.min(...valid) : (numPos(h.best_ms) || (valid.length ? Math.min(...valid) : avg));
        const rawMax = resps.length > 1 && valid.length ? Math.max(...valid) : (numPos(h.worst_ms) || (valid.length ? Math.max(...valid) : avg));
        const min = Math.min(rawMin || avg, avg || rawMin), max = Math.max(rawMax || avg, avg || rawMax), hopTone = timingTone(avg, loss, "");
        const probeTxt = [0, 1, 2].map((p) => (Number(samples[p]) > 0 ? fmtMs(samples[p]) : ((probes[p] && probes[p].timed_out) ? "*" : "—"))).join(" · ");
        const tr = makeClickableRow(() => inspectSpec({
          kind: "hop", title: "Hop " + (h.hop ?? (i + 1)) + " — " + (resp.ip || h.ip), subtitle: resp.hostname || h.hostname || h.segment || "Router Hop",
          overviewRows: [["Hop", String(h.hop ?? (i + 1))], ["IP Address", resp.ip || h.ip || "—"], ["Hostname", resp.hostname || h.hostname || "—"], ["Probes (P1–P3)", probeTxt], ["Average RTT", fmtMs(avg)], ["Loss %", loss.toFixed(1) + "%"], ["Segment", h.segment || "—"]],
          detailRows: [["ECMP Responders", resps.map((x) => x.ip).filter(Boolean).join(", ") || "Single"], ["Probe Samples", probeTxt], ["Best / Worst", [fmtMs(min), fmtMs(max)].join(" / ")], ["Jitter", fmtMs(h.stdev_ms)]],
          rawData: resps.length > 1 ? { hop: h, responder: resp } : h, pivotTarget: resp.ip || h.ip, defaultName: resp.hostname || resp.ip || h.ip
        }, opts));
        if (rIdx > 0) tr.className = "trace-ecmp-row";
        const hopNode = document.createDocumentFragment(); hopNode.appendChild(document.createTextNode(rIdx === 0 ? String(h.hop ?? (i + 1)) : "↳"));
        if (rIdx === 0 && resps.length > 1) hopNode.appendChild(makeTypeBadge("ECMP"));
        const addrNode = el("div", "dest-name-cell"), ipText = resp.ip || h.ip || "—", hostText = resp.hostname || h.hostname || "";
        addrNode.appendChild(makeEllipsisSpan("tabular-nums", ipText, [ipText, hostText].filter(Boolean).join(" · ")));
        if (hostText) addrNode.appendChild(makeEllipsisSpan("dest-sub", hostText, hostText));
        appendCell(tr, "Hop", hopNode, "tabular-nums"); appendCell(tr, "Host / IP", addrNode);
        for (let p = 0; p < 3; p += 1) {
          const pv = samples[p], pTimeout = (probes[p] && probes[p].timed_out) || (resps.length === 1 && samples.length > p && !(Number(pv) > 0) && loss > 0);
          appendCell(tr, "P" + (p + 1), Number(pv) > 0 ? makeRttBadge(pv) : el("span", "card-meta tabular-nums", pTimeout ? "*" : "—"), "num-cell tabular-nums");
        }
        appendCells(tr, [["Avg", makeRttBadge(avg), "num-cell tabular-nums"], ["Loss", lossNode(loss), "num-cell tabular-nums"]]);
        appendTimingCell(tr, { min, avg, max, scaleMax, showText: false, tone: hopTone, colLabel: "Timing" });
        tbody.appendChild(tr);
      });
    }
    const shell = makeTableShell("Hop-by-Hop Route Ledger", ["Hop", "Host / IP", "P1", "P2", "P3", "Avg", "Loss", "Timing"], tbody, [2, 3, 4, 5, 6, 7]);
    shell.querySelector("table").classList.add("trace-ledger-table"); ledgerHost.replaceChildren(shell);
    return true;
  }

  function renderDnsLedger(ledgerHost, outcome, opts) {
    const d = outcome.data || {}, answers = toArr(d.answer), timings = toArr(d.record_timings);
    if (!answers.length && !timings.length) return false;
    const insp = globalScope.NetUtilsInspector, timingMap = new Map(), fmtTtl = (s) => (insp && typeof insp.formatHumanTTL === "function" ? insp.formatHumanTTL(s) : (String(s ?? 0) + "s"));
    timings.forEach((rt) => { const k = String(rt.type_name || rt.type || "").toUpperCase(); if (k) timingMap.set(k, numPos(rt.rtt_ms ?? rt.duration_ms ?? rt.query_time_ms)); });
    const fallbackMs = numPos(d.query_time_ms ?? d.query_duration_ms ?? outcome.duration_ms), scaleMax = maxScale([...timingMap.values(), fallbackMs]);
    const metaBar = makeMetaStrip([["Resolver", d.resolver || "System"], ["Query Time", fmtMs(fallbackMs)], ["Answers", String(answers.length)], ["DNSSEC", d.authenticatedData ? "Authenticated" : "Unsigned"]]);
    const tbl = answers.length ? mountLedgerTable(null, "DNS Answers", ["Type", "Name", "Answer", "TTL", "Timing"], [3, 4], answers, opts, (ans) => {
      const typ = String(ans.typeName || ans.type || "A").toUpperCase(), ttlTxt = fmtTtl(ans.TTL), soa = ans.parsed_soa || null;
      const tMs = timingMap.has(typ) ? timingMap.get(typ) : fallbackMs, recName = ans.name || outcome.target || "—", recAns = ans.data || "—";
      const det = [["Raw Record", ans.raw_text || ans.data || "—"], ["TTL", ttlTxt], ["Query Timing", fmtMs(tMs)], ["Resolver", d.resolver || "System"]];
      if (soa) det.unshift(["Primary NS", soa.primary_ns || soa.mname || "—"], ["Admin Email", soa.admin_email || soa.rname || "—"], ["Serial", String(soa.serial ?? "—")], ["Refresh / Retry", fmtTtl(soa.refresh) + " / " + fmtTtl(soa.retry)], ["Expire / Minimum", fmtTtl(soa.expire) + " / " + fmtTtl(soa.minimum ?? soa.min_ttl)]);
      return {
        inspect: { kind: "dns-record", title: typ + " · " + recName, subtitle: ans.data || "DNS Record", overviewRows: [["Type", typ], ["Name", recName], ["Answer", recAns], ["TTL", ttlTxt], ["Timing", fmtMs(tMs)]], detailRows: det, rawData: ans, pivotTarget: ((typ === "A" || typ === "AAAA") ? ans.data : "") || ans.name || outcome.target, defaultName: recName },
        cells: [["Type", makeTypeBadge(typ)], ["Name", makeEllipsisSpan("", recName, recName)], ["Answer", makeEllipsisSpan("tabular-nums", recAns, recAns)], ["TTL", ttlTxt, "num-cell tabular-nums"]],
        timing: { min: tMs, max: tMs, avg: tMs, scaleMax, showText: true, text: fmtMs(tMs), tone: tMs > 80 ? "warn" : "", colLabel: "Timing" }
      };
    }) : el("p", "va-field-hint", "No answer records returned.");
    ledgerHost.replaceChildren(metaBar, tbl);
    return true;
  }

  function renderMultiPingLedger(ledgerHost, outcome, opts) {
    const d = outcome.data || {}, raw = toArr(d.stages).length ? toArr(d.stages) : toArr(d.results).length ? toArr(d.results) : toArr(d.targets).length ? toArr(d.targets) : toArr(d.hops).length ? toArr(d.hops) : toArr(outcome.whiskers);
    if (!raw.length) return false;
    const rows = raw.map((it, idx) => {
      const avg = numPos(it.avg_rtt_ms ?? it.avg_ms ?? it.avgMs ?? it.avg ?? it.rtt_ms), min = numPos(it.min_rtt_ms ?? it.min_ms ?? it.minMs ?? it.min) || avg, max = Math.max(avg, numPos(it.max_rtt_ms ?? it.max_ms ?? it.maxMs ?? it.max) || avg);
      const loss = Number(it.loss_pct ?? it.packet_loss_percent ?? it.lossPct ?? it.loss ?? 0), stage = it.stage || it.segment || it.label || it.name || ("Stage " + (idx + 1));
      const host = it.host || it.hostname || it.address || it.ip || it.target || (it.label && it.label !== stage ? it.label : "") || "—";
      return { it, stage, host, min: Math.min(min, avg || min), avg, max, loss, tone: timingTone(avg, loss, it.status) };
    });
    const scaleMax = maxScale(rows.map((r) => r.max));
    mountLedgerTable(ledgerHost, "Multi-Point Ping Stages", ["Stage", "Host", "Min", "Avg", "Max", "Loss", "Timing"], [2, 3, 4, 5, 6], rows, opts, (r) => ({
      inspect: { kind: "ping-stage", title: r.stage, subtitle: r.host, overviewRows: [["Stage", r.stage], ["Host", r.host], ["Min", fmtMs(r.min)], ["Avg", fmtMs(r.avg)], ["Max", fmtMs(r.max)], ["Loss", r.loss.toFixed(1) + "%"]], detailRows: [["Probe Mode", r.it.probe_mode || "ICMP"], ["Status", r.it.status || "OK"], ["Detail", r.it.detail || "—"], ["ARP MAC", r.it.arp_mac || "—"]], rawData: r.it, pivotTarget: /\d+\.\d+\.\d+\.\d+|[a-z0-9.-]+\.[a-z]{2,}/i.test(r.host) ? r.host : (outcome.target || ""), defaultName: r.stage },
      cells: [["Stage", makeEllipsisSpan("", r.stage, r.stage)], ["Host", makeEllipsisSpan("tabular-nums", r.host, r.host)], ["Min", makeRttBadge(r.min), "num-cell tabular-nums"], ["Avg", makeRttBadge(r.avg), "num-cell tabular-nums"], ["Max", makeRttBadge(r.max), "num-cell tabular-nums"], ["Loss", lossNode(r.loss), "num-cell tabular-nums"]],
      timing: { min: r.min, avg: r.avg, max: r.max, scaleMax, showText: false, tone: r.tone, colLabel: "Timing" }
    }));
    return true;
  }

  function hostSegment(h) { const s = String(h && h.segment || "").toLowerCase(); return (s === "laa" || (h && h.is_laa)) ? "laa" : (s === "routed" ? "routed" : "uaa"); }
  function collectLanHosts(outcome) {
    const inv = outcome.lan_inventory || {}, d = outcome.data || {};
    if (toArr(inv.physical).length || toArr(inv.virtual).length) return toArr(inv.physical).concat(toArr(inv.virtual));
    if (toArr(d.devices).length) return toArr(d.devices);
    if (toArr(d.hosts).length) return toArr(d.hosts);
    if (toArr(d.neighbors).length) return toArr(d.neighbors);
    return toArr(d.physical_uaa).concat(toArr(d.virtual_laa).map((v) => Object.assign({}, v, { segment: "laa" })));
  }
  function lanInspectSpec(h, opts, insp) {
    const seg = hostSegment(h), svcs = toArr(h.services), openP = toArr(h.open_ports), refP = toArr(h.refused_ports);
    return {
      kind: "lan-device", fullHeight: true, title: h.friendly_name || h.hostname || h.netbios_name || h.ip, subtitle: [h.ip, h.mac, h.vendor].filter(Boolean).join(" · "),
      tabs: [
        { id: "general", label: "General", rows: [["IP Address", h.ip], ["Hostname", h.hostname || "—"], ["NetBIOS Name", h.netbios_name || "—"], ["Workgroup", h.workgroup || "—"], ["Friendly Name", h.friendly_name || "—"], ["Manufacturer", h.manufacturer || h.vendor || "—"], ["Model Name", h.model_name || "—"], ["First Seen", insp ? insp.formatUnixTS(h.first_seen) : "—"], ["Last Seen", insp ? insp.formatUnixTS(h.last_seen) : "—"]] },
        { id: "network", label: "Networking", rows: [["MAC Address", h.mac || "—"], ["Vendor", h.vendor || "—"], ["Segment", seg === "laa" ? "Virtual MAC (Docker / VM)" : seg === "routed" ? "Cross-VLAN / Routed" : "Physical Hardware"], ["Interface", h.interface || "—"], ["RTT", fmtMs(h.rtt_ms)], ["Liveness Via", h.liveness_via || "—"], ["Open Ports", openP.join(", ") || "None"], ["Refused Ports", refP.join(", ") || "None"]] },
        { id: "services", label: "Services", rows: h.presentation_url ? [["Presentation URL", h.presentation_url]] : [], services: svcs }
      ],
      rawData: h, pivotTarget: h.ip, pivotMAC: seg === "uaa" && h.mac ? h.mac : "", defaultName: h.friendly_name || h.hostname || h.ip
    };
  }
  function renderLanLedger(ledgerHost, outcome, opts) {
    const rawHosts = collectLanHosts(outcome), lanState = (opts && opts.lanState) || {};
    const q = String(lanState.query || "").trim().toLowerCase(), segFilter = String(lanState.segment || "all").toLowerCase(), diff = lanState.snapshotDiff || outcome.snapshot_diff;
    const diffBlob = diff ? [].concat(diff.added || [], diff.removed || [], diff.changed || []).map((x) => (typeof x === "string" ? x : JSON.stringify(x || ""))).join(" ").toLowerCase() : "";
    const filtered = rawHosts.filter((h) => {
      const seg = hostSegment(h);
      if ((segFilter === "uaa" || segFilter === "laa" || segFilter === "routed") && seg !== segFilter) return false;
      if (segFilter === "changed" && (!diffBlob || !([h.ip, h.mac, h.hostname].some((v) => v && diffBlob.includes(String(v).toLowerCase()))))) return false;
      return !q || [h.ip, h.hostname, h.netbios_name, h.mac, h.vendor, h.friendly_name, h.model_name].filter(Boolean).join(" ").toLowerCase().includes(q);
    });
    if ($("lanEmptyState")) $("lanEmptyState").hidden = !(rawHosts.length > 0 && filtered.length === 0);
    const groups = [["uaa", "Physical Hardware", filtered.filter((h) => hostSegment(h) === "uaa")], ["routed", "Routed Hosts", filtered.filter((h) => hostSegment(h) === "routed")], ["laa", "Containers & VMs", filtered.filter((h) => hostSegment(h) === "laa")]].filter((g) => g[2].length > 0);
    if (!groups.length && !rawHosts.length) return false;
    const insp = globalScope.NetUtilsInspector, scaleMax = maxScale(filtered.map((h) => h.rtt_ms)), frag = document.createDocumentFragment();
    groups.forEach(([, title, list]) => {
      const sec = el("div", "lan-group-section hairline-section"), hdr = el("div", "lan-group-header card-header-row");
      hdr.append(el("h3", "va-kicker", title), el("span", "card-meta tabular-nums", list.length + (list.length === 1 ? " device" : " devices")));
      const tbl = mountLedgerTable(null, title, ["IP", "Device", "MAC / Vendor", "RTT", "Timing", "Ports & Services"], [3, 4], list, opts, (h) => {
        const seg = hostSegment(h), svcs = toArr(h.services), openP = toArr(h.open_ports), refP = toArr(h.refused_ports), rtt = numPos(h.rtt_ms);
        const nameCell = el("div", "dest-name-cell"), dName = h.hostname || h.friendly_name || h.netbios_name || "—", dSub = h.netbios_name && h.hostname && h.netbios_name !== h.hostname ? "NetBIOS: " + h.netbios_name : (h.model_name || "");
        nameCell.appendChild(makeEllipsisSpan("", dName, [dName, dSub].filter(Boolean).join(" · "))); if (dSub) nameCell.appendChild(makeEllipsisSpan("dest-sub", dSub, dSub));
        const macCell = el("div", "dest-name-cell"), vendorTxt = h.vendor || (seg === "laa" ? "Virtual MAC (Docker / VM)" : "—");
        macCell.append(makeEllipsisSpan("tabular-nums", h.mac || "—", h.mac || ""), makeEllipsisSpan("dest-sub", vendorTxt, vendorTxt));
        const svcCnt = h.service_count || svcs.length, portParts = [];
        if (openP.length) portParts.push(openP.slice(0, 3).join(", ") + (openP.length > 3 ? " …" : "")); else if (refP.length) portParts.push(refP.length + " RST");
        if (svcCnt) portParts.push(svcCnt + " svc");
        const portTxt = portParts.join(" · ") || h.liveness_via || "—";
        const portNode = openP.length ? makeQuietStatus(portTxt, "ok") : makeEllipsisSpan("card-meta tabular-nums", portTxt, portTxt);
        if (openP.length) portNode.title = "Open: " + openP.join(", ") + (svcCnt ? " · " + svcCnt + " svc" : "");
        return {
          inspect: lanInspectSpec(h, opts, insp),
          cells: [["IP", h.ip || "—", "tabular-nums"], ["Device", nameCell], ["MAC / Vendor", macCell], ["RTT", makeRttBadge(rtt), "num-cell tabular-nums"]],
          timing: { min: rtt, max: rtt, avg: rtt, scaleMax, showText: false, tone: timingTone(rtt, 0, ""), colLabel: "Timing" },
          tailCells: [["Ports & Services", portNode]]
        };
      });
      sec.append(hdr, tbl); frag.appendChild(sec);
    });
    ledgerHost.replaceChildren(frag);
    return true;
  }

  function renderLanVisualPanel(wrapEl, outcome, opts) {
    if (!wrapEl) return;
    const hosts = collectLanHosts(outcome), d = (outcome && outcome.data) || {}, infoS24 = opts && opts.infoData && opts.infoData.subnet_24 ? opts.infoData.subnet_24 : {};
    const insp = globalScope.NetUtilsInspector, baseMatch = String((hosts[0] && hosts[0].ip) || "").match(/^(\d+\.\d+\.\d+)\./), cidr = d.cidr || d.subnet || infoS24.cidr || (baseMatch ? baseMatch[1] + ".0/24" : "Local /24");
    const netPrefix = (cidr.match(/^(\d+\.\d+\.\d+)\./) || [])[1] || "", sameNet = Boolean(infoS24.cidr && cidr === infoS24.cidr);
    const hostByOctet = new Map(), activeHosts = sameNet ? toArr(infoS24.active_hosts).slice() : [], counts = { uaa: 0, routed: 0, laa: 0 };
    hosts.forEach((h) => {
      const seg = hostSegment(h); counts[seg] = (counts[seg] || 0) + 1;
      if (netPrefix && !String(h.ip || "").startsWith(netPrefix + ".")) return;
      const m = String(h.ip || "").match(/\.(\d+)$/); if (!m) return;
      const oct = Number(m[1]), entry = Object.assign({}, h, { octet: oct, category: seg === "laa" ? "laa" : (seg === "routed" ? "routed" : (sameNet && oct === infoS24.gateway_octet ? "gateway" : "server")) });
      hostByOctet.set(oct, entry); if (!activeHosts.some((x) => Number(x.octet) === oct)) activeHosts.push(entry);
    });
    const grid = el("div", "subnet-grid"), gridS24 = Object.assign({}, sameNet ? infoS24 : {}, { cidr, active_hosts: activeHosts });
    grid.setAttribute("role", "grid"); grid.setAttribute("aria-label", "Discovered subnet occupancy grid"); bindSubnetGridNav(grid);
    grid.appendChild(buildSubnetDotsFrag(gridS24, (dot, role, oct) => { const lh = hostByOctet.get(oct) || dot; inspectSpec(lh.mac || lh.open_ports ? lanInspectSpec(lh, opts, insp) : dotInspectSpec(lh, role, oct, cidr, true), opts); }));
    wrapEl.replaceChildren(el("h3", "chart-title", "Subnet Occupancy Grid (" + cidr + ")"), makeMetaStrip([["Hosts", String(hosts.length)], ["Physical", String(counts.uaa)], ["Routed", String(counts.routed)], ["Virtual", String(counts.laa)]]), grid, el("p", "va-field-hint", "Click any device row or active dot to inspect ports and services."));
  }

  function renderIpCalcLedger(ledgerHost, outcome, opts) {
    const d = outcome.data || {};
    if (!d.canonical_cidr && !d.supernet) return false;
    const frag = document.createDocumentFragment(), facts = el("dl", "facts-grid");
    [["Canonical CIDR", d.canonical_cidr], ["Network", d.network_address], ["Broadcast", d.broadcast_address || "N/A"], ["Netmask / Wildcard", [d.netmask, d.wildcard_mask].filter(Boolean).join(" / ")], ["Usable Range", [d.first_usable, d.last_usable].filter(Boolean).join(" – ")], ["Usable / Total", [d.usable_hosts, d.total_addresses].filter(Boolean).join(" / ")], ["Scope / Class", [d.scope, d.ip_class].filter(Boolean).join(" · ")], ["Reverse DNS", d.reverse_dns_zone]]
      .forEach(([k, v]) => { const item = el("div", "fact-item"); item.append(el("dt", "", k), el("dd", "", v || "—")); facts.appendChild(item); });
    frag.appendChild(facts);
    const subnets = toArr(d.subnets);
    if (subnets.length) {
      const bar = el("div", "ip-split-bar"); bar.setAttribute("aria-label", "Child subnet allocation");
      subnets.slice(0, 16).forEach((s, idx) => { const seg = el("div", "ip-split-seg"), pct = Number(s.pct_of_parent || (100 / subnets.length)); seg.setAttribute("data-seg", String((idx % 4) + 1)); seg.style.setProperty("--share-pct", pct.toFixed(2) + "%"); seg.style.flexGrow = String(Math.max(1, pct)); seg.title = s.cidr + " (" + pct.toFixed(1) + "%)"; bar.appendChild(seg); });
      frag.append(bar, mountLedgerTable(null, "Child Subnets", ["#", "CIDR", "Range", "Hosts", "Share"], [0, 3, 4], subnets, opts, (s) => ({
        inspect: { kind: "subnet-child", title: s.cidr, subtitle: "Child #" + s.index + " of " + d.canonical_cidr, overviewRows: [["CIDR", s.cidr], ["Network", s.network], ["Broadcast", s.broadcast || "N/A"], ["Usable Range", s.first_usable + " – " + s.last_usable], ["Usable Hosts", s.usable_hosts], ["Share", Number(s.pct_of_parent || 0).toFixed(1) + "%"]], rawData: s, pivotCIDR: s.cidr, defaultName: s.cidr },
        cells: [["#", "#" + s.index, "num-cell tabular-nums"], ["CIDR", s.cidr, "tabular-nums"], ["Range", s.first_usable + " – " + s.last_usable, "tabular-nums"], ["Hosts", s.usable_hosts, "num-cell tabular-nums"], ["Share", Number(s.pct_of_parent || 0).toFixed(1) + "%", "num-cell tabular-nums"]]
      })));
    }
    if (d.supernet) { const sn = d.supernet; frag.appendChild(makeMetaStrip([["Supernet", sn.summary_cidr || "—"], ["Covered", Number(sn.covered_pct || 0).toFixed(1) + "%"], ["Contiguous", sn.contiguous_exact ? "Exact" : "Supernet"], ["Inputs", toArr(sn.inputs).join(", ") || "—"]])); }
    ledgerHost.replaceChildren(frag);
    return true;
  }

  function renderDiscoverOrPortLedger(ledgerHost, outcome, opts) {
    const d = outcome.data || {};
    if (outcome.tool === "mdns_ssdp_discover") {
      const svcs = toArr(d.services); if (!svcs.length) return false;
      mountLedgerTable(ledgerHost, "Discovered Services", ["Protocol", "Service", "Host / Model", "Endpoint"], [3], svcs, opts, (s) => {
        const svcName = s.friendly_name || s.name || s.service_type || "—", hostModel = [s.host, s.model_name].filter(Boolean).join(" · ") || "—", proto = String(s.protocol || "SVC").toUpperCase();
        return {
          inspect: { kind: "service", title: svcName, subtitle: [proto, s.ip, s.port].filter(Boolean).join(" · "), overviewRows: [["Protocol", proto], ["Name", s.name || "—"], ["Service Type", s.service_type || "—"], ["Host / IP", [s.host, s.ip].filter(Boolean).join(" · ") || "—"], ["Port", s.port ? String(s.port) : "—"]], detailRows: [["Friendly Name", s.friendly_name || "—"], ["Manufacturer", s.manufacturer || "—"], ["Model", s.model_name || "—"], ["Server", s.server || "—"], ["Location", s.location || "—"], ["Presentation URL", s.presentation_url || "—"], ["Info", s.info || "—"]], rawData: s, pivotTarget: s.ip || s.host || "", defaultName: s.friendly_name || s.name || s.ip },
          cells: [["Protocol", makeQuietStatus(proto, "ok")], ["Service", makeEllipsisSpan("", svcName, svcName)], ["Host / Model", makeEllipsisSpan("", hostModel, hostModel)], ["Endpoint", [s.ip, s.port ? String(s.port) : ""].filter(Boolean).join(":") || "—", "num-cell tabular-nums"]]
        };
      });
      return true;
    }
    if (outcome.tool === "subnet_scan") {
      const hosts = toArr(d.hosts).length ? toArr(d.hosts) : (toArr(d.subnet_scans).length ? toArr(d.subnet_scans) : toArr(d.results)); if (!hosts.length) return false;
      const scaleMax = maxScale(hosts.map((h) => h.rtt_ms ?? h.latency_ms));
      mountLedgerTable(ledgerHost, "Subnet Scan Results", ["IP", "Hostname", "Ports", "RTT", "Timing", "Note"], [3, 4], hosts, opts, (h) => {
        const rtt = numPos(h.rtt_ms ?? h.latency_ms), openP = toArr(h.open_ports), refP = toArr(h.refused_ports), portsTxt = openP.length ? openP.join(", ") : (refP.length ? refP.length + " RST" : "—"), note = h.note || h.liveness_via || h.method || (h.alive === false ? "Unreachable" : "—");
        return {
          inspect: { kind: "lan-device", title: h.hostname || h.ip || "Host", subtitle: h.ip || "", overviewRows: [["IP", h.ip || "—"], ["Hostname", h.hostname || "—"], ["Open Ports", openP.join(", ") || "None"], ["RTT", fmtMs(rtt)], ["Liveness", note]], rawData: h, pivotTarget: h.ip || "", defaultName: h.hostname || h.ip },
          cells: [["IP", h.ip || "—", "tabular-nums"], ["Hostname", makeEllipsisSpan("", h.hostname || "—", h.hostname || "")], ["Ports", makeEllipsisSpan("tabular-nums", portsTxt, portsTxt)], ["RTT", makeRttBadge(rtt), "num-cell tabular-nums"]],
          timing: { min: rtt, max: rtt, avg: rtt, scaleMax, showText: false, tone: timingTone(rtt, 0, h.alive === false ? "fail" : ""), colLabel: "Timing" }, tailCells: [["Note", makeEllipsisSpan("card-meta", note, note)]]
        };
      });
      return true;
    }
    const ports = toArr(d.ports).length ? toArr(d.ports) : toArr(d.open_ports); if (!ports.length) return false;
    const scaleMax = maxScale(ports.map((p) => p.rtt_ms ?? p.latency_ms));
    mountLedgerTable(ledgerHost, "Port Scan Results", ["Port", "Service", "Proto", "State", "RTT", "Timing", "Banner"], [0, 4, 5], ports, opts, (p) => {
      const st = String(p.state || "open").toLowerCase(), titleState = st.charAt(0).toUpperCase() + st.slice(1), tone = st === "open" ? "ok" : st === "filtered" ? "warn" : "fault";
      const rtt = numPos(p.rtt_ms ?? p.latency_ms), proto = String(p.protocol || p.proto || "TCP").toUpperCase(), banner = p.banner || p.product || p.version || "—";
      return {
        inspect: { kind: "port", title: "Port " + p.port + (p.service ? " (" + p.service + ")" : ""), subtitle: d.target || outcome.target || "Target", overviewRows: [["Target", d.target || outcome.target || "—"], ["IP", d.ip || "—"], ["Port", String(p.port)], ["Protocol", proto], ["Service", p.service || "—"], ["State", titleState], ["RTT", fmtMs(rtt)], ["Banner", banner]], rawData: p, pivotTarget: d.ip || d.target || outcome.target },
        cells: [["Port", String(p.port), "num-cell tabular-nums"], ["Service", p.service || "—"], ["Proto", proto, "tabular-nums"], ["State", makeQuietStatus(titleState, tone)], ["RTT", makeRttBadge(rtt), "num-cell tabular-nums"]],
        timing: { min: rtt, max: rtt, avg: rtt, scaleMax, showText: false, tone: timingTone(rtt, 0, st), colLabel: "Timing" }, tailCells: [["Banner", makeEllipsisSpan("card-meta", banner, banner)]]
      };
    });
    return true;
  }

  function renderHttpTlsOrSplitDnsLedger(ledgerHost, outcome, opts) {
    const t = outcome.tool, d = outcome.data || {};
    if (t === "http_ping" || t === "recipe_diff_http") {
      const eps = toArr(d.endpoints), res = toArr(d.results), wf = toArr(outcome.waterfall);
      if (eps.length) {
        const scaleMax = maxScale(eps.map((e) => e.total_ms || e.ttfb_ms));
        mountLedgerTable(ledgerHost, "Endpoint Comparison", ["Endpoint", "Status", "TTFB", "Total", "Timing"], [2, 3, 4], eps, opts, (e) => {
          const tot = numPos(e.total_ms), ttfb = numPos(e.ttfb_ms) || tot, st = e.status_code ? (e.status_code + " " + (e.status || "OK")) : String(e.status || "OK");
          const tone = /fail|err/i.test(st) || Number(e.status_code) >= 500 ? "fault" : (Number(e.status_code) >= 400 || tot > 300 ? "warn" : "ok");
          return { inspect: { kind: "http-endpoint", title: e.url || outcome.target, subtitle: st, overviewRows: [["URL", e.url], ["Status", st], ["DNS", fmtMs(e.dns_ms)], ["TCP", fmtMs(e.tcp_ms)], ["TLS", fmtMs(e.tls_ms)], ["TTFB", fmtMs(e.ttfb_ms)], ["Total", fmtMs(tot)], ["Issuer", e.issuer || "—"]], rawData: e, pivotTarget: e.url }, cells: [["Endpoint", makeEllipsisSpan("", e.url || "—", e.url || "")], ["Status", makeQuietStatus(st, tone)], ["TTFB", makeRttBadge(ttfb), "num-cell tabular-nums"], ["Total", makeRttBadge(tot), "num-cell tabular-nums"]], timing: { min: ttfb, avg: tot, max: tot, scaleMax, showText: false, tone: tone === "ok" ? "" : tone, colLabel: "Timing" } };
        });
        return true;
      }
      if (!res.length && !wf.length) return false;
      const rows = res.length ? res : wf, scaleMax = maxScale(rows.map((r) => (res.length ? r.total_time_ms : (numPos(r.startMs) + numPos(r.durationMs)))));
      mountLedgerTable(ledgerHost, "HTTP Timing Phases", [res.length ? "#" : "Phase", "Status", "Duration", "Timing"], [2, 3], rows, opts, (r) => {
        const isReq = res.length > 0, tot = numPos(isReq ? r.total_time_ms : r.durationMs), st = isReq ? (r.status_code ? (r.status_code + " " + (r.status || "OK")) : (r.success ? "OK" : "FAIL")) : (r.isTotal ? "Total" : "Measured");
        const tone = isReq ? (r.success ? "ok" : "fault") : (r.isTotal ? "muted" : "ok"), lo = isReq ? (numPos(r.ttfb_time_ms) || tot) : numPos(r.startMs), hi = isReq ? tot : (lo + tot);
        return { inspect: { kind: "http-phase", title: isReq ? ("Request #" + r.sequence) : (r.label || "Phase"), subtitle: outcome.target || "", overviewRows: isReq ? [["Request", "#" + r.sequence], ["Status", st], ["TTFB", fmtMs(r.ttfb_time_ms)], ["Total", fmtMs(tot)]] : [["Phase", r.label], ["Start", fmtMs(r.startMs)], ["Duration", fmtMs(tot)]], rawData: r, pivotTarget: outcome.target }, cells: [[isReq ? "#" : "Phase", isReq ? ("#" + r.sequence) : (r.label || "—")], ["Status", makeQuietStatus(st, tone)], ["Duration", makeRttBadge(tot), "num-cell tabular-nums"]], timing: { min: lo, avg: hi, max: hi, scaleMax, showText: false, tone: tone === "fault" ? "fault" : "", colLabel: "Timing" } };
      });
      return true;
    }
    if (t === "tls_certificate_check") {
      const certs = toArr(d.peer_certificates), list = certs.length ? certs : (outcome.tls_health ? [outcome.tls_health] : []);
      if (!list.length) return false;
      const scaleMax = maxScale(list.map((c) => c.expires_in_days ?? c.days_remaining ?? 90));
      mountLedgerTable(ledgerHost, "TLS Certificate Chain", ["Role", "Subject", "Issuer", "Status", "Days", "Validity"], [4, 5], list, opts, (c, idx) => {
        const days = Math.max(0, Number(c.expires_in_days ?? c.days_remaining ?? 0)), tone = (c.is_expired || c.valid === false || days <= 7) ? "fault" : days < 30 ? "warn" : "ok";
        const stTxt = c.is_expired ? "Expired" : (c.valid === false ? "Attention" : "Valid"), role = certs.length ? (idx === 0 ? "Leaf" : "Chain") : (c.protocol || "TLS"), subj = c.subject || outcome.target || "—";
        return { inspect: { kind: "tls-cert", title: subj, subtitle: c.issuer || "TLS Certificate", overviewRows: [["Role", role], ["Subject", subj], ["Issuer", c.issuer || "—"], ["Status", stTxt], ["Days Left", String(days)], ["Expires", c.not_after || "—"]], rawData: c, pivotTarget: outcome.target }, cells: [["Role", role], ["Subject", makeEllipsisSpan("", subj, subj)], ["Issuer", makeEllipsisSpan("", c.issuer || "—", c.issuer || "")], ["Status", makeQuietStatus(stTxt, tone)], ["Days", String(days) + " d", "num-cell tabular-nums"]], timing: { min: 0, avg: days, max: days, scaleMax, showText: false, tone: tone === "ok" ? "" : tone, colLabel: "Validity" } };
      });
      return true;
    }
    const cmps = toArr(d.comparisons), dCmps = toArr(outcome.dns_comparisons);
    if (cmps.length) {
      const scaleMax = maxScale(dCmps.map((c) => c.latency_ms));
      mountLedgerTable(ledgerHost, "Split DNS Comparison", ["Type", "Status", "Local", "Public", "Timing"], [4], cmps, opts, (c, idx) => {
        const lat = numPos(dCmps[idx] && dCmps[idx].latency_ms), st = String(c.status || "OK"), tone = /err|fail|mismatch/i.test(st) ? "fault" : /split|local|public|warn/i.test(st) ? "warn" : "ok";
        const loc = toArr(c.local_answers).join(", ") || c.local_err || "None", rem = toArr(c.remote_answers).join(", ") || c.remote_err || "None";
        return { inspect: { kind: "split-dns", title: (c.record_type || "A") + " · " + (outcome.target || ""), subtitle: st, overviewRows: [["Type", c.record_type || "A"], ["Status", st], ["Local", loc], ["Public", rem]], rawData: c, pivotTarget: outcome.target }, cells: [["Type", makeTypeBadge(c.record_type || "A")], ["Status", makeQuietStatus(st, tone)], ["Local", makeEllipsisSpan("tabular-nums", loc, loc)], ["Public", makeEllipsisSpan("tabular-nums", rem, rem)]], timing: { min: lat, avg: lat, max: lat, scaleMax, showText: false, tone: timingTone(lat, 0, st), colLabel: "Timing" } };
      });
      return true;
    }
    if (!dCmps.length) return false;
    const scaleMax = maxScale(dCmps.map((c) => c.latency_ms));
    mountLedgerTable(ledgerHost, "DNS Resolver Comparison", ["Resolver", "Status", "Answers", "Latency", "Timing"], [3, 4], dCmps, opts, (c) => {
      const lat = numPos(c.latency_ms), st = String(c.status || "OK"), tone = /fail|mismatch|err/i.test(st) ? "fault" : (!c.match || /warn|split/i.test(st)) ? "warn" : "ok", ans = toArr(c.answers).join(", ") || "None";
      return { inspect: { kind: "split-dns", title: c.resolver || "Resolver", subtitle: st, overviewRows: [["Resolver", c.resolver || "—"], ["Status", st], ["Latency", fmtMs(lat)], ["Answers", ans]], rawData: c, pivotTarget: outcome.target }, cells: [["Resolver", makeEllipsisSpan("", c.resolver || "—", c.resolver || "")], ["Status", makeQuietStatus(st, tone)], ["Answers", makeEllipsisSpan("tabular-nums", ans, ans)], ["Latency", makeRttBadge(lat), "num-cell tabular-nums"]], timing: { min: lat, avg: lat, max: lat, scaleMax, showText: false, tone: timingTone(lat, 0, !c.match ? "warn" : st), colLabel: "Timing" } };
    });
    return true;
  }
  const RICH_TOOLS = new Set(["traceroute", "mtr_path_quality", "recipe_path_autopsy", "local_dns_query", "remote_dns_query", "resolve_hostname", "recipe_diff_ping", "recipe_lan_radar", "arp_neighbor_sweep", "subnet_scan", "ip_subnet_calc", "mdns_ssdp_discover", "tcp_port_scan", "http_ping", "recipe_diff_http", "tls_certificate_check", "split_dns_audit", "recipe_diff_dns"]);
  const canRenderRichTool = (tool) => RICH_TOOLS.has(String(tool || ""));
  function renderRichLedger(ledgerHost, outcome, opts) {
    if (!ledgerHost) return false;
    const run = outcome || {}, t = run.tool || ""; let handled = false;
    if (t === "traceroute" || t === "mtr_path_quality" || t === "recipe_path_autopsy") handled = renderTraceLedger(ledgerHost, run, opts);
    else if (t === "local_dns_query" || t === "remote_dns_query" || t === "resolve_hostname") handled = renderDnsLedger(ledgerHost, run, opts);
    else if (t === "recipe_diff_ping") handled = renderMultiPingLedger(ledgerHost, run, opts);
    else if (t === "recipe_lan_radar" || t === "arp_neighbor_sweep") handled = renderLanLedger(ledgerHost, run, opts);
    else if (t === "ip_subnet_calc") handled = renderIpCalcLedger(ledgerHost, run, opts);
    else if (t === "mdns_ssdp_discover" || t === "tcp_port_scan" || t === "subnet_scan") handled = renderDiscoverOrPortLedger(ledgerHost, run, opts);
    else if (t === "http_ping" || t === "recipe_diff_http" || t === "tls_certificate_check" || t === "split_dns_audit" || t === "recipe_diff_dns") handled = renderHttpTlsOrSplitDnsLedger(ledgerHost, run, opts);
    if (!handled) ledgerHost.replaceChildren(); ledgerHost.hidden = !handled; return handled;
  }
  const api = { renderInfoDashboard, renderToolLedger: renderRichLedger, renderRichLedger, canRenderRichTool, renderLanVisualPanel };
  globalScope.NetUtilsHomeViews = api; globalScope.NetutilsHomeViews = api;
})(typeof window !== "undefined" ? window : globalThis);
