(function (globalScope) {
  "use strict";

  const state = { infoOpts: null, wiredInfo: false, infoData: null };
  const Discover = () => globalScope.StudioDiscoverViews || globalScope.NetUtilsDiscoverViews || {};
  const H = Discover().helpers || {};
  const { $, V, el, toArr, numPos, maxScale, fmtMs, makeRttBadge, makeTypeBadge, makeQuietStatus, timingTone, lossNode, appendTimingCell, inspectSpec, makeTableShell, appendCell, appendCells, makeMetaStrip, makeEllipsisSpan, makeClickableRow, mountLedgerTable } = H;

  function classifySubnetLedFallback(dotObj, optRole) {
    const dot = dotObj || {}, role = String(optRole || dot.role || dot.category || "").toLowerCase(), ring = role === "gateway" || role === "self" ? role : "", st = String(dot.status || "").toLowerCase();
    if (dot.reachable === false || dot.up === false || dot.alive === false || dot.fault === true || dot.unreachable === true || /fail|down|err|fault|unreachable/.test(st)) return { led: "fault", ring };
    const rtt = Number(dot.rtt_ms), hasRtt = Number.isFinite(rtt) && rtt > 0, occupied = dot.occupied !== undefined ? Boolean(dot.occupied) : Boolean(role || dot.mac || dot.hostname || hasRtt);
    if (!occupied && !role) return { led: "", ring };
    if (/warn|slow/.test(st)) return { led: "warn", ring };
    if (hasRtt) return { led: rtt < 1 ? "teal-4" : rtt <= 15 ? "teal-3" : rtt <= 45 ? "teal-2" : rtt <= 80 ? "teal-1" : "warn", ring };
    return { led: role === "gateway" ? "teal-4" : role === "self" ? "teal-3" : "teal-2", ring };
  }
  const dotInspectSpec = (dot, role, oct, cidr, fullHeight) => ({ kind: fullHeight ? "lan-device" : "subnet-dot", fullHeight: Boolean(fullHeight), title: dot.hostname || dot.ip, subtitle: [dot.ip, cidr].filter(Boolean).join(" · "), overviewRows: [["IP Address", dot.ip], ["Octet", "." + oct], ["Category", dot.category || role || "Active Host"], ["Hostname", dot.hostname || "—"], ["MAC Address", dot.mac || "—"], ["Vendor", dot.vendor || "—"], ["RTT", fmtMs(dot.rtt_ms)]], tabs: fullHeight ? [{ id: "general", label: "General", rows: [["IP Address", dot.ip], ["Octet", "." + oct], ["Category", dot.category || role || "Active"], ["Hostname", dot.hostname || "—"], ["Vendor", dot.vendor || "—"]] }] : undefined, rawData: dot, pivotTarget: dot.ip, pivotMAC: dot.mac || "", defaultName: dot.hostname || dot.ip });
  const cidrToSlash24 = (raw) => { const m = String(raw || "").trim().match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\/(\d{1,2})$/); return m && Number(m[2]) <= 24 ? m[1] + ".0/24" : ""; };
  const isValidCidr = (raw) => /^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(String(raw || "").trim());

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
      item.setAttribute("data-state", ok ? (p.rtt_ms > 80 ? "warn" : "ok") : "fault"); item.title = [p.target, p.detail || p.status].filter(Boolean).join(" · "); frag.appendChild(item);
    });
    host.replaceChildren(frag);
  }
  function buildDotCell(dot, role, oct, base, s24, onActivate) {
    const cell = el("div", "subnet-dot"), vis = V(); cell.setAttribute("role", "gridcell");
    cell.tabIndex = s24 ? (oct === (s24.self_octet != null ? Number(s24.self_octet) : 1) ? 0 : -1) : 0;
    const cls = (vis && typeof vis.classifySubnetLed === "function" ? vis.classifySubnetLed(dot, role, oct, s24) : null) || classifySubnetLedFallback(dot, role);
    if (cls.led) cell.dataset.led = cls.led; else delete cell.dataset.led;
    if (cls.ring) cell.dataset.ring = cls.ring; else delete cell.dataset.ring;
    if (role === "routed" && cls.led !== "fault" && cls.led !== "warn") cell.dataset.role = "routed";
    const ip = (dot && dot.ip) || (base ? base + oct : "." + oct), roleLbl = role === "gateway" ? "Gateway" : role === "self" ? "This Host" : role === "server" ? "Server" : role === "routed" ? "Routed / Virtual" : dot ? "Host" : "Available";
    const lbl = dot ? [(oct != null ? "." + oct + " (" + ip + ")" : ip), dot.hostname, roleLbl, dot.rtt_ms > 0 ? fmtMs(dot.rtt_ms) : ""].filter(Boolean).join(" · ") : ("." + oct + " (" + ip + ") — Available");
    cell.setAttribute("aria-label", lbl); cell.title = lbl;
    if (dot && onActivate) { const go = () => onActivate(dot, role, oct); cell.addEventListener("click", go); cell.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); go(); } }); }
    return cell;
  }
  function buildSubnetDotsFrag(s24, onActivate) {
    const activeMap = new Map(), frag = document.createDocumentFragment(), bm = String(s24.cidr || "").match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\./), base = bm ? bm[1] + "." : "";
    toArr(s24.active_hosts).forEach((h) => activeMap.set(Number(h.octet), h));
    for (let oct = 0; oct < 256; oct += 1) {
      const dot = activeMap.get(oct);
      const role = (oct === s24.gateway_octet || (dot && /gateway/i.test(dot.category || ""))) ? "gateway" : (oct === s24.self_octet || (dot && /self/i.test(dot.category || ""))) ? "self" : (dot && /server|nas|router|infra/i.test(dot.category || "")) ? "server" : (dot && /laa|virtual|container|vm|docker|routed/i.test(dot.category || "")) ? "routed" : (dot ? "iot" : "");
      frag.appendChild(buildDotCell(dot, role, oct, base, s24, onActivate));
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
      if (cidrs.length) {
        cidrs.forEach((c) => { const o = document.createElement("option"); o.value = c; o.textContent = c; sf.appendChild(o); });
        sel.disabled = false;
      } else {
        const o = document.createElement("option"); o.value = ""; o.textContent = "No /24 detected"; sf.appendChild(o);
        sel.disabled = true;
      }
      sel.replaceChildren(sf);
      if (s24.cidr) sel.value = s24.cidr;
    }
    if (!grid) return;
    bindSubnetGridNav(grid);
    grid.replaceChildren(buildSubnetDotsFrag(s24, (dot, role, oct) => { if (opts && typeof opts.onSelectDot === "function") opts.onSelectDot(dot, s24); inspectSpec(dotInspectSpec(dot, role, oct, s24.cidr, false), opts); }));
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

  function buildTraceHopRow(h, i, resp, rIdx, resps, scaleMax, opts) {
    const samples = toArr(resp.probe_rtts).length ? toArr(resp.probe_rtts) : toArr(h.rtt_ms), valid = samples.map(numPos).filter((v) => v > 0);
    const avg = numPos(resp.avg_rtt_ms ?? resp.avg_ms ?? h.avg_rtt_ms ?? h.avg_ms) || (valid.length ? valid.reduce((a, b) => a + b, 0) / valid.length : 0);
    const probes = toArr(h.probes), loss = h.loss_pct != null ? Number(h.loss_pct) : (probes.length ? Math.round(100 * probes.filter((p) => p && p.timed_out).length / probes.length) : (h.timed_out ? 100 : 0));
    const rawMin = resps.length > 1 && valid.length ? Math.min(...valid) : (numPos(h.best_ms) || (valid.length ? Math.min(...valid) : avg));
    const rawMax = resps.length > 1 && valid.length ? Math.max(...valid) : (numPos(h.worst_ms) || (valid.length ? Math.max(...valid) : avg));
    const min = Math.min(rawMin || avg, avg || rawMin), max = Math.max(rawMax || avg, avg || rawMax);
    const probeTxt = [0, 1, 2].map((p) => (Number(samples[p]) > 0 ? fmtMs(samples[p]) : ((probes[p] && probes[p].timed_out) ? "*" : "—"))).join(" · ");
    const tr = makeClickableRow(() => inspectSpec({ kind: "hop", title: "Hop " + (h.hop ?? (i + 1)) + " — " + (resp.ip || h.ip), subtitle: resp.hostname || h.hostname || h.segment || "Router Hop", overviewRows: [["Hop", String(h.hop ?? (i + 1))], ["IP Address", resp.ip || h.ip || "—"], ["Hostname", resp.hostname || h.hostname || "—"], ["Probes (P1–P3)", probeTxt], ["Average RTT", fmtMs(avg)], ["Loss %", loss.toFixed(1) + "%"], ["Segment", h.segment || "—"]], detailRows: [["Multi-Path Routers", resps.map((x) => x.ip).filter(Boolean).join(", ") || "Single"], ["Probe Samples", probeTxt], ["Best / Worst", [fmtMs(min), fmtMs(max)].join(" / ")], ["Jitter", fmtMs(h.stdev_ms)]], rawData: resps.length > 1 ? { hop: h, responder: resp } : h, pivotTarget: resp.ip || h.ip, defaultName: resp.hostname || resp.ip || h.ip }, opts));
    if (rIdx > 0) tr.className = "trace-multipath-row";
    const hopNode = document.createDocumentFragment(); hopNode.appendChild(document.createTextNode(rIdx === 0 ? String(h.hop ?? (i + 1)) : "↳"));
    if (rIdx === 0 && resps.length > 1) hopNode.appendChild(makeTypeBadge("Multi-Path"));
    const addrNode = el("div", "trace-hop-cell"), ipText = resp.ip || h.ip || "—", hostText = resp.hostname || h.hostname || "";
    const ipEl = el("span", "trace-hop-ip tabular-nums", ipText); ipEl.title = [ipText, hostText].filter(Boolean).join(" · "); addrNode.appendChild(ipEl);
    if (hostText) { const hostEl = el("span", "trace-hop-host dest-sub", hostText); hostEl.title = hostText; addrNode.appendChild(hostEl); }
    appendCell(tr, "Hop", hopNode, "tabular-nums"); appendCell(tr, "Host / IP", addrNode);
    for (let p = 0; p < 3; p += 1) {
      const pv = samples[p], pTimeout = (probes[p] && probes[p].timed_out) || (resps.length === 1 && samples.length > p && !(Number(pv) > 0) && loss > 0);
      appendCell(tr, "P" + (p + 1), Number(pv) > 0 ? makeRttBadge(pv) : el("span", "card-meta tabular-nums", pTimeout ? "*" : "—"), "num-cell tabular-nums");
    }
    appendCells(tr, [["Avg", makeRttBadge(avg), "num-cell tabular-nums"], ["Loss", lossNode(loss), "num-cell tabular-nums"]]);
    appendTimingCell(tr, { min, avg, max, scaleMax, showText: false, tone: timingTone(avg, loss, ""), colLabel: "Timing" });
    return tr;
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
          appendTimingCell(sr, { min: 0, avg: 0, max: 0, scaleMax, showText: false, tone: "muted", colLabel: "Timing" }); hiddenRows.push(sr); tbody.appendChild(sr);
        }
        btn.addEventListener("click", () => { const open = btn.getAttribute("aria-expanded") !== "true"; btn.setAttribute("aria-expanded", open ? "true" : "false"); btn.textContent = cnt + (cnt === 1 ? " silent transit hop (" + h1 + ")" : " silent transit hops (" + h1 + "–" + h2 + ")") + (open ? " — Collapse" : " — Expand"); hiddenRows.forEach((r) => { r.hidden = !open; }); });
        i = j; continue;
      }
      const h = hops[i], resps = toArr(h.responders).length ? toArr(h.responders) : [{ ip: h.ip, hostname: h.hostname, probe_rtts: h.rtt_ms, avg_rtt_ms: h.avg_rtt_ms ?? h.avg_ms }];
      resps.forEach((resp, rIdx) => tbody.appendChild(buildTraceHopRow(h, i, resp, rIdx, resps, scaleMax, opts)));
    }
    const shell = makeTableShell("Hop-by-Hop Route Ledger", ["Hop", "Host / IP", "P1", "P2", "P3", "Avg", "Loss", "Timing"], tbody, [2, 3, 4, 5, 6, 7]);
    shell.querySelector("table").classList.add("trace-ledger-table"); ledgerHost.replaceChildren(shell);
    return true;
  }

  function dnsRcodeBadge(rcode, msg, ansCount) {
    const up = String(msg || "").trim().toUpperCase();
    if (rcode === 3 || up === "NXDOMAIN") return makeQuietStatus("NXDOMAIN", "fault");
    if ((rcode === 0 || up === "NOERROR" || up === "") && ansCount === 0) return makeQuietStatus("NODATA", "warn");
    if (rcode === 0 || up === "NOERROR") return makeQuietStatus("NOERROR", "ok");
    if (rcode === 2 || up === "SERVFAIL") return makeQuietStatus("SERVFAIL", "fault");
    if (rcode === 5 || up === "REFUSED") return makeQuietStatus("REFUSED", "fault");
    return makeQuietStatus(up || (rcode != null ? "RCODE " + rcode : "OK"), "warn");
  }
  function renderDnsLedger(ledgerHost, outcome, opts) {
    const d = outcome.data || {}, answers = toArr(d.answer), timings = toArr(d.record_timings);
    const rawMsg = String(d.statusMessage || d.status_message || d.status_name || "").trim(), upMsg = rawMsg.toUpperCase();
    if (!answers.length && !timings.length && d.status === undefined && !rawMsg && !d.error) return false;
    const insp = globalScope.NetUtilsInspector, timingMap = new Map(), fmtTtl = (s) => (insp && typeof insp.formatHumanTTL === "function" ? insp.formatHumanTTL(s) : (String(s ?? 0) + "s"));
    timings.forEach((rt) => { const k = String(rt.type_name || rt.type || "").toUpperCase(); if (k) timingMap.set(k, numPos(rt.rtt_ms ?? rt.duration_ms ?? rt.query_time_ms)); });
    const fallbackMs = numPos(d.query_time_ms ?? d.query_duration_ms ?? outcome.duration_ms), scaleMax = maxScale([...timingMap.values(), fallbackMs]);
    const stBadge = d.error && (d.status == null || d.status === 0) ? makeQuietStatus("ERROR", "fault") : dnsRcodeBadge(d.status, rawMsg, answers.length);
    const metaBar = makeMetaStrip([["Resolver", d.resolver || "System"], ["Response", stBadge], ["Query Time", fmtMs(fallbackMs)], ["Answers", String(answers.length)], ["DNSSEC", d.authenticatedData ? "Authenticated" : "Unsigned"]]);
    let bodyNode;
    if (answers.length) {
      bodyNode = mountLedgerTable(null, "DNS Answers", ["Type", "Name", "Answer", "TTL", "Timing"], [3, 4], answers, opts, (ans) => {
        const typ = String(ans.typeName || ans.type || "A").toUpperCase(), ttlTxt = fmtTtl(ans.TTL), soa = ans.parsed_soa || null, tMs = timingMap.has(typ) ? timingMap.get(typ) : fallbackMs, recName = ans.name || outcome.target || "—", recAns = ans.data || "—";
        const det = [["Raw Record", ans.raw_text || ans.data || "—"], ["TTL", ttlTxt], ["Query Timing", fmtMs(tMs)], ["Resolver", d.resolver || "System"]];
        if (soa) det.unshift(["Primary NS", soa.primary_ns || soa.mname || "—"], ["Admin Email", soa.admin_email || soa.rname || "—"], ["Serial", String(soa.serial ?? "—")], ["Refresh / Retry", fmtTtl(soa.refresh) + " / " + fmtTtl(soa.retry)], ["Expire / Minimum", fmtTtl(soa.expire) + " / " + fmtTtl(soa.minimum ?? soa.min_ttl)]);
        return { inspect: { kind: "dns-record", title: typ + " · " + recName, subtitle: ans.data || "DNS Record", overviewRows: [["Type", typ], ["Name", recName], ["Answer", recAns], ["TTL", ttlTxt], ["Timing", fmtMs(tMs)]], detailRows: det, rawData: ans, pivotTarget: ((typ === "A" || typ === "AAAA") ? ans.data : "") || ans.name || outcome.target, defaultName: recName }, cells: [["Type", makeTypeBadge(typ)], ["Name", makeEllipsisSpan("", recName, recName)], ["Answer", makeEllipsisSpan("tabular-nums", recAns, recAns)], ["TTL", ttlTxt, "num-cell tabular-nums"]], timing: { min: 0, max: tMs, avg: tMs, fromZero: true, scaleMax, showText: true, text: fmtMs(tMs), tone: tMs > 80 ? "warn" : "", colLabel: "Timing" } };
      });
    } else if (timings.length) {
      bodyNode = mountLedgerTable(null, "DNS Record Timings", ["Type", "Status", "Answers", "Timing"], [2, 3], timings, opts, (rt) => {
        const typ = String(rt.type_name || rt.type || "A").toUpperCase(), tMs = numPos(rt.rtt_ms ?? rt.duration_ms ?? rt.query_time_ms), cnt = Number(rt.answer_count || 0), rtBadge = rt.error ? makeQuietStatus("ERROR", "fault") : dnsRcodeBadge(rt.status, "", cnt);
        return { inspect: { kind: "dns-record", title: typ + " · " + (outcome.target || ""), subtitle: rtBadge.textContent, overviewRows: [["Type", typ], ["Status", rtBadge.textContent], ["Answers", String(cnt)], ["Timing", fmtMs(tMs)]], detailRows: rt.error ? [["Error", rt.error]] : [], rawData: rt, pivotTarget: outcome.target }, cells: [["Type", makeTypeBadge(typ)], ["Status", rtBadge], ["Answers", String(cnt), "num-cell tabular-nums"]], timing: { min: 0, max: tMs, avg: tMs, fromZero: true, scaleMax, showText: true, text: fmtMs(tMs), tone: rt.error ? "fault" : (tMs > 80 ? "warn" : ""), colLabel: "Timing" } };
      });
    } else {
      let emptyMsg = "NODATA — No answer records returned.";
      if (d.status === 3 || upMsg === "NXDOMAIN") emptyMsg = "NXDOMAIN — Domain does not exist.";
      else if (d.error || (d.status !== 0 && d.status != null) || (upMsg && upMsg !== "NOERROR" && upMsg !== "NODATA" && upMsg !== "OK")) {
        emptyMsg = (d.error ? String(d.error) : ((rawMsg || "DNS error") + (d.status != null ? " (rcode " + d.status + ")" : ""))) + " — No answer records returned.";
      }
      bodyNode = el("p", "va-field-hint", emptyMsg);
    }
    ledgerHost.replaceChildren(metaBar, bodyNode);
    return true;
  }

  function renderMultiPingLedger(ledgerHost, outcome, opts) {
    const d = outcome.data || {}, raw = toArr(d.stages).length ? toArr(d.stages) : toArr(d.results).length ? toArr(d.results) : toArr(d.targets).length ? toArr(d.targets) : toArr(d.hops).length ? toArr(d.hops) : toArr(outcome.whiskers);
    if (!raw.length) return false;
    const rows = raw.map((it, idx) => {
      const avg = numPos(it.avg_rtt_ms ?? it.avg_ms ?? it.avgMs ?? it.avg ?? it.rtt_ms), min = numPos(it.min_rtt_ms ?? it.min_ms ?? it.minMs ?? it.min) || avg, max = Math.max(avg, numPos(it.max_rtt_ms ?? it.max_ms ?? it.maxMs ?? it.max) || avg);
      const loss = Number(it.loss_pct ?? it.packet_loss_percent ?? it.lossPct ?? it.loss ?? 0), rawStage = String(it.stage || it.segment || it.label || it.name || ("Stage " + (idx + 1))).replace(/^\[\d+\]\s*/, "");
      const stage = (it.role === "wan_ref" || /wan\s*ref/i.test(rawStage)) ? "WAN Reference" : rawStage, host = it.host || it.hostname || it.address || it.ip || it.target || (it.label && it.label !== stage ? it.label : "") || "—";
      const stLabel = String(it.status || "").trim() || (loss >= 100 || !(avg > 0) ? "Down" : loss > 0 ? "Warn" : "OK");
      const stTone = /fail|err|down/i.test(stLabel) || loss >= 100 ? "fault" : (/warn/i.test(stLabel) || loss > 0 || avg > 80 ? "warn" : "ok");
      return { it, num: String(idx + 1), stage, host, min: Math.min(min, avg || min), avg, max, loss, stLabel, stTone };
    });
    const shell = mountLedgerTable(null, "Multi-Point Ping Stages", ["#", "Stage", "Min", "Avg", "Max", "Loss", "Status"], [0, 2, 3, 4, 5], rows, opts, (r) => {
      const stageCell = el("div", "dest-name-cell"); stageCell.appendChild(makeEllipsisSpan("", r.stage, r.stage));
      if (r.host && r.host !== "—") stageCell.appendChild(makeEllipsisSpan("dest-sub tabular-nums", r.host, r.host));
      return {
        inspect: { kind: "ping-stage", title: r.stage, subtitle: r.host, overviewRows: [["Stage", r.stage], ["Host", r.host], ["Min", fmtMs(r.min)], ["Avg", fmtMs(r.avg)], ["Max", fmtMs(r.max)], ["Loss", r.loss.toFixed(1) + "%"], ["Status", r.stLabel]], detailRows: [["Probe Mode", r.it.probe_mode || "ICMP"], ["Detail", r.it.detail || "—"], ["ARP MAC", r.it.arp_mac || "—"]], rawData: r.it, pivotTarget: /\d+\.\d+\.\d+\.\d+|[a-z0-9.-]+\.[a-z]{2,}/i.test(r.host) ? r.host : (outcome.target || ""), defaultName: r.stage },
        cells: [["#", r.num, "num-cell tabular-nums"], ["Stage", stageCell], ["Min", makeRttBadge(r.min), "num-cell tabular-nums"], ["Avg", makeRttBadge(r.avg), "num-cell tabular-nums"], ["Max", makeRttBadge(r.max), "num-cell tabular-nums"], ["Loss", lossNode(r.loss), "num-cell tabular-nums"], ["Status", makeQuietStatus(r.stLabel, r.stTone)]]
      };
    });
    shell.querySelector("table").classList.add("multi-ping-ledger-table"); ledgerHost.replaceChildren(shell);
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
        { id: "network", label: "Networking", rows: [["MAC Address", h.mac || "—"], ["Vendor", h.vendor || "—"], ["Segment", seg === "laa" ? "Container / VM MAC" : seg === "routed" ? "Cross-VLAN / Routed" : "Physical Hardware"], ["Interface", h.interface || "—"], ["RTT", fmtMs(h.rtt_ms)], ["Liveness Via", h.liveness_via || "—"], ["Open Ports", openP.join(", ") || "None"], ["Refused Ports", refP.join(", ") || "None"]] },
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
    if (!(opts && opts.isArchive) && $("lanEmptyState")) $("lanEmptyState").hidden = !(rawHosts.length > 0 && filtered.length === 0);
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
        const macCell = el("div", "dest-name-cell"), vendorTxt = h.vendor || (seg === "laa" ? "Container / VM MAC" : "—");
        macCell.append(makeEllipsisSpan("tabular-nums", h.mac || "—", h.mac || ""), makeEllipsisSpan("dest-sub", vendorTxt, vendorTxt));
        const svcCnt = h.service_count || svcs.length, portParts = [];
        if (openP.length) portParts.push(openP.slice(0, 3).join(", ") + (openP.length > 3 ? " …" : "")); else if (refP.length) portParts.push(refP.length + " RST");
        if (svcCnt) portParts.push(svcCnt + " svc");
        const portTxt = portParts.join(" · ") || h.liveness_via || "—", portNode = openP.length ? makeQuietStatus(portTxt, "ok") : makeEllipsisSpan("card-meta tabular-nums", portTxt, portTxt);
        if (openP.length) portNode.title = "Open: " + openP.join(", ") + (svcCnt ? " · " + svcCnt + " svc" : "");
        return { inspect: lanInspectSpec(h, opts, insp), cells: [["IP", h.ip || "—", "tabular-nums"], ["Device", nameCell], ["MAC / Vendor", macCell], ["RTT", makeRttBadge(rtt), "num-cell tabular-nums"]], timing: { min: 0, max: rtt, avg: rtt, fromZero: true, scaleMax, showText: false, tone: timingTone(rtt, 0, ""), colLabel: "Timing" }, tailCells: [["Ports & Services", portNode]] };
      });
      sec.append(hdr, tbl); frag.appendChild(sec);
    });
    ledgerHost.replaceChildren(frag);
    return true;
  }

  function renderLanVisualPanel(wrapEl, outcome, opts) {
    if (!wrapEl) return;
    const hosts = collectLanHosts(outcome), d = (outcome && outcome.data) || {}, infoS24 = opts && opts.infoData && opts.infoData.subnet_24 ? opts.infoData.subnet_24 : {};
    const insp = globalScope.NetUtilsInspector, primaryHost = hosts.find((h) => hostSegment(h) === "uaa" && h.ip) || hosts[0] || {};
    const baseMatch = String(primaryHost.ip || "").match(/^(\d+\.\d+\.\d+)\./), validCidr = [d.cidr, d.subnet, outcome && outcome.target, infoS24.cidr].find(isValidCidr);
    const cidr = validCidr ? String(validCidr).trim() : (baseMatch ? baseMatch[1] + ".0/24" : "Local /24");
    const netPrefix = (cidr.match(/^(\d+\.\d+\.\d+)\./) || [])[1] || "", sameNet = Boolean(infoS24.cidr && cidr === infoS24.cidr);
    const hostByOctet = new Map(), activeHosts = sameNet ? toArr(infoS24.active_hosts).slice() : [], counts = { uaa: 0, routed: 0, laa: 0 }, offSubnetRouted = [];
    hosts.forEach((h) => {
      const seg = hostSegment(h); counts[seg] = (counts[seg] || 0) + 1;
      if (netPrefix && !String(h.ip || "").startsWith(netPrefix + ".")) { if (seg === "routed") offSubnetRouted.push(h); return; }
      const m = String(h.ip || "").match(/\.(\d+)$/); if (!m) return;
      const oct = Number(m[1]), entry = Object.assign({}, h, { octet: oct, occupied: true, category: seg === "laa" ? "laa" : (seg === "routed" ? "routed" : (sameNet && oct === infoS24.gateway_octet ? "gateway" : "server")) });
      hostByOctet.set(oct, entry); if (!activeHosts.some((x) => Number(x.octet) === oct)) activeHosts.push(entry);
    });
    const grid = el("div", "subnet-grid"), gridS24 = Object.assign({}, sameNet ? infoS24 : {}, { cidr, active_hosts: activeHosts });
    grid.setAttribute("role", "grid"); grid.setAttribute("aria-label", "Discovered subnet occupancy grid"); bindSubnetGridNav(grid);
    grid.appendChild(buildSubnetDotsFrag(gridS24, (dot, role, oct) => { const lh = hostByOctet.get(oct) || dot; inspectSpec(lh.mac || lh.open_ports ? lanInspectSpec(lh, opts, insp) : dotInspectSpec(lh, role, oct, cidr, true), opts); }));
    const kids = [el("h3", "chart-title", "Subnet Occupancy Grid (" + cidr + ")"), makeMetaStrip([["Hosts", String(hosts.length)], ["Physical", String(counts.uaa)], ["Routed", String(counts.routed)], ["Containers / VMs", String(counts.laa)]]), grid];
    if (offSubnetRouted.length) {
      const rWrap = el("div", "tls-health-strip"); rWrap.appendChild(el("strong", "", "Cross-VLAN Routed (" + offSubnetRouted.length + "): "));
      offSubnetRouted.forEach((rh) => {
        const item = el("span", "tls-meta-item"), octM = String(rh.ip || "").match(/\.(\d+)$/), oct = octM ? Number(octM[1]) : null;
        const dot = buildDotCell(Object.assign({ occupied: true, category: "routed" }, rh), "routed", oct, "", null, () => inspectSpec(lanInspectSpec(rh, opts, insp), opts));
        item.append(dot, document.createTextNode(rh.hostname ? (rh.ip + " · " + rh.hostname) : (rh.ip || "—"))); rWrap.appendChild(item);
      });
      kids.push(rWrap);
    }
    kids.push(el("p", "va-field-hint", "Click any device row or active dot to inspect ports and services."));
    wrapEl.replaceChildren(...kids);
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

  function detectSharedSplitError(cmps, explicit, key) {
    if (explicit && String(explicit).trim()) return String(explicit).trim();
    const errs = cmps.map((c) => String((c && c[key]) || "").trim()).filter(Boolean);
    return (errs.length >= 2 && errs.length === cmps.length && errs.every((e) => e === errs[0])) ? errs[0] : "";
  }
  function alignSplitDnsComparators(c, idx, cmps, dCmps) {
    const tag = "(" + String(c.record_type || "A").toUpperCase() + ")";
    const byTag = (prefix) => dCmps.find((x) => x && String(x.resolver || "").toUpperCase().includes(tag) && String(x.resolver || "").toLowerCase().includes(prefix));
    let locC = byTag("local"), remC = byTag("remote") || byTag("public");
    if (!locC && !remC) {
      if (dCmps.length >= cmps.length * 2) { locC = dCmps[idx * 2]; remC = dCmps[idx * 2 + 1]; }
      else if (dCmps.length === cmps.length) locC = dCmps[idx];
    }
    return [locC, remC];
  }
  function renderSplitDnsCell(answers, errMsg, sharedErr, isNxDomain, isPublicUnreach) {
    const list = toArr(answers);
    if (list.length) { const txt = list.join(", "); return makeEllipsisSpan("tabular-nums", txt, txt); }
    if (isPublicUnreach) return makeQuietStatus("PUBLIC-UNREACHABLE", "warn");
    if (errMsg) return (sharedErr && errMsg.trim() === sharedErr) ? makeQuietStatus("Error", "fault") : makeEllipsisSpan("tabular-nums", errMsg, errMsg);
    return makeQuietStatus(isNxDomain ? "NXDOMAIN" : "NODATA", "muted");
  }
  const SPLIT_DNS_LABELS = { "SPLIT-LOCAL": "Local Differs", "PUBLIC-ONLY": "Public Differs", "LOCAL-ONLY": "Local Only", MATCH: "Match", "PUBLIC-UNREACHABLE": "Public Offline", "BOTH-NXDOMAIN": "NXDOMAIN", ERROR: "Error" };
  function splitDnsLabel(st) { return SPLIT_DNS_LABELS[String(st || "").toUpperCase()] || st; }
  function renderSplitDnsLedger(ledgerHost, outcome, opts) {
    const d = outcome.data || {}, cmps = toArr(d.comparisons), dCmps = toArr(outcome.dns_comparisons);
    if (cmps.length) {
      const sharedLoc = detectSharedSplitError(cmps, d.shared_local_error, "local_err"), sharedRem = detectSharedSplitError(cmps, d.shared_remote_error, "remote_err");
      const scaleMax = maxScale(dCmps.map((c) => c && c.latency_ms)), frag = document.createDocumentFragment();
      if (sharedLoc || sharedRem) {
        const callout = el("div", "split-dns-shared-callout"); callout.setAttribute("role", "status"); callout.setAttribute("data-state", sharedLoc ? "fault" : "warn");
        callout.textContent = [sharedLoc ? "Local Resolver: " + sharedLoc : "", sharedRem ? "Public DoH: " + sharedRem : ""].filter(Boolean).join(" · ");
        frag.appendChild(callout);
      }
      frag.appendChild(mountLedgerTable(null, "Split DNS Comparison", ["Type", "Status", "Local", "Public", "Timing"], [4], cmps, opts, (c, idx) => {
        const [locC, remC] = alignSplitDnsComparators(c, idx, cmps, dCmps);
        const lats = [numPos(locC && locC.latency_ms), numPos(remC && remC.latency_ms)].filter((v) => v > 0);
        const minL = lats.length > 1 ? Math.min(...lats) : 0, maxL = lats.length ? Math.max(...lats) : 0, avgL = lats.length ? lats.reduce((a, b) => a + b, 0) / lats.length : 0;
        const st = String(c.status || (c.remote_unreachable ? "PUBLIC-UNREACHABLE" : "OK")).toUpperCase(), isNx = /NXDOMAIN/.test(st), isPubUnreach = st === "PUBLIC-UNREACHABLE" || Boolean(c.remote_unreachable);
        const stLabel = splitDnsLabel(st), tone = /ERR|FAIL|MISMATCH/.test(st) ? "fault" : (isPubUnreach || /SPLIT|LOCAL|PUBLIC|WARN/.test(st) ? "warn" : (isNx ? "muted" : "ok"));
        const locTxt = toArr(c.local_answers).join(", ") || c.local_err || (isNx ? "NXDOMAIN" : "NODATA"), remTxt = toArr(c.remote_answers).join(", ") || (isPubUnreach ? "PUBLIC-UNREACHABLE" : (c.remote_err || (isNx ? "NXDOMAIN" : "NODATA")));
        return { inspect: { kind: "split-dns", title: (c.record_type || "A") + " · " + (outcome.target || ""), subtitle: stLabel, overviewRows: [["Type", c.record_type || "A"], ["Status", stLabel], ["Local", locTxt], ["Public", remTxt]], detailRows: [[sharedLoc ? "Shared Local Error" : null, sharedLoc], [sharedRem ? "Shared Public Error" : null, sharedRem]].filter((r) => r[0]), rawData: c, pivotTarget: outcome.target }, cells: [["Type", makeTypeBadge(c.record_type || "A")], ["Status", makeQuietStatus(stLabel, tone)], ["Local", renderSplitDnsCell(c.local_answers, c.local_err, sharedLoc, isNx, false)], ["Public", renderSplitDnsCell(c.remote_answers, c.remote_err, sharedRem, isNx, isPubUnreach && !toArr(c.remote_answers).length)]], timing: { min: minL, avg: avgL, max: maxL, fromZero: lats.length <= 1, scaleMax, showText: false, tone: timingTone(avgL, 0, st), colLabel: "Timing" } };
      }));
      ledgerHost.replaceChildren(frag); return true;
    }
    if (!dCmps.length) return false;
    const scaleMax = maxScale(dCmps.map((c) => c.latency_ms));
    mountLedgerTable(ledgerHost, "DNS Resolver Comparison", ["Resolver", "Status", "Answers", "Latency", "Timing"], [3, 4], dCmps, opts, (c) => {
      const lat = numPos(c.latency_ms), st = String(c.status || "OK"), stUp = st.toUpperCase(), stLabel = splitDnsLabel(st);
      const tone = /fail|mismatch|err/i.test(st) ? "fault" : (/nxdomain/i.test(st) ? "muted" : (!c.match || /warn|split|public/i.test(st)) ? "warn" : "ok");
      const emptyAns = /public-unreachable|unreachable/i.test(stUp) ? "Unreachable" : (/nxdomain/i.test(stUp) ? "NXDOMAIN" : "NODATA");
      const ans = toArr(c.answers).join(", ") || emptyAns;
      return { inspect: { kind: "split-dns", title: c.resolver || "Resolver", subtitle: stLabel, overviewRows: [["Resolver", c.resolver || "—"], ["Status", stLabel], ["Latency", fmtMs(lat)], ["Answers", ans]], rawData: c, pivotTarget: outcome.target }, cells: [["Resolver", makeEllipsisSpan("", c.resolver || "—", c.resolver || "")], ["Status", makeQuietStatus(stLabel, tone)], ["Answers", makeEllipsisSpan("tabular-nums", ans, ans)], ["Latency", makeRttBadge(lat), "num-cell tabular-nums"]], timing: { min: 0, avg: lat, max: lat, fromZero: true, scaleMax, showText: false, tone: timingTone(lat, 0, !c.match ? "warn" : st), colLabel: "Timing" } };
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
          const tot = numPos(e.total_ms), ttfb = numPos(e.ttfb_ms) || tot, rawSt = String(e.status || "").toUpperCase();
          const st = e.status_text ? String(e.status_text) : (e.status_code ? (e.status_code + " " + (e.status || "OK")) : String(e.status || "OK"));
          const tone = rawSt === "FAIL" || rawSt === "ERROR" || Number(e.status_code) >= 500 ? "fault" : (rawSt === "WARN" || Number(e.status_code) >= 400 || (!e.port_closed && tot > 300) ? "warn" : (e.port_closed || rawSt === "INFO" ? "muted" : "ok"));
          const ov = [["URL", e.url], ["Status", st]]; if (e.redirect_url) ov.push(["Redirects To", e.redirect_url]);
          ov.push(["DNS", fmtMs(e.dns_ms)], ["TCP", fmtMs(e.tcp_ms)], ["TLS", fmtMs(e.tls_ms)], ["TTFB", fmtMs(e.ttfb_ms)], ["Total", fmtMs(tot)], ["Issuer", e.issuer || "—"]); if (e.detail) ov.push(["Detail", e.detail]);
          return { inspect: { kind: "http-endpoint", title: e.url || outcome.target, subtitle: st, overviewRows: ov, rawData: e, pivotTarget: e.url }, cells: [["Endpoint", makeEllipsisSpan("", e.url || "—", e.url || "")], ["Status", makeQuietStatus(st, tone)], ["TTFB", makeRttBadge(ttfb), "num-cell tabular-nums"], ["Total", makeRttBadge(tot), "num-cell tabular-nums"]], timing: { min: ttfb, avg: tot, max: tot, scaleMax, showText: false, tone: tone === "ok" || tone === "muted" ? "" : tone, colLabel: "Timing" } };
        });
        return true;
      }
      const hasConnected = res.some((r) => r && (r.success || Number(r.status_code) > 0));
      if ((!res.length || !hasConnected) && !wf.length) return false;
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
      const scaleMax = maxScale(list.map((c) => Math.max(0, Number(c.expires_in_days ?? c.days_remaining ?? 90))));
      mountLedgerTable(ledgerHost, "TLS Certificate Chain", ["Role", "Subject", "Issuer", "Status", "Days", "Validity"], [4, 5], list, opts, (c, idx) => {
        const days = Number(c.expires_in_days ?? c.days_remaining ?? 0), expired = Boolean(c.is_expired || days < 0), untrusted = (idx === 0 && d.chain_valid === false) || c.valid === false;
        const minDays = Number(c.min_tls_days ?? (outcome.tls_health && outcome.tls_health.min_tls_days) ?? 0), warnDays = days <= 14 || (idx === 0 && minDays > 0 && days < minDays);
        const tone = expired || untrusted ? "fault" : warnDays ? "warn" : "ok", stTxt = expired ? "Expired" : untrusted ? "Attention" : warnDays ? "Expiring Soon" : "Valid";
        const role = certs.length ? (idx === 0 ? "Leaf" : "Chain") : (c.protocol || "TLS"), subj = c.subject || outcome.target || "—", barDays = Math.max(0, days);
        return { inspect: { kind: "tls-cert", title: subj, subtitle: c.issuer || "TLS Certificate", overviewRows: [["Role", role], ["Subject", subj], ["Issuer", c.issuer || "—"], ["Status", stTxt], ["Days Left", String(days)], ["Expires", c.not_after || "—"]], rawData: c, pivotTarget: outcome.target }, cells: [["Role", role], ["Subject", makeEllipsisSpan("", subj, subj)], ["Issuer", makeEllipsisSpan("", c.issuer || "—", c.issuer || "")], ["Status", makeQuietStatus(stTxt, tone)], ["Days", String(days) + " d", "num-cell tabular-nums"]], timing: { min: 0, avg: barDays, max: barDays, scaleMax, showText: false, tone: tone === "ok" ? "" : tone, colLabel: "Validity" } };
      });
      return true;
    }
    return renderSplitDnsLedger(ledgerHost, outcome, opts);
  }

  const RICH_TOOLS = new Set(["traceroute", "mtr_path_quality", "recipe_path_autopsy", "local_dns_query", "remote_dns_query", "resolve_hostname", "recipe_diff_ping", "recipe_lan_radar", "arp_neighbor_sweep", "subnet_scan", "ip_subnet_calc", "mdns_ssdp_discover", "tcp_port_scan", "http_ping", "recipe_diff_http", "tls_certificate_check", "split_dns_audit", "recipe_diff_dns"]);
  const canRenderRichTool = (tool) => RICH_TOOLS.has(String(tool || ""));

  function renderRichLedger(ledgerHost, outcome, opts) {
    if (!ledgerHost) return false;
    const run = outcome || {}, t = run.tool || "", disc = Discover(); let handled = false;
    if (t === "traceroute" || t === "mtr_path_quality" || t === "recipe_path_autopsy") handled = renderTraceLedger(ledgerHost, run, opts);
    else if (t === "local_dns_query" || t === "remote_dns_query" || t === "resolve_hostname") handled = renderDnsLedger(ledgerHost, run, opts);
    else if (t === "recipe_diff_ping") handled = renderMultiPingLedger(ledgerHost, run, opts);
    else if (t === "recipe_lan_radar" || t === "arp_neighbor_sweep") handled = renderLanLedger(ledgerHost, run, opts);
    else if (t === "ip_subnet_calc") handled = renderIpCalcLedger(ledgerHost, run, opts);
    else if ((t === "mdns_ssdp_discover" || t === "tcp_port_scan" || t === "subnet_scan") && typeof disc.renderDiscoverOrPortLedger === "function") handled = disc.renderDiscoverOrPortLedger(ledgerHost, run, opts);
    else if (t === "http_ping" || t === "recipe_diff_http" || t === "tls_certificate_check" || t === "split_dns_audit" || t === "recipe_diff_dns") handled = renderHttpTlsOrSplitDnsLedger(ledgerHost, run, opts);
    if (!handled) ledgerHost.replaceChildren(); ledgerHost.hidden = !handled; return handled;
  }
  function renderArchiveLedger(hostEl, res, opts) {
    if (!hostEl || !res) { if (hostEl) { hostEl.replaceChildren(); hostEl.hidden = true; } return false; }
    return renderRichLedger(hostEl, res, Object.assign({}, opts || {}, { isArchive: true }));
  }
  const api = { renderInfoDashboard, renderToolLedger: renderRichLedger, renderRichLedger, renderArchiveLedger, canRenderRichTool, renderLanVisualPanel };
  globalScope.NetUtilsHomeViews = api; globalScope.NetutilsHomeViews = api; globalScope.StudioHomeViews = api;
})(typeof window !== "undefined" ? window : globalThis);
