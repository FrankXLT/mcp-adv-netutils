(function (globalScope) {
  "use strict";

  const WAVE2_TOOLS = new Set(["geo_ping", "iperf3_probe", "wan_speed_test"]);
  const canRenderWave2 = (tool) => WAVE2_TOOLS.has(String(tool || ""));

  const V = () => globalScope.NetUtilsVisuals || globalScope.NetutilsVisuals || null;
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  };
  const toArr = (v) => (Array.isArray(v) ? v : []);
  const posNum = (v) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? n : 0; };
  const maxScale = (vals) => Math.max(1, vals.reduce((m, v) => Math.max(m, posNum(v)), 0));
  const fmtMs = (ms) => {
    const vis = V();
    if (vis && typeof vis.fmtMs === "function") return vis.fmtMs(ms);
    const n = Number(ms);
    if (!Number.isFinite(n) || n <= 0) return "—";
    return (n >= 100 ? Math.round(n) : n >= 10 ? n.toFixed(1) : n.toFixed(2)) + " ms";
  };
  const fmtMsZero = (ms) => {
    const n = Number(ms);
    if (!Number.isFinite(n) || n < 0) return "—";
    return n === 0 ? "0 ms" : fmtMs(n);
  };
  const fmtMbps = (v) => {
    const n = posNum(v);
    return n > 0 ? n.toFixed(1) + " Mbps" : "—";
  };
  const fmtBytes = (bytes) => {
    const b = Math.max(0, Number(bytes) || 0);
    if (b >= 1e9) return (b / 1e9).toFixed(2) + " GB";
    if (b >= 1e6) return (b / 1e6).toFixed(2) + " MB";
    if (b >= 1e3) return (b / 1e3).toFixed(1) + " KB";
    return Math.round(b) + " B";
  };
  const makeQuietStatus = (text, tone) => {
    const vis = V();
    if (vis && typeof vis.makeQuietStatus === "function") return vis.makeQuietStatus(text, tone);
    const sp = el("span", "quiet-status-dot", text == null ? "" : String(text));
    sp.dataset.state = tone || "muted";
    return sp;
  };
  const appendTimingCell = (tr, spec) => {
    const vis = V();
    if (vis && typeof vis.buildTimingCell === "function") {
      const node = vis.buildTimingCell(spec);
      if (node && node.tagName === "TD") { tr.appendChild(node); return; }
    }
    const td = el("td", "inline-timing-cell num-cell", fmtMs(spec.avg || spec.max));
    td.dataset.label = spec.colLabel || "Timing";
    tr.appendChild(td);
  };
  const makeEllipsisSpan = (cls, text, titleText) => {
    const sp = el("span", cls ? cls + " cell-host-ellipsis" : "cell-host-ellipsis", text);
    if (titleText || text) sp.title = String(titleText || text);
    return sp;
  };
  const appendCell = (tr, label, content, cls) => {
    const td = el("td", cls || "");
    td.setAttribute("data-label", label);
    if (content instanceof Node) td.appendChild(content);
    else td.textContent = String(content ?? "—");
    tr.appendChild(td);
  };
  const appendCells = (tr, cols) => cols.forEach(([l, c, cls]) => appendCell(tr, l, c, cls));
  const inspectSpec = (spec, opts) => {
    if (opts && typeof opts.onRowInspect === "function") return opts.onRowInspect(spec);
    const insp = globalScope.NetUtilsInspector || globalScope.NetutilsInspector;
    if (insp && typeof insp.open === "function") return insp.open(spec);
  };
  const makeClickableRow = (onClick) => {
    const tr = document.createElement("tr");
    tr.tabIndex = 0;
    const go = () => {
      const host = tr.closest(".tool-ledger-host, .va-ledger-host, table");
      if (host) host.querySelectorAll("tr.is-selected").forEach((r) => r.classList.remove("is-selected"));
      tr.classList.add("is-selected");
      onClick();
    };
    tr.addEventListener("click", (ev) => { if (!ev.target.closest("button, a")) go(); });
    tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); go(); } });
    return tr;
  };
  const makeTableShell = (ariaLabel, headers, tbody, numCols) => {
    const wrap = el("div", "va-table-scroll va-table-wrap");
    wrap.setAttribute("role", "region");
    wrap.setAttribute("aria-label", ariaLabel);
    wrap.tabIndex = 0;
    const tbl = el("table", "va-data-table"), thead = document.createElement("thead"), hr = document.createElement("tr");
    headers.forEach((h, idx) => hr.appendChild(el("th", numCols && numCols.includes(idx) ? "num-col" : "", h)));
    thead.appendChild(hr);
    tbl.append(thead, tbody);
    wrap.appendChild(tbl);
    return wrap;
  };
  const makeKpiStrip = (cards) => {
    const strip = el("div", "wave2-kpi-strip");
    cards.forEach((c) => {
      const card = el("div", "wave2-kpi-card");
      card.appendChild(el("span", "wave2-kpi-label", c.label));
      const valEl = el("div", "wave2-kpi-value");
      if (c.valueNode instanceof Node) valEl.appendChild(c.valueNode);
      else valEl.textContent = String(c.value ?? "—");
      card.appendChild(valEl);
      if (c.meta) card.appendChild(el("span", "wave2-kpi-meta", c.meta));
      strip.appendChild(card);
    });
    return strip;
  };

  function probeTone(p) {
    const st = String(p.status || "").toLowerCase(), loss = Number(p.loss_pct || 0);
    if (p.error || loss >= 100 || /fail|err|unreachable|down|timeout/.test(st)) return "fault";
    if (loss > 0 || /warn|degrad|partial/.test(st) || posNum(p.avg_rtt_ms) > 150) return "warn";
    return "ok";
  }

  function buildGeoProbeInspect(p, outcome, d) {
    const loc = [p.city, p.country].filter(Boolean).join(", ") || p.region || "Probe";
    const sub = [p.asn ? "AS" + p.asn : "", p.network].filter(Boolean).join(" · ") || p.region || "";
    const detailRows = [];
    toArr(p.hops).forEach((h, idx) => {
      if (!h || typeof h !== "object") return;
      const addr = [h.address, h.host].filter(Boolean).join(" / ") || "*";
      const info = [addr, fmtMs(h.avg_rtt_ms), h.loss_pct != null ? Number(h.loss_pct).toFixed(1) + "% loss" : ""].filter((x) => x && x !== "—").join(" · ");
      detailRows.push(["Hop #" + (h.hop ?? (idx + 1)), info || "*"]);
    });
    toArr(p.dns_answers).forEach((ans, idx) => detailRows.push(["DNS Answer #" + (idx + 1), String(ans)]));
    return {
      kind: "geo-probe", title: loc, subtitle: sub,
      overviewRows: [
        ["Region", p.region || "—"], ["Country", p.country || "—"], ["City", p.city || "—"],
        ["ASN", p.asn ? "AS" + p.asn : "—"], ["Network", p.network || "—"], ["Status", p.status || "—"],
        ["Avg / Min / Max RTT", [fmtMs(p.avg_rtt_ms), fmtMs(p.min_rtt_ms), fmtMs(p.max_rtt_ms)].join(" / ")],
        ["Loss %", p.loss_pct != null ? Number(p.loss_pct).toFixed(1) + "%" : "0.0%"],
        ["HTTP Status", p.http_status ? String(p.http_status) : "—"], ["TTFB", fmtMs(p.ttfb_ms)],
        ["DNS Answers", toArr(p.dns_answers).join(", ") || "—"], ["Summary", p.summary || "—"], ["Error", p.error || "None"]
      ],
      detailRows, rawData: p, pivotTarget: (outcome && outcome.target) || d.target || ""
    };
  }

  function renderGeoPingLedger(ledgerHost, outcome, opts) {
    const d = (outcome && outcome.data && typeof outcome.data === "object") ? outcome.data : {};
    const probes = toArr(d.probes);
    const total = d.probe_count != null ? Number(d.probe_count) : probes.length;
    const reach = d.reachable_count != null ? Number(d.reachable_count) : probes.filter((p) => p && probeTone(p) !== "fault").length;
    const strip = makeKpiStrip([
      { label: "Probes Reachable", value: reach + " / " + total, meta: d.type ? String(d.type).toUpperCase() : "PING" },
      { label: "Average RTT", value: fmtMs(d.avg_rtt_ms), meta: (posNum(d.min_rtt_ms) > 0 || posNum(d.max_rtt_ms) > 0) ? ("Min " + fmtMs(d.min_rtt_ms) + " · Max " + fmtMs(d.max_rtt_ms)) : "" },
      { label: "Region Filter", value: d.region || "world", meta: d.measurement_id ? "ID " + d.measurement_id : "" },
      { label: "Auth Mode", value: d.authenticated ? "Token" : "Public", meta: d.status || (outcome && outcome.status) || "" }
    ]);
    if (!probes.length) {
      ledgerHost.replaceChildren(strip, el("p", "va-field-hint", "No regional probe results recorded."));
      return true;
    }
    const scaleMax = maxScale(probes.map((p) => Math.max(posNum(p.max_rtt_ms), posNum(p.avg_rtt_ms), posNum(p.ttfb_ms))));
    const tbody = document.createElement("tbody");
    probes.forEach((p) => {
      if (!p || typeof p !== "object") return;
      const tone = probeTone(p), loc = [p.city, p.country].filter(Boolean).join(", ") || "—";
      const asnTxt = p.asn ? ("AS" + p.asn + (p.network ? " · " + p.network : "")) : (p.network || "—");
      const rttVal = posNum(p.avg_rtt_ms) || posNum(p.ttfb_ms);
      const tr = makeClickableRow(() => inspectSpec(buildGeoProbeInspect(p, outcome, d), opts));
      appendCells(tr, [
        ["Region", p.region || "—"],
        ["Location", makeEllipsisSpan("", loc, loc)],
        ["ASN", makeEllipsisSpan("", asnTxt, asnTxt)],
        ["Status", makeQuietStatus(p.status || (tone === "ok" ? "OK" : "Failed"), tone)],
        ["RTT", fmtMs(rttVal), "num-cell tabular-nums"]
      ]);
      appendTimingCell(tr, {
        min: p.min_rtt_ms, avg: p.avg_rtt_ms || p.ttfb_ms, max: p.max_rtt_ms,
        fromZero: !(posNum(p.min_rtt_ms) > 0) || posNum(p.min_rtt_ms) === posNum(p.avg_rtt_ms),
        scaleMax, tone: tone === "ok" ? "" : tone, colLabel: "Timing"
      });
      tbody.appendChild(tr);
    });
    ledgerHost.replaceChildren(strip, makeTableShell("Regional Geo-Ping Probes", ["Region", "Location", "ASN", "Status", "RTT", "Timing"], tbody, [4, 5]));
    return true;
  }

  function renderIPerf3Ledger(ledgerHost, outcome, opts) {
    const d = (outcome && outcome.data && typeof outcome.data === "object") ? outcome.data : {};
    const intervals = toArr(d.intervals), streams = toArr(d.streams);
    const proto = String(d.protocol || "TCP").toUpperCase(), isUdp = proto === "UDP";
    const dir = String(d.direction || (d.reverse ? "download" : "upload"));
    const rate = posNum(d.throughput_mbps || d.received_mbps || d.sent_mbps);
    const strip = makeKpiStrip([
      { label: "Throughput", value: rate > 0 ? rate.toFixed(1) + " Mbps" : "—", meta: (posNum(d.sent_mbps) > 0 || posNum(d.received_mbps) > 0) ? ("Sent " + fmtMbps(d.sent_mbps) + " · Recv " + fmtMbps(d.received_mbps)) : "" },
      { label: "Protocol & Direction", value: proto + " · " + dir, meta: d.resolved_ip || d.target || "" },
      { label: "Streams", value: String(d.parallel ?? (streams.length || 1)), meta: d.duration_seconds ? d.duration_seconds + "s window" : "" },
      isUdp
        ? { label: "Jitter / Loss", value: fmtMs(d.jitter_ms) + " · " + posNum(d.loss_pct).toFixed(2) + "%", meta: posNum(d.total_packets) > 0 ? (posNum(d.lost_packets) + " / " + posNum(d.total_packets) + " pkts") : "" }
        : { label: "Retransmits", value: String(posNum(d.retransmits)), meta: d.server_version ? "iPerf3 " + d.server_version : "" }
    ]);
    if (!intervals.length) {
      ledgerHost.replaceChildren(strip, el("p", "va-field-hint", "No iPerf3 interval data recorded."));
      return true;
    }
    const scaleMax = maxScale(intervals.map((iv) => posNum(iv && iv.mbps)));
    const hasFinNum = (v) => v !== null && v !== undefined && v !== "" && typeof v !== "boolean" && Number.isFinite(Number(v));
    const streamRows = streams.map((s, idx) => [
      "Stream #" + (s.id ?? (idx + 1)),
      [fmtMbps(s.mbps), fmtBytes(s.bytes), isUdp ? (fmtMs(s.jitter_ms) + " jitter · " + posNum(s.loss_pct).toFixed(2) + "% loss") : (posNum(s.retransmits) + " retx")].join(" · ")
    ]);
    const tbody = document.createElement("tbody");
    intervals.forEach((iv, idx) => {
      if (!iv || typeof iv !== "object") return;
      const hasRange = hasFinNum(iv.start_sec) && hasFinNum(iv.end_sec);
      const lbl = iv.second ? (iv.second + "s") : (hasRange ? (Number(iv.start_sec).toFixed(1) + "–" + Number(iv.end_sec).toFixed(1) + "s") : ("#" + (idx + 1)));
      const mbps = posNum(iv.mbps), retx = posNum(iv.retransmits), loss = posNum(iv.loss_pct), jit = posNum(iv.jitter_ms);
      const qTone = isUdp ? (loss >= 5 ? "fault" : (loss > 0 || jit > 20 ? "warn" : "ok")) : (retx >= 5 ? "fault" : (retx > 0 ? "warn" : "ok"));
      const qText = isUdp ? (fmtMs(jit) + " · " + loss.toFixed(1) + "%") : (retx + " retx");
      const tr = makeClickableRow(() => inspectSpec({
        kind: "iperf3-interval", title: "Interval " + lbl, subtitle: proto + " · " + dir + (d.target ? " · " + d.target : ""),
        overviewRows: [
          ["Interval", lbl], ["Time Window", hasRange ? (Number(iv.start_sec).toFixed(1) + "s – " + Number(iv.end_sec).toFixed(1) + "s") : lbl],
          ["Transferred", fmtBytes(iv.bytes)], ["Throughput", fmtMbps(mbps)],
          isUdp ? ["Jitter", fmtMs(jit)] : ["Retransmits", String(retx)],
          isUdp ? ["Packet Loss", loss.toFixed(2) + "%" + (posNum(iv.total_packets) > 0 ? " (" + posNum(iv.lost_packets) + "/" + posNum(iv.total_packets) + ")" : "")] : ["Parallel Streams", String(d.parallel ?? (streams.length || 1))]
        ],
        detailRows: streamRows, rawData: iv, pivotTarget: (outcome && outcome.target) || d.target || ""
      }, opts));
      appendCells(tr, [
        ["Interval", lbl, "tabular-nums"], ["Transferred", fmtBytes(iv.bytes), "num-cell tabular-nums"],
        ["Throughput", fmtMbps(mbps), "num-cell tabular-nums"], ["Quality", makeQuietStatus(qText, qTone)]
      ]);
      appendTimingCell(tr, { min: 0, avg: mbps, max: mbps, fromZero: true, fillBar: true, scaleMax, tone: qTone === "ok" ? "" : qTone, colLabel: "Timing" });
      tbody.appendChild(tr);
    });
    ledgerHost.replaceChildren(strip, makeTableShell("iPerf3 Intervals", ["Interval", "Transferred", "Throughput", "Quality", "Timing"], tbody, [1, 2, 4]));
    return true;
  }

  function renderWanSpeedLedger(ledgerHost, outcome, opts) {
    const d = (outcome && outcome.data && typeof outcome.data === "object") ? outcome.data : {};
    const idle = d.unloaded_rtt || {}, dlRtt = d.download_loaded_rtt || {}, ulRtt = d.upload_loaded_rtt || {};
    const grade = String(d.bufferbloat_grade || "—").trim() || "—";
    const maxBloat = Math.max(0, posNum(d.download_bloat_ms), posNum(d.upload_bloat_ms));
    const gradeWrap = el("span", "wave2-kpi-value-nowrap");
    const gradeBadge = el("span", "bloat-grade-badge", grade);
    if (grade !== "—") gradeBadge.setAttribute("data-grade", grade);
    gradeWrap.append(gradeBadge, document.createTextNode("+" + fmtMsZero(maxBloat)));
    const strip = makeKpiStrip([
      { label: "Download", value: posNum(d.download_mbps) > 0 ? posNum(d.download_mbps).toFixed(1) + " Mbps" : "—", meta: d.download_bytes ? fmtBytes(d.download_bytes) : "" },
      { label: "Upload", value: posNum(d.upload_mbps) > 0 ? posNum(d.upload_mbps).toFixed(1) + " Mbps" : "—", meta: d.upload_bytes ? fmtBytes(d.upload_bytes) : "" },
      { label: "Idle Latency", value: fmtMs(idle.median_ms ?? idle.avg_ms), meta: posNum(idle.p95_ms) > 0 ? "P95 " + fmtMs(idle.p95_ms) : "" },
      { label: "Bufferbloat Grade", valueNode: gradeWrap, meta: (d.samples && d.samples.length ? d.samples.length + " samples" : "") }
    ]);
    const phases = [
      { name: "Idle Baseline", isIdle: true, mbps: 0, stats: idle, bloat: 0 },
      { name: "Download Loaded", isIdle: false, mbps: d.download_mbps, stats: dlRtt, bloat: posNum(d.download_bloat_ms) },
      { name: "Upload Loaded", isIdle: false, mbps: d.upload_mbps, stats: ulRtt, bloat: posNum(d.upload_bloat_ms) }
    ];
    const scaleMax = maxScale(phases.map((ph) => Math.max(posNum(ph.stats.p95_ms), posNum(ph.stats.max_ms), posNum(ph.stats.median_ms), posNum(ph.stats.avg_ms))));
    const tbody = document.createElement("tbody");
    phases.forEach((ph) => {
      const st = ph.stats || {}, med = posNum(st.median_ms) || posNum(st.avg_ms), p95 = posNum(st.p95_ms) || posNum(st.max_ms);
      const samples = Number(st.samples ?? 0), isFault = samples === 0 || (!ph.isIdle && !(posNum(ph.mbps) > 0)) || ph.bloat >= 400;
      const bTone = isFault ? "fault" : (ph.bloat >= 60 ? "warn" : (ph.isIdle ? "muted" : "ok"));
      const tr = makeClickableRow(() => inspectSpec({
        kind: "wan-phase", title: ph.name, subtitle: (outcome && outcome.target) || d.target || "WAN Speed & Bufferbloat",
        overviewRows: [
          ["Phase", ph.name], ["Throughput", ph.isIdle ? "0 Mbps (Idle)" : fmtMbps(ph.mbps)],
          ["Bloat Delta", ph.isIdle ? "Baseline (0 ms)" : "+" + fmtMsZero(ph.bloat)], ["Bufferbloat Grade", grade]
        ],
        detailRows: [
          ["Samples", String(st.samples ?? 0)], ["Min", fmtMs(st.min_ms)], ["Median", fmtMs(st.median_ms)],
          ["Avg", fmtMs(st.avg_ms)], ["P95", fmtMs(st.p95_ms)], ["Max", fmtMs(st.max_ms)], ["Jitter", fmtMs(st.jitter_ms)]
        ],
        rawData: Object.assign({ phase: ph.name, mbps: ph.mbps, bloat_ms: ph.bloat }, st),
        pivotTarget: (outcome && outcome.target) || d.target || ""
      }, opts));
      appendCells(tr, [
        ["Phase", ph.name],
        ["Throughput", ph.isIdle ? "—" : fmtMbps(ph.mbps), "num-cell tabular-nums"],
        ["Median RTT", fmtMs(med), "num-cell tabular-nums"],
        ["P95 RTT", fmtMs(p95), "num-cell tabular-nums"],
        ["Bloat", makeQuietStatus(ph.isIdle ? "Baseline" : "+" + fmtMsZero(ph.bloat), bTone)]
      ]);
      appendTimingCell(tr, {
        min: posNum(st.min_ms), avg: med, max: p95, fromZero: false, scaleMax,
        tone: (bTone === "ok" || bTone === "muted") ? "" : bTone, colLabel: "Latency Bar"
      });
      tbody.appendChild(tr);
    });
    ledgerHost.replaceChildren(strip, makeTableShell("WAN Speed & Bufferbloat Phases", ["Phase", "Throughput", "Median RTT", "P95 RTT", "Bloat", "Latency Bar"], tbody, [1, 2, 3, 4, 5]));
    return true;
  }

  function renderWave2Ledger(ledgerHost, outcome, opts) {
    if (!ledgerHost) return false;
    const run = outcome || {}, t = String(run.tool || "");
    let handled = false;
    if (t === "geo_ping") handled = renderGeoPingLedger(ledgerHost, run, opts);
    else if (t === "iperf3_probe") handled = renderIPerf3Ledger(ledgerHost, run, opts);
    else if (t === "wan_speed_test") handled = renderWanSpeedLedger(ledgerHost, run, opts);
    if (!handled) ledgerHost.replaceChildren();
    ledgerHost.hidden = !handled;
    return handled;
  }

  function buildWave2ToolView(run) {
    const r = run && typeof run === "object" ? run : {}, t = r.tool, d = (r.data && typeof r.data === "object") ? r.data : {};
    if (t === "geo_ping") {
      const probes = toArr(d.probes), total = d.probe_count != null ? Number(d.probe_count) : probes.length;
      const reach = d.reachable_count != null ? Number(d.reachable_count) : probes.filter((p) => p && probeTone(p) !== "fault").length;
      const facts = [
        ["Target", r.target || d.target || "—"], ["Probes Reachable", reach + " / " + total],
        ["Average RTT", fmtMs(d.avg_rtt_ms)], ["Region Filter", d.region || "world"],
        ["Auth Mode", d.authenticated ? "Token" : "Public"], ["Measurement ID", d.measurement_id || "—"]
      ];
      const rows = probes.map((p) => [
        p.region || "—", [p.city, p.country].filter(Boolean).join(", ") || "—",
        p.asn ? ("AS" + p.asn + (p.network ? " · " + p.network : "")) : (p.network || "—"),
        p.status || "—", fmtMs(posNum(p.avg_rtt_ms) || posNum(p.ttfb_ms))
      ]);
      return { summaryFacts: facts, table: rows.length ? { headers: ["Region", "Location", "ASN", "Status", "RTT"], rows } : null, chart: null };
    }
    if (t === "iperf3_probe") {
      const proto = String(d.protocol || "TCP").toUpperCase(), isUdp = proto === "UDP";
      const dir = String(d.direction || (d.reverse ? "download" : "upload"));
      const rate = posNum(d.throughput_mbps || d.received_mbps || d.sent_mbps);
      const facts = [
        ["Target", (r.target || d.target || "—") + (d.port ? ":" + d.port : "")],
        ["Throughput", fmtMbps(rate)], ["Protocol & Direction", proto + " · " + dir],
        ["Streams", String(d.parallel ?? (toArr(d.streams).length || 1))],
        isUdp ? ["Jitter / Loss", fmtMs(d.jitter_ms) + " · " + Number(d.loss_pct || 0).toFixed(2) + "%"] : ["Retransmits", String(d.retransmits ?? 0)]
      ];
      const rows = toArr(d.intervals).map((iv, idx) => [
        iv.second ? (iv.second + "s") : ("#" + (idx + 1)), fmtBytes(iv.bytes), fmtMbps(iv.mbps),
        isUdp ? (fmtMs(iv.jitter_ms) + " · " + Number(iv.loss_pct || 0).toFixed(1) + "%") : ((iv.retransmits || 0) + " retx")
      ]);
      return { summaryFacts: facts, table: rows.length ? { headers: ["Interval", "Transferred", "Throughput", "Quality"], rows } : null, chart: null };
    }
    if (t === "wan_speed_test") {
      const idle = d.unloaded_rtt || {}, dlRtt = d.download_loaded_rtt || {}, ulRtt = d.upload_loaded_rtt || {};
      const facts = [
        ["Download", fmtMbps(d.download_mbps)], ["Upload", fmtMbps(d.upload_mbps)],
        ["Idle Latency", fmtMs(idle.median_ms ?? idle.avg_ms)], ["Bufferbloat Grade", d.bufferbloat_grade || "—"],
        ["Download Bloat", "+" + fmtMsZero(d.download_bloat_ms || 0)], ["Upload Bloat", "+" + fmtMsZero(d.upload_bloat_ms || 0)]
      ];
      const rows = [
        ["Idle Baseline", "—", fmtMs(idle.median_ms ?? idle.avg_ms), fmtMs(idle.p95_ms ?? idle.max_ms), "Baseline"],
        ["Download Loaded", fmtMbps(d.download_mbps), fmtMs(dlRtt.median_ms ?? dlRtt.avg_ms), fmtMs(dlRtt.p95_ms ?? dlRtt.max_ms), "+" + fmtMsZero(d.download_bloat_ms || 0)],
        ["Upload Loaded", fmtMbps(d.upload_mbps), fmtMs(ulRtt.median_ms ?? ulRtt.avg_ms), fmtMs(ulRtt.p95_ms ?? ulRtt.max_ms), "+" + fmtMsZero(d.upload_bloat_ms || 0)]
      ];
      return { summaryFacts: facts, table: { headers: ["Phase", "Throughput", "Median RTT", "P95 RTT", "Bloat"], rows }, chart: null };
    }
    return null;
  }

  function computeWave2TelemetryFooter(toolId, outcome, dur) {
    const r = outcome || {}, d = (r.data && typeof r.data === "object") ? r.data : {}, t = toolId || r.tool || "";
    const m = (label, value) => ({ label, value: String(value ?? "—") });
    if (t === "geo-ping" || r.tool === "geo_ping") {
      const probes = toArr(d.probes), total = d.probe_count != null ? Number(d.probe_count) : probes.length;
      const reach = d.reachable_count != null ? Number(d.reachable_count) : probes.filter((p) => p && probeTone(p) !== "fault").length;
      return {
        metrics: [m("PROBES", reach + "/" + total), m("AVG RTT", fmtMs(d.avg_rtt_ms)), m("REGION", d.region || "world"), m("AUTH", d.authenticated ? "Token" : "Public"), m("ELAPSED", fmtMs(dur))],
        meta: d.measurement_id || r.target || ""
      };
    }
    if (t === "iperf3" || r.tool === "iperf3_probe") {
      const proto = String(d.protocol || "TCP").toUpperCase(), dir = String(d.direction || (d.reverse ? "download" : "upload"));
      const rate = posNum(d.throughput_mbps || d.received_mbps || d.sent_mbps);
      return {
        metrics: [
          m("THROUGHPUT", fmtMbps(rate)), m("PROTO", proto + " · " + dir), m("STREAMS", d.parallel ?? 1),
          proto === "UDP" ? m("JITTER/LOSS", fmtMs(d.jitter_ms) + " · " + Number(d.loss_pct || 0).toFixed(1) + "%") : m("RETRANSMITS", d.retransmits ?? 0),
          m("ELAPSED", fmtMs(dur))
        ],
        meta: (r.target || d.target || "") + (d.port ? ":" + d.port : "")
      };
    }
    if (t === "wan-speed" || r.tool === "wan_speed_test") {
      const idle = d.unloaded_rtt || {};
      return {
        metrics: [
          m("DOWNLOAD", fmtMbps(d.download_mbps)), m("UPLOAD", fmtMbps(d.upload_mbps)),
          m("IDLE RTT", fmtMs(idle.median_ms ?? idle.avg_ms)), m("GRADE", d.bufferbloat_grade || "—"), m("ELAPSED", fmtMs(dur))
        ],
        meta: r.target || d.target || ""
      };
    }
    return null;
  }

  const api = { canRenderWave2, renderWave2Ledger, buildWave2ToolView, computeWave2TelemetryFooter };
  globalScope.NetUtilsWave2Views = api;
  globalScope.NetutilsWave2Views = api;
})(typeof window !== "undefined" ? window : globalThis);
