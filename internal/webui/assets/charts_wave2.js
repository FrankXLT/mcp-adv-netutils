(function (globalScope) {
  "use strict";

  const isWave2StandaloneChart = (t) => t === "iperf3_probe" || t === "wan_speed_test";

  function resolveDeps(deps) {
    const h = (globalScope.NetUtilsCharts && globalScope.NetUtilsCharts._helpers) || {};
    const d = deps && typeof deps === "object" ? deps : {};
    const toNum = d.toNum || h.toNum || ((v, fb) => { const n = Number(v); return Number.isFinite(n) ? n : fb; });
    const fmtMs = d.fmtMs || h.fmtMs || ((v) => { const n = toNum(v, 0); return Math.abs(n) >= 100 ? String(Math.round(n)) : (Math.abs(n) >= 10 ? String(Number(n.toFixed(1))) : String(Number(n.toFixed(2)))); });
    const escHtml = d.escHtml || h.escHtml || ((s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" })[c]));
    const cssVar = d.cssVar || h.cssVar || ((name, fb, cs) => { try { const v = (cs || getComputedStyle(document.documentElement)).getPropertyValue(name).trim(); if (v) return v; } catch (_) {} return fb || "currentColor"; });
    const computeNiceMax = d.computeNiceMax || h.computeNiceMax || ((m) => ({ min: 0, max: Math.max(1, Math.ceil(toNum(m, 1) * 1.12)), step: 1 }));
    const tooltipStyle = d.tooltipStyle || h.tooltipStyle || ((tok) => ({ backgroundColor: tok.bgElevated, borderColor: tok.borderStrong, borderWidth: 1, textStyle: { color: tok.textPrimary, fontFamily: tok.fontSans, fontSize: 12 }, confine: true }));
    const mountChart = d.mountChart || h.mountChart || (globalScope.NetUtilsCharts && globalScope.NetUtilsCharts.mountChart);
    const disposeHost = d.disposeHost || h.disposeHost || (globalScope.NetUtilsCharts && globalScope.NetUtilsCharts.disposeHost);
    return { toNum, fmtMs, escHtml, cssVar, computeNiceMax, tooltipStyle, mountChart, disposeHost };
  }

  const fmtRate = (v) => { const n = Number(v) || 0; return Math.abs(n) >= 100 ? String(Math.round(n)) : (Math.abs(n) >= 10 ? String(Number(n.toFixed(1))) : String(Number(n.toFixed(2)))); };
  function fmtBytes(bytes) {
    const b = Math.max(0, Number(bytes) || 0);
    if (b >= 1e9) return (b / 1e9).toFixed(2) + " GB";
    if (b >= 1e6) return (b / 1e6).toFixed(2) + " MB";
    if (b >= 1e3) return (b / 1e3).toFixed(1) + " KB";
    return Math.round(b) + " B";
  }
  const unwrapData = (run) => { const r = run && typeof run === "object" ? run : {}; return r.data && typeof r.data === "object" ? r.data : r; };

  function computePhaseSpans(rows) {
    const spans = [];
    for (let i = 0; i < rows.length; i += 1) {
      const p = rows[i].phase, s = rows[i].sec;
      const e = i + 1 < rows.length && rows[i + 1].phase === p ? rows[i + 1].sec : (i + 1 < rows.length ? rows[i + 1].sec : s + 0.1);
      if (spans.length && spans[spans.length - 1].phase === p) spans[spans.length - 1].end = Math.max(spans[spans.length - 1].end, e);
      else spans.push({ phase: p, start: s, end: Math.max(s + 0.05, e) });
    }
    return spans;
  }

  function renderIPerf3Waveform(hostEl, run, deps, optPrefix) {
    const u = resolveDeps(deps);
    if (!hostEl || typeof u.mountChart !== "function") return null;
    const d = unwrapData(run), raw = Array.isArray(d.intervals) ? d.intervals : [];
    const rows = raw.filter((iv) => iv && typeof iv === "object").map((iv, idx) => {
      const sec = u.toNum(iv.second, 0) > 0 ? Math.round(u.toNum(iv.second, idx + 1)) : Math.max(1, Math.round(u.toNum(iv.end_sec, idx + 1)));
      const totalPkts = Math.max(0, Math.round(u.toNum(iv.total_packets, 0)));
      const lostPkts = Math.max(0, Math.round(u.toNum(iv.lost_packets, 0)));
      const lossPct = Math.min(100, Math.max(0, u.toNum(iv.loss_pct, totalPkts > 0 ? (lostPkts / totalPkts) * 100 : 0)));
      return {
        sec, label: sec + "s", mbps: Math.max(0, u.toNum(iv.mbps, 0)), bytes: Math.max(0, u.toNum(iv.bytes, 0)),
        retransmits: Math.max(0, Math.round(u.toNum(iv.retransmits, 0))), jitter: Math.max(0, u.toNum(iv.jitter_ms, 0)),
        lostPkts, totalPkts, lossPct
      };
    });
    const isUdp = String(d.protocol || "").toLowerCase() === "udp" || (!rows.some((r) => r.retransmits > 0) && rows.some((r) => r.jitter > 0 || r.lossPct > 0 || r.totalPkts > 0));
    const avgMbps = u.toNum(d.throughput_mbps, 0) > 0 ? u.toNum(d.throughput_mbps, 0) : (rows.length ? rows.reduce((a, r) => a + r.mbps, 0) / rows.length : 0);
    const protoTag = [String(d.protocol || (isUdp ? "udp" : "tcp")).toUpperCase(), d.direction || (d.reverse ? "download" : "upload")].filter(Boolean).join(" · ");
    hostEl.dataset.rows = "few";
    return u.mountChart(hostEl, (tok, el) => {
      if (!rows.length) return null;
      const cw = (el && el.clientWidth) || 640, narrow = cw < 460, cs = getComputedStyle(document.documentElement);
      const accent = u.cssVar("--accent-primary", tok.accentPrimary, cs), avgColor = u.cssVar("--chart-2", tok.chart2, cs);
      const warnColor = u.cssVar("--status-warn", tok.statusWarn, cs), errColor = u.cssVar("--status-danger", tok.statusDanger, cs);
      const jitterColor = u.cssVar("--chart-4", tok.chart4, cs), surface = u.cssVar("--bg-surface", tok.bgSurface, cs), elevated = u.cssVar("--bg-elevated", tok.bgElevated, cs);
      const tpScale = u.computeNiceMax(Math.max.apply(null, rows.map((r) => r.mbps).concat([avgMbps, 1])));
      const maxRetx = rows.reduce((m, r) => Math.max(m, r.retransmits), 0);
      const maxSecVal = isUdp ? Math.max.apply(null, rows.map((r) => Math.max(r.jitter, r.lossPct)).concat([1])) : Math.max(5, maxRetx * 3);
      const secScale = u.computeNiceMax(maxSecVal, isUdp ? undefined : { integer: true });
      const leftPad = Math.max(46, String(tpScale.max).length * 7 + 16), rightPad = Math.max(40, String(secScale.max).length * 7 + 16);
      const areaFill = { type: "linear", x: 0, y: 0, x2: 0, y2: 1, colorStops: [{ offset: 0, color: accent }, { offset: 1, color: surface }] };
      const series = [{
        name: "Throughput (Mbps)", type: "line", yAxisIndex: 0, smooth: false, symbol: rows.length <= 2 ? "circle" : "none", symbolSize: 5, z: 3,
        lineStyle: { color: accent, width: 2.2 }, itemStyle: { color: accent }, areaStyle: { color: areaFill, opacity: 0.2 },
        data: rows.map((r) => r.mbps),
        markLine: avgMbps > 0 ? {
          silent: true, symbol: ["none", "none"], lineStyle: { color: avgColor, type: "dashed", width: 1.5 },
          label: { show: true, position: "insideEndTop", formatter: "avg " + fmtRate(avgMbps) + " Mbps", color: tok.textSecondary, fontFamily: tok.fontMono, fontSize: 10, backgroundColor: elevated, padding: [1, 4], borderRadius: 2 },
          data: [{ yAxis: avgMbps }]
        } : undefined
      }];
      if (isUdp) {
        series.push(
          { name: "Jitter (ms)", type: "line", yAxisIndex: 1, z: 4, symbol: "circle", symbolSize: 5, lineStyle: { color: jitterColor, width: 1.7, type: "dashed" }, itemStyle: { color: jitterColor, borderColor: surface, borderWidth: 1 }, data: rows.map((r) => r.jitter) },
          { name: "Loss (%)", type: "bar", yAxisIndex: 1, z: 2, barMaxWidth: narrow ? 8 : 12, itemStyle: { color: warnColor, borderRadius: [2, 2, 0, 0] }, data: rows.map((r) => ({ value: r.lossPct, itemStyle: { color: r.lossPct >= 5 ? errColor : warnColor, opacity: 0.8 } })) }
        );
      } else {
        series.push({
          name: "Retransmits", type: "scatter", yAxisIndex: 1, z: 4, symbol: "circle",
          itemStyle: { color: warnColor, borderColor: surface, borderWidth: 1.5 },
          data: rows.map((r) => r.retransmits > 0
            ? { value: r.retransmits, symbolSize: narrow ? 7 : 9, itemStyle: { color: r.retransmits >= 5 ? errColor : warnColor, borderColor: surface, borderWidth: 1.5 } }
            : { value: 0, symbolSize: 0 })
        });
      }
      return {
        animation: false, backgroundColor: "transparent", textStyle: { fontFamily: tok.fontSans, color: tok.textPrimary },
        tooltip: Object.assign(u.tooltipStyle(tok), {
          trigger: "axis", axisPointer: { type: "cross", lineStyle: { color: tok.borderStrong } },
          formatter: (params) => {
            const first = Array.isArray(params) ? params[0] : params, r = rows[first ? first.dataIndex : 0];
            if (!r) return "";
            const lines = ["<strong>Interval " + u.escHtml(r.label) + "</strong>" + (protoTag ? " · " + u.escHtml(protoTag) : ""),
              "Throughput: " + u.escHtml(fmtRate(r.mbps)) + " Mbps", "Transferred: " + u.escHtml(fmtBytes(r.bytes))];
            if (isUdp) {
              lines.push("Jitter: " + u.escHtml(u.fmtMs(r.jitter)) + " ms");
              lines.push("Loss: " + u.escHtml(fmtRate(r.lossPct)) + "%" + (r.totalPkts > 0 ? " (" + u.escHtml(r.lostPkts + "/" + r.totalPkts + " pkts") + ")" : ""));
            } else lines.push("Retransmits: " + u.escHtml(String(r.retransmits)));
            if (avgMbps > 0) lines.push("Mean: " + u.escHtml(fmtRate(avgMbps)) + " Mbps");
            return lines.join("<br/>");
          }
        }),
        legend: { bottom: 0, left: "center", itemWidth: 14, itemHeight: 8, itemGap: narrow ? 8 : 12, textStyle: { color: tok.textSecondary, fontSize: 11 }, data: isUdp ? ["Throughput (Mbps)", "Jitter (ms)", "Loss (%)"] : ["Throughput (Mbps)", "Retransmits"] },
        grid: { left: leftPad, right: rightPad, top: 34, bottom: 48, containLabel: false },
        xAxis: { type: "category", data: rows.map((r) => r.label), boundaryGap: true, axisLine: { lineStyle: { color: tok.borderStrong } }, axisLabel: { color: tok.textSecondary, fontSize: 11, fontFamily: tok.fontMono, hideOverlap: true, interval: narrow && rows.length > 8 ? 1 : "auto" } },
        yAxis: [
          { type: "value", name: "Mbps", nameLocation: "end", nameGap: 10, min: 0, max: tpScale.max, splitNumber: narrow ? 4 : 5, nameTextStyle: { align: "right", color: tok.textMuted, fontSize: 11, fontFamily: tok.fontMono }, axisLine: { show: true, lineStyle: { color: tok.borderStrong } }, axisLabel: { color: tok.textSecondary, fontSize: 11, fontFamily: tok.fontMono }, splitLine: { lineStyle: { color: tok.borderHairline, type: "dashed" } } },
          { type: "value", position: "right", name: isUdp ? (narrow ? "ms / %" : "Jitter / Loss") : (narrow ? "Retx" : "Retransmits"), nameLocation: "end", nameGap: 10, min: 0, max: secScale.max, minInterval: isUdp ? undefined : 1, splitNumber: narrow ? 4 : 5, nameTextStyle: { align: "right", color: tok.textMuted, fontSize: 11, fontFamily: tok.fontMono }, axisLine: { show: true, lineStyle: { color: tok.borderStrong } }, axisLabel: { color: tok.textSecondary, fontSize: 11, fontFamily: tok.fontMono }, splitLine: { show: false } }
        ],
        series
      };
    }, "No iPerf3 interval samples recorded.", optPrefix);
  }

  function renderWanSpeedWaveforms(containerOrHost, run, deps, optPrefix) {
    const u = resolveDeps(deps);
    const hostEl = containerOrHost && containerOrHost.querySelector ? (containerOrHost.querySelector(".echart-host") || containerOrHost) : containerOrHost;
    if (!hostEl || typeof u.mountChart !== "function") return null;
    const d = unwrapData(run), raw = Array.isArray(d.samples) ? d.samples : [];
    const idleFallback = u.toNum(d.unloaded_rtt && (d.unloaded_rtt.median_ms || d.unloaded_rtt.avg_ms), 0);
    const sampleBase = raw.reduce((acc, s) => (acc > 0 ? acc : (s && u.toNum(s.unloaded_ms, 0) > 0 ? u.toNum(s.unloaded_ms, 0) : 0)), 0);
    const idleSamples = raw.filter((s) => s && String(s.phase || "").toLowerCase() === "idle" && u.toNum(s.rtt_ms, 0) > 0).map((s) => u.toNum(s.rtt_ms, 0));
    const baselineMs = idleFallback || sampleBase || (idleSamples.length ? idleSamples.reduce((a, b) => a + b, 0) / idleSamples.length : 0);
    const rows = raw.filter((s) => s && typeof s === "object").map((s, idx) => {
      const phase = String(s.phase || "").toLowerCase().trim() || "idle";
      const sec = Math.max(0, u.toNum(s.elapsed_ms, idx * 100) / 1000), mbps = Math.max(0, u.toNum(s.mbps, 0));
      const rtt = u.toNum(s.rtt_ms, 0) > 0 ? u.toNum(s.rtt_ms, 0) : null;
      const baseRtt = u.toNum(s.unloaded_ms, 0) > 0 ? u.toNum(s.unloaded_ms, 0) : (baselineMs > 0 ? baselineMs : null);
      const bloat = rtt != null && baseRtt != null && phase !== "idle" ? Math.max(0, rtt - baseRtt) : 0;
      return { sec, phase, mbps, rtt, baseRtt, bloat };
    }).sort((a, b) => a.sec - b.sec);
    const grade = String(d.bufferbloat_grade || "").trim(), spans = computePhaseSpans(rows);
    const hasFinNum = (v) => v !== null && v !== undefined && v !== "" && typeof v !== "boolean" && Number.isFinite(Number(v));
    const hasApiBloat = hasFinNum(d.download_bloat_ms) || hasFinNum(d.upload_bloat_ms);
    const apiBloat = Math.max(0, u.toNum(d.download_bloat_ms, 0), u.toNum(d.upload_bloat_ms, 0));
    const maxBloat = hasApiBloat ? apiBloat : rows.reduce((m, r) => Math.max(m, r.bloat), 0);
    hostEl.dataset.rows = "many";
    return u.mountChart(hostEl, (tok, el) => {
      if (!rows.length) return null;
      const cw = (el && el.clientWidth) || 640, narrow = cw < 460, compact = cw < 380, cs = getComputedStyle(document.documentElement);
      const dlColor = u.cssVar("--chart-1", tok.chart1, cs) || u.cssVar("--accent-primary", tok.accentPrimary, cs);
      const ulColor = u.cssVar("--chart-3", tok.chart3, cs), baseColor = u.cssVar("--chart-2", tok.chart2, cs);
      const rttColor = u.cssVar("--chart-4", tok.chart4, cs), warnColor = u.cssVar("--status-warn", tok.statusWarn, cs);
      const errColor = u.cssVar("--status-danger", tok.statusDanger, cs), okColor = u.cssVar("--status-ok", tok.statusOk, cs), surface = u.cssVar("--bg-surface", tok.bgSurface, cs);
      const gradeTone = grade === "F" ? errColor : (grade === "C" || grade === "D" ? warnColor : (grade ? okColor : tok.textPrimary));
      const maxMbps = Math.max.apply(null, rows.map((r) => r.mbps).concat([u.toNum(d.download_mbps, 0), u.toNum(d.upload_mbps, 0), 1]));
      const maxRtt = Math.max.apply(null, rows.map((r) => Math.max(r.rtt || 0, r.baseRtt || 0)).concat([1]));
      const tpScale = u.computeNiceMax(maxMbps), rttScale = u.computeNiceMax(maxRtt), maxSec = Math.max(0.5, rows[rows.length - 1].sec);
      const leftPad = Math.max(48, Math.max(String(tpScale.max).length, String(rttScale.max).length) * 7 + 16), rightPad = narrow ? 14 : 20;
      const bandColors = { idle: tok.textMuted, download: dlColor, upload: ulColor }, bandTitles = { idle: "Idle", download: "Download", upload: "Upload" };
      const makeBands = (labeled) => ({
        silent: true,
        label: labeled ? { show: true, position: "insideTop", distance: 4, color: tok.textMuted, fontFamily: tok.fontMono, fontSize: 10 } : { show: false },
        data: spans.map((sp) => [{ name: labeled ? (bandTitles[sp.phase] || sp.phase) : "", xAxis: sp.start, itemStyle: { color: bandColors[sp.phase] || tok.textMuted, opacity: sp.phase === "idle" ? 0.06 : 0.08 } }, { xAxis: sp.end }])
      });
      const grad = (c) => ({ type: "linear", x: 0, y: 0, x2: 0, y2: 1, colorStops: [{ offset: 0, color: c }, { offset: 1, color: surface }] });
      const titleTxt = compact
        ? ((grade ? "Grade " + grade + " · " : "") + "+" + u.fmtMs(maxBloat) + " ms loaded bloat")
        : ((grade ? "Bufferbloat Grade " + grade + " · " : "") + "Idle " + u.fmtMs(baselineMs) + " ms · +" + u.fmtMs(maxBloat) + " ms loaded bloat");
      return {
        animation: false, backgroundColor: "transparent", textStyle: { fontFamily: tok.fontSans, color: tok.textPrimary },
        title: { text: titleTxt, left: leftPad, top: 0, textStyle: { color: gradeTone, fontSize: narrow ? 11 : 12, fontWeight: 700, fontFamily: tok.fontMono } },
        axisPointer: { link: [{ xAxisIndex: "all" }] },
        tooltip: Object.assign(u.tooltipStyle(tok), {
          trigger: "axis", axisPointer: { type: "line", lineStyle: { color: tok.borderStrong } },
          formatter: (params) => {
            const list = Array.isArray(params) ? params : [params], p0 = list.find((p) => p && p.dataIndex != null), r = p0 ? rows[p0.dataIndex] : null;
            if (!r) return "";
            const pLbl = bandTitles[r.phase] || r.phase, tpTxt = r.phase === "idle" ? "0 (Idle)" : fmtRate(r.mbps) + " Mbps";
            const bloatTxt = r.phase === "idle" ? "0 ms (Idle)" : (r.rtt != null && r.baseRtt != null ? "+" + u.fmtMs(r.bloat) + " ms" : "—");
            const lines = ["<strong>Phase: " + u.escHtml(pLbl) + "</strong> · " + u.escHtml(r.sec.toFixed(2)) + " s",
              "Throughput: " + u.escHtml(tpTxt), "Loaded RTT: " + u.escHtml(r.rtt != null ? u.fmtMs(r.rtt) + " ms" : "—"),
              "Idle Baseline: " + u.escHtml(r.baseRtt != null ? u.fmtMs(r.baseRtt) + " ms" : "—"), "+Bloat: " + u.escHtml(bloatTxt)];
            if (grade) lines.push("Bufferbloat Grade: <strong>" + u.escHtml(grade) + "</strong>");
            return lines.join("<br/>");
          }
        }),
        legend: { bottom: 0, left: "center", itemWidth: 14, itemHeight: 8, itemGap: narrow ? 8 : 12, textStyle: { color: tok.textSecondary, fontSize: 11 }, data: ["Download", "Upload", "Loaded RTT", "Idle Baseline"] },
        grid: [
          { left: leftPad, right: rightPad, top: 44, height: "28%", containLabel: false },
          { left: leftPad, right: rightPad, top: "58%", bottom: 46, containLabel: false }
        ],
        xAxis: [
          { type: "value", gridIndex: 0, min: 0, max: maxSec, axisLine: { lineStyle: { color: tok.borderStrong } }, axisTick: { show: false }, axisLabel: { show: false }, splitLine: { show: false } },
          { type: "value", gridIndex: 1, min: 0, max: maxSec, splitNumber: narrow ? 4 : 6, axisLine: { lineStyle: { color: tok.borderStrong } }, axisLabel: { color: tok.textSecondary, fontSize: 11, fontFamily: tok.fontMono, hideOverlap: true, formatter: (v) => Number(v.toFixed(1)) + "s" }, splitLine: { lineStyle: { color: tok.borderHairline, type: "dotted" } } }
        ],
        yAxis: [
          { type: "value", gridIndex: 0, name: "Mbps", nameLocation: "end", nameGap: 8, min: 0, max: tpScale.max, splitNumber: 3, nameTextStyle: { align: "right", color: tok.textMuted, fontSize: 11, fontFamily: tok.fontMono }, axisLine: { show: true, lineStyle: { color: tok.borderStrong } }, axisLabel: { color: tok.textSecondary, fontSize: 11, fontFamily: tok.fontMono }, splitLine: { lineStyle: { color: tok.borderHairline, type: "dashed" } } },
          { type: "value", gridIndex: 1, name: "RTT ms", nameLocation: "end", nameGap: 8, min: 0, max: rttScale.max, splitNumber: 3, nameTextStyle: { align: "right", color: tok.textMuted, fontSize: 11, fontFamily: tok.fontMono }, axisLine: { show: true, lineStyle: { color: tok.borderStrong } }, axisLabel: { color: tok.textSecondary, fontSize: 11, fontFamily: tok.fontMono }, splitLine: { lineStyle: { color: tok.borderHairline, type: "dashed" } } }
        ],
        series: [
          { name: "Download", type: "line", xAxisIndex: 0, yAxisIndex: 0, showSymbol: false, symbolSize: 5, connectNulls: false, z: 3, lineStyle: { color: dlColor, width: 2.2 }, itemStyle: { color: dlColor }, areaStyle: { color: grad(dlColor), opacity: 0.22 }, markArea: makeBands(true), data: rows.map((r) => [r.sec, r.phase === "download" ? r.mbps : null]) },
          { name: "Upload", type: "line", xAxisIndex: 0, yAxisIndex: 0, showSymbol: false, symbolSize: 5, connectNulls: false, z: 3, lineStyle: { color: ulColor, width: 2.2 }, itemStyle: { color: ulColor }, areaStyle: { color: grad(ulColor), opacity: 0.22 }, data: rows.map((r) => [r.sec, r.phase === "upload" ? r.mbps : null]) },
          { name: "Idle Baseline", type: "line", xAxisIndex: 1, yAxisIndex: 1, symbol: "none", z: 2, lineStyle: { color: baseColor, width: 1.5, type: "dashed" }, itemStyle: { color: baseColor }, markArea: makeBands(false), data: rows.map((r) => [r.sec, r.baseRtt]) },
          {
            name: "Loaded RTT", type: "line", xAxisIndex: 1, yAxisIndex: 1, showSymbol: true, connectNulls: true, z: 4,
            lineStyle: { color: rttColor, width: 2 }, itemStyle: { color: rttColor },
            data: rows.map((r) => r.rtt == null ? [r.sec, null] : {
              value: [r.sec, r.rtt], symbolSize: r.bloat >= 200 ? 7 : (r.bloat >= 60 ? 5.5 : (narrow ? 3 : 4)),
              itemStyle: { color: r.phase === "idle" ? baseColor : (r.bloat >= 200 ? errColor : (r.bloat >= 60 ? warnColor : rttColor)), borderColor: surface, borderWidth: 1 }
            })
          }
        ]
      };
    }, "No WAN speed telemetry samples recorded.", optPrefix);
  }

  function renderWave2Charts(pfx, run, deps) {
    const r = run && typeof run === "object" ? run : {}, tool = r.tool, isIPerf = tool === "iperf3_probe", isWan = tool === "wan_speed_test";
    if (!isIPerf && !isWan) return false;
    const title = isIPerf ? "iPerf3 Throughput & Quality" : "WAN Speed & Loaded Bufferbloat";
    if (pfx === "run") {
      const wrap = document.getElementById("runWhiskersWrap"), host = document.getElementById("runWhiskersHost");
      if (wrap) { wrap.hidden = false; const hdr = wrap.querySelector(".chart-title"); if (hdr) hdr.textContent = title; }
      if (!host) return false;
      host.setAttribute("aria-label", title + " chart");
      isIPerf ? renderIPerf3Waveform(host, r, deps, "run") : renderWanSpeedWaveforms(host, r, deps, "run");
      return true;
    }
    if (pfx === "drawer") {
      const host = document.getElementById("jobDrawerChartsHost");
      if (!host) return false;
      const box = document.createElement("div"); box.className = "chart-panel";
      const h = document.createElement("h3"); h.className = "chart-title"; h.textContent = title;
      const ch = document.createElement("div"); ch.className = "echart-host"; ch.setAttribute("role", "img"); ch.setAttribute("aria-label", title + " chart");
      box.append(h, ch); host.appendChild(box);
      isIPerf ? renderIPerf3Waveform(ch, r, deps, "drawer") : renderWanSpeedWaveforms(ch, r, deps, "drawer");
      return true;
    }
    return false;
  }

  const api = {
    isWave2StandaloneChart,
    renderIPerf3Waveform,
    renderWanSpeedWaveforms,
    renderWanSpeedWaveform: renderWanSpeedWaveforms,
    renderWave2Charts,
    renderOutcomeCharts: renderWave2Charts
  };
  globalScope.NetUtilsChartsWave2 = api;
})(typeof window !== "undefined" ? window : globalThis);
