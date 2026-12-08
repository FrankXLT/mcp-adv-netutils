(function (globalScope) {
  "use strict";

  const THEME_KEY = "netutils_theme", DENSITY_KEY = "netutils_density", ALLOWED_THEMES = { white: 1, paper: 1, "dark-paper": 1, dark: 1 };
  const OAW_THEME_KEYS = ["oaw_theme_v99", "quiet-ui-site-theme", THEME_KEY];
  (function restoreEarlyThemeAndDensity() {
    let theme = "white", density = "d2";
    try {
      const q = new URLSearchParams(globalScope.location.search || "").get("theme");
      if (q && ALLOWED_THEMES[q] === 1) theme = q;
      else {
        for (let i = 0; i < OAW_THEME_KEYS.length; i += 1) {
          const st = globalScope.localStorage.getItem(OAW_THEME_KEYS[i]);
          if (st && ALLOWED_THEMES[st] === 1) { theme = st; break; }
        }
      }
      const sd = globalScope.localStorage.getItem(DENSITY_KEY);
      if (sd === "d2" || sd === "d3") density = sd;
    } catch (_) {}
    document.documentElement.dataset.theme = theme; document.documentElement.dataset.density = density;
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute("content", theme === "dark" || theme === "dark-paper" ? "dark" : "light");
  })();

  const REGISTRY = new Map();
  const toNum = (val, fallback) => { const n = Number(val); return Number.isFinite(n) ? n : fallback; };
  const fmtMs = (val) => { const n = toNum(val, 0); return Math.abs(n) >= 100 ? String(Math.round(n)) : (Math.abs(n) >= 10 ? String(Number(n.toFixed(1))) : String(Number(n.toFixed(2)))); };
  const fmtTooltipMs = (val) => { const n = toNum(val, 0); return n >= 1000 ? (n / 1000).toFixed(2) + " s (" + Math.round(n) + " ms)" : fmtMs(n) + " ms"; };
  const fmtCompactSpike = (val) => { const n = toNum(val, 0); return n >= 1000 ? Number((n / 1000).toFixed(1)) + "s" : Math.round(n) + "ms"; };
  const ESC_MAP = { "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" };
  const escHtml = (str) => String(str == null ? "" : str).replace(/[&<>"']/g, (c) => ESC_MAP[c]);
  const isChartFreeTool = (t) => t === "whois_query" || t === "wol_wake" || t === "ip_subnet_calc";
  const isStandaloneChartTool = (t) => t === "ping" || t === "render_run_digest" || t === "iperf3_probe" || t === "wan_speed_test";
  function cssVar(name, fb, csObj) {
    try { const v = (csObj || getComputedStyle(document.documentElement)).getPropertyValue(name).trim(); if (v) return v; } catch (_) {}
    return fb || "currentColor";
  }
  function trimLabel(str, maxLen) {
    const s = String(str || ""); if (s.length <= maxLen) return s;
    const noParen = s.replace(/\s*\([^)]*\)\s*$/, ""); if (noParen.length >= 6 && noParen.length <= maxLen) return noParen;
    let cut = s.slice(0, Math.max(1, maxLen - 1)).replace(/\s+$/, "");
    if ((cut.match(/\(/g) || []).length > (cut.match(/\)/g) || []).length) cut = cut.replace(/\s*\([^()]*$/, "");
    if ((cut.match(/\[/g) || []).length > (cut.match(/\]/g) || []).length) cut = cut.replace(/\s*\[[^\[\]]*$/, "");
    return cut.length >= s.length ? s : cut + "…";
  }
  function readThemeTokens() {
    const cs = getComputedStyle(document.documentElement), p = (n, fb) => cssVar(n, fb, cs);
    return {
      textPrimary: p("--text-primary"), textSecondary: p("--text-secondary"), textMuted: p("--text-muted"),
      bgSurface: p("--bg-surface"), bgElevated: p("--bg-elevated"), bgSubtle: p("--bg-subtle"),
      borderHairline: p("--border-hairline"), borderStrong: p("--border-strong"), accentPrimary: p("--accent-primary"),
      statusOk: p("--status-ok"), statusWarn: p("--status-warn"), statusDanger: p("--status-danger"),
      chart1: p("--chart-1"), chart2: p("--chart-2"), chart3: p("--chart-3"), chart4: p("--chart-4"), chart5: p("--chart-5"),
      fontSans: p("--font-sans", "sans-serif"), fontMono: p("--font-mono", "monospace")
    };
  }
  const isIntCountUnit = (name) => /^(?:ports?|records?|address(?:es)?|services?|devices?)$/i.test(String(name || "").trim());
  function computeNiceMax(maxVal, opts) {
    const cfg = opts && typeof opts === "object" ? opts : {}, headroom = Math.max(1, toNum(cfg.headroom, 1.12)), isInt = Boolean(cfg.integer);
    const raw = Math.max(1, isInt ? Math.ceil(toNum(maxVal, 1)) : toNum(maxVal, 10)), target = raw * headroom;
    const stepFb = Math.pow(10, Math.floor(Math.log10(Math.max(1e-6, raw) / 4)));
    const scale = (globalScope.QuietSvgLayout && typeof globalScope.QuietSvgLayout.niceScale125 === "function")
      ? globalScope.QuietSvgLayout.niceScale125(0, target, { targetTicks: 5, includeZero: true })
      : { min: 0, max: Math.ceil(target / stepFb) * stepFb, step: stepFb };
    if (!isInt) return scale;
    const step = Math.max(1, Math.ceil(toNum(scale.step, 1)));
    return { min: 0, max: Math.max(1, Math.ceil(raw / step) * step), step };
  }
  function computeGutterPx(labels, tok, maxPx) {
    const cap = maxPx || 168;
    if (globalScope.QuietSvgLayout && typeof globalScope.QuietSvgLayout.measureCategoryGutter === "function") return globalScope.QuietSvgLayout.measureCategoryGutter(labels, { minPx: 76, maxPx: cap, maxChars: 24, maxLines: 1, fontFamily: tok.fontSans, fontSize: 11 }).gutterPx;
    let maxLen = 0; for (let i = 0; i < labels.length; i += 1) maxLen = Math.max(maxLen, String(labels[i] || "").length);
    return Math.max(80, Math.min(cap, maxLen * 7 + 18));
  }
  const inferPrefix = (hostEl, optPrefix) => optPrefix || (hostEl && hostEl.dataset && hostEl.dataset.chartPrefix) ||
    (hostEl && hostEl.id && hostEl.id.startsWith("jobDrawer") ? "drawer" : hostEl && hostEl.id && hostEl.id.startsWith("run") ? "run" : hostEl && hostEl.id && hostEl.id.startsWith("history") ? "watcher" : "info");
  function disposeHost(hostEl) {
    if (!hostEl) return;
    const entry = REGISTRY.get(hostEl);
    if (entry) { if (typeof entry.stopResize === "function") entry.stopResize(); if (entry.chart && (!entry.chart.isDisposed || !entry.chart.isDisposed())) entry.chart.dispose(); REGISTRY.delete(hostEl); }
    if (globalScope.echarts && typeof globalScope.echarts.getInstanceByDom === "function") { const ex = globalScope.echarts.getInstanceByDom(hostEl); if (ex && (!ex.isDisposed || !ex.isDisposed())) ex.dispose(); }
  }
  const disposeByPrefix = (prefix) => Array.from(REGISTRY.entries()).forEach(([h, e]) => { if (e.prefix === prefix || !document.contains(h)) disposeHost(h); });
  const disposeAll = () => Array.from(REGISTRY.keys()).forEach(disposeHost);
  function attachResize(hostEl, chart) {
    if (globalScope.QuietEChartsDefaults && typeof globalScope.QuietEChartsDefaults.observeChartResize === "function") return globalScope.QuietEChartsDefaults.observeChartResize(hostEl, chart);
    let raf = 0, ro = null;
    const resizeNow = () => { if (raf) return; raf = globalScope.requestAnimationFrame(() => { raf = 0; if (hostEl.clientWidth > 0 && (!chart.isDisposed || !chart.isDisposed())) chart.resize(); }); };
    if (typeof globalScope.ResizeObserver === "function") { ro = new globalScope.ResizeObserver(resizeNow); ro.observe(hostEl); } else globalScope.addEventListener("resize", resizeNow);
    return () => { if (raf) globalScope.cancelAnimationFrame(raf); if (ro) ro.disconnect(); else globalScope.removeEventListener("resize", resizeNow); };
  }
  function mountChart(hostEl, buildOptionFn, emptyMsg, optPrefix) {
    if (!hostEl) return null;
    disposeHost(hostEl);
    const showEmpty = (msg) => { const p = document.createElement("p"); p.className = "chart-empty"; p.textContent = msg; hostEl.replaceChildren(p); return null; };
    const opt = buildOptionFn(readThemeTokens(), hostEl);
    if (!opt) { hostEl.removeAttribute("data-rows"); return showEmpty(emptyMsg || "No chart data available."); }
    if (!globalScope.echarts || typeof globalScope.echarts.init !== "function") return showEmpty("Chart engine unavailable.");
    hostEl.replaceChildren();
    const chart = globalScope.echarts.init(hostEl, null, { renderer: "svg" });
    chart.setOption(opt, true);
    REGISTRY.set(hostEl, { chart, buildOption: buildOptionFn, stopResize: attachResize(hostEl, chart), prefix: inferPrefix(hostEl, optPrefix) });
    return chart;
  }
  const tooltipStyle = (tok) => ({ backgroundColor: tok.bgElevated, borderColor: tok.borderStrong, borderWidth: 1, textStyle: { color: tok.textPrimary, fontFamily: tok.fontSans, fontSize: 12 }, confine: true });
  function verticalChartBase(tok, cfg) {
    const xAxis = cfg.xAxis || { type: "category", data: cfg.cats, boundaryGap: cfg.boundaryGap !== false, axisLine: { lineStyle: { color: tok.borderStrong } }, axisLabel: { color: tok.textSecondary, fontSize: 11, fontFamily: cfg.xMono ? tok.fontMono : undefined, hideOverlap: true, interval: cfg.xInterval != null ? cfg.xInterval : 0 } };
    return {
      animation: false, backgroundColor: "transparent", textStyle: { fontFamily: tok.fontSans, color: tok.textPrimary },
      tooltip: Object.assign(tooltipStyle(tok), { trigger: "axis", formatter: cfg.tipFmt }),
      legend: { bottom: 0, left: "center", itemWidth: 14, itemHeight: 8, itemGap: cfg.narrow ? 8 : 12, textStyle: { color: tok.textSecondary, fontSize: 11 }, data: cfg.legendData },
      grid: cfg.grid || { left: Math.max(48, String(cfg.scale.max).length * 7 + 18), right: 18, top: 24, bottom: 52, containLabel: false },
      xAxis, yAxis: { type: "value", name: "ms", nameGap: cfg.nameGap || 10, min: 0, max: cfg.scale.max, nameTextStyle: { align: cfg.yNameAlign, color: tok.textMuted, fontSize: 11, fontFamily: tok.fontMono }, axisLine: { lineStyle: { color: tok.borderStrong } }, axisLabel: { color: tok.textSecondary, fontSize: 11, fontFamily: tok.fontMono }, splitLine: { lineStyle: { color: tok.borderHairline, type: "dashed" } } },
      series: cfg.series
    };
  }
  const rightLabelStyle = (tok, fmt, dist) => ({ show: true, position: "right", distance: dist || 6, fontFamily: tok.fontMono, fontSize: 11, color: tok.textSecondary, textBorderColor: tok.bgElevated, textBorderWidth: 4, formatter: fmt });
  function parseHopNum(item, fallbackIdx) {
    if (item && item.hop != null && Number.isFinite(Number(item.hop))) return Number(item.hop);
    const lbl = String((item && (item.label || item.name)) || ""), m = lbl.match(/^(?:\[|hop\s*#?|#)?(\d+)\b/i) || lbl.match(/\bhop\s*#?(\d+)\b/i);
    return m ? Number(m[1]) : (fallbackIdx != null ? fallbackIdx + 1 : null);
  }
  function normalizeWhiskers(rawSeries) {
    const list = Array.isArray(rawSeries) ? rawSeries : (rawSeries && (rawSeries.series || rawSeries.hops || rawSeries.stages)) || [], raw = [];
    for (let i = 0; i < list.length; i += 1) {
      const item = list[i]; if (!item || typeof item !== "object") continue;
      const min = toNum(item.minMs !== undefined ? item.minMs : item.min, 0), avg = toNum(item.avgMs !== undefined ? item.avgMs : (item.avg !== undefined ? item.avg : item.rttMs), min);
      const max = toNum(item.maxMs !== undefined ? item.maxMs : item.max, avg), lo = Math.max(0, Math.min(min, avg, max)), hi = Math.max(lo, min, avg, max);
      raw.push({ label: String(item.label || item.name || item.hop || ("Hop " + (i + 1))), hopNum: parseHopNum(item, null), segment: String(item.segment || "").trim(), hostname: String(item.hostname || "").trim(), silent: Boolean(item.silent), min: lo, avg: Math.min(hi, Math.max(lo, avg)), max: hi, lossPct: Math.min(100, Math.max(0, toNum(item.lossPct !== undefined ? item.lossPct : item.loss, 0))) });
    }
    let lastResp = -1;
    for (let i = 0; i < raw.length; i += 1) if (!raw[i].silent && !(raw[i].lossPct >= 100 && raw[i].max === 0)) lastResp = i;
    const isSilent = (r, idx) => r.silent || (idx < lastResp && r.lossPct >= 100 && r.max === 0 && /\(\*\)|:\s*\*\s*$|^\s*\*\s*$/.test(r.label)), out = [];
    let prevAvg = null;
    for (let i = 0; i < raw.length; i += 1) {
      if (isSilent(raw[i], i)) {
        let j = i; while (j + 1 < raw.length && isSilent(raw[j + 1], j + 1)) j += 1;
        const cnt = j - i + 1, h1 = raw[i].hopNum ?? (i + 1), h2 = raw[j].hopNum ?? (j + 1), hopTag = cnt === 1 ? "Hop " + h1 : "Hops " + h1 + "–" + h2;
        out.push({ label: hopTag + " · " + (cnt === 1 ? "1 silent transit router" : cnt + " silent transit routers"), axisLabel: hopTag, min: 0, avg: 0, max: 0, lossPct: 100, isSilent: true, silentCount: cnt });
        i = j; continue;
      }
      const r = Object.assign({}, raw[i], { isSilent: false, deltaMs: null });
      if (!(r.lossPct >= 100 || (r.max === 0 && r.lossPct > 0))) { if (prevAvg !== null) r.deltaMs = r.avg - prevAvg; prevAvg = r.avg; }
      out.push(r);
    }
    return out;
  }
  function horizontalChartBase(tok, hostEl, cats, maxVal, xName, rightPad, bottomPad, tipFmt, series) {
    const narrow = ((hostEl && hostEl.clientWidth) || 640) < 460, isCount = isIntCountUnit(xName);
    const scale = computeNiceMax(maxVal, isCount ? { integer: true } : undefined);
    const axisLabel = { color: tok.textSecondary, fontSize: 11, fontFamily: tok.fontMono, hideOverlap: true };
    if (isCount) axisLabel.formatter = (v) => (Math.abs(v - Math.round(v)) < 1e-6 ? String(Math.round(v)) : "");
    const xAxis = { type: "value", name: xName || "ms", nameLocation: "end", nameGap: 6, min: 0, max: scale.max, splitNumber: isCount ? Math.min(narrow ? 3 : 5, scale.max) : (narrow ? 3 : 5), nameTextStyle: { color: tok.textMuted, fontSize: 11, fontFamily: tok.fontMono, align: "left", verticalAlign: "top", padding: [5, 0, 0, 2] }, axisLine: { lineStyle: { color: tok.borderStrong } }, axisLabel, splitLine: { lineStyle: { color: tok.borderHairline, type: "dashed" } } };
    if (isCount) xAxis.minInterval = 1;
    return {
      animation: false, backgroundColor: "transparent", textStyle: { fontFamily: tok.fontSans, color: tok.textPrimary },
      tooltip: Object.assign(tooltipStyle(tok), { trigger: "axis", axisPointer: { type: "shadow" }, formatter: tipFmt }),
      grid: { left: computeGutterPx(cats, tok, narrow ? 116 : 172), right: narrow ? Math.min(rightPad, 88) : rightPad, top: 14, bottom: bottomPad, containLabel: false },
      xAxis, yAxis: { type: "category", inverse: true, data: cats, axisLine: { lineStyle: { color: tok.borderStrong } }, axisTick: { show: false }, axisLabel: { color: tok.textPrimary, fontSize: 11 } },
      series
    };
  }
  function renderWhiskers(hostEl, rawSeries, optPrefix) {
    const rows = normalizeWhiskers(rawSeries), isLossOnly = (r) => !r.isSilent && (r.lossPct >= 100 || (r.max === 0 && r.lossPct > 0));
    if (hostEl) hostEl.dataset.rows = rows.length > 6 ? "many" : "few";
    return mountChart(hostEl, (tok, el) => {
      if (!rows.length) return null;
      const narrow = (el.clientWidth || 640) < 460, cats = rows.map((r) => trimLabel(r.axisLabel || r.label, narrow ? 18 : 26));
      const maxVal = Math.max.apply(null, rows.map((r) => r.max).concat([1])), silentStub = maxVal * 0.08;
      const fmtVal = (r) => r.isSilent ? (r.silentCount === 1 ? "Silent transit" : r.silentCount + " silent") : r.lossPct >= 100 ? "100% loss" :
        (r.max === 0 && r.lossPct > 0) ? fmtMs(r.lossPct) + "% loss" : fmtMs(r.avg) + " ms" + (r.deltaMs != null && !narrow ? " (" + (r.deltaMs >= 0 ? "+" : "") + fmtMs(r.deltaMs) + ")" : "") + (r.lossPct > 0 ? " [" + fmtMs(r.lossPct) + "%]" : "");
      const maxLblLen = rows.reduce((m, r) => Math.max(m, fmtVal(r).length), 0);
      const rightPad = narrow ? Math.min(118, Math.max(76, maxLblLen * 6)) : Math.min(180, Math.max(96, maxLblLen * 7 + 18));
      const opt = horizontalChartBase(tok, el, cats, maxVal, "ms", rightPad, 52, (params) => {
        const first = Array.isArray(params) ? params[0] : params, r = rows[first ? first.dataIndex : 0];
        if (!r) return "";
        const lbl = "<strong>" + escHtml(r.label) + "</strong>";
        if (r.isSilent) return [lbl, "Status: Silent transit (traffic flowing)", "Routers may rate-limit ICMP Time-Exceeded replies while forwarding packets."].join("<br/>");
        const meta = []; if (r.segment) meta.push("Segment: " + escHtml(r.segment)); if (r.hostname) meta.push("Host: " + escHtml(r.hostname));
        if (isLossOnly(r)) return [lbl].concat(meta, ["Packet Loss: " + escHtml(fmtMs(r.lossPct)) + "%"]).join("<br/>");
        return [lbl].concat(meta, ["Min / Avg / Max: " + escHtml(fmtMs(r.min) + " / " + fmtMs(r.avg) + " / " + fmtMs(r.max)) + " ms"],
          r.deltaMs != null ? ["Hop Delta: " + escHtml((r.deltaMs >= 0 ? "+" : "") + fmtMs(r.deltaMs)) + " ms"] : [], ["Loss: " + escHtml(fmtMs(r.lossPct)) + "%"]).join("<br/>");
      }, [
        {
          name: "Min–Max Range", type: "custom", z: 2, itemStyle: { color: tok.accentPrimary },
          data: rows.map((r, idx) => [idx, r.min, r.max, r.avg, r.lossPct, r.isSilent ? 1 : 0]),
          renderItem: (_p, api) => {
            const idx = api.value(0), lo = api.value(1), hi = api.value(2), loss = api.value(4), silent = api.value(5) === 1;
            if (silent) {
              const p0 = api.coord([0, idx]), p1 = api.coord([silentStub, idx]);
              return { type: "group", children: [{ type: "line", shape: { x1: p0[0], y1: p0[1], x2: p1[0], y2: p1[1] }, style: { stroke: tok.textMuted, lineWidth: 1.5, lineDash: [3, 3] } }, { type: "circle", shape: { cx: p0[0], cy: p0[1], r: 3.5 }, style: { fill: tok.bgSurface, stroke: tok.textMuted, lineWidth: 1.5 } }] };
            }
            if (loss >= 100 || (hi === 0 && loss > 0)) return null;
            const pLo = api.coord([lo, idx]), pHi = api.coord([hi, idx]), stroke = loss >= 20 ? tok.statusDanger : (loss > 0 ? tok.statusWarn : tok.accentPrimary);
            return { type: "group", children: [{ type: "line", shape: { x1: pLo[0], y1: pLo[1], x2: pHi[0], y2: pHi[1] }, style: { stroke, lineWidth: 2.2 } }, { type: "line", shape: { x1: pLo[0], y1: pLo[1] - 6, x2: pLo[0], y2: pLo[1] + 6 }, style: { stroke, lineWidth: 2 } }, { type: "line", shape: { x1: pHi[0], y1: pHi[1] - 6, x2: pHi[0], y2: pHi[1] + 6 }, style: { stroke, lineWidth: 2 } }] };
          }
        },
        { name: "Average RTT", type: "scatter", z: 4, symbolSize: 9, itemStyle: { color: tok.chart2, borderColor: tok.bgSurface, borderWidth: 1.5 },
          data: rows.map((r, idx) => (r.isSilent || isLossOnly(r) ? null : { value: [r.avg, idx], itemStyle: { color: r.lossPct >= 20 ? tok.statusDanger : (r.lossPct > 0 ? tok.statusWarn : tok.chart2), borderColor: tok.bgSurface, borderWidth: 1.5 } })) },
        { name: "Value Labels", type: "scatter", z: 5, silent: true, legendHoverLink: false, tooltip: { show: false },
          data: rows.map((r, idx) => isLossOnly(r) ? { value: [0, idx], symbol: "diamond", symbolSize: 8, itemStyle: { color: tok.statusDanger, borderColor: tok.bgSurface, borderWidth: 1.5 }, label: { color: tok.statusDanger } } :
            { value: [r.isSilent ? silentStub : r.max, idx], symbol: "circle", symbolSize: 1, itemStyle: { color: "transparent", borderWidth: 0 }, label: r.isSilent ? { color: tok.textMuted } : undefined }),
          label: rightLabelStyle(tok, (p) => (rows[p.dataIndex] ? fmtVal(rows[p.dataIndex]) : ""), 10) }
      ]);
      opt.legend = { bottom: 0, left: "center", itemWidth: 14, itemHeight: 8, textStyle: { color: tok.textSecondary, fontSize: 11 }, data: [{ name: "Min–Max Range", icon: "rect", itemStyle: { color: tok.accentPrimary } }, { name: "Average RTT", icon: "circle", itemStyle: { color: tok.chart2, borderColor: tok.bgSurface, borderWidth: 1.5 } }] };
      return opt;
    }, "No latency whisker data available.", optPrefix);
  }

  function extractStaircaseHops(outcome) {
    const d = (outcome && outcome.data) || {}, rawHops = (Array.isArray(d.hops) && d.hops) || (d.mtr && Array.isArray(d.mtr.hops) && d.mtr.hops) || (d.traceroute && Array.isArray(d.traceroute.hops) && d.traceroute.hops) || [];
    const points = []; let silentSkip = 0;
    for (let i = 0; i < rawHops.length; i += 1) {
      const h = rawHops[i]; if (!h || typeof h !== "object") continue;
      const loss = toNum(h.loss_pct, 0), avg = toNum(h.avg_ms !== undefined ? h.avg_ms : h.avg_rtt_ms, 0);
      const silent = Boolean(h.silent) || Boolean(h.timed_out) || !h.ip || h.ip === "*" || (loss >= 100 && !(avg > 0));
      if (silent) { silentSkip += 1; continue; }
      const samples = [];
      (Array.isArray(h.rtt_ms) ? h.rtt_ms : []).forEach((v) => { if (Number(v) > 0) samples.push(Number(v)); });
      (Array.isArray(h.responders) ? h.responders : []).forEach((r) => (Array.isArray(r.probe_rtts) ? r.probe_rtts : []).forEach((v) => { if (v != null && Number(v) > 0) samples.push(Number(v)); }));
      const lo = h.best_ms > 0 ? Number(h.best_ms) : (samples.length ? Math.min.apply(null, samples) : avg);
      const hi = h.worst_ms > 0 ? Number(h.worst_ms) : (samples.length ? Math.max.apply(null, samples) : avg);
      const ecmp = Array.isArray(h.responders) && h.responders.length > 1 ? h.responders.map((r) => r.ip).filter(Boolean).join(", ") : "";
      points.push({ hop: h.hop || (i + 1), label: "H" + (h.hop || (i + 1)), ip: h.ip, host: h.hostname || "", ecmp, min: Math.min(lo, avg), avg, max: Math.max(hi, avg), loss, silentBefore: silentSkip });
      silentSkip = 0;
    }
    return points;
  }

  function renderLatencyStaircase(hostEl, outcome, optPrefix) {
    const pts = extractStaircaseHops(outcome);
    if (!pts.length) return outcome && Array.isArray(outcome.whiskers) && outcome.whiskers.length ? renderWhiskers(hostEl, outcome.whiskers, optPrefix) : mountChart(hostEl, () => null, "No hop latency data available.", optPrefix);
    if (hostEl) hostEl.dataset.rows = pts.length > 8 ? "many" : "few";
    return mountChart(hostEl, (tok, el) => {
      const narrow = (el.clientWidth || 640) < 460, scale = computeNiceMax(Math.max.apply(null, pts.map((p) => p.max).concat([1])));
      return verticalChartBase(tok, {
        narrow, scale, cats: pts.map((p) => p.label), xMono: true, xInterval: narrow && pts.length > 8 ? 1 : 0,
        legendData: ["Median / Avg Staircase", "Hop Range"],
        tipFmt: (params) => {
          const first = Array.isArray(params) ? params[0] : params, p = pts[first ? first.dataIndex : 0];
          if (!p) return "";
          const lines = ["<strong>Hop " + escHtml(p.hop) + " · " + escHtml(p.ip) + "</strong>"];
          if (p.host) lines.push("Host: " + escHtml(p.host));
          if (p.ecmp) lines.push("Multi-Path Routers: " + escHtml(p.ecmp));
          lines.push("Min / Avg / Max: " + escHtml(fmtMs(p.min) + " / " + fmtMs(p.avg) + " / " + fmtMs(p.max)) + " ms");
          if (p.loss > 0) lines.push("Loss: " + escHtml(fmtMs(p.loss)) + "%");
          if (p.silentBefore > 0) lines.push("Preceded by " + escHtml(p.silentBefore) + " silent transit hop(s)");
          return lines.join("<br/>");
        },
        series: [
          {
            name: "Hop Range", type: "custom", z: 2, itemStyle: { color: tok.chart2 }, data: pts.map((p, idx) => [idx, p.min, p.max, p.loss]),
            renderItem: (_pr, api) => {
              const idx = api.value(0), pLo = api.coord([idx, api.value(1)]), pHi = api.coord([idx, api.value(2)]), loss = api.value(3);
              const stroke = loss >= 20 ? tok.statusDanger : (loss > 0 ? tok.statusWarn : tok.chart2);
              return { type: "group", children: [{ type: "line", shape: { x1: pLo[0], y1: pLo[1], x2: pHi[0], y2: pHi[1] }, style: { stroke, lineWidth: 2 } }, { type: "line", shape: { x1: pLo[0] - 5, y1: pLo[1], x2: pLo[0] + 5, y2: pLo[1] }, style: { stroke, lineWidth: 1.8 } }, { type: "line", shape: { x1: pHi[0] - 5, y1: pHi[1], x2: pHi[0] + 5, y2: pHi[1] }, style: { stroke, lineWidth: 1.8 } }] };
            }
          },
          { name: "Median / Avg Staircase", type: "line", step: "middle", z: 4, symbol: "circle", symbolSize: 6, lineStyle: { color: tok.accentPrimary, width: 2.2 }, itemStyle: { color: tok.accentPrimary, borderColor: tok.bgSurface, borderWidth: 1.5 }, data: pts.map((p) => p.avg) }
        ]
      });
    }, "No hop latency data available.", optPrefix);
  }

  function renderWaterfall(hostEl, rawPhases, optPrefix) {
    const list = Array.isArray(rawPhases) ? rawPhases : (rawPhases && rawPhases.phases) || [], rows = []; let cursor = 0;
    for (let i = 0; i < list.length; i += 1) {
      const item = list[i]; if (!item || typeof item !== "object") continue;
      const label = String(item.label || item.name || item.phase || ("Phase " + (i + 1))), dur = Math.max(0, toNum(item.durationMs !== undefined ? item.durationMs : (item.duration !== undefined ? item.duration : item.ms), 0));
      const isTotal = Boolean(item.isTotal || label.toLowerCase() === "total"), start = item.startMs !== undefined ? Math.max(0, toNum(item.startMs, 0)) : (isTotal ? 0 : cursor);
      if (!isTotal && item.startMs === undefined) cursor = start + dur;
      rows.push({ label, start, duration: dur, end: start + dur, isTotal });
    }
    if (hostEl) hostEl.dataset.rows = rows.length > 6 ? "many" : "few";
    return mountChart(hostEl, (tok, el) => {
      if (!rows.length) return null;
      const palette = [tok.chart1, tok.chart2, tok.chart3, tok.chart4, tok.textSecondary], cats = rows.map((r) => trimLabel(r.label, (el.clientWidth || 640) < 460 ? 18 : 24));
      return horizontalChartBase(tok, el, cats, Math.max.apply(null, rows.map((r) => r.end).concat([1])), "ms", 82, 42, (params) => {
        const first = Array.isArray(params) ? params[0] : params, r = rows[first ? first.dataIndex : 0];
        return r ? ["<strong>" + escHtml(r.label) + "</strong>", "Duration: " + escHtml(fmtMs(r.duration)) + " ms", "Window: " + escHtml(fmtMs(r.start)) + " – " + escHtml(fmtMs(r.end)) + " ms"].join("<br/>") : "";
      }, [
        { name: "Offset", type: "bar", stack: "wf", silent: true, barMaxWidth: 18, itemStyle: { color: "transparent" }, tooltip: { show: false }, data: rows.map((r) => r.start) },
        { name: "Duration", type: "bar", stack: "wf", barMaxWidth: 18, label: rightLabelStyle(tok, (p) => fmtMs(p.value) + " ms"), data: rows.map((r, idx) => ({ value: r.duration, itemStyle: { color: r.isTotal ? tok.textSecondary : palette[idx % 4], borderRadius: [3, 3, 3, 3] } })) }
      ]);
    }, "No timing breakdown data available.", optPrefix);
  }
  function renderDnsComparison(hostEl, rawRows, optPrefix) {
    const rows = (Array.isArray(rawRows) ? rawRows : []).filter((x) => x && typeof x === "object").map((r, i) => ({
      resolver: String(r.resolver || ("Resolver " + (i + 1))), latency: Math.max(0, toNum(r.latency_ms, 0)),
      answers: Array.isArray(r.answers) ? r.answers : [], status: String(r.status || "OK").toUpperCase(), match: Boolean(r.match)
    }));
    return mountChart(hostEl, (tok, el) => {
      if (!rows.length) return null;
      const useLat = rows.some((r) => r.latency > 0), cats = rows.map((r) => trimLabel(r.resolver, (el.clientWidth || 640) < 460 ? 18 : 24));
      return horizontalChartBase(tok, el, cats, Math.max.apply(null, rows.map((r) => (useLat ? r.latency : r.answers.length)).concat([1])), useLat ? "ms" : "records", 86, 42, (params) => {
        const first = Array.isArray(params) ? params[0] : params, r = rows[first ? first.dataIndex : 0];
        return r ? ["<strong>" + escHtml(r.resolver) + "</strong>", "Status: " + escHtml(r.status) + (r.latency > 0 ? " (" + escHtml(fmtMs(r.latency)) + " ms)" : ""), "Answers: " + (r.answers.length ? escHtml(r.answers.join(", ")) : "none")].join("<br/>") : "";
      }, [{
        name: useLat ? "Latency" : "Records", type: "bar", barMaxWidth: 18,
        label: rightLabelStyle(tok, (p) => { const r = rows[p.dataIndex]; return useLat ? (fmtMs(r.latency) + " ms · " + r.status) : (r.answers.length + " ans · " + r.status); }),
        data: rows.map((r) => ({ value: useLat ? r.latency : r.answers.length, itemStyle: { color: r.status === "FAIL" || r.status === "MISMATCH" ? tok.statusDanger : (r.status === "WARN" || !r.match ? tok.statusWarn : tok.statusOk), borderRadius: [3, 3, 3, 3] } }))
      }]);
    }, "No resolver comparison data available.", optPrefix);
  }
  function renderDnsRecordTimings(hostEl, recordTimings, outcome, optPrefix) {
    const list = (Array.isArray(recordTimings) ? recordTimings : []).filter((r) => r && typeof r === "object");
    return renderHorizontalBars(hostEl, {
      xName: "ms",
      rows: list.map((r) => {
        const typ = String(r.type_name || r.type || "?"), dur = Math.max(0, toNum(r.duration_ms, 0)), cnt = toNum(r.answer_count, 0);
        return { label: typ, value: dur, valueText: fmtMs(dur) + " ms (" + cnt + ")", tone: r.error ? "fault" : cnt > 0 ? "ok" : "muted", tooltipLines: [typ + " Query" + (outcome && outcome.target ? " · " + outcome.target : ""), "Duration: " + fmtMs(dur) + " ms", "Answers: " + cnt, r.error ? "Error: " + r.error : "Status Code: " + (r.status ?? 0)] };
      })
    }, optPrefix);
  }
  function renderHorizontalBars(hostEl, spec, optPrefix) {
    const cfg = spec && typeof spec === "object" ? spec : {};
    const rows = (Array.isArray(cfg.rows) ? cfg.rows : []).filter((r) => r && typeof r === "object").map((r, i) => ({
      label: String(r.label || ("Item " + (i + 1))), value: Math.max(0, toNum(r.value, 0)), valueText: r.valueText != null ? String(r.valueText) : "",
      tone: String(r.tone || "").toLowerCase(), tooltipLines: Array.isArray(r.tooltipLines) ? r.tooltipLines.map((x) => String(x)) : []
    }));
    if (hostEl) hostEl.dataset.rows = rows.length > 6 ? "many" : "few";
    return mountChart(hostEl, (tok, el) => {
      if (!rows.length) return null;
      const narrow = (el.clientWidth || 640) < 460, toneMap = { ok: tok.statusOk, warn: tok.statusWarn, fault: tok.statusDanger, chart2: tok.chart2, info: tok.chart2, muted: tok.textMuted };
      const cats = rows.map((r) => trimLabel(r.label, narrow ? 18 : 24)), maxLbl = rows.reduce((m, r) => Math.max(m, (r.valueText || fmtMs(r.value)).length), 0);
      return horizontalChartBase(tok, el, cats, Math.max.apply(null, rows.map((r) => r.value).concat([1])), cfg.xName || "ms", narrow ? 72 : Math.min(132, Math.max(84, maxLbl * 7 + 16)), 42, (params) => {
        const first = Array.isArray(params) ? params[0] : params, r = rows[first ? first.dataIndex : 0];
        if (!r) return "";
        return r.tooltipLines.length ? r.tooltipLines.map((line, idx) => (idx === 0 ? "<strong>" + escHtml(line) + "</strong>" : escHtml(line))).join("<br/>") : "<strong>" + escHtml(r.label) + "</strong><br/>" + escHtml(r.valueText || fmtMs(r.value));
      }, [{ name: cfg.xName || "Value", type: "bar", barMaxWidth: 18, label: rightLabelStyle(tok, (p) => { const r = rows[p.dataIndex]; return r ? (r.valueText || fmtMs(r.value)) : ""; }), data: rows.map((r) => ({ value: r.value, itemStyle: { color: toneMap[r.tone] || tok.accentPrimary, borderRadius: [3, 3, 3, 3] } })) }]);
    }, cfg.emptyMsg || "No chart data available.", optPrefix);
  }
  const RANGE_MS = { "24h": 86400000, "7d": 7 * 86400000, "30d": 30 * 86400000 }, MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const parseTsMs = (val) => {
    if (val === null || val === undefined || val === "") return NaN;
    if (typeof val === "number") return Number.isFinite(val) && val > 0 ? (val < 1e11 ? val * 1000 : val) : NaN;
    const s = String(val).trim(); if (!s) return NaN;
    if (/^\d+(?:\.\d+)?$/.test(s)) { const n = Number(s); return Number.isFinite(n) && n > 0 ? (n < 1e11 ? n * 1000 : n) : NaN; }
    const p = Date.parse(s); return Number.isFinite(p) ? p : NaN;
  };
  const fmtTimelineTick = (ms, range) => { const d = new Date(ms); return !Number.isFinite(d.getTime()) ? "" : (range === "7d" || range === "30d") ? (MONTHS[d.getUTCMonth()] + " " + d.getUTCDate()) : (String(d.getUTCHours()).padStart(2, "0") + ":" + String(d.getUTCMinutes()).padStart(2, "0")); };
  function detectTimelineRange(rawBuckets, optMeta, rows, expSpanMs) {
    const cand = (typeof optMeta === "string" ? optMeta : (optMeta && optMeta.range)) || (rawBuckets && !Array.isArray(rawBuckets) && rawBuckets.range) || "";
    const norm = String(cand || "").trim().toLowerCase(); if (RANGE_MS[norm]) return norm;
    const btn = typeof document !== "undefined" ? document.querySelector('#historyRangeGroup [data-range][aria-pressed="true"]') : null;
    const domR = btn ? String(btn.getAttribute("data-range") || "").trim().toLowerCase() : ""; if (RANGE_MS[domR]) return domR;
    const times = rows.map((r) => r.timeMs).filter((t) => Number.isFinite(t)), span = Number.isFinite(expSpanMs) && expSpanMs > 0 ? expSpanMs : (times.length >= 2 ? Math.max.apply(null, times) - Math.min.apply(null, times) : 0);
    return span > 8 * 86400000 ? "30d" : (span > 2 * 86400000 ? "7d" : "24h");
  }
  function computeTimelineScale(rows) {
    const lat = rows.filter((r) => r.hasLatency !== false && r.avg != null), nonNegAvg = lat.filter((r) => r.avg >= 0).map((r) => r.avg), nonNegMax = lat.filter((r) => r.max >= 0).map((r) => r.max);
    const sorted = (nonNegAvg.length ? nonNegAvg : nonNegMax).slice().sort((a, b) => a - b);
    const qIdx = sorted.length <= 4 ? Math.floor((sorted.length - 1) * 0.5) : (sorted.length <= 10 ? Math.floor((sorted.length - 1) * 0.75) : Math.floor((sorted.length - 1) * 0.9));
    const typicalHigh = Math.max(10, (sorted.length ? sorted[qIdx] : 0) || 10), globalMax = Math.max.apply(null, lat.map((r) => Math.max(r.avg || 0, r.max || 0)).concat([1]));
    const isOutlierScaled = globalMax > Math.max(250, typicalHigh * 4), minNeeded = Math.max(Math.ceil(globalMax * 1.15), globalMax * 1.15);
    const scale = computeNiceMax(isOutlierScaled ? Math.max(typicalHigh * 1.6, 50) : minNeeded, { headroom: isOutlierScaled ? 1.15 : 1 });
    if (!isOutlierScaled && scale.max < minNeeded) { const st = Math.max(1, toNum(scale.step, 1)); scale.max = Math.ceil(minNeeded / st) * st; }
    return { scale, isOutlierScaled };
  }
  function renderHistoryTimeline(hostEl, rawBuckets, optMeta) {
    const list = Array.isArray(rawBuckets) ? rawBuckets : (rawBuckets && (rawBuckets.buckets || rawBuckets.timeseries || rawBuckets.series)) || [];
    const meta = optMeta && typeof optMeta === "object" ? optMeta : {}, payload = rawBuckets && !Array.isArray(rawBuckets) ? rawBuckets : {};
    const rows = list.filter((b) => b && typeof b === "object").map((b) => {
      const ok = toNum(b.ok_count, 0), warn = toNum(b.warn_count, 0), fail = toNum(b.fail_count, 0), tot = b.total_count != null ? toNum(b.total_count, 0) : (ok + warn + fail);
      const hasSamples = b.total_count != null ? tot > 0 : (b.ok_count != null || b.warn_count != null || b.fail_count != null ? (ok + warn + fail) > 0 : true);
      const hasLatency = b.has_latency !== false && b.avg_ms != null && b.avg_ms !== "" && Number.isFinite(Number(b.avg_ms)) && hasSamples;
      const avg = hasLatency ? Math.max(0, toNum(b.avg_ms, 0)) : null, max = hasLatency ? Math.max(avg || 0, toNum(b.max_ms, avg || 0)) : null;
      const timeMs = [b.bucket_start, b.ts, b.timestamp, b.time, b.label].reduce((acc, v) => (Number.isFinite(acc) ? acc : parseTsMs(v)), NaN);
      return { timeMs, winStartMs: parseTsMs(b.window_start), winEndMs: parseTsMs(b.window_end), label: String(b.label || b.bucket_start || b.ts || ""), avg, max, hasLatency, ok, warn, fail, uptime: toNum(b.uptime_pct, 100), status: String(b.status || "OK").toUpperCase() };
    });
    if (hostEl) hostEl.dataset.scaleNote = "";
    return mountChart(hostEl, (tok, el) => {
      if (!rows.length) { el.dataset.scaleNote = ""; return null; }
      const expStart = [meta.window_start, payload.window_start].concat(rows.map((r) => r.winStartMs)).reduce((a, v) => (Number.isFinite(a) ? a : parseTsMs(v)), NaN);
      const expEnd = [meta.window_end, payload.window_end].concat(rows.map((r) => r.winEndMs)).reduce((a, v) => (Number.isFinite(a) ? a : parseTsMs(v)), NaN);
      const range = detectTimelineRange(rawBuckets, optMeta, rows, Number.isFinite(expStart) && Number.isFinite(expEnd) ? expEnd - expStart : NaN), winMs = RANGE_MS[range] || RANGE_MS["24h"];
      const validT = rows.map((r) => r.timeMs).filter((t) => Number.isFinite(t)), maxBucketMs = validT.length ? Math.max.apply(null, validT) : NaN;
      let windowEndMs = Number.isFinite(expEnd) ? expEnd : (Number.isFinite(maxBucketMs) ? maxBucketMs : Date.now()), windowStartMs = Number.isFinite(expStart) ? expStart : (windowEndMs - winMs);
      if (windowEndMs <= windowStartMs) windowStartMs = windowEndMs - winMs;
      if (Number.isFinite(maxBucketMs) && maxBucketMs > windowEndMs) windowEndMs = maxBucketMs;
      rows.forEach((r, i) => { if (!Number.isFinite(r.timeMs)) r.timeMs = rows.length === 1 ? windowEndMs : Math.round(windowStartMs + ((windowEndMs - windowStartMs) * i) / (rows.length - 1)); if (!r.label) r.label = fmtTimelineTick(r.timeMs, range); });
      rows.sort((a, b) => a.timeMs - b.timeMs);
      const { scale, isOutlierScaled } = computeTimelineScale(rows), cw = el.clientWidth || 640, narrow = cw < 460;
      const eventPoints = [], spikePoints = [], peakData = [], avgData = [], rowByTime = new Map(); let clippedCount = 0;
      for (let i = 0; i < rows.length; i += 1) {
        const r = rows[i]; rowByTime.set(r.timeMs, r);
        const rawPeak = r.hasLatency ? Math.max(r.avg, r.max) : 0, isClipped = r.hasLatency && isOutlierScaled && (r.max > scale.max || r.avg > scale.max);
        peakData.push([r.timeMs, r.hasLatency ? (isOutlierScaled ? Math.min(r.max, scale.max) : r.max) : null]);
        avgData.push([r.timeMs, r.hasLatency ? (isOutlierScaled ? Math.min(r.avg, scale.max) : r.avg) : null]);
        const ptColor = r.fail > 0 || r.status === "FAIL" ? tok.statusDanger : tok.statusWarn;
        if (isClipped) { clippedCount += 1; spikePoints.push({ value: [r.timeMs, scale.max], rawPeak, itemStyle: { color: ptColor, borderColor: tok.bgSurface, borderWidth: 1.5 }, label: i === 0 ? { align: "left", color: ptColor } : (i === rows.length - 1 ? { align: "right", color: ptColor } : { color: ptColor }) }); }
        else if (r.fail > 0 || r.warn > 0 || r.status !== "OK") eventPoints.push({ value: [r.timeMs, Math.min(rawPeak, scale.max)], itemStyle: { color: ptColor, borderColor: tok.bgSurface, borderWidth: 1.5 } });
      }
      el.dataset.scaleNote = (isOutlierScaled && clippedCount > 0) ? ("Capped Y-axis at " + scale.max + " ms (" + clippedCount + " extreme spike" + (clippedCount === 1 ? "" : "s") + " clipped — hover for exact ms)") : "";
      const legendData = ["Average (ms)", "Peak (ms)", "Warn / Fail"];
      const series = [
        { name: "Peak (ms)", type: "line", symbol: rows.length <= 2 ? "circle" : "none", symbolSize: 4, connectNulls: false, lineStyle: { color: tok.chart4, width: 1.5, type: "dashed" }, itemStyle: { color: tok.chart4 }, data: peakData },
        { name: "Average (ms)", type: "line", symbol: "circle", symbolSize: 5, connectNulls: false, lineStyle: { color: tok.accentPrimary, width: 2.2 }, itemStyle: { color: tok.accentPrimary }, areaStyle: { color: tok.accentPrimary, opacity: 0.1 }, data: avgData },
        { name: "Warn / Fail", type: "scatter", symbol: "diamond", symbolSize: 11, z: 5, itemStyle: { color: tok.statusWarn, borderColor: tok.bgSurface, borderWidth: 1.5 }, data: eventPoints }
      ];
      if (spikePoints.length) {
        legendData.push("Spike (clipped)");
        series.push({ name: "Spike (clipped)", type: "scatter", symbol: "triangle", symbolSize: 10, z: 6, itemStyle: { color: tok.statusDanger, borderColor: tok.bgSurface, borderWidth: 1.5 }, label: { show: true, position: "top", distance: 4, fontFamily: tok.fontMono, fontSize: 10, color: tok.statusDanger, textBorderColor: tok.bgElevated, textBorderWidth: 3, formatter: (p) => (spikePoints[p.dataIndex] ? fmtCompactSpike(spikePoints[p.dataIndex].rawPeak) + " ↑" : "") }, labelLayout: { hideOverlap: true }, data: spikePoints });
      }
      const xMinInterval = range === "30d" ? (narrow ? 7 : 5) * 86400000 : (range === "7d" ? (narrow ? 2 : 1) * 86400000 : (narrow ? 4 : 3) * 3600000);
      return verticalChartBase(tok, {
        narrow, scale, legendData, series, nameGap: spikePoints.length ? 12 : 10, yNameAlign: "right",
        xAxis: { type: "time", min: windowStartMs, max: windowEndMs, minInterval: xMinInterval, boundaryGap: false, splitNumber: narrow ? 4 : (range === "7d" ? 5 : 6), axisLine: { lineStyle: { color: tok.borderStrong } }, axisLabel: { color: tok.textSecondary, fontSize: 11, fontFamily: tok.fontMono, hideOverlap: true, margin: 10, formatter: (v) => fmtTimelineTick(v, range) } },
        grid: { left: Math.max(52, String(scale.max).length * 7 + 18), right: spikePoints.length ? 26 : 18, top: spikePoints.length ? 36 : 28, bottom: narrow && spikePoints.length ? 62 : 52, containLabel: false },
        tipFmt: (params) => {
          const first = Array.isArray(params) ? params[0] : params, xVal = first ? (Array.isArray(first.value) ? first.value[0] : (first.data && Array.isArray(first.data.value) ? first.data.value[0] : first.axisValue)) : null;
          const r = (xVal != null && rowByTime.get(Number(xVal))) || rows[first ? first.dataIndex : 0]; if (!r) return "";
          const latTxt = r.hasLatency ? ("Average: " + escHtml(fmtTooltipMs(r.avg)) + " · Peak: " + escHtml(fmtTooltipMs(r.max))) : "Average: — · Peak: —";
          return ["<strong>" + escHtml(r.label) + "</strong> (" + escHtml(r.status) + ")", latTxt, "Uptime: " + escHtml(fmtMs(r.uptime)) + "% (" + escHtml(r.ok) + " OK / " + escHtml(r.warn) + " Warn / " + escHtml(r.fail) + " Fail)"].join("<br/>");
        }
      });
    }, "No check history recorded in this window yet.", "watcher");
  }
  function renderInfoSparkline(hostEl, probesOrSeries) {
    const list = (Array.isArray(probesOrSeries) ? probesOrSeries : []).map((p, idx) => typeof p === "number" ? { label: "#" + (idx + 1), rtt: Math.max(0, p) } :
      { label: String((p && (p.label || p.target)) || ("#" + (idx + 1))), rtt: Math.max(0, toNum(p && (p.rtt_ms ?? p.avg_ms ?? p.value), 0)), status: p && p.status });
    return mountChart(hostEl, (tok) => list.length ? {
      animation: false, backgroundColor: "transparent",
      tooltip: Object.assign(tooltipStyle(tok), { trigger: "axis", formatter: (params) => { const f = Array.isArray(params) ? params[0] : params, it = list[f ? f.dataIndex : 0]; return it ? escHtml(it.label) + ": <strong>" + escHtml(fmtMs(it.rtt)) + " ms</strong>" : ""; } }),
      grid: { left: 6, right: 6, top: 8, bottom: 6, containLabel: false }, xAxis: { type: "category", show: false, boundaryGap: false, data: list.map((i) => i.label) }, yAxis: { type: "value", show: false, min: 0 },
      series: [{ type: "line", smooth: false, symbol: "circle", symbolSize: 5, lineStyle: { color: tok.accentPrimary, width: 2 }, itemStyle: { color: tok.accentPrimary }, areaStyle: { color: tok.accentPrimary, opacity: 0.14 }, data: list.map((i) => i.rtt) }]
    } : null, "No probe latency recorded.", "info");
  }
  function renderPingWaveform(hostEl, outcome, optPrefix) {
    const run = outcome && typeof outcome === "object" ? outcome : {}, d = run.data && typeof run.data === "object" ? run.data : {};
    const results = Array.isArray(d.results) ? d.results.filter((r) => r && typeof r === "object") : [];
    if (!results.length) return Array.isArray(run.whiskers) && run.whiskers.length ? renderWhiskers(hostEl, run.whiskers, optPrefix) : mountChart(hostEl, () => null, "No ping packet latency data available.", optPrefix);
    const rows = results.map((r, i) => {
      const seq = r.sequence != null ? r.sequence : (r.seq != null ? r.seq : i + 1);
      const rawRtt = toNum(r.response_time_ms !== undefined ? r.response_time_ms : (r.rtt_ms !== undefined ? r.rtt_ms : r.latency_ms), 0);
      const ok = r.success !== false && rawRtt > 0;
      return { seq, label: "#" + seq, rtt: ok ? rawRtt : null, ttl: r.ttl, ok };
    });
    const valid = rows.filter((r) => r.ok).map((r) => r.rtt), avg = toNum(d.avg_rtt_ms, 0) > 0 ? toNum(d.avg_rtt_ms, 0) : (valid.length ? valid.reduce((a, b) => a + b, 0) / valid.length : 0);
    const maxVal = Math.max.apply(null, valid.concat([avg, 1]));
    return mountChart(hostEl, (tok, el) => {
      const narrow = (el.clientWidth || 640) < 460, scale = computeNiceMax(maxVal), cs = getComputedStyle(document.documentElement);
      const accent = cssVar("--accent-primary", tok.accentPrimary, cs), avgColor = cssVar("--chart-2", tok.chart2, cs), warnColor = cssVar("--status-warn", tok.statusWarn, cs);
      const errColor = cssVar("--status-danger", tok.statusDanger, cs), surface = cssVar("--bg-surface", tok.bgSurface, cs), elevated = cssVar("--bg-elevated", tok.bgElevated, cs);
      const areaFill = { type: "linear", x: 0, y: 0, x2: 0, y2: 1, colorStops: [{ offset: 0, color: accent }, { offset: 1, color: surface }] };
      return verticalChartBase(tok, {
        narrow, scale, cats: rows.map((r) => r.label), xMono: true, xInterval: narrow && rows.length > 8 ? 1 : 0, legendData: ["Packet RTT", "Sample"],
        tipFmt: (params) => {
          const first = Array.isArray(params) ? params[0] : params, r = rows[first ? first.dataIndex : 0];
          return r ? ["<strong>Sequence " + escHtml(r.label) + "</strong>", r.ok ? "RTT: " + escHtml(fmtMs(r.rtt)) + " ms" : "Status: Timed out",
            r.ttl != null ? "TTL: " + escHtml(r.ttl) : "", avg > 0 ? "Average: " + escHtml(fmtMs(avg)) + " ms" : ""].filter(Boolean).join("<br/>") : "";
        },
        series: [
          { name: "Packet RTT", type: "line", smooth: false, symbol: "none", connectNulls: false, z: 3, lineStyle: { color: accent, width: 2.2 }, areaStyle: { color: areaFill, opacity: 0.2 }, data: rows.map((r) => r.rtt),
            markLine: avg > 0 ? { silent: true, symbol: ["none", "none"], lineStyle: { color: avgColor, type: "dashed", width: 1.5 }, label: { show: true, position: "insideEndTop", formatter: "avg " + fmtMs(avg) + " ms", color: tok.textSecondary, fontFamily: tok.fontMono, fontSize: 10, backgroundColor: elevated, padding: [1, 4], borderRadius: 2 }, data: [{ yAxis: avg }] } : undefined },
          { name: "Sample", type: "scatter", z: 5, symbolSize: 8, itemStyle: { color: accent, borderColor: surface, borderWidth: 1.5 },
            data: rows.map((r) => (!r.ok ? { value: 0, symbol: "diamond", symbolSize: 9, itemStyle: { color: errColor, borderColor: surface, borderWidth: 1.5 } } : { value: r.rtt, itemStyle: { color: avg > 0 && r.rtt > avg * 1.5 ? warnColor : accent, borderColor: surface, borderWidth: 1.5 } })) }
        ]
      });
    }, "No ping packet latency data available.", optPrefix);
  }
  const _helpers = { mountChart, disposeHost, tooltipStyle, computeNiceMax, fmtMs, escHtml, cssVar, toNum };
  function renderOutcomeCharts(arg1, arg2) {
    const pfxFirst = typeof arg1 === "string", pfx = (pfxFirst ? arg1 : arg2) || "run", run = (pfxFirst ? arg2 : arg1) || {}, $ = (id) => document.getElementById(id);
    disposeByPrefix(pfx);
    const w2 = globalScope.NetUtilsChartsWave2, isW2 = w2 && typeof w2.isWave2StandaloneChart === "function" ? w2.isWave2StandaloneChart(run.tool) : (run.tool === "iperf3_probe" || run.tool === "wan_speed_test");
    const callW2 = () => { const fn = w2 && (w2.renderWave2Charts || w2.renderOutcomeCharts); if (typeof fn === "function") fn(pfx, run, _helpers); };
    if (pfx === "run") {
      ["runWhiskersHost", "runWaterfallHost", "runDnsHost", "runToolChartHost"].forEach((id) => disposeHost($(id)));
      ["runWhiskersWrap", "runWaterfallWrap", "runDnsWrap", "runToolChartWrap"].forEach((id) => { const n = $(id); if (n) n.hidden = true; });
      if (isChartFreeTool(run.tool)) return;
      if (isW2) return callW2();
      const results = run.tool === "ping" && run.data && Array.isArray(run.data.results) ? run.data.results : [];
      if (run.tool !== "ping" || (!results.length && !(Array.isArray(run.whiskers) && run.whiskers.length))) return;
      const wrap = $("runWhiskersWrap"); if (wrap) { wrap.hidden = false; const hdr = wrap.querySelector(".chart-title"); if (hdr) hdr.textContent = "Ping Packet Latency"; }
      return renderPingWaveform($("runWhiskersHost"), run, "run");
    }
    if (pfx === "drawer" && !isChartFreeTool(run.tool)) {
      const host = $("jobDrawerChartsHost"); if (!host) return; host.replaceChildren();
      if (isW2) return callW2();
      const addPanel = (title) => { const box = document.createElement("div"); box.className = "chart-panel"; const h = document.createElement("h3"); h.className = "chart-title"; h.textContent = title; const ch = document.createElement("div"); ch.className = "echart-host"; box.append(h, ch); host.appendChild(box); return ch; };
      const d = run.data || {}, isTrace = run.tool === "traceroute" || run.tool === "mtr_path_quality" || run.tool === "recipe_path_autopsy";
      const hops = d.hops || (d.mtr && d.mtr.hops) || (d.traceroute && d.traceroute.hops) || [], hasW = (Array.isArray(run.whiskers) && run.whiskers.length > 0) || (isTrace && hops.length > 0);
      const hasF = run.tool !== "recipe_diff_ping" && Array.isArray(run.waterfall) && run.waterfall.length > 0;
      const recTimings = (Array.isArray(d.record_timings) && d.record_timings) || [], hasD = recTimings.length > 0 || (Array.isArray(run.dns_comparisons) && run.dns_comparisons.length > 0);
      if (run.tool === "ping") renderPingWaveform(addPanel("Ping Packet Latency"), run, "drawer");
      else if (hasW) { const ch = addPanel("Path Latency & Packet Loss"); isTrace ? renderLatencyStaircase(ch, run, "drawer") : renderWhiskers(ch, run.whiskers, "drawer"); }
      if (hasF) renderWaterfall(addPanel("Response Timing Breakdown"), run.waterfall, "drawer");
      if (hasD) { const ch = addPanel("DNS Timing & Comparison"); recTimings.length ? renderDnsRecordTimings(ch, recTimings, run, "drawer") : renderDnsComparison(ch, run.dns_comparisons, "drawer"); }
    }
  }
  const rethemeAll = () => Array.from(REGISTRY.entries()).forEach(([h, e]) => { if (!document.contains(h)) disposeHost(h); else mountChart(h, e.buildOption, "", e.prefix); });
  const refreshInContainer = (rootEl) => { const scope = rootEl || document; globalScope.requestAnimationFrame(() => REGISTRY.forEach((e, h) => { if (!document.contains(h)) return disposeHost(h); if (scope.contains(h) && h.clientWidth > 0 && (!e.chart.isDisposed || !e.chart.isDisposed())) e.chart.resize(); })); };
  const refreshAll = () => { rethemeAll(); refreshInContainer(document); };
  if (typeof MutationObserver === "function") new MutationObserver((m) => { if (m.some((x) => x.attributeName === "data-theme")) rethemeAll(); }).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  const api = { isChartFreeTool, isStandaloneChartTool, renderPingWaveform, renderWhiskers, renderLatencyStaircase, renderWaterfall, renderDnsComparison, renderDnsRecordTimings, renderHorizontalBars, renderHistoryTimeline, renderTimeline: renderHistoryTimeline, renderInfoSparkline, renderOutcomeCharts, disposeHost, disposeByPrefix, disposeAll, rethemeAll, refreshInContainer, refreshAll, fmtMs, _helpers };
  globalScope.NetUtilsCharts = api; globalScope.NetutilsCharts = api;
})(typeof window !== "undefined" ? window : globalThis);
