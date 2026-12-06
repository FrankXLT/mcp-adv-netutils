(function (globalScope) {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const V = () => globalScope.NetUtilsVisuals || globalScope.NetutilsVisuals || null;
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  };
  const makeQuietStatus = (text, tone) => {
    const vis = V();
    if (vis && typeof vis.makeQuietStatus === "function") return vis.makeQuietStatus(text, tone);
    const sp = el("span", "quiet-status-dot", text == null ? "" : String(text));
    sp.dataset.state = tone || "muted";
    return sp;
  };
  const defaultPlainHysteresis = (raw) => {
    const s = String(raw || "").trim(), l = s.toLowerCase();
    return !s || /^0\/2\b/.test(l) ? "Healthy" : /^1\/2\b/.test(l) ? "1 failed check" : (/^2\/2\b/.test(l) || l === "alert active") ? "Alerting" : s;
  };
  const defaultSetStatusPill = (p, txt, st) => {
    if (!p) return;
    const raw = String(txt || "OK").trim().toUpperCase();
    const state = st || (/^(FAIL|ERROR|ERR|DOWN|ALERT|FAULT)/.test(raw) ? "fault" : /^(WARN|WARNING|DEGRADED)/.test(raw) ? "warn" : /^(PENDING|UNPOLLED|READY)/.test(raw) ? "muted" : "ok");
    p.textContent = raw === "OK" ? "Healthy" : raw === "WARN" || raw === "WARNING" ? "Warning" : raw === "FAIL" || raw === "ERROR" ? "Failed" : raw === "PENDING" || raw === "UNPOLLED" ? "Pending" : String(txt || "Healthy");
    p.setAttribute("data-variant", "status");
    p.setAttribute("data-state", state);
  };
  const formatTimestamp = (raw, fmtTimeFn) => {
    if (typeof raw === "number" && Number.isFinite(raw) && raw > 0) {
      const iso = new Date(raw > 1e12 ? raw : raw * 1000).toISOString();
      return typeof fmtTimeFn === "function" ? fmtTimeFn(iso) : iso.replace("T", " ").slice(0, 16) + "Z";
    }
    if (typeof fmtTimeFn === "function") return fmtTimeFn(raw);
    const ms = raw ? Date.parse(raw) : NaN;
    return Number.isFinite(ms) ? new Date(ms).toISOString().replace("T", " ").slice(0, 16) + "Z" : (raw || "—");
  };

  function deriveNodeName(item) {
    const it = item && typeof item === "object" ? item : {};
    const explicit = String(it.node || (it.assertions && it.assertions.node) || "").trim();
    if (explicit) return explicit;
    const raw = String(it.target || "").trim();
    if (!raw) return "Unassigned";
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
      try {
        const host = new URL(raw).hostname;
        if (host) return host;
      } catch (_) {}
    }
    const hostPort = raw.split("/")[0].trim();
    if (hostPort.startsWith("[")) {
      const close = hostPort.indexOf("]");
      if (close > 1) return hostPort.slice(1, close);
    }
    const colonIdx = hostPort.lastIndexOf(":");
    if (colonIdx > 0 && hostPort.indexOf(":") === colonIdx) return hostPort.slice(0, colonIdx) || raw;
    return hostPort || raw || "Unassigned";
  }

  function extractAssertionEntries(a) {
    if (!a || typeof a !== "object") return [];
    const entries = [];
    const method = String(a.http_method || "").trim().toUpperCase();
    const status = String(a.expected_status || "").trim();
    const minDays = Number(a.min_tls_days);
    const body = String(a.body_contains || "").trim();
    const regex = String(a.body_regex || "").trim();
    if (method) entries.push({ label: method, title: "HTTP method " + method });
    if (status) entries.push({ label: "HTTP " + status, title: "Expected HTTP status " + status });
    if (Number.isFinite(minDays) && minDays > 0) entries.push({ label: "TLS >=" + Math.round(minDays) + "d", title: "Minimum TLS certificate days remaining: " + Math.round(minDays) });
    if (body) entries.push({ label: "Body", title: "Body contains: " + body });
    if (regex) entries.push({ label: "Regex", title: "Body regex: " + regex });
    return entries;
  }

  const formatAssertionSummary = (a) => extractAssertionEntries(a).map((e) => e.label).join(" · ");

  function buildAssertionPills(a) {
    const entries = extractAssertionEntries(a);
    if (!entries.length) return null;
    const row = el("div", "assertion-pill-row");
    const st = a && a.state ? String(a.state).toLowerCase() : "";
    entries.forEach((entry) => {
      const pill = el("span", "assertion-pill", entry.label);
      if (entry.title) pill.title = entry.title;
      if (st) pill.setAttribute("data-state", st);
      row.appendChild(pill);
    });
    return row;
  }

  function classifyNodeHealth(items) {
    let hasWarn = false, hasChecked = false;
    for (let i = 0; i < items.length; i += 1) {
      const w = items[i] || {}, h = String(w.health || "PENDING").toUpperCase(), hys = String(w.hysteresis || "").toLowerCase();
      if (h === "PENDING" || h === "UNPOLLED" || hys === "not run yet") continue;
      hasChecked = true;
      const isAlerting = hys === "alerting" || hys === "alert active" || /^2\/2\b/.test(hys);
      const isTransient = !isAlerting && (/^1\/2\b/.test(hys) || hys.includes("failed"));
      if (isAlerting || (!isTransient && /^(FAIL|ERROR|ERR|DOWN|FAULT)/.test(h))) return { text: "Alerting", tone: "fault" };
      if (isTransient || /^(WARN|WARNING|DEGRADED)/.test(h)) hasWarn = true;
    }
    if (!hasChecked) return { text: "Pending", tone: "muted" };
    return hasWarn ? { text: "Degraded", tone: "warn" } : { text: "Healthy", tone: "ok" };
  }

  function buildUptimeCell(w, statusText, plainHys) {
    const wrap = el("div", "uptime-strip-cell"), segs = el("span", "uptime-segments");
    const isPending = statusText === "PENDING" || statusText === "UNPOLLED" || String(w.hysteresis || "").toLowerCase() === "not run yet";
    const rowHist = Array.isArray(w.recent_statuses) && w.recent_statuses.length ? w.recent_statuses.slice(-8) : [];
    const cnt = 8, pad = Math.max(0, cnt - rowHist.length);
    for (let i = 0; i < cnt; i += 1) {
      const seg = el("span", "uptime-seg");
      if (i < pad) seg.setAttribute("data-state", "empty");
      else {
        const st = String(rowHist[i - pad] || "OK").toUpperCase();
        seg.setAttribute("data-state", /^(FAIL|ERROR|ERR|DOWN)$/.test(st) ? "fail" : /^(WARN|WARNING|DEGRADED)$/.test(st) ? "warn" : "ok");
      }
      segs.appendChild(seg);
    }
    const hysTxt = isPending ? "Not run yet" : plainHys(w.hysteresis);
    const metaTxt = !isPending && w.uptime_pct !== undefined && w.uptime_pct !== null ? (Number(w.uptime_pct).toFixed(1) + "% · " + hysTxt) : hysTxt;
    wrap.append(segs, el("span", "tabular-nums card-meta", metaTxt));
    return wrap;
  }

  function renderNodeGroupedWatchlist(tbodyEl, watchlist, helpers) {
    if (!tbodyEl) return;
    const list = Array.isArray(watchlist) ? watchlist : [];
    if (!list.length) { tbodyEl.replaceChildren(); return; }
    const h = helpers && typeof helpers === "object" ? helpers : {};
    const getLabel = typeof h.getCheckLabel === "function" ? h.getCheckLabel : (k) => String(k || "—");
    const setPill = typeof h.setStatusPill === "function" ? h.setStatusPill : defaultSetStatusPill;
    const plainHys = typeof h.plainHysteresis === "function" ? h.plainHysteresis : defaultPlainHysteresis;
    const destApi = globalScope.NetUtilsDestinations || globalScope.NetutilsDestinations;
    const groups = new Map();
    list.forEach((w) => {
      if (!w || typeof w !== "object") return;
      const node = deriveNodeName(w);
      if (!groups.has(node)) groups.set(node, []);
      groups.get(node).push(w);
    });
    const frag = document.createDocumentFragment();
    groups.forEach((items, nodeName) => {
      const nodeHealth = classifyNodeHealth(items);
      const grpTr = el("tr", "node-group-row"), grpTd = document.createElement("td");
      grpTd.colSpan = 6;
      const hdr = el("div", "");
      Object.assign(hdr.style, { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "0.5rem", flexWrap: "wrap" });
      const left = el("span", "");
      Object.assign(left.style, { display: "inline-flex", alignItems: "center", gap: "0.45rem" });
      left.append(makeQuietStatus(nodeHealth.text, nodeHealth.tone), el("strong", "", nodeName));
      hdr.append(left, el("span", "card-meta tabular-nums", items.length + (items.length === 1 ? " check" : " checks")));
      grpTd.appendChild(hdr);
      grpTr.appendChild(grpTd);
      frag.appendChild(grpTr);
      items.forEach((w) => {
        const tr = document.createElement("tr"), statusText = String(w.health || "PENDING").toUpperCase();
        const pill = el("span", "va-pill", statusText);
        setPill(pill, pill.textContent);
        const checkCell = el("div", "dest-name-cell");
        checkCell.appendChild(el("span", "", getLabel(w.check)));
        if (w.schedule) {
          const schedTxt = destApi && typeof destApi.formatScheduleLabel === "function" ? destApi.formatScheduleLabel(w.schedule) : w.schedule;
          checkCell.appendChild(el("span", "dest-sub tabular-nums", schedTxt));
        }
        const pills = buildAssertionPills(w.assertions);
        if (pills) checkCell.appendChild(pills);
        const avgTxt = w.avg_ms !== undefined && w.avg_ms !== null ? Number(w.avg_ms).toFixed(1) : "—";
        const maxTxt = w.max_ms !== undefined && w.max_ms !== null ? Number(w.max_ms).toFixed(1) : "—";
        const cols = [
          ["Destination", w.target || "—", ""],
          ["Check", checkCell, ""],
          ["Status", pill, ""],
          ["Uptime & Trend", buildUptimeCell(w, statusText, plainHys), ""],
          ["Avg / Peak Time", avgTxt + " / " + maxTxt + " ms", "tabular-nums"],
          ["Last Checked", formatTimestamp(w.last_tick, h.fmtTime), "tabular-nums"]
        ];
        cols.forEach(([label, content, cls]) => {
          const td = el("td", cls);
          td.setAttribute("data-label", label);
          if (content instanceof Node) td.appendChild(content);
          else td.textContent = String(content ?? "—");
          tr.appendChild(td);
        });
        frag.appendChild(tr);
      });
    });
    tbodyEl.replaceChildren(frag);
  }

  function transitionStateTone(nextState) {
    const s = String(nextState || "").trim().toLowerCase();
    if (/^(fail|fault|down|err|error|alert|alerting)/.test(s)) return "down";
    if (/^(warn|warning|degraded)/.test(s)) return "degraded";
    if (/^(ok|up|nominal|recovered|healthy|pass)/.test(s)) return "up";
    return "muted";
  }

  function renderIncidentLog(cronData, helpers) {
    const cron = cronData && typeof cronData === "object" ? cronData : {};
    const list = Array.isArray(cron.incident_log) ? cron.incident_log : (Array.isArray(cron.recent_incidents) ? cron.recent_incidents : []);
    const cntEl = $("incidentLogCount"), emptyEl = $("incidentLogEmpty"), wrapEl = $("incidentLogTableWrap"), bodyEl = $("incidentLogBody");
    if (cntEl) cntEl.textContent = list.length + (list.length === 1 ? " event" : " events");
    if (emptyEl) emptyEl.hidden = list.length > 0;
    if (wrapEl) wrapEl.hidden = list.length === 0;
    if (!bodyEl) return;
    const h = helpers && typeof helpers === "object" ? helpers : {};
    const getLabel = typeof h.getCheckLabel === "function" ? h.getCheckLabel : (k) => String(k || "—");
    const renderRows = typeof h.renderTableRows === "function" ? h.renderTableRows : null;
    const buildSpec = (inc) => {
      const node = deriveNodeName(inc), chk = getLabel(inc.tool_name || inc.tool || inc.check);
      const prev = String(inc.prev_state || "—"), next = String(inc.next_state || "—");
      const badge = el("span", "va-pill incident-transition-badge", prev + " → " + next);
      badge.dataset.state = transitionStateTone(next);
      const nodeChk = el("div", "");
      nodeChk.append(el("strong", "", node), document.createTextNode(" · " + chk));
      return {
        jobId: inc.job_id || "",
        onClick: inc.job_id && typeof h.openJobDrawer === "function" ? () => h.openJobDrawer(inc.job_id) : null,
        cells: [
          ["Recorded", formatTimestamp(inc.created_at, h.fmtTime), "tabular-nums"],
          ["Node / Check", nodeChk, ""],
          ["Transition", badge, ""],
          ["Summary", inc.summary || "—", ""]
        ]
      };
    };
    if (renderRows) {
      renderRows(bodyEl, list, buildSpec);
      return;
    }
    const frag = document.createDocumentFragment();
    list.forEach((inc) => {
      const spec = buildSpec(inc), tr = document.createElement("tr");
      if (typeof spec.onClick === "function") {
        tr.tabIndex = 0;
        tr.addEventListener("click", (ev) => { if (!ev.target.closest("button, a")) spec.onClick(tr); });
        tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); spec.onClick(tr); } });
      }
      spec.cells.forEach(([label, content, cls]) => {
        const td = el("td", cls || "");
        td.setAttribute("data-label", label);
        if (content instanceof Node) td.appendChild(content);
        else td.textContent = String(content ?? "—");
        tr.appendChild(td);
      });
      frag.appendChild(tr);
    });
    bodyEl.replaceChildren(frag);
  }

  const api = { deriveNodeName, formatAssertionSummary, buildAssertionPills, renderNodeGroupedWatchlist, renderIncidentLog };
  globalScope.NetUtilsWatcher = api;
  globalScope.NetutilsWatcher = api;
})(typeof window !== "undefined" ? window : globalThis);
