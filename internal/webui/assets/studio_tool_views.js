(function (globalScope) {
  "use strict";

  const KEY_OVERRIDES = {
    rtt_ms: "Round-Trip (ms)", avg_rtt_ms: "Average Round-Trip (ms)", min_rtt_ms: "Min Round-Trip (ms)",
    max_rtt_ms: "Max Round-Trip (ms)", response_time_ms: "Response Time (ms)", wireguard_safe_mtu: "WireGuard Safe MTU",
    discovered_mtu: "Discovered MTU", blackhole_detected: "Fragmentation Blocked", packet_loss_percent: "Packet Loss (%)",
    loss_pct: "Loss (%)", stdev_ms: "Jitter (ms)", last_ms: "Last (ms)", avg_ms: "Average (ms)",
    best_ms: "Best (ms)", worst_ms: "Worst (ms)", ttfb_time_ms: "First Byte (ms)",
    avg_ttfb_time_ms: "Average First Byte (ms)", avg_total_time_ms: "Average Total (ms)",
    avg_dns_time_ms: "Average DNS (ms)", avg_connect_time_ms: "Average Connect (ms)",
    avg_tls_time_ms: "Average TLS (ms)", speed_mbps: "Speed (Mbps)", authenticatedData: "Authenticated Data",
    checkingDisabled: "Checking Disabled", ednsClientSubnet: "EDNS Client Subnet",
    statusMessage: "Status Message", is_locally_administered: "Container / VM MAC", physical_uaa: "Physical Hardware", virtual_laa: "Containers & VMs", is_laa: "Container / VM",
    expires_in_days: "Days Remaining", not_before: "Valid From", not_after: "Expires"
  };

  const TOKEN_MAP = {
    ttl: "TTL", mtu: "MTU", ip: "IP", ips: "IPs", ipv4: "IPv4", ipv6: "IPv6", mac: "MAC", oui: "OUI",
    dns: "DNS", dnssec: "DNSSEC", edns: "EDNS", tls: "TLS", http: "HTTP", https: "HTTPS", tcp: "TCP",
    udp: "UDP", ptr: "PTR", url: "URL", uri: "URI", uris: "URIs", rtt: "Round-Trip", ttfb: "TTFB",
    snmp: "SNMP", arp: "ARP", wol: "Wake-on-LAN", cidr: "CIDR", ca: "CA", id: "ID", rx: "RX", tx: "TX",
    mac_type: "MAC Type", wireguard: "WireGuard", mdns: "mDNS", ssdp: "SSDP", mbps: "Mbps", ms: "ms", fdb: "MAC Table", uaa: "Physical", laa: "Container/VM", sys: "System", oper: "Operational"
  };

  const DNS_RCODES = {
    0: "No Error (NOERROR)", 1: "Format Error", 2: "Server Failure", 3: "Domain Not Found (NXDOMAIN)", 4: "Not Implemented", 5: "Query Refused",
    NOERROR: "No Error (NOERROR)", NODATA: "No Records (NODATA)", FORMERR: "Format Error", SERVFAIL: "Server Failure", NXDOMAIN: "Domain Not Found (NXDOMAIN)", NOTIMP: "Not Implemented", REFUSED: "Query Refused"
  };

  const toArr = (v) => (Array.isArray(v) ? v : []);
  const yesNo = (v) => (v ? "Yes" : "No");
  const capWord = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : "");
  const tbl = (headers, rows) => (Array.isArray(rows) && rows.length ? { headers, rows } : null);
  const view = (summaryFacts, table, chart) => ({ summaryFacts: summaryFacts || [], table: table || null, chart: chart || null });
  const barRow = (label, value, valueText, tone, tooltipLines) => ({ label, value, valueText, tone, tooltipLines });
  const pill = (text, state) => ({ pill: String(text), state: state || "nominal" });
  const fmtWhiskerMs = (lossPct, raw) => { const val = Number(raw); return lossPct >= 100 || !(val > 0) ? "—" : val.toFixed(2); };
  const fmtDateShort = (iso) => { const s = String(iso || "").trim(); return !s ? "—" : (s.length >= 16 && s.includes("T") ? s.replace("T", " ").slice(0, 16) + "Z" : s); };

  function formatDuration(ms) {
    const n = Number(ms);
    if (!Number.isFinite(n) || n < 0) return "—";
    if (n >= 1000) return (n / 1000).toFixed(2) + " s";
    return (Math.abs(n) >= 100 ? Math.round(n) : Math.abs(n) >= 10 ? n.toFixed(1) : n.toFixed(2)) + " ms";
  }

  async function copyText(text) {
    const str = String(text ?? "");
    if (!str) return false;
    try {
      if (globalScope.navigator && globalScope.navigator.clipboard && typeof globalScope.navigator.clipboard.writeText === "function") {
        await globalScope.navigator.clipboard.writeText(str);
        return true;
      }
    } catch (_) {}
    try {
      const ta = document.createElement("textarea");
      ta.value = str; ta.className = "visually-hidden"; ta.setAttribute("readonly", "");
      document.body.appendChild(ta); ta.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      return Boolean(ok);
    } catch (_) { return false; }
  }

  function humanizeKey(key) {
    const raw = String(key == null ? "" : key).trim();
    if (!raw) return "";
    if (KEY_OVERRIDES[raw]) return KEY_OVERRIDES[raw];
    let suffix = "", base = raw;
    if (/_ms$/i.test(base)) { base = base.slice(0, -3); suffix = " (ms)"; }
    else if (/_pct$/i.test(base)) { base = base.slice(0, -4); suffix = " (%)"; }
    else if (/_percent$/i.test(base)) { base = base.slice(0, -8); suffix = " (%)"; }
    else if (/_mbps$/i.test(base)) { base = base.slice(0, -5); suffix = " (Mbps)"; }
    return base.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2").replace(/[_-]+/g, " ").trim().split(/\s+/).filter(Boolean)
      .map((w) => TOKEN_MAP[w.toLowerCase()] || (w.length > 1 && w === w.toUpperCase() ? w : capWord(w.toLowerCase()))).join(" ") + suffix;
  }

  function formatValueHuman(val, depth) {
    const d = depth || 0;
    if (val === null || val === undefined) return "—";
    if (typeof val === "boolean") return val ? "Yes" : "No";
    if (typeof val === "number") return Number.isFinite(val) ? String(val) : "—";
    if (typeof val === "string") return val.trim() || "—";
    if (Array.isArray(val)) {
      if (!val.length) return "None";
      const items = val.slice(0, 8).map((item) => formatValueHuman(item, d + 1));
      return items.join(items.some((s) => s.includes(" · ")) ? "; " : ", ");
    }
    if (typeof val !== "object") return String(val);
    if (d >= 2) return "Details available";
    if (val.port !== undefined && (val.service || val.state)) return String(val.port) + (val.service ? "/" + val.service : "") + (val.state ? " (" + capWord(String(val.state)) + ")" : "");
    if (val.data !== undefined && (val.typeName || val.type)) return String(val.typeName || val.type) + " " + String(val.data);
    if (val.ip && (val.hostname || val.mac)) return [val.ip, val.hostname, val.mac].filter(Boolean).join(" · ");
    const keys = Object.keys(val).filter((k) => val[k] !== undefined && val[k] !== null && val[k] !== "");
    return keys.length ? keys.slice(0, 6).map((k) => humanizeKey(k) + ": " + formatValueHuman(val[k], d + 1)).join(" · ") : "None";
  }

  const fmtMs = (val, deps) => (deps && typeof deps.fmtMsText === "function" ? deps.fmtMsText(Number(val)) : formatDuration(val));

  function fmtCertName(raw) {
    const s = String(raw || "").trim();
    if (!s || !s.includes("=")) return s;
    const segs = []; let cur = "", esc = false;
    for (let i = 0; i < s.length; i += 1) {
      const ch = s[i];
      if (esc) { cur += "\\" + ch; esc = false; } else if (ch === "\\") esc = true; else if (ch === ",") { segs.push(cur); cur = ""; } else cur += ch;
    }
    if (esc) cur += "\\";
    segs.push(cur);
    const parts = {};
    segs.forEach((seg) => {
      const idx = seg.indexOf("=");
      if (idx > 0) {
        const k = seg.slice(0, idx).replace(/\\(.)/g, "$1").trim().toUpperCase(), v = seg.slice(idx + 1).replace(/\\(.)/g, "$1").trim();
        if (!parts[k] && v) parts[k] = v;
      }
    });
    return parts.CN && parts.O && parts.CN.toLowerCase() !== parts.O.toLowerCase() ? parts.O + " (" + parts.CN + ")" : (parts.CN || parts.O || s);
  }

  function dnsStatusLabel(status, msg, answerCount, hasError) {
    const upper = String(msg || "").trim().toUpperCase();
    const isNoErr = upper === "NOERROR" || (!upper && (status === 0 || status === "0"));
    if (isNoErr && answerCount !== undefined && Number(answerCount) === 0) return hasError ? "Error" : DNS_RCODES.NODATA;
    if (upper && DNS_RCODES[upper]) return DNS_RCODES[upper];
    if (status !== undefined && status !== null && DNS_RCODES[status]) return DNS_RCODES[status];
    return msg ? capWord(String(msg).toLowerCase()) : (hasError ? "Error" : "OK");
  }

  function isSilentHop(h, idx, hops, reachedAny) {
    if (!h) return false;
    if (h.silent === true) return true;
    const lp = Number(h.loss_pct ?? h.lossPct ?? h.loss ?? 0), avg = Number(h.avg_ms ?? h.avg_rtt_ms ?? h.avgMs ?? 0);
    const zeroReply = Boolean(h.timed_out) || !h.ip || h.ip === "*" || (lp >= 100 && !(avg > 0));
    const downstream = reachedAny || hops.slice(idx + 1).some((nh) => nh && !nh.silent && !nh.timed_out && nh.ip && nh.ip !== "*" && Number(nh.loss_pct ?? nh.lossPct ?? 0) < 100);
    return Boolean(zeroReply && downstream);
  }

  const hopLossPill = (lp, silent) => (silent ? pill("Silent transit (*)", "muted") : lp >= 20 ? pill(lp.toFixed(1) + "% loss", "fault") : lp > 0 ? pill(lp.toFixed(1) + "% loss", "warn") : "0%");
  const traceStatusPill = (h, silent) => (silent ? pill("Silent transit (*)", "muted") : h.timed_out ? pill("Timed Out", "fault") : pill("Reached", "ok"));
  const mtrHopTable = (hops, reachedAny) => tbl(["Hop", "Address", "Hostname", "Loss / State", "Avg (ms)", "Best (ms)", "Worst (ms)", "Jitter (ms)"], hops.map((h, idx) => {
    const lp = Number(h.loss_pct || 0), silent = isSilentHop(h, idx, hops, reachedAny);
    return [String(h.hop), h.ip || "*", h.hostname || "—", hopLossPill(lp, silent), silent ? "—" : fmtWhiskerMs(lp, h.avg_ms), silent ? "—" : fmtWhiskerMs(lp, h.best_ms), silent ? "—" : fmtWhiskerMs(lp, h.worst_ms), silent ? "—" : fmtWhiskerMs(lp, h.stdev_ms)];
  }));
  const traceHopTable = (hops, reachedAny, deps) => tbl(["Hop", "Address", "Hostname", "Average RTT", "Status"], hops.map((h, idx) => {
    const silent = isSilentHop(h, idx, hops, reachedAny);
    return [String(h.hop), h.ip || "*", h.hostname || "—", (silent || h.timed_out) ? "—" : fmtMs(h.avg_rtt_ms, deps), traceStatusPill(h, silent)];
  }));
  const whiskersTable = (run) => tbl(["Segment / Hop", "Min (ms)", "Avg (ms)", "Max (ms)", "Loss / State"],
    toArr(run.whiskers).map((w, idx, arr) => {
      const lp = Number(w.lossPct ?? w.loss ?? 0), silent = Boolean(w.silent) || (lp >= 100 && !(Number(w.avgMs ?? w.avg ?? 0) > 0) && /\(\*\)|:\s*\*\s*$|^\s*\*\s*$/.test(String(w.label || "")) && arr.slice(idx + 1).some((nw) => Number(nw.lossPct ?? nw.loss ?? 0) < 100));
      return [w.label || "—", silent ? "—" : fmtWhiskerMs(lp, w.minMs ?? w.min), silent ? "—" : fmtWhiskerMs(lp, w.avgMs ?? w.avg), silent ? "—" : fmtWhiskerMs(lp, w.maxMs ?? w.max), silent ? pill("Silent transit (*)", "muted") : lp.toFixed(1) + "%"];
    }));
  const waterfallTable = (run) => tbl(["Phase", "Start (ms)", "Duration (ms)", "End (ms)"],
    toArr(run.waterfall).map((p) => { const s = Number(p.startMs ?? 0), d = Number(p.durationMs ?? 0); return [p.label || "Phase", s.toFixed(2), d.toFixed(2), (s + d).toFixed(2)]; }));
  const SPLIT_DNS_LABELS = { "SPLIT-LOCAL": "Local Differs", "PUBLIC-ONLY": "Public Differs", "LOCAL-ONLY": "Local Only", MATCH: "Match", "PUBLIC-UNREACHABLE": "Public Offline", "BOTH-NXDOMAIN": "NXDOMAIN", ERROR: "Error" };
  const splitDnsLabel = (st) => SPLIT_DNS_LABELS[String(st || "").toUpperCase()] || st;
  const dnsEmptyAns = (status, err, unreach) => { const st = String(status || "").trim().toUpperCase(); return unreach || /UNREACHABLE/.test(st) ? "Unreachable" : err ? String(err) : /NXDOMAIN/.test(st) ? "NXDOMAIN" : /FAIL|ERROR|ERR|REFUSED|NOTIMP|TIMEOUT/.test(st) ? (st === "ERROR" || st === "FAIL" ? "Error" : String(status)) : "NODATA"; };
  const dnsCompTable = (run, deps) => tbl(["Resolver", "Latency", "Answers", "Status"],
    toArr(run.dns_comparisons).map((c) => [c.resolver || "—", c.latency_ms > 0 ? fmtMs(c.latency_ms, deps) : "—", toArr(c.answers).join(", ") || dnsEmptyAns(c.status, c.error, c.remote_unreachable), splitDnsLabel(c.status || "OK")]));

  function buildDnsQueryView(run, deps) {
    const d = run.data || {}, answers = toArr(d.answer), comps = toArr(run.dns_comparisons), timings = toArr(d.record_timings);
    const insp = globalScope.NetUtilsInspector, fmtTtl = (sec) => (insp && typeof insp.formatHumanTTL === "function" ? insp.formatHumanTTL(sec) : (String(sec ?? 0) + " s"));
    if (d.status !== undefined || d.question || answers.length || timings.length) {
      const q0 = toArr(d.question)[0], recType = String((q0 && (q0.typeName || q0.type)) || d.record_type || "A");
      const hasErr = Boolean(d.error || String(run.status || "").toUpperCase() === "FAIL" || (timings.length > 0 && timings.every((t) => Boolean(t.error))));
      const chart = timings.length ? { title: "Parallel Record Query Timings (ms)", xName: "ms", rows: timings.map((rt) => barRow(String(rt.type_name || "?"), Number(rt.duration_ms || 0), formatDuration(rt.duration_ms) + " (" + Number(rt.answer_count || 0) + ")", rt.error ? "fault" : (rt.answer_count > 0 ? "ok" : "muted"), [String(rt.type_name), "Duration: " + formatDuration(rt.duration_ms), "Answers: " + Number(rt.answer_count || 0)])) } :
        (answers.length ? { title: "DNS Record TTLs (seconds)", xName: "sec", rows: answers.map((a) => { const typ = String(a.typeName || a.type || recType), safeTtl = Number(a.TTL ?? 0) || 0; return barRow(typ + ": " + String(a.data || a.name || ""), safeTtl, safeTtl + " s", "ok", [a.name || run.target || "—", "Type: " + typ, "Answer: " + (a.data || "—"), "TTL: " + fmtTtl(safeTtl)]); }) } : null);
      return view([["Status", dnsStatusLabel(d.status, d.statusMessage, answers.length, hasErr)], ["Record Type", recType], ["Records Found", String(answers.length)], ["Resolver", d.resolver || "System"], ["DNSSEC", yesNo(Boolean(d.authenticatedData))]], tbl(["Record Type", "Host", "Answer", "TTL"], answers.map((a) => [String(a.typeName || a.type || recType), a.name || run.target || "—", a.data || "—", fmtTtl(a.TTL)])), chart);
    }
    const c0 = comps[0] || {};
    return view(comps.length ? [["Host", run.target || "—"], ["Resolver", c0.resolver || "—"], ["Answers", toArr(c0.answers).join(", ") || dnsEmptyAns(c0.status || run.status, c0.error, c0.remote_unreachable)], ["Latency", c0.latency_ms > 0 ? fmtMs(c0.latency_ms, deps) : "—"], ["Status", splitDnsLabel(c0.status || run.status || "OK")]] : [], dnsCompTable(run, deps), null);
  }

  function buildResolveView(run, deps) {
    const d = run.data || {}, comps = toArr(run.dns_comparisons);
    if (d.hostname !== undefined || d.ipv4_addresses !== undefined || d.ipv6_addresses !== undefined) {
      const host = d.hostname || run.target || "—", v4 = toArr(d.ipv4_addresses), v6 = toArr(d.ipv6_addresses), ver = String(d.ip_version || "").toLowerCase();
      const verLabel = ver === "both" ? "IPv4 + IPv6" : ver === "ipv4" ? "IPv4" : ver === "ipv6" ? "IPv6" : (v4.length && v6.length ? "IPv4 + IPv6" : v6.length ? "IPv6" : "IPv4");
      const rows = v4.map((ip) => ["IPv4", host, ip, "Resolved"]).concat(v6.map((ip) => ["IPv6", host, ip, "Resolved"]));
      const chart = !comps.length && (v4.length + v6.length > 0) ? { title: "Resolved Address Families", xName: "records", rows: [barRow("IPv4 Addresses", v4.length, v4.length + " records", v4.length ? "ok" : "muted", ["IPv4", v4.length ? v4.join(", ") : "None"]), barRow("IPv6 Addresses", v6.length, v6.length + " records", v6.length ? "ok" : "muted", ["IPv6", v6.length ? v6.join(", ") : "None"])] } : null;
      return view([["Hostname", host], ["IP Version", verLabel], ["IPv4 Addresses", String(v4.length)], ["IPv6 Addresses", String(v6.length)], ["Status", d.failed ? ("Failed" + (d.error ? ": " + d.error : "")) : (run.status || "OK")]], tbl(["Address Family", "Host", "IP Address", "Status"], rows) || dnsCompTable(run, deps), chart);
    }
    const ans = comps[0] ? toArr(comps[0].answers) : [], v4c = ans.filter((x) => !String(x).includes(":")).length, v6c = ans.filter((x) => String(x).includes(":")).length;
    return view(comps.length ? [["Hostname", run.target || "—"], ["IP Version", v4c > 0 && v6c > 0 ? "IPv4 + IPv6" : (v6c > 0 ? "IPv6" : "IPv4")], ["IPv4 Addresses", String(v4c)], ["IPv6 Addresses", String(v6c)], ["Status", run.status || "OK"]] : [], dnsCompTable(run, deps), null);
  }

  function buildReverseBatchView(run) {
    const d = run.data || {}, comps = toArr(run.dns_comparisons);
    if (d.results && typeof d.results === "object") {
      const keys = Object.keys(d.results).sort(); let resolved = 0;
      const rows = keys.map((ip) => { const ptr = d.results[ip]; if (ptr) resolved += 1; return [ip, ptr || "—", ptr ? "Resolved" : "Unresolved"]; }), unres = keys.length - resolved;
      return view([["IP Addresses Checked", String(d.count ?? keys.length)], ["Names Resolved", String(resolved)], ["Unresolved", String(unres)]], tbl(["IP Address", "Hostname (PTR)", "Status"], rows), !comps.length && keys.length ? { title: "Reverse Lookup Results", xName: "addresses", rows: [barRow("Resolved", resolved, resolved + " IPs", "ok", ["Resolved", resolved + " returned PTR"]), barRow("Unresolved", unres, unres + " IPs", unres > 0 ? "warn" : "muted", ["Unresolved", unres + " had no PTR"])] } : null);
    }
    const resolved = comps.filter((c) => toArr(c.answers).length > 0).length;
    return comps.length ? view([["IP Addresses Checked", String(comps.length)], ["Names Resolved", String(resolved)], ["Unresolved", String(comps.length - resolved)]], tbl(["IP Address", "Hostname (PTR)", "Status"], comps.map((c) => [c.resolver || "—", toArr(c.answers).join(", ") || "—", c.status || "OK"])), null) : view();
  }

  function parseWhoisLines(text) {
    const map = { "domain name": "Domain", domain: "Domain", registrar: "Registrar", "registrar url": "Registrar URL", "registrar iana id": "Registrar IANA ID", "creation date": "Creation Date", created: "Creation Date", "registry expiry date": "Registry Expiry Date", "registrar registration expiration date": "Registry Expiry Date", "expiration date": "Registry Expiry Date", expires: "Registry Expiry Date", "updated date": "Updated Date", "domain status": "Domain Status", status: "Domain Status", "epp status": "Domain Status", "registration status": "Domain Status", "name server": "Name Server", "name servers": "Name Server", nameserver: "Name Server", nserver: "Name Server", dnssec: "DNSSEC", "registrant organization": "Registrant Organization" };
    const seen = { "Domain Status": new Set(), "Name Server": new Set() }, out = new Map();
    String(text || "").split(/\r?\n/).forEach((line) => {
      const t = line.trim(); if (!t || /^[%#>]/.test(t) || /^(notice|terms of use|for more|url of the icann)/i.test(t)) return;
      const idx = t.indexOf(":"); if (idx <= 0 || idx > 44) return;
      const label = map[t.slice(0, idx).trim().toLowerCase()]; let val = t.slice(idx + 1).trim();
      if (!label || !val || /^(redacted|data protected|not disclosed|please query|statutory)/i.test(val)) return;
      if (label === "Domain Status") val = val.replace(/\s*\(?\s*https?:\/\/\S+/gi, "").replace(/\(\s*$/, "").trim();
      if (label === "Name Server") val = val.replace(/\.+$/, "").toLowerCase();
      if (!val) return;
      if (seen[label]) { const key = val.toLowerCase(), list = out.get(label) || []; if (!seen[label].has(key)) { seen[label].add(key); list.push(val); out.set(label, list); } }
      else if (!out.has(label)) out.set(label, val);
    });
    return Array.from(out.entries()).map(([k, v]) => [k, Array.isArray(v) ? v.slice(0, 6).join(", ") : v]);
  }

  function buildWhoisView(run) {
    const d = run.data || {};
    if (typeof d.result === "string" && d.result.trim()) {
      const rows = parseWhoisLines(d.result), getF = (lbl) => { const f = rows.find((r) => r[0] === lbl); return f ? f[1] : ""; }, exp = getF("Registry Expiry Date");
      return view([["Domain", d.domain || getF("Domain") || run.target || "—"], ["Registrar", getF("Registrar") || "—"], ["Status", getF("Domain Status") || "—"], exp ? ["Expires", fmtDateShort(exp)] : ["Fields Parsed", String(rows.length)]], tbl(["Registration Field", "Value"], rows), null);
    }
    const keys = Object.keys(d).filter((k) => d[k] !== undefined && d[k] !== null && d[k] !== "");
    const exp = d.expiry_date || d.expires;
    return keys.length ? view([["Domain", d.domain || run.target || "—"], ["Registrar", d.registrar || "—"], ["Status", d.status || "—"], exp ? ["Expires", fmtDateShort(exp)] : ["Fields Parsed", String(keys.length)]], tbl(["Registration Field", "Value"], keys.map((k) => [humanizeKey(k), formatValueHuman(d[k])])), null) : view();
  }

  function buildPortScanView(run, deps) {
    const d = run.data || {}, rawList = Array.isArray(d.ports) ? d.ports : (Array.isArray(d.open_ports) ? d.open_ports : []), order = { open: 0, filtered: 1, closed: 2 };
    const ports = rawList.map((p) => ({ port: Number(p.port || 0), service: p.service || "—", state: String(p.state || "open").toLowerCase(), rtt: p.rtt_ms ?? p.latency_ms ?? null })).sort((a, b) => (order[a.state] ?? 3) - (order[b.state] ?? 3) || a.port - b.port);
    const openCnt = ports.filter((p) => p.state === "open").length, filtCnt = ports.filter((p) => p.state === "filtered").length, closedCnt = ports.filter((p) => p.state === "closed").length;
    const chart = ports.length && filtCnt === 0 && closedCnt === 0 && ports.every((p) => p.rtt > 0) ?
      { title: "Open Port Connect Times (ms)", xName: "ms", rows: ports.slice(0, 16).map((p) => barRow(p.port + " (" + p.service + ")", p.rtt, fmtMs(p.rtt, deps), "ok", ["Port " + p.port, "Service: " + p.service, "Connect Time: " + fmtMs(p.rtt, deps)])) } :
      (ports.length ? { title: "Port State Breakdown", xName: "ports", rows: [barRow("Open", openCnt, openCnt + " ports", "ok", ["Open", openCnt + " open"]), barRow("Filtered", filtCnt, filtCnt + " ports", filtCnt > 0 ? "warn" : "muted", ["Filtered", filtCnt + " filtered"]), barRow("Closed", closedCnt, closedCnt + " ports", "muted", ["Closed", closedCnt + " closed"])] } : null);
    return view([["Target", d.target || run.target || "—"], ["Resolved IP", d.ip || d.target || run.target || "—"], ["Scanned Ports", String(ports.length)], ["Open Ports", String(d.open_count ?? openCnt)], ["Filtered / Closed", filtCnt + " / " + closedCnt]], tbl(["Port", "Service", "State", "Connect Time"], ports.map((p) => [String(p.port), p.service, capWord(p.state), p.rtt > 0 ? fmtMs(p.rtt, deps) : "—"])), chart);
  }

  function buildTlsCheckView(run) {
    const tls = run.tls_health || {}, d = run.data || {}, certs = toArr(d.peer_certificates), leaf = certs[0] || {};
    const chainValid = d.chain_valid !== undefined ? Boolean(d.chain_valid) : Boolean(tls.valid), daysLeft = tls.days_remaining ?? leaf.expires_in_days;
    const summaryFacts = [["Subject", tls.subject || fmtCertName(leaf.subject) || d.domain || run.target || "—"], ["Issuer", tls.issuer || fmtCertName(leaf.issuer) || "—"], ["Protocol", tls.protocol || d.tls_version || "—"], ["Cipher", tls.cipher || d.cipher_suite || "—"], ["Chain Valid", yesNo(chainValid)], ["Days Remaining", daysLeft !== undefined ? String(daysLeft) : "—"]];
    const table = certs.length ? tbl(["Certificate", "Subject", "Issuer", "Expires", "Days Left"], certs.map((c, idx) => [idx === 0 ? "Leaf" : "Intermediate / Root", fmtCertName(c.subject) || "—", fmtCertName(c.issuer) || "—", fmtDateShort(c.not_after), c.is_expired ? "Expired" : (String(c.expires_in_days ?? 0) + " d")])) :
      (run.tls_health ? tbl(["Property", "Value"], [["Subject", tls.subject || "—"], ["Issuer", tls.issuer || "—"], ["Protocol", tls.protocol || "—"], ["Cipher", tls.cipher || "—"], ["Expires", fmtDateShort(tls.not_after)], ["Days Remaining", String(tls.days_remaining ?? "—")], ["Chain Valid", yesNo(Boolean(tls.valid))], ["Hostname Match", yesNo(Boolean(tls.hostname_match))]]) : null);
    const minDays = Number(tls.min_tls_days || 0);
    const chart = certs.length ? { title: "Certificate Validity (Days Remaining)", xName: "days", rows: certs.map((c, idx) => { const days = Number(c.expires_in_days ?? 0), expired = Boolean(c.is_expired || days < 0), invalid = (idx === 0 && (d.chain_valid === false || (run.tls_health && tls.valid === false))) || c.valid === false, role = idx === 0 ? "Leaf" : "Intermediate / Root", subj = fmtCertName(c.subject) || role, warnDays = days <= 14 || (idx === 0 && minDays > 0 && days < minDays); return barRow(role + ": " + subj, Math.max(0, days), expired ? (days < 0 ? "Expired (" + days + " d)" : "Expired") : (days + " d"), expired || invalid ? "fault" : (warnDays ? "warn" : "ok"), [subj, "Role: " + role, "Issuer: " + (fmtCertName(c.issuer) || "—")]); }) } : null;
    return view(summaryFacts, table, chart);
  }

  function buildMtuProbeView(run, deps) {
    const d = run.data || {}, steps = toArr(d.steps), wf = toArr(run.waterfall);
    if (d.discovered_mtu !== undefined || steps.length) {
      return view([["Discovered Limit", (d.discovered_mtu ?? 0) + " B"], ["WireGuard Safe Limit", (d.wireguard_safe_mtu ?? 0) + " B"], ["Fragmentation Blocked", yesNo(Boolean(d.blackhole_detected))], ["Probe Mode", d.probe_mode || "—"]],
        tbl(["Wire Packet Size", "Payload Size", "Round-Trip", "Outcome"], steps.map((s) => [s.wire_mtu + " B", s.payload_size + " B", s.rtt_ms > 0 ? fmtMs(s.rtt_ms, deps) : "—", s.success ? "Passed" : (s.error || "Too Large")])) || waterfallTable(run), null);
    }
    return view(wf.length ? [["Target", run.target || "—"], ["Probe Steps", String(wf.length)], ["Status", run.status || "OK"]] : [], waterfallTable(run), null);
  }

  function traceFacts(base, d, hops, reached, wh) {
    const silent = d.silent_transit_hops ?? hops.filter((h, i) => isSilentHop(h, i, hops, reached)).length;
    const last = hops.slice().reverse().find((h) => h && !h.timed_out && h.ip && h.ip !== "*") || hops[hops.length - 1];
    const dLoss = d.dest_loss_pct ?? (last && last.loss_pct != null ? Number(last.loss_pct) : (last && last.timed_out ? 100 : undefined));
    const out = base.concat([["Probe Mode", pill(d.probe_mode || "ICMP", "nominal")], ["Reached", pill(yesNo(reached), reached ? "ok" : "warn")], ["Silent Transit Hops", pill(String(silent), silent > 0 ? "muted" : "nominal")]]);
    if (dLoss !== undefined) out.push(["Destination Loss %", pill(Number(dLoss).toFixed(1) + "%", Number(dLoss) >= 20 ? "fault" : Number(dLoss) > 0 ? "warn" : "ok")]);
    else if (!hops.length && wh.length) out.push(["Hops", String(wh.length)]);
    return out;
  }

  const buildMtrView = (run) => { const d = run.data || {}, hops = toArr(d.hops), wh = toArr(run.whiskers), reached = Boolean(d.reached); return (hops.length || d.cycles !== undefined) ? view(traceFacts([["Target", d.target || run.target || "—"], ["Cycles", String(d.cycles ?? "—")], ["Hops", String(hops.length)]], d, hops, reached, wh), mtrHopTable(hops, reached) || whiskersTable(run), null) : view(wh.length ? traceFacts([["Target", run.target || "—"]], d, hops, Boolean(d.reached ?? String(run.status).toUpperCase() === "OK"), wh) : [], whiskersTable(run), null); };
  const buildTracerouteView = (run, deps) => { const d = run.data || {}, hops = toArr(d.hops), wh = toArr(run.whiskers), reached = Boolean(d.reached_destination ?? d.reached); return (hops.length || d.reached_destination !== undefined) ? view(traceFacts([["Target", d.target || run.target || "—"], ["Resolved IP", d.resolved_ip || "—"], ["Hops", String(hops.length)]], d, hops, reached, wh), traceHopTable(hops, reached, deps) || whiskersTable(run), null) : view(wh.length ? traceFacts([["Target", run.target || "—"]], d, hops, Boolean(d.reached_destination ?? String(run.status).toUpperCase() === "OK"), wh) : [], whiskersTable(run), null); };

  function buildPathAutopsyView(run, deps) {
    const d = run.data || {}, mtr = d.mtr || {}, tr = d.traceroute || {}, mtu = d.mtu || {}, wh = toArr(run.whiskers);
    const mtrHops = toArr(mtr.hops), trHops = toArr(tr.hops), hops = mtrHops.length ? mtrHops : (trHops.length ? trHops : toArr(d.hops));
    const reached = Boolean(d.reached ?? d.reached_destination ?? mtr.reached ?? tr.reached_destination ?? (String(run.status).toUpperCase() !== "FAIL"));
    const meta = { probe_mode: d.probe_mode || mtr.probe_mode || tr.probe_mode || mtu.probe_mode || "ICMP", silent_transit_hops: d.silent_transit_hops ?? mtr.silent_transit_hops ?? tr.silent_transit_hops, dest_loss_pct: d.dest_loss_pct ?? mtr.dest_loss_pct ?? tr.dest_loss_pct };
    const pathMtu = d.path_mtu ?? d.discovered_mtu ?? mtu.discovered_mtu, base = pathMtu != null ? [["Path MTU", String(pathMtu) + " B"]] : [];
    const tblData = mtrHops.length ? mtrHopTable(mtrHops, reached) : (hops.length && hops[0].avg_ms !== undefined ? mtrHopTable(hops, reached) : (hops.length ? traceHopTable(hops, reached, deps) : null));
    return view(traceFacts(base, meta, hops, reached, wh), tblData || whiskersTable(run), null);
  }

  function buildDiscoverView(run) {
    const d = run.data || {}, svcs = toArr(d.services), counts = new Map(), warns = toArr(d.warnings);
    const rows = svcs.map((s) => { const name = s.friendly_name || s.name || s.service || s.service_type || s.server || "—", proto = s.protocol ? String(s.protocol).toUpperCase() : (String(name).includes(".local") ? "MDNS" : "SSDP"); counts.set(proto, (counts.get(proto) || 0) + 1); return [proto, name, s.host || s.server || "—", s.ip || s.location || "—", s.port ? String(s.port) : "—"]; });
    const chart = svcs.length ? { title: "Discovered Services by Protocol", xName: "services", rows: Array.from(counts.entries()).map(([p, c]) => barRow(p, c, c + (c === 1 ? " service" : " services"), "ok", [p, c + (c === 1 ? " discovered service" : " discovered services")])) } : null;
    return view([["Protocol", d.protocol ? String(d.protocol).toUpperCase() : "mDNS / SSDP"], ["Services Found", String(d.count ?? svcs.length)], ["Warnings", warns.length ? String(warns.length) : "None"]], tbl(["Protocol", "Service", "Host", "Address", "Port"], rows), chart);
  }

  function buildPingView(run, deps) {
    const d = run.data || {}, results = toArr(d.results), w0 = toArr(run.whiskers)[0];
    if (d.packets_sent !== undefined || results.length) {
      return view([["Target", d.target || run.target || "—"], ["Resolved IP", d.resolved_ip || "—"], ["Packets Returned", (d.packets_received ?? 0) + " / " + (d.packets_sent ?? 0)], ["Packet Loss", Number(d.packet_loss_percent ?? 0).toFixed(1) + "%"], ["Probe Mode", d.probe_mode || "—"]],
        tbl(["Sequence", "Round-Trip", "TTL", "Status"], results.map((r) => [String(r.sequence), r.success ? fmtMs(r.response_time_ms, deps) : "—", r.ttl ? String(r.ttl) : "—", r.success ? "Reply" : (r.error || "Timed Out")])) || whiskersTable(run), null);
    }
    if (!w0) return view([], whiskersTable(run), null);
    const lossPct = Number(w0.lossPct ?? w0.loss ?? 0), avgVal = w0.avgMs ?? w0.avg, noRtt = lossPct >= 100 || avgVal == null || (Number(avgVal) <= 0 && lossPct > 0);
    return view([["Target", run.target || w0.label || "—"], ["Average RTT", noRtt ? "—" : fmtMs(avgVal, deps)], ["Packet Loss", lossPct.toFixed(1) + "%"]], whiskersTable(run), null);
  }

  function buildHttpPingView(run, deps) {
    const d = run.data || {}, results = toArr(d.results), wf = toArr(run.waterfall);
    if (d.requests_sent !== undefined || results.length) {
      const sent = Number(d.requests_sent ?? results.length), okCnt = Number(d.success_count ?? results.filter((r) => r.success).length), noSuccess = sent > 0 && okCnt === 0;
      if (noSuccess && !results.some((r) => r && (r.success || Number(r.status_code) > 0)) && !wf.length) return view([], null, null);
      return view([["Target", d.target || run.target || "—"], ["HTTP Method", d.method || "GET"], ["Requests Succeeded", (d.success_count ?? 0) + " / " + (d.requests_sent ?? 0)], ["Average Total", noSuccess || d.avg_total_time_ms == null ? "—" : fmtMs(d.avg_total_time_ms, deps)], ["First Byte (TTFB)", noSuccess || d.avg_ttfb_time_ms == null ? "—" : fmtMs(d.avg_ttfb_time_ms, deps)]],
        tbl(["Request", "HTTP Status", "Total Time", "First Byte", "Outcome"], results.map((r) => [String(r.sequence), r.status_code ? String(r.status_code) : "—", r.total_time_ms > 0 ? fmtMs(r.total_time_ms, deps) : "—", r.ttfb_time_ms > 0 ? fmtMs(r.ttfb_time_ms, deps) : "—", r.success ? (r.status || "OK") : (r.error || "Failed")])) || waterfallTable(run), null);
    }
    return view(wf.length ? [["Target", run.target || "—"], ["Phases Measured", String(wf.length)], ["Status", run.status || "OK"]] : [], waterfallTable(run), null);
  }

  function buildSplitDnsView(run, deps) {
    const d = run.data || {}, cmps = toArr(d.comparisons), dComps = toArr(run.dns_comparisons);
    const hasUnreach = dComps.some((c) => c && String(c.status || "").toUpperCase() === "PUBLIC-UNREACHABLE") || cmps.some((c) => c && (c.remote_unreachable || String(c.status || "").toUpperCase() === "PUBLIC-UNREACHABLE"));
    if (d.domain !== undefined || d.overall_status !== undefined || d.split_status !== undefined || cmps.length) {
      const splitUnk = String(d.split_status || "").toLowerCase() === "unknown" || String(d.overall_status || "").toUpperCase() === "PUBLIC-UNREACHABLE" || (!d.split_detected && hasUnreach);
      return view([["Domain", d.domain || run.target || "—"], ["Overall Status", splitDnsLabel(d.overall_status || run.status || "OK")], ["Split Detected", splitUnk ? "Unknown" : yesNo(Boolean(d.split_detected) || cmps.some((c) => c && /SPLIT/i.test(String(c.status || ""))))]],
        tbl(["Record Type", "Status", "Local Answers", "Public Answers"], cmps.map((c) => [c.record_type || "A", splitDnsLabel(c.status || "OK"), toArr(c.local_answers).join(", ") || dnsEmptyAns(String(c.status || "").toUpperCase() === "PUBLIC-UNREACHABLE" ? "" : c.status, c.local_err, false), toArr(c.remote_answers).join(", ") || dnsEmptyAns(c.status, c.remote_err, c.remote_unreachable)])) || dnsCompTable(run, deps), null);
    }
    const confSplit = dComps.some((c) => c && /MISMATCH|SPLIT/i.test(String(c.status || ""))), splitHit = confSplit || dComps.some((c) => c && !c.match && !/^(?:OK|MATCH|PUBLIC-UNREACHABLE|BOTH-NXDOMAIN|NXDOMAIN|NODATA)$/i.test(String(c.status || "")));
    return view(dComps.length ? [["Domain", run.target || "—"], ["Resolvers Compared", String(dComps.length)], ["Split Detected", (!confSplit && hasUnreach) ? "Unknown" : yesNo(splitHit)]] : [], dnsCompTable(run, deps), null);
  }

  function buildArpSweepView(run) {
    const d = run.data || {}, nbrs = toArr(d.neighbors), phys = Number(d.physical_count ?? 0), virt = Number(d.virtual_count ?? 0), total = Number(d.total_count ?? (phys + virt)), subnet = d.cidr || d.subnet || run.target || "Local LAN";
    const facts = [["Subnet", subnet], ["Total Devices", String(total)], ["Physical Hardware", String(phys)], ["Virtual / Containers", String(virt)]];
    if (d.probe_mode) facts.push(["Probe Mode", d.probe_mode]);
    if (!nbrs.length) facts.push(["Neighbor Table", total > 0 ? "Summary counts only (no per-host rows)" : "No ARP neighbors discovered"]);
      const table = nbrs.length ? tbl(["IP Address", "Hostname", "MAC Address", "Vendor", "Segment"], nbrs.map((n) => [n.ip || "—", n.hostname || "—", n.mac || "—", n.vendor || "—", n.is_laa ? "Container / VM MAC" : "Physical Hardware"])) : null;
    return view(facts, table, (phys + virt > 0) ? { title: "Discovered Devices by Type", xName: "devices", rows: [barRow("Physical Hardware", phys, phys + " devices", "ok", ["Physical Hardware", phys + " hardware"]), barRow("Containers & VMs", virt, virt + " devices", "info", ["Containers & VMs", virt + " containers/VMs"])] } : null);
  }

  function buildSubnetScanView(run, deps) {
    const d = run.data || {}, hosts = toArr(d.hosts);
    return view([["Subnet", d.cidr || run.target || "—"], ["Responsive Hosts", String(hosts.length)]],
      tbl(["IP Address", "Status", "RTT", "Open Ports", "Liveness"], hosts.map((h) => [h.ip || "—", h.alive ? "Alive" : "Unreachable", h.rtt_ms > 0 ? fmtMs(h.rtt_ms, deps) : "—", toArr(h.open_ports).join(", ") || "None", h.liveness_via || "—"])), null);
  }

  function buildIpCalcView(run) {
    const d = run.data || {}, subnets = toArr(d.subnets);
    const facts = [["Canonical CIDR", d.canonical_cidr || run.target || "—"], ["Network", d.network_address || "—"], ["Usable Range", [d.first_usable, d.last_usable].filter(Boolean).join(" – ") || "—"], ["Usable Hosts", d.usable_hosts || "—"], ["Scope", d.scope || "—"]];
    const table = subnets.length ? tbl(["#", "CIDR", "Usable Range", "Usable Hosts", "Share %"], subnets.map((s) => [String(s.index), s.cidr, s.first_usable + " – " + s.last_usable, s.usable_hosts, Number(s.pct_of_parent || 0).toFixed(1) + "%"])) : tbl(["Property", "Value"], facts);
    return view(facts, table, null);
  }

  function buildNetworkInfoView(run) {
    const d = run.data || {}, gw = d.default_gateway || {}, wan = d.wan || {}, s24 = d.subnet_24 || {};
    return view([["Host", (d.host && d.host.hostname) || "localhost"], ["Gateway", gw.ip || "none"], ["WAN IP", wan.skipped ? "Skipped" : (wan.public_ip || "—")], ["/24 Active", String(s24.active_count ?? 0)]],
      tbl(["Interface", "Status", "CIDR", "MAC", "MTU"], toArr(d.interfaces).map((i) => [i.name, i.up ? "Up" : "Down", i.primary_cidr || toArr(i.cidrs).join(", ") || "—", i.mac || "—", String(i.mtu || 0)])), null);
  }

  function buildSnmpView(run) {
    const d = run.data || {}, ifcs = toArr(d.interfaces), fdb = toArr(d.fdb), nbrs = toArr(d.neighbors);
    if (ifcs.length || fdb.length || nbrs.length || d.sys_name !== undefined) {
      const table = tbl(["Index", "Port", "Status", "Speed", "Description"], ifcs.map((i) => [String(i.index), i.name || "—", i.oper_status || i.admin_status || "—", (i.speed_mbps ?? 0) + " Mbps", i.alias || i.mac || "—"])) ||
        tbl(["MAC Address", "Bridge Port", "Interface", "Status"], fdb.map((f) => [f.mac || "—", String(f.bridge_port ?? "—"), f.if_name || String(f.if_index ?? "—"), f.status || "—"])) ||
        tbl(["Local Port", "Interface", "Neighbor", "Remote Port"], nbrs.map((n) => [String(n.local_port ?? "—"), n.if_name || "—", n.sys_name || n.chassis_id || "—", n.port_id || n.port_desc || "—"]));
      return view([["Target", d.target || run.target || "—"], ["System Name", d.sys_name || "—"], ["Uptime", d.sys_uptime || "—"], ["Interfaces", String(ifcs.length)], ["MAC Table Entries", String(fdb.length)]], table, ifcs.length ? { title: "Switch Port Speeds (Mbps)", xName: "Mbps", rows: ifcs.slice(0, 16).map((i) => barRow(i.name || ("Port " + i.index), Number(i.speed_mbps || 0), (i.speed_mbps || 0) + " Mbps", String(i.oper_status || "").toLowerCase() === "up" ? "ok" : "warn", [i.name || ("Port " + i.index), "Status: " + (i.oper_status || "—")])) } : null);
    }
    const keys = Object.keys(d).filter((k) => d[k] !== undefined && d[k] !== null && d[k] !== "");
    return view([["Switch", run.target || "—"], ["Port", d.port || "—"], ["Link State", d.link || "—"], ["Speed", (d.speed_mbps ?? 0) + " Mbps"]], tbl(["Metric", "Value"], keys.map((k) => [humanizeKey(k), formatValueHuman(d[k])])), null);
  }

  function formatMacAssignment(d) {
    const src = d && typeof d === "object" ? d : {}, low = String(src.address_type || src.assignment || "").toLowerCase();
    if (low.includes("multicast")) return "Multicast";
    if (low.includes("laa") || low.includes("locally_administered") || low.includes("virtual") || src.is_locally_administered === true) return "Container / VM MAC";
    if (low.includes("uaa") || low.includes("physical") || src.is_locally_administered === false) return "Physical Hardware";
    return src.address_type || src.assignment || "Unknown";
  }

  const buildMacLookupView = (run) => { const d = run.data || {}, facts = [["MAC Address", d.normalized_mac || d.mac || run.target || "—"], ["Vendor", d.vendor || "Unknown"], ["Assignment", formatMacAssignment(d)]]; if (d.oui) facts.push(["OUI Prefix", d.oui]); return view(facts, tbl(["Property", "Value"], facts), null); };
  const buildWolView = (run) => { const d = run.data || {}, mac = d.normalized_mac || d.mac || run.target || "—", bcast = d.broadcast_ip || "255.255.255.255", port = String(d.port ?? "—"), sentFlag = d.packet_sent ?? d.success, sent = typeof sentFlag === "boolean" ? yesNo(sentFlag) : "—"; return view([["Target MAC", mac], ["Broadcast IP", bcast], ["UDP Port", port], ["Packet Sent", sent]], tbl(["Property", "Value"], [["Target MAC", mac], ["Broadcast IP", bcast], ["UDP Port", port], ["Packet Sent", sent], ["Outcome", d.message || run.summary || "—"]]), null); };
  const buildDiffHttpView = (run, deps) => { const d = run.data || {}, eps = toArr(d.endpoints).filter((e) => e && typeof e === "object"); return eps.length <= 1 ? view([], null, null) : view([], tbl(["URL", "Status", "DNS", "TCP", "TLS", "First Byte", "Total", "Issuer"], eps.map((e) => [e.url || "—", e.status_text || (e.status_code ? (String(e.status_code) + " " + String(e.status || "OK")) : String(e.status || "Failed")), e.dns_ms > 0 ? fmtMs(e.dns_ms, deps) : "—", e.tcp_ms > 0 ? fmtMs(e.tcp_ms, deps) : "—", e.tls_ms > 0 ? fmtMs(e.tls_ms, deps) : "—", e.ttfb_ms > 0 ? fmtMs(e.ttfb_ms, deps) : "—", e.total_ms > 0 ? fmtMs(e.total_ms, deps) : "—", fmtCertName(e.issuer) || "—"])), null); };

  function buildRecipeView(run, deps) {
    const d = run.data && typeof run.data === "object" ? run.data : null, hasChart = Boolean(toArr(run.whiskers).length || toArr(run.waterfall).length || toArr(run.dns_comparisons).length);
    if (!d) return view();
    if (run.tool === "recipe_host_card") {
      const facts = [], mac = d.mac || (d.arp && d.arp.mac);
      if (d.resolved_ip) facts.push(["Resolved IP", d.resolved_ip]); if (mac) facts.push(["MAC Address", mac]);
      if (d.open_ports) facts.push(["Open Ports", formatValueHuman(d.open_ports)]);
      if (d.ping) { const noReply = Number(d.ping.packets_received ?? 1) === 0 || d.ping.avg_rtt_ms == null; facts.push(["Ping Average", noReply ? "—" : fmtMs(d.ping.avg_rtt_ms, deps)]); }
      return view(facts, hasChart ? null : tbl(["Metric", "Value"], facts), null);
    }
    if (run.tool === "recipe_wake_verify") {
      const facts = [["Target MAC", d.mac || "—"]], bcast = d.broadcast_ip || (d.wol && d.wol.broadcast_ip);
      if (bcast) facts.push(["Broadcast IP", bcast]);
      if (d.verified !== undefined || d.ready !== undefined) facts.push(["Verified Online", yesNo(Boolean(d.verified ?? d.ready))]);
      return view(facts, hasChart ? null : tbl(["Metric", "Value"], facts), null);
    }
    if (run.tool === "recipe_lan_radar" && !hasChart) {
      const phys = toArr(d.physical_uaa), virt = toArr(d.virtual_laa);
      const rows = phys.map((n) => ["Physical", n.ip || "—", n.hostname || "—", n.mac || "—", n.vendor || "—"]).concat(virt.map((n) => ["Virtual", n.ip || "—", n.hostname || "—", n.mac || "—", n.vendor || "—"]));
      return view([["Subnet", d.cidr || run.target || "Local LAN"], ["Physical Hardware", String(phys.length)], ["Virtual / Containers", String(virt.length)], ["Services", String(toArr(d.services).length)]], tbl(["Group", "IP Address", "Hostname", "MAC Address", "Vendor"], rows), null);
    }
    return (hasChart || run.tls_health || run.snapshot_diff || run.added || run.removed || run.changed || d.added || d.removed || d.changed) ? view() : buildFallbackView(run);
  }

  function buildFallbackView(run) {
    const d = run && run.data && typeof run.data === "object" && !Array.isArray(run.data) ? run.data : null;
    if (!d || Boolean(toArr(run.whiskers).length || toArr(run.waterfall).length || toArr(run.dns_comparisons).length || run.tls_health)) return view();
    const rows = Object.keys(d).slice(0, 16).map((k) => [humanizeKey(k), formatValueHuman(d[k])]);
    return rows.length ? view(rows.slice(0, 8), tbl(["Metric", "Value"], rows), null) : view();
  }

  const TOOL_BUILDERS = {
    local_dns_query: buildDnsQueryView, remote_dns_query: buildDnsQueryView, resolve_hostname: buildResolveView, dns_reverse_batch: buildReverseBatchView,
    whois_query: buildWhoisView, tcp_port_scan: buildPortScanView, tls_certificate_check: buildTlsCheckView, mtu_path_probe: buildMtuProbeView,
    mtr_path_quality: buildMtrView, mdns_ssdp_discover: buildDiscoverView, ping: buildPingView, traceroute: buildTracerouteView, http_ping: buildHttpPingView,
    split_dns_audit: buildSplitDnsView, arp_neighbor_sweep: buildArpSweepView, subnet_scan: buildSubnetScanView, ip_subnet_calc: buildIpCalcView,
    network_info: buildNetworkInfoView, snmp_switch_port: buildSnmpView, mac_vendor_lookup: buildMacLookupView, wol_wake: buildWolView,
    recipe_diff_http: buildDiffHttpView, recipe_diff_ping: buildRecipeView, recipe_diff_dns: buildRecipeView, recipe_path_autopsy: buildPathAutopsyView,
    recipe_diff_snapshot: buildRecipeView, render_run_digest: buildRecipeView, recipe_host_card: buildRecipeView, recipe_wake_verify: buildRecipeView, recipe_lan_radar: buildRecipeView
  };

  function buildToolView(run, deps) {
    const r = run || {}, w2 = globalScope.NetUtilsWave2Views || globalScope.NetutilsWave2Views;
    if (w2 && typeof w2.canRenderWave2 === "function" && w2.canRenderWave2(r.tool)) { const w2Out = w2.buildWave2ToolView(r, deps); if (w2Out) return view(w2Out.summaryFacts, w2Out.table, w2Out.chart); }
    const builder = TOOL_BUILDERS[r.tool], out = builder ? builder(r, deps) : buildFallbackView(r);
    return view(out && out.summaryFacts, out && out.table, out && out.chart);
  }
  function buildOutcomeSummaryRows(run, deps) { const tv = buildToolView(run, deps); if (tv.summaryFacts && tv.summaryFacts.length) return tv.summaryFacts; const d = (run && run.data && typeof run.data === "object") ? run.data : {}; return Object.keys(d).slice(0, 8).map((k) => [humanizeKey(k), formatValueHuman(d[k])]); }
  function renderRunFacts(dlEl, facts) {
    if (!dlEl) return;
    if (!Array.isArray(facts) || !facts.length) { dlEl.replaceChildren(); dlEl.hidden = true; return; }
    const frag = document.createDocumentFragment();
    facts.forEach(([k, v]) => { const box = document.createElement("div"); box.className = "fact-item"; const dt = document.createElement("dt"); dt.textContent = String(k || ""); const dd = document.createElement("dd"); if (v && typeof v === "object" && "pill" in v) { const sp = document.createElement("span"); sp.className = "va-pill"; sp.textContent = String(v.pill); sp.setAttribute("data-variant", "status"); sp.setAttribute("data-state", v.state || "nominal"); dd.appendChild(sp); } else dd.textContent = String(v ?? "—"); box.append(dt, dd); frag.appendChild(box); });
    dlEl.replaceChildren(frag); dlEl.hidden = false;
  }

  function renderToolBreakdown(hostEl, run, deps) {
    if (!hostEl) return;
    const tv = buildToolView(run, deps); hostEl.replaceChildren();
    if (tv.chart && globalScope.NetUtilsCharts && typeof globalScope.NetUtilsCharts.renderHorizontalBars === "function") { const ch = document.createElement("div"); ch.className = "echart-host echart-host-sm"; hostEl.appendChild(ch); globalScope.NetUtilsCharts.renderHorizontalBars(ch, tv.chart); }
    if (tv.summaryFacts && tv.summaryFacts.length) { const dl = document.createElement("dl"); dl.className = "facts-grid"; renderRunFacts(dl, tv.summaryFacts); hostEl.appendChild(dl); }
  }

  function computePingFooterStats(r, d) {
    const hops = toArr(d.hops).length ? toArr(d.hops) : (toArr(d.stages).length ? toArr(d.stages) : toArr(d.targets)), stages = hops.length ? hops : toArr(r.whiskers);
    let sent = d.packets_sent != null && Number.isFinite(Number(d.packets_sent)) ? Number(d.packets_sent) : null, recv = d.packets_received != null && Number.isFinite(Number(d.packets_received)) ? Number(d.packets_received) : null;
    if ((sent == null || recv == null || (sent === 0 && hops.length)) && hops.length) {
      let sSum = 0, rSum = 0, ok = false;
      hops.forEach((h) => { if (h && typeof h === "object") { if (h.packets_sent != null && Number.isFinite(Number(h.packets_sent))) { sSum += Number(h.packets_sent); rSum += Number(h.packets_received ?? 0); ok = true; } else { const p = String(h.detail || "").match(/(\d+)\s*\/\s*(\d+)\s*ok/i); if (p) { rSum += Number(p[1]); sSum += Number(p[2]); ok = true; } } } });
      if (ok) { if (sent == null || sent === 0) sent = sSum; if (recv == null) recv = rSum; }
    }
    if (sent != null && sent > 0 && recv == null) { const lp = Number(d.packet_loss_percent); recv = d.packet_loss_percent != null && Number.isFinite(lp) ? Math.max(0, Math.min(sent, Math.round(sent * (1 - lp / 100)))) : 0; }
    const mins = [], avgs = [], maxs = [];
    stages.forEach((s) => { if (!s || typeof s !== "object" || s.silent || s.timed_out || Number(s.loss_pct ?? s.lossPct ?? s.loss ?? 0) >= 100) return; const a = Number(s.avg_rtt_ms ?? s.avg_ms ?? s.avgMs ?? s.avg ?? s.rtt_ms); if (!(a > 0)) return; const mn = Number(s.min_rtt_ms ?? s.min_ms ?? s.minMs ?? s.min), mx = Number(s.max_rtt_ms ?? s.max_ms ?? s.maxMs ?? s.max); avgs.push(a); mins.push(mn > 0 ? Math.min(mn, a) : a); maxs.push(mx > 0 ? Math.max(mx, a) : a); });
    const last = stages[stages.length - 1] || {}, loss = d.packet_loss_percent ?? (sent > 0 && recv != null ? Math.round(((sent - recv) / sent) * 1000) / 10 : (last.loss_pct ?? last.lossPct ?? 0));
    return { sent: sent ?? "—", recv: recv ?? "—", loss: loss + "%", minMs: d.min_rtt_ms > 0 ? Number(d.min_rtt_ms) : (mins.length ? Math.min(...mins) : undefined), avgMs: d.avg_rtt_ms > 0 ? Number(d.avg_rtt_ms) : (avgs.length ? avgs.reduce((a, b) => a + b, 0) / avgs.length : undefined), maxMs: d.max_rtt_ms > 0 ? Number(d.max_rtt_ms) : (maxs.length ? Math.max(...maxs) : undefined) };
  }

  function computeTelemetryFooter(toolId, outcome, infoData, watcherSummary, durOverride) {
    const r = outcome || {}, d = r.data || {}, dur = durOverride != null ? Number(durOverride) : (Number(r.elapsed_ms) > 0 ? Number(r.elapsed_ms) : Number(r.duration_ms || 0));
    const t = toolId || r.tool || "info", m = (label, value) => ({ label, value: String(value ?? "—") });
    const w2 = globalScope.NetUtilsWave2Views || globalScope.NetutilsWave2Views;
    if (w2 && typeof w2.computeWave2TelemetryFooter === "function") { const w2f = w2.computeWave2TelemetryFooter(t, r, dur); if (w2f) return w2f; }
    if (t === "info" || r.tool === "network_info") {
      const inf = (infoData && infoData.data) || infoData || d || {}, gw = inf.default_gateway || {}, wan = inf.wan || {}, s24 = inf.subnet_24 || {};
      return { metrics: [m("HOST", (inf.host && inf.host.hostname) || "localhost"), m("GATEWAY", gw.ip ? (gw.ip + (gw.rtt_ms > 0 ? " (" + formatDuration(gw.rtt_ms) + ")" : "")) : "none"), m("ACTIVE /24", s24.active_count ?? 0), m("WAN", wan.skipped ? "skipped" : (wan.public_ip || "—"))], meta: s24.cidr || "" };
    }
    if (t === "watcher" || r.tool === "render_run_digest") { const ws = watcherSummary || {}, hasTgt = Number(ws.total_targets ?? 0) > 0 && ws.cron_health_pct != null && Number.isFinite(Number(ws.cron_health_pct)); return { metrics: [m("UPTIME", hasTgt ? Number(ws.cron_health_pct).toFixed(1) + "%" : "—"), m("PROBLEMS", ws.active_alerts ?? 0), m("TARGETS", ws.saved_destinations ?? 0), m("SAVED", ws.retained_jobs ?? 0)], meta: ws.archive_mb != null ? Number(ws.archive_mb).toFixed(1) + " MB" : "" }; }
    if (t === "traceroute" || t === "path-autopsy" || r.tool === "traceroute" || r.tool === "mtr_path_quality" || r.tool === "recipe_path_autopsy") {
      const hops = toArr(d.hops).length ? toArr(d.hops) : (d.mtr && toArr(d.mtr.hops).length ? toArr(d.mtr.hops) : toArr(d.traceroute && d.traceroute.hops));
      let hasProbes = false;
      const probes = hops.reduce((a, h) => {
        const cnt = toArr(h.probes).length || toArr(h.rtt_ms).length || (Number(h.sent) > 0 ? Number(h.sent) : 0);
        if (cnt > 0) hasProbes = true;
        return a + cnt;
      }, 0);
      const silent = d.silent_transit_hops ?? hops.filter((h, i) => isSilentHop(h, i, hops, Boolean(d.reached_destination ?? d.reached))).length;
      return { metrics: [m("HOPS", hops.length), m("PROBES", hasProbes ? probes : "—"), m("SILENT", silent), m("ERR", hops.filter((h) => h.timed_out || Number(h.loss_pct || 0) >= 100).length), m("TOTAL", formatDuration(dur))], meta: d.probe_mode || "" };
    }
    if (t === "ping" || t === "multi-ping" || r.tool === "ping" || r.tool === "recipe_diff_ping") { const ps = computePingFooterStats(r, d); return { metrics: [m("SENT", ps.sent), m("RECV", ps.recv), m("LOSS", ps.loss), m("MIN", formatDuration(ps.minMs)), m("AVG", formatDuration(ps.avgMs)), m("MAX", formatDuration(ps.maxMs)), m("JITTER", formatDuration(d.jitter_ms ?? d.stdev_ms))], meta: r.target || "" }; }
    if (t === "dns" || t === "split-dns" || r.tool === "local_dns_query" || r.tool === "remote_dns_query" || r.tool === "split_dns_audit") { const ans = toArr(d.answer), types = new Set(ans.map((a) => a.typeName || a.type).filter(Boolean)); return { metrics: [m("ANSWERS", ans.length || toArr(d.comparisons).length), m("TYPES", types.size || toArr(d.record_timings).length), m("TIME", formatDuration(d.query_duration_ms || dur))], meta: d.resolver || "" }; }
    if (t === "port-scan" || r.tool === "tcp_port_scan" || r.tool === "recipe_host_card") { const ports = toArr(d.ports).length ? toArr(d.ports) : toArr(d.open_ports), open = d.open_count ?? ports.filter((p) => String(p.state || "open").toLowerCase() === "open").length; return { metrics: [m("SCANNED", ports.length), m("OPEN", open), m("TIME", formatDuration(dur))], meta: d.ip || r.target || "" }; }
    if (t === "local-network" || t === "subnet-scan" || t === "upnp" || t === "bonjour" || r.tool === "recipe_lan_radar" || r.tool === "arp_neighbor_sweep" || r.tool === "subnet_scan" || r.tool === "mdns_ssdp_discover") {
      const inv = r.lan_inventory || {}, invHosts = toArr(inv.physical).concat(toArr(inv.virtual));
      const all = invHosts.length ? invHosts : (toArr(d.devices).length ? toArr(d.devices) : (toArr(d.hosts).length ? toArr(d.hosts) : toArr(d.neighbors)));
      return { metrics: [m("DEVICES", all.length), m("ROUTED", all.filter((h) => h.segment === "routed").length), m("SERVICES", toArr(inv.services).length || toArr(d.services).length || all.reduce((a, h) => a + toArr(h.services).length, 0)), m("ELAPSED", formatDuration(dur))], meta: d.cidr || r.target || "" };
    }
    if (t === "ip-calc" || r.tool === "ip_subnet_calc") return { metrics: [m("VERSION", d.version || "IPv4"), m("USABLE", d.usable_hosts || "—"), m("SUBNETS", toArr(d.subnets).length), m("SCOPE", d.scope || "—")], meta: d.canonical_cidr || "" };
    if (t === "http-tls" || r.tool === "http_ping" || r.tool === "recipe_diff_http" || r.tool === "tls_certificate_check") { const tls = r.tls_health || {}, eps = toArr(d.endpoints), pri = eps.find((e) => e && !e.port_closed && e.total_ms > 0) || eps[0] || {}, leaf = toArr(d.peer_certificates)[0], certDays = (tls.days_remaining != null && (tls.subject || tls.not_after || tls.is_expired) ? tls.days_remaining : undefined) ?? (leaf && leaf.expires_in_days) ?? pri.expires_in_days ?? d.tls_expiry_days; return { metrics: [m("STATUS", d.verdict || d.status_code || r.status || "OK"), m("TOTAL", formatDuration(d.avg_total_time_ms || pri.total_ms || dur)), m("CERT DAYS", certDays ?? "—"), m("PROTO", d.protocol_summary || tls.protocol || d.tls_version || "—")], meta: r.target || "" }; }
    if (t === "whois" || r.tool === "whois_query") { const rows = typeof d.result === "string" && d.result.trim() ? parseWhoisLines(d.result) : [], f = (lbl) => { const x = rows.find((y) => y[0] === lbl); return x ? x[1] : ""; }; return { metrics: [m("DOMAIN", d.domain || f("Domain") || r.target || "—"), m("REGISTRAR", d.registrar || f("Registrar") || "—"), m("EXPIRES", fmtDateShort(d.expiry_date || d.expires || f("Registry Expiry Date")))], meta: formatDuration(dur) }; }
    if (t === "wol" || r.tool === "wol_wake" || r.tool === "recipe_wake_verify") {
      const wol = (d.wol && typeof d.wol === "object") ? d.wol : d;
      const sentFlag = typeof wol.packet_sent === "boolean" ? wol.packet_sent : (typeof wol.success === "boolean" ? wol.success : (typeof d.packet_sent === "boolean" ? d.packet_sent : (typeof d.success === "boolean" ? d.success : undefined)));
      return { metrics: [m("MAC", wol.normalized_mac || d.normalized_mac || wol.mac || d.mac || r.target || "—"), m("PORT", wol.port ?? d.port ?? "—"), m("SENT", sentFlag == null ? "—" : yesNo(sentFlag))], meta: formatDuration(dur) };
    }
    return { metrics: [m("STATUS", r.status || "Ready"), m("TARGET", r.target || "—"), m("ELAPSED", formatDuration(dur))], meta: "" };
  }

  const api = { buildToolView, humanizeKey, formatValueHuman, fmtCertName, formatMacAssignment, formatDuration, copyText, renderToolBreakdown, renderRunFacts, buildOutcomeSummaryRows, computeTelemetryFooter, splitDnsLabel };
  globalScope.NetUtilsToolViews = api;
  globalScope.NetutilsToolViews = api;
})(typeof window !== "undefined" ? window : globalThis);
