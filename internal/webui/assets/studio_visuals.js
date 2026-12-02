(function (globalScope) {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  };
  const svgEl = (tag, attrs) => {
    const n = document.createElementNS(SVG_NS, tag);
    if (attrs) Object.keys(attrs).forEach((k) => n.setAttribute(k, String(attrs[k])));
    return n;
  };
  const posNum = (v) => {
    if (v === null || v === undefined || v === "" || typeof v === "boolean") return 0;
    const n = Number(v);
    return Number.isFinite(n) && n > 0 ? n : 0;
  };
  const normalizeTone = (tone) => {
    const t = String(tone || "").toLowerCase();
    if (t === "ok" || t === "pass" || t === "up" || t === "match") return "ok";
    if (t === "warn" || t === "warning") return "warn";
    if (t === "fault" || t === "fail" || t === "error" || t === "err" || t === "down") return "fault";
    return "muted";
  };

  function fmtMs(ms) {
    if (ms === null || ms === undefined || ms === "" || typeof ms === "boolean") return "—";
    const n = Number(ms);
    if (!Number.isFinite(n) || n <= 0) return "—";
    return (n >= 100 ? Math.round(n) : n >= 10 ? n.toFixed(1) : n.toFixed(2)) + " ms";
  }

  function makeQuietStatus(text, tone) {
    const span = el("span", "quiet-status-dot", text == null ? "" : String(text));
    span.dataset.state = normalizeTone(tone);
    return span;
  }

  function buildTimingCell(opts) {
    const o = opts && typeof opts === "object" ? opts : {};
    const td = el("td", "inline-timing-cell num-cell");
    td.dataset.label = o.colLabel || "Timing";
    const wrap = el("span", "inline-timing-wrap");
    if (o.tone) wrap.dataset.tone = normalizeTone(o.tone);

    const lo = posNum(o.min), avg = posNum(o.avg), hi = posNum(o.max);
    const scaleMax = posNum(o.scaleMax) || Math.max(lo, avg, hi);
    const svg = svgEl("svg", { class: "inline-timing-svg", viewBox: "0 0 72 14", "aria-hidden": "true" });
    if (o.fillBar) {
      svg.appendChild(svgEl("rect", { class: "inline-fill-track", x: 2, y: 4, width: 68, height: 6, rx: 2 }));
      if ((avg || hi) > 0 && scaleMax > 0) {
        const fillW = Math.min(68, Math.max(3, Math.min(1, Math.max(0, (avg || hi) / scaleMax)) * 68));
        svg.appendChild(svgEl("rect", { class: "inline-fill-bar", x: 2, y: 4, width: fillW.toFixed(1), height: 6, rx: 2 }));
      }
    } else {
      svg.appendChild(svgEl("line", { class: "inline-timing-track", x1: 2, y1: 7, x2: 70, y2: 7 }));
      if ((lo > 0 || avg > 0 || hi > 0) && scaleMax > 0) {
        const xFor = (v) => 2 + Math.min(1, Math.max(0, v / scaleMax)) * 68;
        const isZeroFill = Boolean(o.fromZero) || (o.min == null && o.max == null && o.avg != null && avg > 0) || (o.fromZero !== false && avg > 0 && lo === avg && hi === avg);
        if (isZeroFill) {
          const xEnd = Math.min(70, Math.max(4, xFor(avg || hi)));
          svg.appendChild(svgEl("line", { class: "inline-timing-bar", x1: 2, y1: 7, x2: xEnd.toFixed(1), y2: 7 }));
          svg.appendChild(svgEl("circle", { class: "inline-timing-dot", cx: xEnd.toFixed(1), cy: 7, r: 2.6 }));
        } else {
          const xMin = lo > 0 ? xFor(lo) : 2;
          const xMax = Math.min(70, Math.max(xMin + 4, hi > 0 ? xFor(hi) : (avg > 0 ? xFor(avg) : 6)));
          svg.appendChild(svgEl("line", { class: "inline-timing-bar", x1: xMin.toFixed(1), y1: 7, x2: xMax.toFixed(1), y2: 7 }));
          if (avg > 0) svg.appendChild(svgEl("circle", { class: "inline-timing-dot", cx: xFor(avg).toFixed(1), cy: 7, r: 2.6 }));
        }
      }
    }
    wrap.appendChild(svg);
    if (o.showText) wrap.appendChild(el("span", "card-meta tabular-nums", o.text || fmtMs(avg || hi)));
    td.appendChild(wrap);
    return td;
  }

  const HW_SHAPES = {
    host: [["rect", { x: 2, y: 3, width: 20, height: 14, rx: 2 }], ["line", { x1: 8, y1: 21, x2: 16, y2: 21 }], ["line", { x1: 12, y1: 17, x2: 12, y2: 21 }]],
    gateway: [["rect", { x: 2, y: 13, width: 20, height: 7, rx: 2 }], ["line", { x1: 6, y1: 13, x2: 6, y2: 6 }], ["line", { x1: 18, y1: 13, x2: 18, y2: 6 }], ["circle", { cx: 6, cy: 5, r: 1 }], ["circle", { cx: 18, cy: 5, r: 1 }], ["circle", { cx: 7, cy: 16.5, r: 1 }], ["circle", { cx: 11, cy: 16.5, r: 1 }], ["line", { x1: 15, y1: 16.5, x2: 18.5, y2: 16.5 }]],
    wan: [["circle", { cx: 12, cy: 12, r: 9 }], ["ellipse", { cx: 12, cy: 12, rx: 4, ry: 9 }], ["line", { x1: 3, y1: 12, x2: 21, y2: 12 }]]
  };

  function makeHwNode(kind, label, sub1, sub2) {
    const node = el("div", "vec-node"), iconWrap = el("div", "vec-icon-wrap");
    const svg = svgEl("svg", { width: 18, height: 18, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" });
    (HW_SHAPES[kind] || HW_SHAPES.host).forEach(([tag, attrs]) => svg.appendChild(svgEl(tag, attrs)));
    iconWrap.appendChild(svg);
    const lblEl = el("span", "vec-label");
    if (label && typeof label === "object" && label.prefix) {
      lblEl.append(el("span", "vec-label-full", label.prefix), document.createTextNode(label.text || ""));
    } else lblEl.textContent = String(label || "");
    node.append(iconWrap, lblEl);
    [sub1, sub2].filter(Boolean).forEach((s) => { const sp = el("span", "vec-sub", s); sp.title = s; node.appendChild(sp); });
    return node;
  }

  function makeVecLink(msText, isSolid) {
    const link = el("div", "vec-link");
    link.appendChild(el("span", "vec-ms", msText));
    const svg = svgEl("svg", { width: 36, height: 12, viewBox: "0 0 36 12", fill: "none", stroke: "currentColor", "stroke-width": 1.5, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" });
    const attrs = { x1: 2, y1: 6, x2: 32, y2: 6 };
    if (!isSolid) attrs["stroke-dasharray"] = "3 3";
    svg.appendChild(svgEl("line", attrs));
    svg.appendChild(svgEl("polyline", { points: "28,2 33,6 28,10" }));
    link.appendChild(svg);
    return link;
  }

  function renderVectorPathSchematic(stripEl, d, fmtMsFn) {
    if (!stripEl) return;
    const data = d && typeof d === "object" ? d : {}, fmt = typeof fmtMsFn === "function" ? fmtMsFn : fmtMs;
    const gw = data.default_gateway || {}, wan = data.public_wan || data.wan || {};
    const ifaces = Array.isArray(data.interfaces) ? data.interfaces : [];
    const prim = ifaces.find((x) => x && x.up && x.name !== "lo") || ifaces[0] || {};
    const probes = Array.isArray(data.quick_probes) ? data.quick_probes : (Array.isArray(data.reachability) ? data.reachability : []);
    const extProbe = probes.find((p) => p && (p.target === "1.1.1.1" || /external|wan/i.test(String(p.label || p.name || ""))));
    const hostname = (data.host && data.host.hostname) || data.hostname || "";
    const rawCidr = (Array.isArray(prim.cidrs) && prim.cidrs[0]) || (Array.isArray(prim.ips) && prim.ips[0]) || "";
    const localIp = prim.primary_ipv4 || (rawCidr ? String(rawCidr).split("/")[0] : "") || data.local_ip || "";
    const gwIp = gw.ip || gw.gateway_ip || "Unavailable", gwRtt = posNum(gw.rtt_ms ?? gw.latency_ms);
    const wanIp = wan.ip || wan.public_ip || "Unavailable", wanRtt = posNum((extProbe && (extProbe.rtt_ms ?? extProbe.latency_ms)) ?? wan.rtt_ms ?? wan.latency_ms);
    const wrap = el("div", "info-vector-schematic"), stage = el("div", "vec-stage");
    stage.append(
      makeHwNode("host", "This Host", localIp || hostname || "Local", localIp && hostname ? hostname : ""),
      makeVecLink(gwRtt > 0 ? fmt(gwRtt) : "—", gwRtt > 0 || Boolean(gw.reachable)),
      makeHwNode("gateway", { prefix: "Default ", text: "Gateway" }, gwIp, gw.interface || ""),
      makeVecLink(wanRtt > 0 ? fmt(wanRtt) : "—", wanRtt > 0 || Boolean(wan.reachable)),
      makeHwNode("wan", "Public WAN", wanIp, wan.asn || wan.org || "")
    );
    wrap.appendChild(stage);
    stripEl.replaceChildren(wrap);
  }

  function renderQuietProbes(probesEl, d) {
    if (!probesEl) return;
    const data = d && typeof d === "object" ? d : {}, raw = data.quick_probes || data.reachability;
    const list = Array.isArray(raw) ? raw : (raw && typeof raw === "object"
      ? Object.keys(raw).map((k) => Object.assign({ label: k }, raw[k] && typeof raw[k] === "object" ? raw[k] : { ok: raw[k] })) : []);
    const frag = document.createDocumentFragment();
    list.forEach((p) => {
      if (!p || typeof p !== "object") return;
      const lbl = String(p.label || p.name || p.target || "Probe"), rtt = posNum(p.rtt_ms ?? p.latency_ms);
      const rawSt = String(p.status || "").toUpperCase();
      const state = rawSt ? normalizeTone(rawSt) : (p.ok === false || p.reachable === false ? "fault" : (p.ok === true || p.reachable === true || rtt > 0 ? "ok" : "muted"));
      const val = rtt > 0 ? fmtMs(rtt) : (state === "ok" ? "Up" : state === "fault" ? "Down" : "—");
      const item = el("span", "quiet-pulse-item", lbl + ": " + val);
      item.dataset.state = state;
      if (p.detail || p.target) item.title = [p.target, p.detail].filter(Boolean).join(" · ");
      frag.appendChild(item);
    });
    const s24 = data.subnet_24 || data.subnet || {};
    const hostCount = Number.isFinite(Number(s24.active_count)) ? Number(s24.active_count)
      : (Array.isArray(s24.active_hosts) ? s24.active_hosts.length : (Array.isArray(s24.hosts) ? s24.hosts.length : null));
    if (hostCount !== null && hostCount >= 0) {
      const subItem = el("span", "quiet-pulse-item", (s24.cidr || "Active /24") + ": " + hostCount + (hostCount === 1 ? " host" : " hosts"));
      subItem.dataset.state = hostCount > 0 ? "ok" : "muted";
      frag.appendChild(subItem);
    }
    if (!frag.childNodes.length) {
      const empty = el("span", "quiet-pulse-item", "No quick probes recorded");
      empty.dataset.state = "muted";
      frag.appendChild(empty);
    }
    probesEl.replaceChildren(frag);
  }

  function classifySubnetLed(dotObj, optRole) {
    const dot = dotObj && typeof dotObj === "object" ? dotObj : {}, role = String(optRole || dot.role || dot.category || "").toLowerCase();
    const ring = role === "gateway" ? "gateway" : (role === "self" ? "self" : ""), st = String(dot.status || "").toLowerCase();
    const isFault = dot.reachable === false || dot.up === false || dot.fault === true || dot.unreachable === true ||
      st === "fault" || st === "down" || st === "fail" || st === "unreachable" || st === "error";
    if (isFault) return { led: "fault", ring };
    const rtt = Number(dot.rtt_ms), hasRtt = Number.isFinite(rtt) && rtt > 0;
    const occupied = dot.occupied !== undefined ? Boolean(dot.occupied) : Boolean(role || dot.mac || dot.hostname || hasRtt);
    if (!occupied && !role) return { led: "", ring };
    if (hasRtt) return { led: rtt < 1 ? "teal-4" : rtt <= 15 ? "teal-3" : rtt <= 45 ? "teal-2" : rtt <= 80 ? "teal-1" : "warn", ring };
    return { led: role === "gateway" ? "teal-4" : role === "self" ? "teal-3" : "teal-2", ring };
  }

  const kvClean = (pairs) => (pairs || []).filter((p) => Array.isArray(p) && p.length >= 2 && p[1] !== "" && p[1] !== undefined && p[1] !== null);
  const hopAvg = (h) => posNum(h && (h.avg_ms ?? h.avg_rtt_ms ?? h.avgMs));

  function overviewPath(run, d) {
    const hops = d.hops || (d.mtr && d.mtr.hops) || (d.traceroute && d.traceroute.hops) || [];
    const resp = hops.filter((h) => h && !h.silent && !h.timed_out && h.ip && h.ip !== "*");
    const silent = d.silent_transit_hops ?? (d.mtr && d.mtr.silent_transit_hops) ?? hops.filter((h) => h && (h.silent || h.timed_out || h.ip === "*")).length;
    const ecmp = hops.filter((h) => h && Array.isArray(h.responders) && h.responders.length > 1).length;
    const bn = resp.slice().sort((a, b) => hopAvg(b) - hopAvg(a))[0], last = resp[resp.length - 1];
    const mtu = d.path_mtu ?? (d.mtu && d.mtu.discovered_mtu), loss = d.dest_loss_pct ?? (d.mtr && d.mtr.dest_loss_pct) ?? (last && last.loss_pct);
    return {
      overview: kvClean([
        ["Target", run.target || d.target || "—"], ["Status", run.status || "OK"],
        ["Hops", hops.length ? hops.length + " total (" + resp.length + " responding)" : "—"],
        ["Bottleneck", bn ? ("Hop " + (bn.hop || "?") + " (" + bn.ip + ") · " + fmtMs(hopAvg(bn))) : "—"],
        ["Final Hop RTT", last ? fmtMs(hopAvg(last)) : fmtMs(run.duration_ms)],
        ["Destination Loss", loss != null ? loss + "%" : "0%"], mtu ? ["Path MTU", mtu + " B"] : null
      ]),
      details: kvClean([
        ["Probe Mode", d.probe_mode || (d.mtr && d.mtr.probe_mode) || "—"], ["Silent Transit Hops", String(silent)],
        ["ECMP Hops", String(ecmp)], ["Resolved IP", d.resolved_ip || (last && last.ip) || "—"],
        (d.cycles || (d.mtr && d.mtr.cycles)) ? ["Cycles", String(d.cycles || d.mtr.cycles)] : null,
        (d.mtu && d.mtu.wireguard_safe_mtu) ? ["WireGuard Safe MTU", d.mtu.wireguard_safe_mtu + " B"] : null,
        ["Duration", fmtMs(run.duration_ms)]
      ])
    };
  }

  function parseSoa(d, answers) {
    if (d.soa) return d.soa;
    const hit = answers.find((a) => a && a.parsed_soa);
    if (hit && hit.parsed_soa) return hit.parsed_soa;
    const rec = answers.find((a) => a && String(a.typeName || "").toUpperCase() === "SOA" && typeof a.data === "string");
    const pts = rec ? rec.data.trim().split(/\s+/) : [];
    return pts.length >= 7 ? { mname: pts[0], rname: pts[1], serial: pts[2], refresh: pts[3], retry: pts[4] } : null;
  }

  function overviewDns(run, d) {
    const isSplit = run.tool === "split_dns_audit" || run.tool === "recipe_diff_dns";
    const comps = isSplit ? (Array.isArray(run.dns_comparisons) ? run.dns_comparisons : (Array.isArray(d.dns_comparisons) ? d.dns_comparisons : [])) : [];
    const dataComps = isSplit && Array.isArray(d.comparisons) ? d.comparisons : [];
    if (isSplit && (comps.length || dataComps.length || d.overall_status !== undefined || d.split_status !== undefined)) {
      const hasUnreachComp = comps.some((c) => c && String(c.status || "").toUpperCase() === "PUBLIC-UNREACHABLE") ||
        dataComps.some((c) => c && (c.remote_unreachable || String(c.status || "").toUpperCase() === "PUBLIC-UNREACHABLE"));
      const splitUnknown = String(d.split_status || "").toLowerCase() === "unknown" ||
        String(d.overall_status || "").toUpperCase() === "PUBLIC-UNREACHABLE" || (!d.split_detected && hasUnreachComp);
      const splitDetected = Boolean(d.split_detected) ||
        comps.some((c) => c && (/MISMATCH|SPLIT/i.test(String(c.status || "")) || (!c.match && !/^(?:OK|MATCH|PUBLIC-UNREACHABLE)$/i.test(String(c.status || ""))))) ||
        dataComps.some((c) => c && /SPLIT/i.test(String(c.status || "")));
      const splitBadge = splitUnknown ? makeQuietStatus("Unknown", "warn") : makeQuietStatus(splitDetected ? "Yes" : "No", splitDetected ? "warn" : "ok");
      const aligned = comps.length
        ? comps.filter((c) => c && (c.match || c.status === "MATCH" || c.status === "OK")).length
        : dataComps.filter((c) => c && /^(?:MATCH|OK)$/i.test(String(c.status || ""))).length;
      const totalComps = comps.length || dataComps.length;
      const fastest = comps.filter((c) => c && posNum(c.latency_ms) > 0).sort((a, b) => a.latency_ms - b.latency_ms)[0];
      const uniq = comps.length
        ? Array.from(new Set(comps.flatMap((c) => (Array.isArray(c && c.answers) ? c.answers : []))))
        : Array.from(new Set(dataComps.flatMap((c) => [].concat(Array.isArray(c && c.local_answers) ? c.local_answers : [], Array.isArray(c && c.remote_answers) ? c.remote_answers : []))));
      return {
        overview: kvClean([
          ["Target", d.domain || run.target || "—"],
          (d.overall_status || run.status) ? ["Overall Status", d.overall_status || run.status] : null,
          ["Split Detected", splitBadge],
          totalComps ? ["Consensus", aligned + " of " + totalComps + " aligned"] : null,
          fastest ? ["Fastest Resolver", fastest.resolver + " · " + fmtMs(fastest.latency_ms)] : null,
          ["Answers", uniq.length ? uniq.slice(0, 4).join(", ") : "None"],
          ["Duration", fmtMs(run.duration_ms)]
        ]),
        details: comps.length
          ? comps.map((c) => [c.resolver || "Resolver", (c.status || "OK") + (posNum(c.latency_ms) ? " · " + fmtMs(c.latency_ms) : "") + (Array.isArray(c.answers) && c.answers.length ? " (" + c.answers.join(", ") + ")" : "")])
          : dataComps.map((c) => [c.record_type || "A", (c.status || "OK") + " · Local: " + (Array.isArray(c.local_answers) && c.local_answers.length ? c.local_answers.join(", ") : (c.local_err || "None")) + " · Public: " + (Array.isArray(c.remote_answers) && c.remote_answers.length ? c.remote_answers.join(", ") : (c.remote_err || "None"))])
      };
    }
    const answers = Array.isArray(d.answer) ? d.answer : [], soa = parseSoa(d, answers);
    const qTypes = (Array.isArray(d.question) ? d.question : []).map((q) => q && (q.typeName || q.type)).filter(Boolean);
    const topAns = answers.slice(0, 3).map((a) => a.data).filter(Boolean).join(", ");
    return {
      overview: kvClean([["Target", run.target || "—"], ["Response", d.statusMessage || run.status || "OK"],
        ["Resolver", d.resolver || "System"], ["Answers", answers.length + (topAns ? " (" + topAns + ")" : "")],
        ["Query Time", fmtMs(d.query_duration_ms || run.duration_ms)]]),
      details: kvClean([["Record Types", qTypes.join(", ") || "—"], ["DNSSEC AD", d.authenticatedData ? "Yes" : "No"],
        ["Truncated", d.truncated ? "Yes" : "No"], soa ? ["SOA Serial", String(soa.serial)] : null,
        soa ? ["SOA Refresh / Retry", soa.refresh + "s / " + soa.retry + "s"] : null,
        soa && soa.mname ? ["SOA Primary NS", soa.mname] : null])
    };
  }

  function overviewPortsAndLan(run, d) {
    if (run.tool === "tcp_port_scan") {
      const hasPorts = Array.isArray(d.ports) && d.ports.length > 0;
      const rawPorts = hasPorts ? d.ports : (Array.isArray(d.open_ports) ? d.open_ports : []);
      const openPorts = rawPorts.filter((p) => {
        if (p == null) return false;
        if (typeof p !== "object") return !hasPorts;
        const st = String(p.state || "").toLowerCase();
        return st === "open" || (!hasPorts && st === "");
      }).map((p) => (typeof p === "object" ? { port: p.port, service: p.service || "", rtt: posNum(p.rtt_ms ?? p.latency_ms) } : { port: p, service: "", rtt: 0 }));
      const openCount = d.open_count != null ? d.open_count : openPorts.length;
      const fastest = openPorts.filter((p) => p.rtt > 0).sort((a, b) => a.rtt - b.rtt)[0];
      const fastestTxt = fastest
        ? (fastest.port + (fastest.service ? " (" + fastest.service + ")" : "") + " · " + fmtMs(fastest.rtt))
        : (openPorts.length ? ":" + openPorts[0].port : "—");
      const names = openPorts.slice(0, 10).map((p) => p.port + (p.service ? "/" + p.service : "")).join(", ");
      return {
        overview: kvClean([["Target", run.target || d.target || "—"], ["Status", run.status || "OK"], ["Open Ports", String(openCount)],
          ["Fastest Open Port", fastestTxt], ["Duration", fmtMs(run.duration_ms)]]),
        details: kvClean([["Open Services", names || "None"], hasPorts && rawPorts.length > openPorts.length ? ["Scanned Ports", String(rawPorts.length)] : null, d.port_range ? ["Port Range", String(d.port_range)] : null])
      };
    }
    const lan = run.lan_inventory || d.lan_inventory || {}, phys = Array.isArray(lan.physical) ? lan.physical : (Array.isArray(d.physical) ? d.physical : []);
    const virt = Array.isArray(lan.virtual) ? lan.virtual : (Array.isArray(d.virtual) ? d.virtual : []), hosts = Array.isArray(d.hosts) ? d.hosts : phys.concat(virt);
    const total = hosts.length || ((Number(d.physical_count) || 0) + (Number(d.virtual_count) || 0));
    const fastest = hosts.filter((h) => h && posNum(h.rtt_ms) > 0).sort((a, b) => a.rtt_ms - b.rtt_ms)[0], diff = lan.snapshot_diff || d.snapshot_diff || run.snapshot_diff;
    return {
      overview: kvClean([["Subnet", d.cidr || d.subnet || run.target || "—"], ["Status", run.status || "OK"], ["Active Hosts", String(total)],
        (phys.length || d.physical_count != null) ? ["Hardware / Virtual", (phys.length || d.physical_count || 0) + " / " + (virt.length || d.virtual_count || 0)] : null,
        ["Fastest Host", fastest ? (fastest.ip + " · " + fmtMs(fastest.rtt_ms)) : "—"], ["Duration", fmtMs(run.duration_ms)]]),
      details: kvClean([["Probe Method", d.tcp_probe ? "TCP Liveness" : "ARP / Neighbor"], lan.baseline_id ? ["Baseline", lan.baseline_id] : null,
        diff ? ["Snapshot Delta", "+" + (diff.added || []).length + " / -" + (diff.removed || []).length + " / ~" + (diff.changed || []).length] : null])
    };
  }

  function overviewHttpAndPing(run, d) {
    if (run.tool === "http_ping" || run.tool === "recipe_diff_http" || run.tool === "tls_certificate_check") {
      const tls = run.tls_health || d.tls_health || d.tls || null, wf = Array.isArray(run.waterfall) ? run.waterfall : (Array.isArray(d.waterfall) ? d.waterfall : []);
      const total = wf.find((p) => p && (p.isTotal || String(p.label || "").toLowerCase() === "total")), eps = Array.isArray(d.endpoints) ? d.endpoints : [];
      const epRows = d.mode === "auto_http_https" ? eps.map((e) => [/^https:/i.test(String(e.url || "")) ? "HTTPS" : "HTTP", e.status_text || e.status || "—"]) : [];
      return {
        overview: kvClean([["Target", run.target || "—"], ["Status", d.verdict || run.status || "OK"],
          d.protocol_summary ? ["Protocols", d.protocol_summary] : null,
          ["Total Time", fmtMs((total && total.durationMs) || d.avg_ms || run.duration_ms)],
          (d.status_code || d.http_status) ? ["HTTP Status", String(d.status_code || d.http_status)] : null,
          tls ? ["TLS Expiry", (tls.days_remaining != null ? tls.days_remaining + " days" : "—") + (tls.valid === false ? " (Invalid)" : "")] : null,
          tls ? ["TLS Issuer", tls.issuer || "—"] : null].concat(epRows)),
        details: kvClean([tls ? ["TLS Subject", tls.subject || "—"] : null, tls ? ["TLS Protocol", [tls.protocol, tls.cipher].filter(Boolean).join(" · ") || "—"] : null,
          tls ? ["Hostname Match", tls.hostname_match === false ? "Mismatch" : "Verified"] : null, tls && tls.not_after ? ["Not After", tls.not_after] : null]
          .concat(wf.filter((p) => p && !p.isTotal).map((p) => [p.label, fmtMs(p.durationMs)])))
      };
    }
    if (run.tool === "mdns_ssdp_discover") {
      const svcs = Array.isArray(d.services) ? d.services : [], hosts = new Set(svcs.map((s) => s && (s.ip || s.host)).filter(Boolean));
      const protos = Array.from(new Set(svcs.map((s) => s && String(s.protocol || d.protocol || "").toUpperCase()).filter(Boolean)));
      return {
        overview: kvClean([["Target", run.target || "—"], ["Protocol", protos.join(", ") || "mDNS / SSDP"],
          ["Services Found", String(svcs.length)], ["Unique Hosts", String(hosts.size)], ["Duration", fmtMs(run.duration_ms)]]),
        details: kvClean([["Service Types", svcs.map((s) => s && (s.service_type || s.name)).filter(Boolean).slice(0, 6).join(", ") || "—"]])
      };
    }
    const res = Array.isArray(d.results) ? d.results : [], whiskers = Array.isArray(run.whiskers) ? run.whiskers : [], hops = Array.isArray(d.hops) ? d.hops : [];
    if (run.tool === "recipe_diff_ping" && (whiskers.length || hops.length)) {
      const stages = (whiskers.length ? whiskers : hops).map((w, idx) => {
        const rawLbl = String(w.label || w.stage || ("Stage " + (idx + 1))), cleanLabel = rawLbl.replace(/^\[\d+\]\s*/, "");
        const avg = posNum(w.avgMs ?? w.avg_rtt_ms ?? w.avg_ms), min = posNum(w.minMs ?? w.min_rtt_ms) || avg, max = Math.max(avg, posNum(w.maxMs ?? w.max_rtt_ms) || avg);
        const isWanRef = /wan\s*ref(?:erence)?|public\s*dns/i.test(rawLbl) || /wan\s*ref(?:erence)?/i.test(String(w.segment || ""));
        return { cleanLabel, host: w.hostname || w.address || w.ip || "", avg, min, max, loss: Number(w.lossPct ?? w.loss_pct ?? 0), silent: Boolean(w.silent), isWanRef };
      });
      const wanRef = stages.find((s) => s.isWanRef);
      const tgtStage = stages.find((s) => /\b(target|destination)\b/i.test(s.cleanLabel)) || stages.filter((s) => !s.isWanRef).slice(-1)[0] || stages[stages.length - 1];
      const bnPool = stages.filter((s) => !s.silent && !s.isWanRef && !(s.loss >= 100 && !(s.avg > 0)));
      const bn = (bnPool.length ? bnPool : stages.filter((s) => !s.silent)).sort((a, b) => b.avg - a.avg)[0];
      const tgtName = (run.target || d.target || "—") + (d.resolved_ip && d.resolved_ip !== (run.target || d.target) ? " (" + d.resolved_ip + ")" : "");
      const tgtAvgTxt = tgtStage ? (tgtStage.loss >= 100 && !(tgtStage.avg > 0) ? "Unreachable (100% loss)" : fmtMs(tgtStage.avg)) : fmtMs(run.duration_ms);
      const wanTxt = wanRef ? ((wanRef.host || "1.1.1.1") + " · " + (wanRef.loss >= 100 && !(wanRef.avg > 0) ? "Unreachable" : fmtMs(wanRef.avg))) : null;
      return {
        overview: kvClean([["Target", tgtName], ["Status", run.status || "OK"], ["Path Stages", String(stages.length)],
          ["Target Avg", tgtAvgTxt], wanTxt ? ["WAN Reference", wanTxt] : null,
          ["Bottleneck Stage", bn ? (bn.cleanLabel + " · " + fmtMs(bn.avg)) : "—"],
          d.diagnosis ? ["Diagnosis", d.diagnosis] : null, ["Duration", fmtMs(run.duration_ms)]]),
        details: stages.map((s) => [s.cleanLabel + (s.host ? " (" + s.host + ")" : ""), (s.loss >= 100 && !(s.avg > 0) ? "Unreachable (100% loss)" : fmtMs(s.avg) + (s.max > s.min ? " (min " + fmtMs(s.min) + " / max " + fmtMs(s.max) + ")" : "")) + (s.loss > 0 && s.loss < 100 ? " · " + s.loss + "% loss" : "")])
      };
    }
    const rtts = res.map((r) => posNum(r && r.response_time_ms)).filter((v) => v > 0), w0 = whiskers[0] || {};
    const minR = posNum(d.min_rtt_ms) || (rtts.length ? Math.min.apply(null, rtts) : posNum(w0.minMs));
    const maxR = posNum(d.max_rtt_ms) || (rtts.length ? Math.max.apply(null, rtts) : posNum(w0.maxMs));
    const avgR = posNum(d.avg_rtt_ms) || (rtts.length ? rtts.reduce((a, b) => a + b, 0) / rtts.length : posNum(w0.avgMs));
    const sent = d.packets_sent ?? res.length, recv = d.packets_received ?? rtts.length;
    const loss = d.packet_loss_percent ?? (sent > 0 ? Math.round(((sent - recv) / sent) * 100) : w0.lossPct);
    return {
      overview: kvClean([["Target", run.target || "—"], ["Status", run.status || "OK"],
        sent ? ["Packets", recv + " / " + sent + " (" + (loss ?? 0) + "% loss)"] : null, ["Average RTT", fmtMs(avgR || run.duration_ms)],
        (minR > 0 || maxR > 0) ? ["Min / Max RTT", fmtMs(minR) + " / " + fmtMs(maxR)] : null,
        (maxR > minR && minR > 0) ? ["Jitter Spread", fmtMs(maxR - minR)] : null]),
      details: kvClean([res[0] && res[0].ttl != null ? ["TTL", String(res[0].ttl)] : null, ["Duration", fmtMs(run.duration_ms)]])
    };
  }

  const fmtMbps = (v) => {
    const n = posNum(v);
    return n > 0 ? (n >= 100 ? Math.round(n) : n >= 10 ? n.toFixed(1) : n.toFixed(2)) + " Mbps" : "—";
  };

  function overviewGeoPing(run, d) {
    const probes = Array.isArray(d.probes) ? d.probes : [];
    const total = d.probe_count != null ? Number(d.probe_count) : probes.length;
    const reach = d.reachable_count != null
      ? Number(d.reachable_count)
      : probes.filter((p) => p && !/^(?:fail|failed|unreachable|error)$/i.test(String(p.status || ""))).length;
    const avg = posNum(d.avg_rtt_ms), minR = posNum(d.min_rtt_ms), maxR = posNum(d.max_rtt_ms);
    const rttTxt = (avg > 0 || minR > 0 || maxR > 0) ? [fmtMs(avg), fmtMs(minR), fmtMs(maxR)].join(" / ") : "—";
    const meas = String(d.type || "ping").toUpperCase(), region = d.region || "Global", tgt = run.target || d.target || "—";
    return {
      overview: kvClean([
        ["Target", tgt], ["Measurement", meas], ["Region Filter", region],
        ["Reachable Probes", total > 0 ? reach + " / " + total : String(reach)],
        ["Avg / Min / Max RTT", rttTxt], ["Measurement ID", d.measurement_id || "—"]
      ]),
      details: kvClean([
        ["Authenticated", d.authenticated ? "Yes (Token)" : "Anonymous"],
        ["Duration", fmtMs(d.duration_ms || run.duration_ms)],
        Array.isArray(d.notes) && d.notes.length ? ["Notes", d.notes.join("; ")] : null
      ]),
      narrative: "Globalping " + meas + " to " + tgt + " (" + region + "): " + reach + (total > 0 ? " of " + total : "") + " probe(s) reachable" + (avg > 0 ? ", avg " + fmtMs(avg) : "") + "."
    };
  }

  function overviewIPerf3(run, d) {
    const proto = String(d.protocol || "TCP").toUpperCase(), dir = String(d.direction || (d.reverse ? "download" : "upload"));
    const rate = posNum(d.throughput_mbps || d.received_mbps || d.sent_mbps), tgt = (run.target || d.target || "—") + (d.port ? ":" + d.port : "");
    return {
      overview: kvClean([
        ["Target", tgt], ["Status", d.status || run.status || "OK"],
        ["Protocol / Direction", proto + " · " + dir + (d.parallel > 1 ? " (" + d.parallel + " streams)" : "")],
        ["Throughput", fmtMbps(rate)],
        proto === "UDP" ? ["Jitter / Loss", fmtMs(d.jitter_ms) + " · " + Number(d.loss_pct || 0).toFixed(2) + "%"] : ["Retransmits", String(d.retransmits ?? 0)]
      ]),
      details: kvClean([
        ["Resolved IP", d.resolved_ip || "—"], ["Sent / Received", fmtMbps(d.sent_mbps) + " / " + fmtMbps(d.received_mbps)],
        d.server_version ? ["Server Version", d.server_version] : null,
        ["Intervals", String(Array.isArray(d.intervals) ? d.intervals.length : 0)], ["Duration", fmtMs(d.duration_ms || run.duration_ms)]
      ]),
      narrative: "iPerf3 " + proto + " " + dir + " test against " + tgt + " sustained " + fmtMbps(rate) + "."
    };
  }

  function overviewWanSpeed(run, d) {
    const grade = d.bufferbloat_grade || "—", idleMed = posNum(d.unloaded_rtt && (d.unloaded_rtt.median_ms ?? d.unloaded_rtt.avg_ms));
    const dlMed = posNum(d.download_loaded_rtt && (d.download_loaded_rtt.median_ms ?? d.download_loaded_rtt.avg_ms));
    const ulMed = posNum(d.upload_loaded_rtt && (d.upload_loaded_rtt.median_ms ?? d.upload_loaded_rtt.avg_ms));
    return {
      overview: kvClean([
        ["Target", run.target || d.target || "—"], ["Bufferbloat Grade", grade],
        ["Download / Upload", fmtMbps(d.download_mbps) + " / " + fmtMbps(d.upload_mbps)],
        ["Idle RTT (Median)", fmtMs(idleMed)],
        ["DL / UL Loaded RTT", fmtMs(dlMed) + " / " + fmtMs(ulMed)]
      ]),
      details: kvClean([
        ["Download Bloat", d.download_bloat_ms != null ? "+" + fmtMs(d.download_bloat_ms) : "—"],
        ["Upload Bloat", d.upload_bloat_ms != null ? "+" + fmtMs(d.upload_bloat_ms) : "—"],
        ["Samples", String(Array.isArray(d.samples) ? d.samples.length : 0)], ["Duration", fmtMs(d.duration_ms || run.duration_ms)]
      ]),
      narrative: "WAN sweep measured " + fmtMbps(d.download_mbps) + " down / " + fmtMbps(d.upload_mbps) + " up with Bufferbloat Grade " + grade + "."
    };
  }

  function overviewFallback(run, d) {
    const scalars = Object.keys(d).filter((k) => {
      const v = d[k];
      return v !== null && v !== undefined && v !== "" && (typeof v !== "object" || (Array.isArray(v) && v.length <= 6 && v.every((x) => typeof x !== "object")));
    }).map((k) => [k.replace(/_/g, " "), Array.isArray(d[k]) ? d[k].join(", ") : String(d[k])]);
    return {
      overview: kvClean([["Target", run.target || "—"], ["Tool", String(run.tool || "check").replace(/_/g, " ")],
        ["Status", run.status || "OK"], ["Duration", fmtMs(run.duration_ms)]]).concat(scalars.slice(0, 4)),
      details: kvClean([run.job_id ? ["Job ID", run.job_id] : null, run.created_at ? ["Timestamp", run.created_at] : null]).concat(scalars.slice(4, 12))
    };
  }

  const BUILDERS = {
    traceroute: overviewPath, mtr_path_quality: overviewPath, recipe_path_autopsy: overviewPath,
    local_dns_query: overviewDns, remote_dns_query: overviewDns, recipe_diff_dns: overviewDns, split_dns_audit: overviewDns,
    tcp_port_scan: overviewPortsAndLan, subnet_scan: overviewPortsAndLan, arp_neighbor_sweep: overviewPortsAndLan, recipe_lan_radar: overviewPortsAndLan,
    mdns_ssdp_discover: overviewHttpAndPing, http_ping: overviewHttpAndPing, recipe_diff_http: overviewHttpAndPing,
    tls_certificate_check: overviewHttpAndPing, recipe_diff_ping: overviewHttpAndPing, ping: overviewHttpAndPing,
    geo_ping: overviewGeoPing, iperf3_probe: overviewIPerf3, wan_speed_test: overviewWanSpeed
  };
  const TOOL_TITLES = {
    traceroute: "Traceroute Path", mtr_path_quality: "Path Autopsy", recipe_path_autopsy: "Path Autopsy",
    local_dns_query: "DNS Lookup", remote_dns_query: "Remote DNS Lookup", recipe_diff_dns: "Split DNS Check", split_dns_audit: "Split DNS Audit",
    tcp_port_scan: "Port Scanner", subnet_scan: "Subnet Scanner", arp_neighbor_sweep: "ARP Sweep", recipe_lan_radar: "LAN Discovery",
    mdns_ssdp_discover: "Service Discovery", http_ping: "Website & TLS", recipe_diff_http: "Website & TLS",
    tls_certificate_check: "TLS Certificate", recipe_diff_ping: "Multi-Point Ping", ping: "Ping Overview",
    geo_ping: "Geo-Ping", iperf3_probe: "iPerf3 Probe", wan_speed_test: "WAN Speed & Bufferbloat"
  };

  function buildDefaultOverviewSpec(run) {
    const r = run && typeof run === "object" ? run : {}, d = r.data && typeof r.data === "object" ? r.data : {};
    const title = TOOL_TITLES[r.tool] || String(r.tool || "check").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
    const built = (BUILDERS[r.tool] || overviewFallback)(r, d);
    const subParts = [r.target || d.target, r.status || "OK", fmtMs(r.duration_ms)].filter((x) => x && x !== "—");
    const narrative = String(r.summary || built.narrative || "").replace(/^\[[A-Z]+\]\s*/i, "").trim();
    return { isOverview: true, title, subtitle: subParts.join(" · "), narrative, overview: built.overview, details: built.details, raw: r.data !== undefined ? r.data : r };
  }

  globalScope.NetUtilsVisuals = {
    fmtMs, makeQuietStatus, buildTimingCell, renderVectorPathSchematic, renderQuietProbes, classifySubnetLed, buildDefaultOverviewSpec
  };
})(typeof window !== "undefined" ? window : globalThis);
