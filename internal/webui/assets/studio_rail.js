(function (globalScope) {
  "use strict";

  const TOOLS = [
    {
      id: "info", label: "Info", group: "Overview", mcpTool: "network_info",
      defaultTarget: "", placeholder: "", targetHint: "Host identity, gateway RTT, WAN metadata, and /24 occupancy map.",
      runButtonLabel: "Refresh Info", supportsChart: false, hasCommandBar: false,
      modes: [{ value: "overview", label: "Host Overview" }]
    },
    {
      id: "watcher", label: "Watcher", group: "Overview", mcpTool: "render_run_digest",
      defaultTarget: "", placeholder: "", targetHint: "Scheduled 5-minute monitoring and archived check runs.",
      runButtonLabel: "Refresh History", supportsChart: false, hasCommandBar: false,
      modes: [{ value: "30d", label: "30-Day Digest" }, { value: "7d", label: "7-Day Digest" }, { value: "24h", label: "24-Hour Digest" }]
    },
    {
      id: "local-network", label: "Local Network", group: "Local Network", mcpTool: "recipe_lan_radar",
      defaultTarget: "198.51.100.0/24", placeholder: "198.51.100.0/24 (optional)",
      targetHint: "Discover physical hardware, routed hosts, containers, and advertised services.",
      runButtonLabel: "Scan Network", supportsChart: true, hasCommandBar: true,
      modes: [
        { value: "radar_all", label: "Full LAN" },
        { value: "arp_passive", label: "ARP Only" },
        { value: "arp_active", label: "Active ARP" }
      ]
    },
    {
      id: "subnet-scan", label: "Subnet Scanner", group: "Local Network", mcpTool: "recipe_lan_radar",
      defaultTarget: "198.51.100.0/24", placeholder: "198.51.100.0/24",
      targetHint: "Probe local or cross-VLAN subnets via TCP connect/RST liveness and ARP.",
      runButtonLabel: "Scan Subnet", supportsChart: true, hasCommandBar: true,
      modes: [
        { value: "tcp_fused", label: "TCP + ARP" },
        { value: "tcp_only", label: "TCP Liveness" }
      ]
    },
    {
      id: "ping", label: "Ping", group: "Path & Ping", mcpTool: "ping",
      defaultTarget: "1.1.1.1", placeholder: "1.1.1.1",
      targetHint: "Measure round-trip latency, jitter, and packet loss to a destination.",
      runButtonLabel: "Run Ping", supportsChart: true, hasCommandBar: true,
      modes: [
        { value: "icmp", label: "ICMP Echo" },
        { value: "tcp", label: "TCP 80/443" },
        { value: "http", label: "HTTP Probe" }
      ]
    },
    {
      id: "multi-ping", label: "Multi-Point Ping", group: "Path & Ping", mcpTool: "recipe_diff_ping",
      defaultTarget: "1.1.1.1", placeholder: "1.1.1.1",
      targetHint: "Compare latency from local adapter, gateway, ISP, and destination.",
      runButtonLabel: "Run Multi-Ping", supportsChart: true, hasCommandBar: true,
      modes: [{ value: "diff_ping", label: "Multi-Point" }]
    },
    {
      id: "traceroute", label: "Traceroute", group: "Path & Ping", mcpTool: "traceroute",
      defaultTarget: "1.1.1.1", placeholder: "1.1.1.1",
      targetHint: "Trace router hops with per-probe RTT badges and ECMP responder details.",
      runButtonLabel: "Trace Route", supportsChart: true, hasCommandBar: true,
      modes: [
        { value: "auto", label: "Auto" },
        { value: "udp", label: "UDP" },
        { value: "icmp", label: "ICMP" },
        { value: "tcp", label: "TCP" }
      ]
    },
    {
      id: "path-autopsy", label: "Path Autopsy", group: "Path & Ping", mcpTool: "recipe_path_autopsy",
      defaultTarget: "198.51.100.44", placeholder: "198.51.100.44",
      targetHint: "Inspect hop-by-hop loss, jitter cycles, and path MTU limit.",
      runButtonLabel: "Run Autopsy", supportsChart: true, hasCommandBar: true,
      modes: [{ value: "autopsy", label: "MTR + MTU" }]
    },
    {
      id: "geo-ping", label: "Geo-Ping", group: "Path & Ping", mcpTool: "geo_ping",
      defaultTarget: "example.com", placeholder: "example.com",
      targetHint: "Measure latency, HTTP, DNS, or routes from global probe vantage points.",
      runButtonLabel: "Run Geo-Ping", supportsChart: true, hasCommandBar: true,
      modes: [
        { value: "ping", label: "Ping" },
        { value: "http", label: "HTTP" },
        { value: "dns", label: "DNS" },
        { value: "traceroute", label: "Traceroute" }
      ]
    },
    {
      id: "iperf3", label: "iPerf3 Probe", group: "Path & Ping", mcpTool: "iperf3_probe",
      defaultTarget: "192.0.2.20", placeholder: "iPerf3 server host or IP",
      targetHint: "Measure bounded TCP/UDP throughput, jitter, and loss against an iPerf3 server.",
      runButtonLabel: "Run iPerf3", supportsChart: true, hasCommandBar: true, allowSavedDest: false,
      modes: [
        { value: "tcp_up", label: "TCP Upload" },
        { value: "tcp_down", label: "TCP Download" },
        { value: "udp_up", label: "UDP Upload" },
        { value: "udp_down", label: "UDP Download" }
      ]
    },
    {
      id: "wan-speed", label: "WAN Speed", group: "Path & Ping", mcpTool: "wan_speed_test",
      defaultTarget: "", optional: true, placeholder: "speed.cloudflare.com (default)",
      targetHint: "Sweep multi-stream WAN download/upload speed, loaded latency, and bufferbloat.",
      runButtonLabel: "Run Speed Test", supportsChart: true, hasCommandBar: true, allowSavedDest: false,
      modes: [
        { value: "full", label: "Full Sweep" },
        { value: "quick", label: "Quick (4s)" },
        { value: "deep", label: "Deep (10s)" }
      ]
    },
    {
      id: "port-scan", label: "Port Scanner", group: "Ports & Services", mcpTool: "tcp_port_scan",
      defaultTarget: "192.0.2.10", placeholder: "192.0.2.10",
      targetHint: "Check which TCP ports accept connections and inspect connect latency.",
      runButtonLabel: "Scan Ports", supportsChart: true, hasCommandBar: true,
      modes: [
        { value: "common", label: "Common Ports" },
        { value: "homelab", label: "Homelab Ports" },
        { value: "22,80,443", label: "Web & SSH" },
        { value: "custom", label: "Custom Ports" }
      ]
    },
    {
      id: "upnp", label: "UPnP Scanner", group: "Ports & Services", mcpTool: "mdns_ssdp_discover",
      defaultTarget: "", noTarget: true, placeholder: "Filter name, IP, or port…",
      targetHint: "Discover SSDP / UPnP devices and fetch friendly XML metadata.",
      runButtonLabel: "Scan UPnP", supportsChart: true, hasCommandBar: true,
      modes: [
        { value: "ssdp", label: "UPnP / SSDP" },
        { value: "both", label: "Full Scan" }
      ]
    },
    {
      id: "bonjour", label: "Bonjour Browser", group: "Ports & Services", mcpTool: "mdns_ssdp_discover",
      defaultTarget: "", noTarget: true, placeholder: "Filter name, IP, or port…",
      targetHint: "Browse local Bonjour / mDNS service advertisements.",
      runButtonLabel: "Browse Bonjour", supportsChart: true, hasCommandBar: true,
      modes: [
        { value: "mdns", label: "Bonjour mDNS" },
        { value: "both", label: "mDNS + SSDP" }
      ]
    },
    {
      id: "dns", label: "DNS Lookup", group: "Web, DNS & Tools", mcpTool: "local_dns_query",
      defaultTarget: "example.com", placeholder: "example.com",
      targetHint: "Run parallel record sweeps (A..SOA) or inspect a single DNS record type.",
      runButtonLabel: "Lookup DNS", supportsChart: true, hasCommandBar: true,
      modes: [
        { value: "AUTO", label: "Auto (All)" },
        { value: "AUTO_REMOTE", label: "Auto DoH" },
        { value: "A", label: "A (IPv4)" },
        { value: "AAAA", label: "AAAA (IPv6)" },
        { value: "CNAME", label: "CNAME" },
        { value: "MX", label: "MX" },
        { value: "NS", label: "NS" },
        { value: "TXT", label: "TXT" },
        { value: "SOA", label: "SOA" },
        { value: "PTR", label: "PTR" }
      ]
    },
    {
      id: "split-dns", label: "Split DNS", group: "Web, DNS & Tools", mcpTool: "split_dns_audit",
      defaultTarget: "example.com", placeholder: "example.com",
      targetHint: "Compare local router DNS answers against public encrypted resolvers.",
      runButtonLabel: "Audit Split DNS", supportsChart: true, hasCommandBar: true,
      modes: [
        { value: "audit", label: "Full Audit" },
        { value: "recipe", label: "Local vs DoH" }
      ]
    },
    {
      id: "http-tls", label: "Website and TLS", group: "Web, DNS & Tools", mcpTool: "recipe_diff_http",
      defaultTarget: "example.com", placeholder: "example.com",
      targetHint: "Check HTTP-to-HTTPS redirect, phase timing waterfall, and TLS certificate health.",
      runButtonLabel: "Check Site & TLS", supportsChart: true, hasCommandBar: true,
      modes: [
        { value: "auto", label: "Auto (HTTP + HTTPS)" },
        { value: "https_tls", label: "HTTPS + TLS Only" },
        { value: "http_only", label: "HTTP Only" },
        { value: "tls_only", label: "TLS Certificate" }
      ]
    },
    {
      id: "whois", label: "Whois", group: "Web, DNS & Tools", mcpTool: "whois_query",
      defaultTarget: "example.com", placeholder: "example.com",
      targetHint: "Retrieve domain registrar, name servers, and expiry dates.",
      runButtonLabel: "Lookup Whois", supportsChart: false, hasCommandBar: true,
      modes: [{ value: "whois", label: "Whois" }]
    },
    {
      id: "wol", label: "Wake on LAN", group: "Web, DNS & Tools", mcpTool: "recipe_wake_verify",
      defaultTarget: "192.0.2.42", placeholder: "192.0.2.42 (host to verify, MAC in Options)",
      targetHint: "Send a Wake-on-LAN magic packet and verify the device comes online.",
      runButtonLabel: "Send Wake", supportsChart: true, hasCommandBar: true,
      modes: [
        { value: "wol_verify", label: "Wake & Verify" },
        { value: "wol_only", label: "Magic Packet" }
      ]
    },
    {
      id: "ip-calc", label: "IP Calculator", group: "Web, DNS & Tools", mcpTool: "ip_subnet_calc",
      defaultTarget: "192.0.2.0/24", placeholder: "192.0.2.0/24",
      targetHint: "Compute CIDR boundaries, split into child subnets, or aggregate supernets.",
      runButtonLabel: "Calculate CIDR", supportsChart: false, hasCommandBar: true,
      modes: [
        { value: "inspect", label: "Split CIDR" },
        { value: "supernet", label: "Supernet" }
      ]
    }
  ];

  const byId = Object.create(null);
  TOOLS.forEach((t) => { byId[t.id] = t; });

  const MCP_TO_RAIL = {
    network_info: "info", render_run_digest: "watcher",
    recipe_lan_radar: "local-network", arp_neighbor_sweep: "local-network", recipe_diff_snapshot: "local-network", mac_vendor_lookup: "local-network",
    ping: "ping", recipe_diff_ping: "multi-ping",
    traceroute: "traceroute", recipe_path_autopsy: "path-autopsy", mtr_path_quality: "path-autopsy", mtu_path_probe: "path-autopsy",
    tcp_port_scan: "port-scan", recipe_host_card: "port-scan", snmp_switch_port: "port-scan",
    mdns_ssdp_discover: "upnp", local_dns_query: "dns", remote_dns_query: "dns", resolve_hostname: "dns", dns_reverse_batch: "dns",
    split_dns_audit: "split-dns", recipe_diff_dns: "split-dns",
    recipe_diff_http: "http-tls", http_ping: "http-tls", tls_certificate_check: "http-tls",
    whois_query: "whois", recipe_wake_verify: "wol", wol_wake: "wol", ip_subnet_calc: "ip-calc",
    geo_ping: "geo-ping", iperf3_probe: "iperf3", wan_speed_test: "wan-speed"
  };

  const RAIL_MODE_KEY = "netutils_rail_mode";
  const VALID_RAIL_MODES = { pinned: 1, compact: 1, flyout: 1 };
  const state = { activeId: "info", onSelect: null, running: new Set(), railMode: "" };
  const $ = (id) => document.getElementById(id);

  function readSavedRailMode() {
    try { const v = globalScope.localStorage.getItem(RAIL_MODE_KEY) || ""; return VALID_RAIL_MODES[v] ? v : ""; } catch (_) { return ""; }
  }
  function saveRailMode(mode) {
    try { if (VALID_RAIL_MODES[mode]) globalScope.localStorage.setItem(RAIL_MODE_KEY, mode); } catch (_) {}
  }
  function defaultRailMode(w) {
    const width = typeof w === "number" ? w : (globalScope.innerWidth || 1200);
    return width > 1180 ? "pinned" : "compact";
  }

  function applyRailMode(nextMode, persist) {
    const mode = VALID_RAIL_MODES[nextMode] ? nextMode : (readSavedRailMode() || defaultRailMode());
    state.railMode = mode;
    if (persist) saveRailMode(mode);
    const grid = $("studioShellGrid"), aside = $("studioRailAside"), pinBtn = $("railPinBtn"), tog = $("railToggleBtn");
    if (grid) grid.setAttribute("data-rail-mode", mode);
    if (aside) aside.classList.remove("is-tucked");
    if (pinBtn) {
      const pinned = mode === "pinned";
      pinBtn.setAttribute("aria-pressed", pinned ? "true" : "false");
      pinBtn.setAttribute("title", pinned ? "Unpin sidebar (auto-hide flyout)" : "Pin sidebar expanded");
    }
    if (tog && (globalScope.innerWidth || 1200) >= 760) {
      tog.setAttribute("aria-expanded", mode === "pinned" ? "true" : "false");
      tog.setAttribute("title", "Sidebar mode: " + mode + " (click to cycle)");
    }
    if (globalScope.NetUtilsCharts && typeof globalScope.NetUtilsCharts.refreshInContainer === "function") {
      globalScope.requestAnimationFrame(() => globalScope.NetUtilsCharts.refreshInContainer($("studioWorkspaceCol")));
    }
  }

  function getContainers() {
    return [$("toolRailNav"), $("railDrawerMount")].filter(Boolean);
  }

  function cloneNavIntoDrawer() {
    const src = $("toolRailNav"), mount = $("railDrawerMount");
    if (!src || !mount) return;
    const cloned = src.cloneNode(true);
    cloned.removeAttribute("id");
    cloned.querySelectorAll("#railPinBtn, .rail-pin-btn").forEach((node) => node.remove());
    cloned.querySelectorAll("[id]").forEach((node) => node.removeAttribute("id"));
    mount.replaceChildren(cloned);
  }

  function closeDrawer() {
    const dlg = $("railDrawer"), toggle = $("railToggleBtn");
    if (dlg && dlg.open) {
      if (typeof dlg.close === "function") dlg.close(); else dlg.removeAttribute("open");
    }
    if (toggle && (globalScope.innerWidth || 1200) < 760) toggle.setAttribute("aria-expanded", "false");
  }

  function openDrawer() {
    const dlg = $("railDrawer"), toggle = $("railToggleBtn");
    if (!dlg) return;
    if (typeof dlg.showModal === "function") {
      if (!dlg.open) dlg.showModal();
    } else dlg.setAttribute("open", "");
    if (toggle) toggle.setAttribute("aria-expanded", "true");
  }

  function wireNavTooltips() {
    getContainers().forEach((root) => {
      root.querySelectorAll("[data-tool]").forEach((btn) => {
        const lbl = btn.querySelector(".rail-label"), txt = lbl ? lbl.textContent.trim() : (btn.getAttribute("data-tool") || "");
        if (txt) { btn.setAttribute("title", txt); btn.setAttribute("aria-label", txt); }
      });
    });
  }

  function wireOptionsPopover() {
    const btn = $("cmdOptionsBtn"), pop = $("cmdOptionsPopover");
    if (!btn || !pop) return;
    const isNative = typeof HTMLElement !== "undefined" && Object.hasOwn(HTMLElement.prototype, "popover");
    const isOpen = () => (isNative ? pop.matches(":popover-open") : pop.classList.contains("is-open"));
    const clearPos = () => {
      Object.assign(pop.style, { position: "", margin: "", inset: "", insetBlockStart: "", insetInlineStart: "" });
      pop.style.removeProperty("position-anchor");
    };
    const closePop = () => {
      if (isNative) { try { if (pop.matches(":popover-open")) pop.hidePopover(); } catch (_) {} }
      else { pop.classList.remove("is-open"); btn.setAttribute("aria-expanded", "false"); }
      clearPos();
    };
    state.closeOptionsPopover = closePop;
    const clampPopover = () => {
      clearPos();
      const r = pop.getBoundingClientRect(), trig = btn.getBoundingClientRect(), pad = 8;
      const anchored = typeof globalScope.CSS !== "undefined" && typeof globalScope.CSS.supports === "function" && globalScope.CSS.supports("position-area", "block-end");
      const vw = globalScope.innerWidth || 1024, vh = globalScope.innerHeight || 768;
      if (anchored && r.left >= pad && r.right <= vw - pad && r.top >= pad && r.bottom <= vh - pad) return;
      const rawTop = trig.bottom + 6 + r.height <= vh - pad ? trig.bottom + 6 : Math.max(pad, trig.top - r.height - 6);
      const rawLeft = trig.right - r.width;
      pop.style.setProperty("position-anchor", "none");
      Object.assign(pop.style, {
        position: "fixed",
        margin: "0",
        inset: "auto",
        insetBlockStart: Math.round(Math.min(Math.max(pad, rawTop), Math.max(pad, vh - r.height - pad))) + "px",
        insetInlineStart: Math.round(Math.min(Math.max(pad, rawLeft), Math.max(pad, vw - r.width - pad))) + "px"
      });
    };
    if (!isNative) {
      btn.addEventListener("click", () => {
        const open = !pop.classList.contains("is-open");
        pop.classList.toggle("is-open", open); btn.setAttribute("aria-expanded", String(open));
        if (open) clampPopover(); else clearPos();
      });
      document.addEventListener("click", (ev) => {
        const path = typeof ev.composedPath === "function" ? ev.composedPath() : [ev.target];
        if (pop.classList.contains("is-open") && !path.includes(pop) && !path.includes(btn)) closePop();
      });
    }
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && isOpen()) { if (!isNative) closePop(); globalScope.requestAnimationFrame(() => btn.focus({ preventScroll: true })); }
    });
    globalScope.addEventListener("resize", () => { if (isOpen()) clampPopover(); });
    pop.addEventListener("toggle", (ev) => {
      const open = ev.newState === "open";
      btn.setAttribute("aria-expanded", String(open));
      if (open) globalScope.requestAnimationFrame(clampPopover); else clearPos();
    });
  }

  function setActive(toolId) {
    const id = byId[toolId] ? toolId : "info";
    state.activeId = id;
    getContainers().forEach((root) => {
      root.querySelectorAll("[data-tool]").forEach((btn) => {
        const active = btn.getAttribute("data-tool") === id;
        btn.setAttribute("aria-current", active ? "page" : "false");
        btn.classList.toggle("is-active", active);
      });
    });
    return id;
  }

  function setRunningTools(activeToolIdsSet) {
    const next = activeToolIdsSet instanceof Set ? activeToolIdsSet : new Set(Array.isArray(activeToolIdsSet) ? activeToolIdsSet : []);
    state.running = next;
    getContainers().forEach((root) => {
      root.querySelectorAll("[data-tool]").forEach((btn) => {
        const dot = btn.querySelector(".rail-active-dot");
        if (dot) dot.hidden = !next.has(btn.getAttribute("data-tool"));
      });
    });
  }

  function init(opts) {
    const cfg = opts || {};
    state.onSelect = typeof cfg.onSelect === "function" ? cfg.onSelect : null;
    cloneNavIntoDrawer();
    wireNavTooltips();
    wireOptionsPopover();
    const dlg = $("railDrawer"), toggle = $("railToggleBtn"), closeBtn = $("railDrawerCloseBtn"), pinBtn = $("railPinBtn"), aside = $("studioRailAside");
    if (toggle) {
      toggle.addEventListener("click", () => {
        if ((globalScope.innerWidth || 1200) < 760) return dlg && dlg.open ? closeDrawer() : openDrawer();
        const order = ["pinned", "compact", "flyout"], next = order[(order.indexOf(state.railMode) + 1) % order.length];
        applyRailMode(next, true);
      });
    }
    if (pinBtn) {
      pinBtn.addEventListener("click", () => applyRailMode(state.railMode === "pinned" ? "flyout" : "pinned", true));
    }
    if (aside) {
      aside.addEventListener("pointerenter", () => { state.tuckedOrigin = null; aside.classList.remove("is-tucked"); });
      aside.addEventListener("pointerleave", () => { state.tuckedOrigin = null; aside.classList.remove("is-tucked"); });
      aside.addEventListener("focusin", () => { state.tuckedOrigin = null; aside.classList.remove("is-tucked"); });
      aside.addEventListener("pointermove", (ev) => {
        if (!aside.classList.contains("is-tucked") || !state.tuckedOrigin) return;
        if (Math.hypot((ev.clientX || 0) - state.tuckedOrigin.x, (ev.clientY || 0) - state.tuckedOrigin.y) > 8) {
          state.tuckedOrigin = null; aside.classList.remove("is-tucked");
        }
      });
    }
    if (closeBtn) closeBtn.addEventListener("click", closeDrawer);
    if (dlg) {
      if (typeof cfg.bindDialogDismiss === "function") cfg.bindDialogDismiss(dlg);
      dlg.addEventListener("close", () => { if (toggle && (globalScope.innerWidth || 1200) < 760) toggle.setAttribute("aria-expanded", "false"); });
    }
    getContainers().forEach((root) => {
      root.addEventListener("click", (ev) => {
        const btn = ev.target.closest("[data-tool]");
        if (!btn) return;
        const toolId = btn.getAttribute("data-tool");
        setActive(toolId);
        closeDrawer();
        if (aside && state.railMode === "flyout") {
          state.tuckedOrigin = { x: ev.clientX || 0, y: ev.clientY || 0 };
          aside.classList.add("is-tucked");
          if (typeof btn.blur === "function") btn.blur();
        }
        if (state.onSelect) state.onSelect(toolId);
      });
    });
    globalScope.addEventListener("resize", () => {
      if (!readSavedRailMode()) applyRailMode(defaultRailMode(), false);
    });
    applyRailMode(readSavedRailMode() || defaultRailMode(), false);
    setActive(state.activeId);
    setRunningTools(state.running);
  }

  const getToolMeta = (toolId) => byId[toolId] || byId.info;
  const resolveToolIdForMCP = (mcpTool) => (byId[mcpTool] ? mcpTool : (MCP_TO_RAIL[mcpTool] || "ping"));
  const getRailMode = () => state.railMode;
  const closeOptionsPopover = () => { if (typeof state.closeOptionsPopover === "function") state.closeOptionsPopover(); };

  const api = { TOOLS, byId, init, setActive, setRunningTools, getToolMeta, resolveToolIdForMCP, openDrawer, closeDrawer, applyRailMode, getRailMode, closeOptionsPopover };
  globalScope.NetUtilsRail = api;
  globalScope.NetutilsRail = api;
})(typeof window !== "undefined" ? window : globalThis);
