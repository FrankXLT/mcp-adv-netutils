(function (globalScope) {
  "use strict";

  const KEY_RECENTS = "netutils_recent_targets_v1", KEY_DISMISSED = "netutils_dismissed_recents_v1", KEY_CLEARED = "netutils_recents_cleared_v1";
  const MAX_RECENTS = 15, MAX_STORED = 30, CIDR_TOOLS = new Set(["local-network", "subnet-scan", "ip-calc"]);
  let webScheme = "https", appMode = "live", currentToolId = "", serverRecents = [], demoRecents = [], demoDismissed = new Set(), demoClearedBefore = 0;
  let isOpen = false, isFiltering = false, activeIdx = -1, renderedItems = [], optionEls = [], domBound = false;
  const config = { isAutoFilled: null, onClearAutoFilled: null, getToolId: null, getCheckLabel: null, getDestinations: null, onSelect: null, onSchemeChange: null, onDecompose: null };
  const el = (id) => (typeof document !== "undefined" ? document.getElementById(id) : null);
  const storeGet = (k) => { try { return typeof localStorage !== "undefined" ? localStorage.getItem(k) : null; } catch (_) { return null; } };
  const storeSet = (k, v) => { try { if (typeof localStorage !== "undefined") localStorage.setItem(k, v); } catch (_) {} };
  const storeDel = (k) => { try { if (typeof localStorage !== "undefined") localStorage.removeItem(k); } catch (_) {} };
  const validPort = (s) => (/^\d+$/.test(s || "") && +s >= 1 && +s <= 65535 ? String(+s) : "");
  const hasPopoverApi = () => typeof HTMLElement !== "undefined" && Object.hasOwn(HTMLElement.prototype, "popover");

  function isValidCidr(ip, pfxStr) {
    const pfx = parseInt(pfxStr, 10);
    if (ip.includes(".")) {
      const octs = ip.split(".");
      return octs.length === 4 && pfx >= 0 && pfx <= 32 && octs.every((o) => /^\d{1,3}$/.test(o) && +o >= 0 && +o <= 255);
    }
    return ip.includes(":") && pfx >= 0 && pfx <= 128;
  }

  function parseTargetComponents(raw) {
    const s = String(raw == null ? "" : raw).trim().replace(/^[,;\s]+|[,;\s]+$/g, "");
    if (!s) return { raw: s, host: "", scheme: "", port: "", path: "", isCidr: false, isMac: false };
    if (/^(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(s)) {
      return { raw: s, host: s.toLowerCase(), scheme: "", port: "", path: "", isCidr: false, isMac: true };
    }
    if (!s.includes("://")) {
      const cm = s.match(/^((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]+)\/(\d{1,3})$/i);
      if (cm && isValidCidr(cm[1], cm[2])) return { raw: s, host: s.toLowerCase(), scheme: "", port: "", path: "", isCidr: true, isMac: false };
    }
    let scheme = "", rest = s;
    const sm = rest.match(/^(https?):\/\/(.*)$/i);
    if (sm) { scheme = sm[1].toLowerCase(); rest = sm[2]; }
    const pm = rest.match(/^([^/?#]*)(.*)$/);
    let authority = pm ? pm[1] : rest;
    const path = pm ? pm[2] : "";
    const at = authority.lastIndexOf("@");
    if (at !== -1) authority = authority.slice(at + 1);

    let host = authority, port = "";
    const b6 = authority.match(/^\[([^\]]+)\](?::(\d+))?$/);
    if (b6) { host = b6[1]; port = validPort(b6[2]); }
    else if ((authority.match(/:/g) || []).length < 2) {
      const hp = authority.match(/^([^:]+):(\d+)$/);
      const vp = hp ? validPort(hp[2]) : "";
      if (vp) { host = hp[1]; port = vp; }
    }
    host = host.replace(/[ \t]*\.[ \t]*/g, ".").replace(/\.+$/g, "").toLowerCase();
    return { raw: s, host, scheme, port, path, isCidr: false, isMac: false };
  }

  function composeWebUrl(rawHost, scheme, rawEndpoint) {
    const p = parseTargetComponents(rawHost);
    if (!p.host) return "";
    const hostAuth = p.host.includes(":") && !p.host.startsWith("[") ? `[${p.host}]` : p.host;
    const ep = String(rawEndpoint == null ? "" : rawEndpoint).trim();
    let suffix = "";
    if (ep && ep !== "/") {
      if (ep.startsWith(":")) suffix = ep;
      else if (/^\d{1,5}(?:$|[/?#])/.test(ep)) suffix = `:${ep}`;
      else suffix = /^[/?#]/.test(ep) ? ep : `/${ep}`;
    } else if (!ep && (p.port || (p.path && p.path !== "/"))) {
      suffix = (p.port ? `:${p.port}` : "") + (p.path === "/" ? "" : p.path);
    }
    return `${scheme === "http" ? "http" : "https"}://${hostAuth}${suffix}`;
  }

  function parseEndpointPort(rawEndpoint) {
    const m = String(rawEndpoint == null ? "" : rawEndpoint).trim().match(/^:?(\d{1,5})(?:$|[/?#])/);
    const n = m ? parseInt(m[1], 10) : 0;
    return n >= 1 && n <= 65535 ? n : 443;
  }

  const isHttpCapable = (toolId, mode) =>
    (toolId === "http-tls" && mode !== "tls_only" && mode !== "tls") || ((toolId === "ping" || toolId === "geo-ping") && mode === "http");

  function setWebScheme(s) {
    webScheme = s === "http" ? "http" : "https";
    const group = el("cmdSchemeGroup");
    if (!group) return;
    group.querySelectorAll("[data-scheme]").forEach((btn) => {
      const active = btn.getAttribute("data-scheme") === webScheme;
      btn.setAttribute("aria-pressed", active ? "true" : "false");
      btn.classList.toggle("is-active", active);
    });
  }

  const getWebScheme = () => webScheme;
  const getWebEndpoint = () => { const i = el("webEndpointInput"); return i ? String(i.value || "").trim() : ""; };
  const setWebEndpoint = (v) => { const i = el("webEndpointInput"); if (i) i.value = String(v == null ? "" : v); };

  function resetWebOverrides() { setWebScheme("https"); setWebEndpoint(""); }

  function syncSchemeControls(toolId, mode) {
    if (toolId) currentToolId = toolId;
    const capable = isHttpCapable(toolId, mode);
    const showScheme = (toolId === "ping" || toolId === "geo-ping") && mode === "http";
    const group = el("cmdSchemeGroup"), epField = el("webEndpointField"), cmpWrap = el("httpCompareWrap"), cmpField = el("httpCompareUrlField");
    if (group) group.hidden = !showScheme;
    if (toolId === "http-tls") setWebScheme(mode === "http_only" || mode === "http" ? "http" : "https");
    else setWebScheme(webScheme);
    if (epField) epField.hidden = !capable;
    if (cmpWrap) cmpWrap.hidden = !capable;
    const showCompare = toolId === "http-tls" && capable && mode !== "http_only" && mode !== "http";
    if (cmpField) cmpField.hidden = !showCompare;
    return { capable, showOptionsWrap: capable };
  }

  function clearAutoFilled(cb) {
    if (typeof cb === "function") cb();
    if (typeof config.onClearAutoFilled === "function") config.onClearAutoFilled();
  }

  function decomposeTargetInput(onClearAutoFilled) {
    const inp = el("targetInput");
    if (!inp) return null;
    const p = parseTargetComponents(inp.value);
    if (!p.isCidr && !p.isMac && p.host && (p.scheme || p.port || p.path)) {
      if (p.scheme) setWebScheme(p.scheme);
      if (p.scheme || p.port || (p.path && p.path !== "/")) {
        setWebEndpoint((p.port ? `:${p.port}` : "") + (p.path && p.path !== "/" ? p.path : ""));
      }
      inp.value = p.host;
      clearAutoFilled(onClearAutoFilled);
      if (typeof config.onDecompose === "function") config.onDecompose(p);
      return p;
    }
    return null;
  }

  function loadRecents() {
    if (appMode === "demo") return demoRecents.slice();
    if (appMode === "locked") return [];
    try { const arr = JSON.parse(storeGet(KEY_RECENTS) || "[]"); return Array.isArray(arr) ? arr : []; } catch (_) { return []; }
  }

  function saveRecents(list) {
    if (appMode === "locked") return;
    const sliced = list.slice(0, MAX_STORED);
    if (appMode === "demo") { demoRecents = sliced; return; }
    storeSet(KEY_RECENTS, JSON.stringify(sliced));
  }

  function loadDismissed() {
    if (appMode === "demo") return demoDismissed;
    if (appMode === "locked") return new Set();
    try {
      const arr = JSON.parse(storeGet(KEY_DISMISSED) || "[]");
      return new Set(Array.isArray(arr) ? arr.map((x) => String(x || "").toLowerCase()).filter(Boolean) : []);
    } catch (_) { return new Set(); }
  }

  function saveDismissed(set) {
    if (appMode === "locked") return;
    if (appMode === "demo") { demoDismissed = set; return; }
    storeSet(KEY_DISMISSED, JSON.stringify(Array.from(set)));
  }

  function getClearedBefore() {
    if (appMode === "demo") return demoClearedBefore;
    if (appMode === "locked") return Infinity;
    const n = Number(storeGet(KEY_CLEARED) || 0);
    return Number.isFinite(n) && n > 0 ? n : 0;
  }

  function setClearedBefore(ts) {
    if (appMode === "locked") return;
    let maxTs = 0;
    for (const x of serverRecents.concat(loadRecents())) {
      const t = normTs(x && x.last_used);
      if (t > maxTs) maxTs = t;
    }
    const cutoff = Math.max(Number(ts) || 0, Date.now(), maxTs + 1);
    if (appMode === "demo") { demoClearedBefore = cutoff; demoRecents = []; return; }
    storeSet(KEY_CLEARED, String(cutoff)); storeDel(KEY_RECENTS);
  }

  function normTs(v) {
    if (v == null || v === "") return 0;
    const n = typeof v === "number" ? v : (/^-?\d+(?:\.\d+)?$/.test(String(v).trim()) ? Number(v) : Date.parse(v));
    if (!Number.isFinite(n) || n <= 0) return 0;
    return n < 1e12 ? n * 1000 : n;
  }

  function normalizeItem(item, defaultSaved) {
    if (!item) return null;
    const raw = typeof item === "string" ? item : (item.host || item.target || item.address || item.value || "");
    const p = parseTargetComponents(raw);
    if (!p.host) return null;
    const obj = typeof item === "object";
    const saved = obj && item.saved !== undefined ? item.saved === true : (obj && (item.source === "recent" || item.group === "recent") ? false : Boolean(defaultSaved));
    return {
      host: p.host, name: obj && item.name ? String(item.name).trim() : "",
      tool: obj ? String(item.tool || item.last_tool || "") : "",
      last_used: normTs(obj ? item.last_used : 0),
      isCidr: obj && item.isCidr !== undefined ? Boolean(item.isCidr) : p.isCidr,
      scheme: p.scheme || "", port: p.port || "", path: p.path || "", saved
    };
  }

  function setMode(mode) {
    appMode = String(mode || "live").toLowerCase();
    if (appMode === "locked") {
      serverRecents = []; demoRecents = []; demoDismissed = new Set(); demoClearedBefore = 0;
      renderedItems = []; optionEls = []; isFiltering = false; activeIdx = -1;
      closePopover();
      const listEl = el("targetSuggestList"), pop = el("targetSuggestPopover");
      const footer = el("targetSuggestFooter"), clearBtn = el("clearRecentsBtn");
      if (listEl) listEl.textContent = "";
      if (pop) pop.hidden = true;
      if (footer) footer.hidden = true;
      if (clearBtn) clearBtn.disabled = true;
      return;
    }
    if (isOpen && !renderSuggestions()) closePopover();
  }

  function setServerRecents(items) {
    serverRecents = appMode === "locked" || !Array.isArray(items) ? [] : items.map((x) => normalizeItem(x, false)).filter(Boolean);
    if (isOpen && !renderSuggestions()) closePopover();
  }

  function recordRecentTarget(rawTarget, toolName) {
    if (appMode === "locked") return;
    const p = parseTargetComponents(rawTarget);
    if (!p.host || p.isMac) return;
    const key = p.host.toLowerCase(), dismissed = loadDismissed();
    if (dismissed.delete(key)) saveDismissed(dismissed);
    const list = loadRecents().filter((e) => e && String(e.host || "").toLowerCase() !== key);
    list.unshift({ host: p.host, name: "", tool: toolName ? String(toolName) : "", last_used: Date.now(), isCidr: p.isCidr, saved: false });
    saveRecents(list);
  }

  function resolveToolId() {
    if (currentToolId) return currentToolId;
    if (typeof config.getToolId === "function") return config.getToolId() || "";
    const active = typeof document !== "undefined" ? document.querySelector('[data-tool][aria-current="page"]') : null;
    return active ? (active.getAttribute("data-tool") || "") : "";
  }

  function filterAndRank(items, query) {
    if (!isFiltering || !query) return items;
    const q = query.toLowerCase(), prefix = [], substr = [];
    for (const item of items) {
      const h = item.host.toLowerCase(), n = item.name.toLowerCase();
      if (h.startsWith(q) || n.startsWith(q)) prefix.push(item);
      else if (h.includes(q) || n.includes(q)) substr.push(item);
    }
    return prefix.concat(substr);
  }

  function buildSuggestionGroups(query) {
    if (appMode === "locked") return { saved: [], recent: [] };
    const wantCidr = CIDR_TOOLS.has(resolveToolId()), clearedBefore = getClearedBefore(), dismissed = loadDismissed();
    const saved = [], savedKeys = new Set(), recentsMap = new Map();
    const rawDests = typeof config.getDestinations === "function" ? config.getDestinations() : [];
    for (const raw of (Array.isArray(rawDests) ? rawDests : [])) {
      const d = normalizeItem(raw, true);
      if (!d || Boolean(d.isCidr) !== wantCidr) continue;
      const k = d.host.toLowerCase();
      if (d.saved && !savedKeys.has(k)) { savedKeys.add(k); saved.push(d); }
    }
    for (const s of serverRecents) {
      if (Boolean(s.isCidr) !== wantCidr) continue;
      const k = s.host.toLowerCase();
      if (s.saved && !savedKeys.has(k)) { savedKeys.add(k); saved.push(s); }
      else if (!s.saved && !savedKeys.has(k) && !dismissed.has(k) && s.last_used > clearedBefore && !recentsMap.has(k)) recentsMap.set(k, s);
    }
    for (const raw of loadRecents()) {
      const r = normalizeItem(raw, false);
      if (!r || Boolean(r.isCidr) !== wantCidr) continue;
      const k = r.host.toLowerCase();
      if (savedKeys.has(k) || dismissed.has(k) || r.last_used <= clearedBefore) continue;
      if (!recentsMap.has(k) || r.last_used > recentsMap.get(k).last_used) recentsMap.set(k, r);
    }
    const recent = Array.from(recentsMap.values()).sort((a, b) => (b.last_used || 0) - (a.last_used || 0)).slice(0, MAX_RECENTS);
    return { saved: filterAndRank(saved, query), recent: filterAndRank(recent, query) };
  }

  function createRowEl(item, idx, isRecent) {
    const row = document.createElement("div"); row.className = "target-suggest-row";
    const opt = document.createElement("button"); opt.type = "button"; opt.id = `targetSuggestOpt_${idx}`;
    opt.className = "target-suggest-opt"; opt.setAttribute("role", "option");
    opt.setAttribute("aria-selected", "false"); opt.setAttribute("data-idx", String(idx));

    const left = document.createElement("span"); left.className = "target-suggest-label";
    const badge = document.createElement("span"); badge.className = "target-suggest-badge";
    badge.setAttribute("aria-hidden", "true"); badge.textContent = isRecent ? "↺" : "★";
    left.appendChild(badge);
    if (item.name) {
      const nm = document.createElement("span"); nm.className = "target-suggest-name"; nm.textContent = item.name;
      left.appendChild(nm);
    }
    const hostSpan = document.createElement("span"); hostSpan.className = "target-suggest-host"; hostSpan.textContent = item.host;
    left.appendChild(hostSpan); opt.appendChild(left);
    if (item.tool) {
      const lbl = (typeof config.getCheckLabel === "function" ? config.getCheckLabel(item.tool) : "") || item.tool;
      const meta = document.createElement("span"); meta.className = "target-suggest-meta"; meta.textContent = lbl;
      opt.appendChild(meta);
    }
    row.appendChild(opt);
    if (isRecent) {
      const dismiss = document.createElement("button"); dismiss.type = "button"; dismiss.className = "target-suggest-dismiss";
      dismiss.setAttribute("aria-label", `Remove ${item.host} from recent targets`);
      dismiss.setAttribute("data-dismiss-host", item.host); dismiss.textContent = "×";
      row.appendChild(dismiss);
    }
    return { row, opt };
  }

  function renderSuggestions() {
    const inp = el("targetInput"), listEl = el("targetSuggestList"), clearBtn = el("clearRecentsBtn");
    if (!inp || !listEl) return false;
    const groups = buildSuggestionGroups(isFiltering ? String(inp.value || "").trim() : "");
    listEl.textContent = ""; renderedItems = []; optionEls = []; activeIdx = -1;
    inp.removeAttribute("aria-activedescendant");

    const frag = document.createDocumentFragment();
    const appendGroup = (groupId, title, items, isRecent) => {
      if (!items.length) return;
      const groupEl = document.createElement("div");
      groupEl.setAttribute("role", "group"); groupEl.setAttribute("aria-labelledby", groupId);
      const lbl = document.createElement("div");
      lbl.id = groupId; lbl.className = "target-suggest-group-label"; lbl.textContent = title;
      groupEl.appendChild(lbl);
      for (const item of items) {
        const built = createRowEl(item, renderedItems.length, isRecent);
        renderedItems.push(item); optionEls.push(built.opt); groupEl.appendChild(built.row);
      }
      frag.appendChild(groupEl);
    };
    appendGroup("targetSuggestGroupSaved", "Saved Destinations", groups.saved, false);
    appendGroup("targetSuggestGroupRecent", "Recent Hosts & IPs", groups.recent, true);
    listEl.appendChild(frag);
    if (clearBtn) {
      const footer = clearBtn.closest(".target-suggest-footer");
      if (footer) footer.hidden = groups.recent.length === 0;
      clearBtn.disabled = groups.recent.length === 0;
    }
    return renderedItems.length > 0;
  }

  function positionPopover() {
    const inp = el("targetInput"), pop = el("targetSuggestPopover");
    if (!inp || !pop) return;
    const r = inp.getBoundingClientRect(), pad = 8, gap = 4;
    if (r.width <= 0) return;
    const vw = globalScope.innerWidth || document.documentElement.clientWidth || 1024, vh = globalScope.innerHeight || document.documentElement.clientHeight || 768;
    const left = Math.max(pad, Math.min(r.left, vw - pad - Math.min(r.width, vw - pad * 2)));
    const maxFromLeft = Math.max(180, vw - pad - left), width = Math.min(Math.max(r.width, Math.min(360, maxFromLeft)), maxFromLeft);
    const spaceBelow = vh - r.bottom - gap - pad, spaceAbove = r.top - gap - pad;
    if (spaceBelow < 160 && spaceAbove > spaceBelow) {
      pop.style.top = "auto"; pop.style.bottom = `${Math.round(Math.max(pad, vh - r.top + gap))}px`;
      pop.style.maxBlockSize = `${Math.round(Math.max(120, Math.min(440, spaceAbove)))}px`;
    } else {
      pop.style.bottom = "auto"; pop.style.top = `${Math.round(r.bottom + gap)}px`;
      pop.style.maxBlockSize = `${Math.round(Math.max(120, Math.min(440, spaceBelow)))}px`;
    }
    pop.style.left = `${Math.round(left)}px`; pop.style.width = `${Math.round(width)}px`;
  }

  function openPopover(filtering) {
    if (appMode === "locked") return;
    const inp = el("targetInput"), pop = el("targetSuggestPopover");
    if (!inp || !pop) return;
    isFiltering = Boolean(filtering);
    if (!renderSuggestions()) { closePopover(); return; }
    if (!pop.getAttribute("popover")) pop.setAttribute("popover", "manual");
    pop.hidden = false; positionPopover(); pop.classList.add("is-open");
    if (hasPopoverApi()) { try { if (!pop.matches(":popover-open")) pop.showPopover(); } catch (_) {} }
    positionPopover(); isOpen = true; inp.setAttribute("aria-expanded", "true");
    if (typeof globalScope.requestAnimationFrame === "function") globalScope.requestAnimationFrame(() => { if (isOpen) positionPopover(); });
  }

  function closePopover() {
    const inp = el("targetInput"), pop = el("targetSuggestPopover");
    isOpen = false; activeIdx = -1;
    if (inp) { inp.setAttribute("aria-expanded", "false"); inp.removeAttribute("aria-activedescendant"); }
    if (pop) {
      pop.classList.remove("is-open");
      if (hasPopoverApi()) { try { if (pop.matches(":popover-open")) pop.hidePopover(); } catch (_) {} }
      pop.hidden = true;
    }
  }

  function setActiveIdx(idx) {
    const inp = el("targetInput");
    optionEls.forEach((opt, i) => opt.setAttribute("aria-selected", i === idx ? "true" : "false"));
    activeIdx = idx;
    if (!inp) return;
    if (idx >= 0 && optionEls[idx]) { inp.setAttribute("aria-activedescendant", optionEls[idx].id); optionEls[idx].scrollIntoView({ block: "nearest" }); }
    else inp.removeAttribute("aria-activedescendant");
  }
  function selectSuggestion(item) {
    const inp = el("targetInput");
    if (!inp || !item) return;
    inp.value = item.host; setWebScheme(item.scheme || "https");
    setWebEndpoint((item.port ? `:${item.port}` : "") + (item.path && item.path !== "/" ? item.path : ""));
    clearAutoFilled(); closePopover();
    if (typeof config.onSelect === "function") config.onSelect(item);
    else inp.dispatchEvent(new Event("input", { bubbles: true }));
  }
  function dismissRecentHost(host) {
    const key = String(host || "").toLowerCase();
    if (!key) return;
    const dismissed = loadDismissed(); dismissed.add(key); saveDismissed(dismissed);
    saveRecents(loadRecents().filter((e) => e && String(e.host || "").toLowerCase() !== key));
    if (!renderSuggestions()) closePopover(); else positionPopover();
  }
  const shouldFilterCurrent = () => { const inp = el("targetInput"); return Boolean(inp && inp.value.trim() && !(typeof config.isAutoFilled === "function" && config.isAutoFilled())); };

  function handleInputKeydown(e) {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!isOpen) { openPopover(shouldFilterCurrent()); if (optionEls.length) setActiveIdx(e.key === "ArrowDown" ? 0 : optionEls.length - 1); }
      else if (optionEls.length) setActiveIdx(e.key === "ArrowDown" ? (activeIdx + 1) % optionEls.length : (activeIdx <= 0 ? optionEls.length - 1 : activeIdx - 1));
    } else if (e.key === "Enter" && isOpen && activeIdx >= 0 && renderedItems[activeIdx]) {
      e.preventDefault(); selectSuggestion(renderedItems[activeIdx]);
    } else if (e.key === "Escape" && isOpen) {
      e.preventDefault(); e.stopPropagation(); closePopover();
    }
  }

  function bindDom() {
    if (domBound || typeof document === "undefined") return;
    const inp = el("targetInput"), pop = el("targetSuggestPopover");
    if (!inp || !pop) return;
    domBound = true;
    inp.setAttribute("role", "combobox"); inp.setAttribute("aria-autocomplete", "list");
    inp.setAttribute("aria-controls", "targetSuggestList"); inp.setAttribute("aria-expanded", "false");

    const onOpenTrigger = () => { if (inp.dataset.quietFocus === "1") { delete inp.dataset.quietFocus; return; } openPopover(shouldFilterCurrent()); };
    inp.addEventListener("focus", onOpenTrigger);
    inp.addEventListener("click", onOpenTrigger);
    inp.addEventListener("input", () => openPopover(true));
    inp.addEventListener("paste", () => queueMicrotask(() => {
      const did = decomposeTargetInput();
      if (document.activeElement === inp) openPopover(shouldFilterCurrent());
      if (did && typeof config.onDecompose === "function") config.onDecompose();
    }));
    inp.addEventListener("change", () => { decomposeTargetInput(); });
    inp.addEventListener("keydown", handleInputKeydown);
    pop.addEventListener("keydown", (e) => {
      if (isOpen && e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closePopover(); inp.dataset.quietFocus = "1"; inp.focus(); delete inp.dataset.quietFocus; }
    });
    pop.addEventListener("pointerdown", (e) => {
      if (e.target.closest(".target-suggest-opt, .target-suggest-dismiss, #clearRecentsBtn")) e.preventDefault();
    });
    pop.addEventListener("click", (e) => {
      const dismissBtn = e.target.closest(".target-suggest-dismiss");
      if (dismissBtn) { e.preventDefault(); dismissRecentHost(dismissBtn.getAttribute("data-dismiss-host")); inp.focus(); return; }
      const optBtn = e.target.closest(".target-suggest-opt");
      if (optBtn) { e.preventDefault(); const idx = parseInt(optBtn.getAttribute("data-idx"), 10); if (renderedItems[idx]) selectSuggestion(renderedItems[idx]); }
    });
    const clearBtn = el("clearRecentsBtn");
    if (clearBtn) clearBtn.addEventListener("click", (e) => { e.preventDefault(); setClearedBefore(Date.now()); if (!renderSuggestions()) closePopover(); else positionPopover(); inp.focus(); });
    const schemeGroup = el("cmdSchemeGroup");
    if (schemeGroup) {
      schemeGroup.addEventListener("click", (e) => {
        const btn = e.target.closest("[data-scheme]");
        if (!btn) return;
        setWebScheme(btn.getAttribute("data-scheme"));
        if (typeof config.onSchemeChange === "function") config.onSchemeChange(webScheme);
      });
    }
    const onOutside = (e) => { if (isOpen && e.target !== inp && !pop.contains(e.target) && !inp.contains(e.target)) closePopover(); };
    document.addEventListener("pointerdown", onOutside); document.addEventListener("focusin", onOutside);
    globalScope.addEventListener("resize", () => { if (isOpen) positionPopover(); });
    globalScope.addEventListener("scroll", () => { if (isOpen) positionPopover(); }, true);
    if (typeof globalScope.ResizeObserver === "function") {
      const ro = new globalScope.ResizeObserver(() => { if (isOpen) positionPopover(); });
      ro.observe(inp);
      if (inp.parentElement) ro.observe(inp.parentElement);
    }
  }

  function init(opts) { if (opts && typeof opts === "object") Object.assign(config, opts); bindDom(); }
  if (typeof document !== "undefined") {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", bindDom);
    else bindDom();
  }

  const api = {
    init, parseTargetComponents, composeWebUrl, parseEndpointPort, isHttpCapable,
    setWebScheme, getWebScheme, getWebEndpoint, setWebEndpoint, resetWebOverrides, syncSchemeControls,
    decomposeTargetInput, setMode, setServerRecents, recordRecentTarget, openPopover, closePopover
  };
  globalScope.NetUtilsTargetCombobox = api;
  globalScope.NetutilsTargetCombobox = api;
})(typeof window !== "undefined" ? window : globalThis);
