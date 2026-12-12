(function (globalScope) {
  "use strict";

  const VALID_TIMEOUTS = new Set([900, 1800, 3600, 14400, 28800]);
  const PROFILE_TABS = { settings: "profilePanelSettings", security: "profilePanelSecurity", about: "profilePanelAbout", newsfeed: "profilePanelNewsfeed" };
  const DEMO_TRUSTED_IPS = [
    { id: "demo-ip-1", cidr: "192.0.2.0/24", label: "Sample Office LAN", source: "saved" },
    { id: "demo-ip-2", cidr: "198.51.100.10/32", label: "Sample Bastion Host", source: "env" }
  ];
  const DEMO_PROFILE = {
    locked: false, manual_hold: false, unlock_method: "demo", ttl_seconds: 1800,
    client_ip: "192.0.2.10", via_trusted_proxy: false, archive_mb: 18.4, archive_max_mb: 256,
    retained_jobs: 42, retention_days: 30, passkeys_eligible: true, passkey_count: 2,
    telemetry_opt_in: false, doorways: { passphrase: true, passkeys: true, trusted_ips: true, mcp: true }
  };
  const state = {
    mode: "locked", locked: true, deadboltEnabled: true, manualHold: false, unlockMethod: "locked",
    ttlSeconds: 1800, version: "", clientIP: "", viaTrustedProxy: false, expiresAt: "",
    remainingSeconds: null, countdownEndsAt: 0, countdownTimerId: 0, countdownExpiredSync: false,
    archiveMB: null, archiveMaxMB: 256, retainedJobs: 0, retentionDays: 30,
    passkeysEligible: false, passkeysReason: "", passkeyCount: 0, doorways: null, trustedIPs: [],
    telemetryOptIn: false, telemetrySaving: false, apiFetch: null, onLocked: null, onExitDemo: null, announce: null,
    activeTab: "settings", demoSnapshot: null, bound: false, pointerDownOutside: false, closeTimerId: 0, closeTransitionHandler: null
  };
  const $ = (id) => document.getElementById(id);
  const setText = (id, msg) => { const n = $(id); if (n) n.textContent = msg == null ? "" : String(msg); };
  const errText = (resp, fb) => (resp && resp.data && (resp.data.error || resp.data.message)) || fb;
  const isStaticDemo = () => globalScope.NETUTILS_STATIC_DEMO === true;
  const isDemoMode = () => state.mode === "demo" || isStaticDemo();
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined && text !== null) n.textContent = String(text); return n; };
  async function callApi(url, opts) {
    const fn = state.apiFetch || (globalScope.NetUtilsStudio && globalScope.NetUtilsStudio.apiFetch);
    if (typeof fn === "function") return fn(url, opts);
    const cfg = opts || {}, headers = { Accept: "application/json" }, req = { method: cfg.method || "GET", headers, credentials: "same-origin" };
    if (cfg.bodyObj !== undefined) { headers["Content-Type"] = "application/json"; req.body = JSON.stringify(cfg.bodyObj); }
    const res = await globalScope.fetch(url, req), raw = await res.text(); let data = {};
    if (raw) { try { data = JSON.parse(raw); } catch (_) { data = { raw }; } }
    return { res, data };
  }
  const supportsTopLayerExit = () => { const c = globalScope.CSS; return Boolean(c && typeof c.supports === "function" && c.supports("transition-behavior", "allow-discrete") && c.supports("selector(:modal)")); };
  const prefersReducedMotion = () => Boolean(globalScope.matchMedia && globalScope.matchMedia("(prefers-reduced-motion: reduce)").matches);
  const isDrawerOpen = () => { const d = $("userProfileDrawer"); return Boolean(d && (d.open || d.hasAttribute("open")) && d.getAttribute("data-closing") !== "true"); };
  const stopCountdown = () => { if (state.countdownTimerId) { globalScope.clearInterval(state.countdownTimerId); state.countdownTimerId = 0; } };
  function clearCloseWait() {
    const dlg = $("userProfileDrawer");
    if (state.closeTimerId) { globalScope.clearTimeout(state.closeTimerId); state.closeTimerId = 0; }
    if (dlg && state.closeTransitionHandler) { dlg.removeEventListener("transitionend", state.closeTransitionHandler); state.closeTransitionHandler = null; }
    if (dlg) dlg.removeAttribute("data-closing");
  }
  function formatCountdown(sec) {
    const s = Math.max(0, Math.floor(sec)), h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), r = s % 60, pad = (n) => (n < 10 ? "0" + n : String(n));
    return h > 0 ? `${h}:${pad(m)}:${pad(r)}` : `${pad(m)}:${pad(r)}`;
  }
  const isTimerGated = () => !state.locked && !isDemoMode() && state.deadboltEnabled && state.unlockMethod !== "open" && state.unlockMethod !== "trusted_ip" && state.countdownEndsAt > 0;
  function renderCountdown() {
    const node = $("profileSessionCountdown"); if (!node) return;
    node.hidden = false;
    if (!isTimerGated()) { stopCountdown(); node.textContent = "No timer"; return; }
    const remSec = Math.ceil((state.countdownEndsAt - Date.now()) / 1000);
    if (remSec <= 0) { stopCountdown(); node.textContent = "Expired"; if (!state.countdownExpiredSync && isDrawerOpen()) { state.countdownExpiredSync = true; refreshProfile(); } return; }
    node.textContent = formatCountdown(remSec);
  }
  function syncCountdownTicker() { renderCountdown(); if (!isDrawerOpen() || !isTimerGated()) { stopCountdown(); return; } if (!state.countdownTimerId) state.countdownTimerId = globalScope.setInterval(renderCountdown, 1000); }
  function sessionBadgeMeta() {
    if (isDemoMode()) return { label: "Sample Demo", method: "demo", state: "warn", title: "User Profile (Sample Demo)" };
    if (state.locked) return { label: "Locked", method: "locked", state: "fault", title: "User Profile (Locked)" };
    const m = String(state.unlockMethod || "").toLowerCase();
    if (m === "passkey") return { label: "Passkey", method: "passkey", state: "ok", title: "User Profile (Passkey)" };
    if (m === "trusted_ip") return { label: "Trusted IP", method: "trusted-ip", state: "ok", title: "User Profile (Trusted IP)" };
    if (m === "open" || !state.deadboltEnabled) return { label: "Open Access", method: "open", state: "ok", title: "User Profile (Open Access)" };
    return { label: "Passphrase", method: "passphrase", state: "nominal", title: "User Profile (Passphrase)" };
  }
  function renderHeaderCard() {
    const meta = sessionBadgeMeta(), triggerBtn = $("userProfileBtn"), badge = $("profileSessionBadge");
    if (triggerBtn) { triggerBtn.setAttribute("data-state", isDemoMode() ? "warn" : state.locked ? "fault" : "ok"); triggerBtn.title = meta.title; }
    if (badge) { badge.textContent = meta.label; badge.setAttribute("data-method", meta.method); badge.setAttribute("data-state", meta.state); }
    const ipEl = $("profileClientIP"), proxyEl = $("profileProxyBadge");
    if (ipEl) ipEl.textContent = isDemoMode() ? "192.0.2.10" : state.locked ? "Hidden while locked" : (state.clientIP || "Unavailable");
    if (proxyEl) {
      if (state.locked && !isDemoMode()) { proxyEl.hidden = true; proxyEl.removeAttribute("data-proxy"); proxyEl.textContent = ""; }
      else { const trusted = !isDemoMode() && Boolean(state.viaTrustedProxy); proxyEl.hidden = false; proxyEl.textContent = trusted ? "via Trusted Proxy" : "Direct"; proxyEl.setAttribute("data-proxy", trusted ? "trusted" : "direct"); }
    }
    const lockBtn = $("profileLockStudioBtn"), demoBtn = $("profileToggleDemoBtn");
    if (lockBtn) { const canLock = state.mode === "live" && !state.locked && state.deadboltEnabled && state.unlockMethod !== "open"; lockBtn.hidden = !canLock; lockBtn.disabled = !canLock; }
    if (demoBtn) { demoBtn.hidden = isStaticDemo(); demoBtn.disabled = isStaticDemo(); if (!isStaticDemo()) demoBtn.textContent = isDemoMode() ? "Return to Live Mode" : "Sample Demo"; }
    syncCountdownTicker();
  }
  function renderSettings() {
    const group = $("unlockTimeoutGroup"), timeoutNote = $("unlockTimeoutNote"), lockedOrOpen = isDemoMode() || state.locked || !state.deadboltEnabled || state.unlockMethod === "open";
    if (group) group.querySelectorAll("[data-timeout-sec]").forEach((btn) => { const act = Number(btn.getAttribute("data-timeout-sec")) === Number(state.ttlSeconds); btn.setAttribute("aria-pressed", act ? "true" : "false"); btn.classList.toggle("is-active", act); btn.disabled = lockedOrOpen; });
    if (timeoutNote) {
      if (isDemoMode()) timeoutNote.textContent = "Demo mode: unlock timeout is fixed in preview.";
      else if (state.locked) timeoutNote.textContent = "Unlock Network Studio to change session timeout.";
      else if (!state.deadboltEnabled || state.unlockMethod === "open") timeoutNote.textContent = "Open access mode: deadbolt timeout is inactive.";
      else if (!timeoutNote.dataset.dirty) timeoutNote.textContent = "Applies to new passphrase and passkey sessions.";
    }
    const meterRoot = $("storageMeterRoot"), meterBar = $("storageMeterBar"), meterText = $("storageMeterText"), maxMb = Number(state.archiveMaxMB) > 0 ? Number(state.archiveMaxMB) : 256;
    const hasStats = isDemoMode() || (!state.locked && state.archiveMB !== null && Number.isFinite(Number(state.archiveMB))), usedMb = hasStats ? Math.max(0, Number(state.archiveMB || 0)) : 0, pct = hasStats ? Math.min(100, Math.max(0, (usedMb / maxMb) * 100)) : 0;
    if (meterRoot) { meterRoot.style.setProperty("--storage-pct", pct.toFixed(1) + "%"); meterRoot.setAttribute("data-state", pct >= 92 ? "fault" : pct >= 75 ? "warn" : "ok"); }
    if (meterBar) { meterBar.max = maxMb; meterBar.value = Math.min(maxMb, usedMb); }
    if (meterText) meterText.textContent = hasStats ? `${usedMb.toFixed(1)} MB / ${Number.isInteger(maxMb) ? maxMb : maxMb.toFixed(1)} MB (${Number(state.retainedJobs || 0)} jobs · ${Number(state.retentionDays || 30)}d)` : "Hidden while locked";
    renderTelemetrySetting();
  }
  function renderTelemetrySetting() {
    const inp = $("telemetryOptInInput"), badge = $("telemetryOptInBadge"), note = $("telemetryOptInNote");
    const demo = isDemoMode(), locked = !demo && state.locked, optIn = !demo && state.telemetryOptIn === true, disabled = demo || locked || state.telemetrySaving;
    if (inp) { inp.checked = optIn; inp.disabled = disabled; inp.setAttribute("aria-disabled", disabled ? "true" : "false"); }
    if (badge) { badge.textContent = demo ? "Demo Read-Only" : (optIn ? "Opt-In Active" : "Local-Only"); badge.setAttribute("data-state", demo ? "warn" : (optIn ? "ok" : "muted")); }
    if (note) {
      if (demo) note.textContent = "Demo mode: Community Pulse telemetry is read-only.";
      else if (locked) note.textContent = "Unlock Network Studio to manage Community Pulse telemetry.";
      else if (state.telemetrySaving) note.textContent = "Saving telemetry preference…";
      else if (!note.dataset.dirty) note.textContent = optIn ? "Sharing anonymous page views and tool run counts (no targets, IPs, or results)." : "Local-only mode: no usage pings leave this studio.";
    }
    globalScope.StudioNewsStats?.syncTelemetryChip?.(optIn, demo);
  }

  function renderTrustedIPs(items, readOnly) {
    const listEl = $("trustedIPsList"), emptyEl = $("trustedIPsEmpty");
    if (!listEl) return;
    const list = Array.isArray(items) ? items : [], frag = document.createDocumentFragment();
    list.forEach((item) => {
      const row = el("div", "trusted-ip-row"), main = el("div", "trusted-ip-main"), head = el("div", "trusted-ip-head");
      const src = item && item.source === "env" ? "env" : "saved", badge = el("span", "trusted-ip-badge", src === "env" ? "Env" : "Saved");
      badge.setAttribute("data-source", src);
      head.append(el("span", "trusted-ip-cidr", (item && item.cidr) || ""), badge);
      main.appendChild(head);
      if (item && item.label) main.appendChild(el("div", "trusted-ip-label", item.label));
      row.appendChild(main);
      if (!readOnly && src !== "env" && item && item.id) {
        const rmBtn = el("button", "va-btn va-btn-danger-ghost va-btn-xs", "Remove");
        rmBtn.type = "button"; rmBtn.setAttribute("aria-label", "Remove trusted IP " + (item.cidr || ""));
        rmBtn.addEventListener("click", () => handleRemoveTrustedIP(item.id, rmBtn));
        row.appendChild(rmBtn);
      }
      frag.appendChild(row);
    });
    listEl.replaceChildren(frag);
    listEl.hidden = list.length === 0;
    if (emptyEl) emptyEl.hidden = list.length > 0;
  }

  function setTrustedIPControlsDisabled(disabled) {
    ["trustCurrentIPBtn", "trustedIPCIDRInput", "trustedIPLabelInput"].forEach((id) => { const n = $(id); if (n) n.disabled = disabled; });
    const form = $("trustedIPForm"), subBtn = form ? form.querySelector('button[type="submit"]') : null;
    if (subBtn) subBtn.disabled = disabled;
  }

  function renderSecuritySection() {
    const secEl = $("profileSecuritySection"), lockedNote = $("profileSecurityLockedNote"), holdBanner = $("manualHoldBanner");
    const demo = isDemoMode(), isLocked = !demo && state.locked;
    if (holdBanner) holdBanner.hidden = demo || !state.manualHold;
    if (lockedNote) { lockedNote.hidden = !isLocked; if (isLocked) lockedNote.textContent = "Unlock Network Studio to manage Passkeys and Trusted Local IPs."; }
    if (secEl) {
      if (lockedNote && secEl.contains(lockedNote)) {
        secEl.hidden = false;
        Array.from(secEl.children).forEach((c) => { if (c !== lockedNote && c !== holdBanner && !c.classList.contains("profile-card-hdr")) c.hidden = isLocked; });
      } else secEl.hidden = isLocked;
    }
    if (isLocked) { setTrustedIPControlsDisabled(true); renderTrustedIPs([], true); return; }
    setTrustedIPControlsDisabled(demo);
    if (demo) { setText("trustedIPActionMsg", "Demo mode: sample trusted IPs are read-only."); renderTrustedIPs(DEMO_TRUSTED_IPS, true); }
    else renderTrustedIPs(state.trustedIPs, false);
  }

  function renderDoorways() {
    const listEl = $("aboutDoorwaysList");
    if (!listEl) return;
    const d = state.doorways || {}, demo = isDemoMode(), passCount = Number(state.passkeyCount || 0);
    const rows = [
      ["Passphrase", demo ? "Sample Preview" : (d.passphrase !== undefined ? d.passphrase : state.deadboltEnabled) ? "Enabled" : "Open Access"],
      ["Passkeys", demo ? "2 sample keys (read-only)" : (d.passkeys !== undefined ? d.passkeys : state.passkeysEligible) ? (passCount > 0 ? passCount + " registered" : "Available") : "Unavailable"],
      ["Trusted Local IPs", demo ? "2 sample entries (read-only)" : d.trusted_ips ? "Configured" : (state.trustedIPs.length > 0 ? state.trustedIPs.length + " configured" : "None configured")],
      ["MCP Toolset", demo ? "38 Tools (Sample)" : d.mcp === false ? "Disabled" : "38 Tools Ready"]
    ];
    const frag = document.createDocumentFragment();
    rows.forEach(([label, val]) => { const item = el("div", "about-doorway-item"); item.append(el("span", "about-doorway-label", label), el("span", "about-doorway-val", val)); frag.appendChild(item); });
    listEl.replaceChildren(frag);
  }

  function renderAboutAndChangelog() {
    const cl = globalScope.NetUtilsChangelog || {}, ver = state.version || cl.VERSION || "2.7.0", instEl = $("aboutInstalledVer");
    if (instEl) instEl.textContent = ver.startsWith("v") ? ver : "v" + ver;
    renderDoorways();
    const listEl = $("aboutChangelogList");
    if (!listEl || listEl.dataset.rendered === "true") return;
    const frag = document.createDocumentFragment();
    (Array.isArray(cl.ENTRIES) ? cl.ENTRIES : []).forEach((entry, idx) => {
      const cur = idx === 0, card = el(cur ? "article" : "details", cur ? "changelog-entry is-current" : "changelog-entry");
      if (cur) card.setAttribute("data-current", "true");
      const head = el(cur ? "div" : "summary", "changelog-entry-head"), v = String((entry && entry.version) || "");
      head.append(el("span", "changelog-entry-ver", v.startsWith("v") ? v : "v" + v), el("span", "changelog-entry-title", (entry && entry.title) || ""));
      if (!cur) head.appendChild(el("span", "changelog-entry-chevron", "▾"));
      const ul = el("ul", "changelog-highlights");
      (Array.isArray(entry && entry.highlights) ? entry.highlights : []).forEach((line) => ul.appendChild(el("li", "", line)));
      card.append(head, ul); frag.appendChild(card);
    });
    listEl.replaceChildren(frag);
    listEl.dataset.rendered = "true";
  }

  function syncNewsStats(opts) {
    const ns = globalScope.StudioNewsStats || globalScope.NetUtilsNewsStats;
    if (!ns) return;
    const cl = globalScope.NetUtilsChangelog || {}, ver = state.version || cl.VERSION || "2.7.0";
    const mode = isDemoMode() ? "demo" : (state.locked ? "locked" : state.mode);
    if (typeof ns.setDemoSnapshot === "function" && state.demoSnapshot) ns.setDemoSnapshot(state.demoSnapshot);
    if (typeof ns.setLocked === "function") ns.setLocked(state.locked, state.deadboltEnabled);
    ns.syncTelemetryChip?.(!isDemoMode() && state.telemetryOptIn === true, isDemoMode());
    if (typeof ns.refreshPulse === "function") ns.refreshPulse({ mode, version: ver, force: Boolean(opts && opts.forcePulse) });
  }

  function setDemoSnapshot(snap) {
    state.demoSnapshot = snap || null;
    (globalScope.StudioNewsStats || globalScope.NetUtilsNewsStats)?.setDemoSnapshot?.(state.demoSnapshot);
    if (isDrawerOpen() && state.activeTab === "newsfeed") syncNewsStats();
  }

  function activateProfileTab(tabName, shouldFocus) {
    const tablist = $("profileSectionTabs"), tabs = tablist ? Array.from(tablist.querySelectorAll('[role="tab"][data-profile-tab]')) : [];
    const next = Object.prototype.hasOwnProperty.call(PROFILE_TABS, tabName) ? tabName : "settings";
    state.activeTab = next;
    tabs.forEach((btn) => {
      const match = btn.getAttribute("data-profile-tab") === next;
      btn.setAttribute("aria-selected", match ? "true" : "false"); btn.setAttribute("tabindex", match ? "0" : "-1"); btn.classList.toggle("is-active", match);
      if (match && shouldFocus) btn.focus();
    });
    Object.keys(PROFILE_TABS).forEach((id) => {
      const panel = $(PROFILE_TABS[id]), match = id === next;
      if (panel) { if (match) panel.removeAttribute("hidden"); else panel.setAttribute("hidden", "until-found"); }
    });
    globalScope.NetutilsStudioTelemetry?.ping?.("page_view", "studio:drawer:" + next);
    if (next === "newsfeed") syncNewsStats();
    else globalScope.StudioNewsStats?.onDrawerTabChange?.(next);
  }

  const renderAll = () => { renderHeaderCard(); renderSettings(); renderSecuritySection(); renderAboutAndChangelog(); };
  const resetLockedFields = () => Object.assign(state, { clientIP: "", viaTrustedProxy: false, expiresAt: "", remainingSeconds: null, countdownEndsAt: 0, archiveMB: null, trustedIPs: [] });

  function applyStatusPayload(payload) {
    const s = payload || {}, demo = s.mode === "demo" || isStaticDemo();
    state.locked = demo ? false : Boolean(s.locked);
    state.mode = demo ? "demo" : (s.mode || (state.locked ? "locked" : "live"));
    state.deadboltEnabled = s.deadbolt_enabled !== undefined ? Boolean(s.deadbolt_enabled) : (s.enabled !== undefined ? Boolean(s.enabled) : (s.unlock_method !== undefined ? s.unlock_method !== "open" : state.deadboltEnabled));
    state.manualHold = Boolean(s.manual_hold);
    state.unlockMethod = demo ? "demo" : (s.unlock_method || (state.locked ? "locked" : (state.deadboltEnabled ? "passphrase" : "open")));
    if (Number(s.ttl_seconds) > 0) state.ttlSeconds = Number(s.ttl_seconds);
    if (s.version) state.version = String(s.version);
    if (s.doorways && typeof s.doorways === "object") state.doorways = s.doorways;
    if (s.telemetry_opt_in !== undefined) state.telemetryOptIn = Boolean(s.telemetry_opt_in);
    else if (demo) state.telemetryOptIn = false;
    globalScope.NetutilsStudioTelemetry?.setOptIn?.(!demo && state.telemetryOptIn === true);
    [["passkeys_eligible", "passkeysEligible", Boolean], ["passkeys_reason", "passkeysReason", (v) => String(v || "")], ["passkey_count", "passkeyCount", (v) => Number(v || 0)]].forEach(([k, prop, fn]) => { if (s[k] !== undefined) state[prop] = fn(s[k]); });
    if (state.locked && !demo) resetLockedFields();
    else {
      [["client_ip", "clientIP", (v) => String(v || "")], ["via_trusted_proxy", "viaTrustedProxy", Boolean], ["expires_at", "expiresAt", (v) => String(v || "")], ["archive_mb", "archiveMB", Number], ["archive_max_mb", "archiveMaxMB", Number], ["retained_jobs", "retainedJobs", Number], ["retention_days", "retentionDays", Number]].forEach(([k, prop, fn]) => { if (s[k] !== undefined && s[k] !== null) state[prop] = fn(s[k]); });
      if (s.remaining_seconds != null && Number.isFinite(Number(s.remaining_seconds))) {
        state.remainingSeconds = Math.max(0, Number(s.remaining_seconds));
        state.countdownEndsAt = state.remainingSeconds > 0 ? Date.now() + state.remainingSeconds * 1000 : 0; state.countdownExpiredSync = false;
      } else if (state.expiresAt) {
        const parsed = Date.parse(state.expiresAt);
        state.countdownEndsAt = Number.isFinite(parsed) ? parsed : 0; state.countdownExpiredSync = false;
      } else if (s.unlock_method === "open" || s.unlock_method === "trusted_ip" || demo) state.countdownEndsAt = 0;
    }
    renderAll(); syncNewsStats();
    return state;
  }

  async function refreshProfile() {
    if (isDemoMode()) { applyStatusPayload(Object.assign({ mode: "demo" }, DEMO_PROFILE)); return DEMO_PROFILE; }
    try { const r = await callApi("./api/profile", { method: "GET", skipAuthRedirect: true }); if (!r || !r.res || !r.res.ok || !r.data) return null; applyStatusPayload(r.data); return r.data; } catch (_) { return null; }
  }
  async function mutateTrustedIP(url, method, bodyObj, errFb, okMsg, onDone) {
    if (isDemoMode() || state.locked) return;
    setText("trustedIPActionMsg", "");
    try {
      const r = await callApi(url, { method, bodyObj });
      if (!r || !r.res || !r.res.ok) { setText("trustedIPActionMsg", errText(r, errFb)); return; }
      if (onDone) onDone();
      if (Array.isArray(r.data && r.data.trusted_ips)) { state.trustedIPs = r.data.trusted_ips; renderSecuritySection(); renderDoorways(); } else await loadTrustedIPs();
      setText("trustedIPActionMsg", okMsg);
    } catch (_) { setText("trustedIPActionMsg", errFb); }
  }
  async function loadTrustedIPs() {
    if (isDemoMode()) { renderTrustedIPs(DEMO_TRUSTED_IPS, true); return { trusted_ips: DEMO_TRUSTED_IPS, demo: true }; }
    if (state.locked) { renderTrustedIPs([], true); return null; }
    try {
      const r = await callApi("./api/trusted-ips", { method: "GET", skipAuthRedirect: true });
      if (!r || !r.res || !r.res.ok) { setText("trustedIPActionMsg", errText(r, "Unable to load trusted IPs.")); return null; }
      const data = r.data || {}; state.trustedIPs = Array.isArray(data.trusted_ips) ? data.trusted_ips : [];
      if (data.manual_hold !== undefined) state.manualHold = Boolean(data.manual_hold);
      renderSecuritySection(); renderDoorways(); return data;
    } catch (_) { setText("trustedIPActionMsg", "Unable to load trusted IPs."); return null; }
  }
  async function handleTimeoutSelect(sec, btn) {
    if (!VALID_TIMEOUTS.has(sec) || isDemoMode() || state.locked || !state.deadboltEnabled) return;
    const note = $("unlockTimeoutNote"); if (btn) btn.disabled = true;
    try {
      const r = await callApi("./api/profile", { method: "PATCH", bodyObj: { unlock_timeout_seconds: sec } });
      if (!r || !r.res || !r.res.ok) { if (note) { note.dataset.dirty = "1"; note.textContent = errText(r, "Unable to update unlock timeout."); } return; }
      if (note) { note.dataset.dirty = "1"; note.textContent = "Unlock timeout updated (" + (btn ? btn.textContent.trim() : sec + "s") + ")."; }
      applyStatusPayload(r.data);
    } finally { renderSettings(); }
  }
  async function handleTelemetryToggle() {
    const inp = $("telemetryOptInInput"), note = $("telemetryOptInNote"); if (!inp) return;
    const prev = state.telemetryOptIn === true;
    if (isDemoMode() || state.locked || state.telemetrySaving) { inp.checked = prev; return; }
    const nextVal = Boolean(inp.checked);
    state.telemetrySaving = true; inp.disabled = true; inp.setAttribute("aria-disabled", "true");
    if (note) { note.dataset.dirty = "1"; note.textContent = "Saving telemetry preference…"; }
    try {
      const r = await callApi("./api/profile", { method: "PATCH", bodyObj: { telemetry_opt_in: nextVal } });
      if (!r || !r.res || !r.res.ok) { inp.checked = prev; if (note) { note.dataset.dirty = "1"; note.textContent = errText(r, "Unable to update telemetry preference."); } return; }
      const next = r.data && r.data.telemetry_opt_in !== undefined ? Boolean(r.data.telemetry_opt_in) : nextVal;
      state.telemetryOptIn = next;
      if (note) { note.dataset.dirty = "1"; note.textContent = next ? "Community Pulse telemetry enabled." : "Community Pulse telemetry set to local-only."; }
      globalScope.NetutilsStudioTelemetry?.setOptIn?.(next);
      globalScope.StudioNewsStats?.syncTelemetryChip?.(next, isDemoMode());
      if (r.data && typeof r.data === "object") applyStatusPayload(r.data);
    } catch (_) { inp.checked = prev; if (note) { note.dataset.dirty = "1"; note.textContent = "Unable to update telemetry preference."; } }
    finally { state.telemetrySaving = false; renderTelemetrySetting(); }
  }
  async function handleTrustCurrentIP() {
    const btn = $("trustCurrentIPBtn"); if (btn) { btn.disabled = true; btn.setAttribute("aria-busy", "true"); }
    try { await mutateTrustedIP("./api/trusted-ips/current", "POST", { label: "This Device" }, "Unable to trust current IP.", "Current IP added to Trusted Local IPs."); }
    finally { if (btn) { btn.disabled = isDemoMode() || state.locked; btn.setAttribute("aria-busy", "false"); } }
  }
  async function handleTrustedIPSubmit(ev) {
    ev.preventDefault(); if (isDemoMode() || state.locked) return;
    const cidrInp = $("trustedIPCIDRInput"), labelInp = $("trustedIPLabelInput"), cidr = cidrInp ? cidrInp.value.trim() : "", label = labelInp ? labelInp.value.trim() : "";
    if (!cidr) { setText("trustedIPActionMsg", "Enter an IP address or CIDR range."); if (cidrInp) cidrInp.focus(); return; }
    setTrustedIPControlsDisabled(true);
    try { await mutateTrustedIP("./api/trusted-ips", "POST", { cidr, label }, "Unable to save trusted IP.", "Trusted IP saved.", () => { if (cidrInp) cidrInp.value = ""; if (labelInp) labelInp.value = ""; }); }
    finally { setTrustedIPControlsDisabled(isDemoMode() || state.locked); }
  }
  async function handleRemoveTrustedIP(id, btn) {
    if (!id) return;
    if (btn) btn.disabled = true;
    try { await mutateTrustedIP("./api/trusted-ips/" + encodeURIComponent(id), "DELETE", undefined, "Unable to remove trusted IP.", "Trusted IP removed."); }
    finally { if (btn) btn.disabled = false; }
  }
  async function handleLockStudio() {
    const btn = $("profileLockStudioBtn"); if (btn) { btn.disabled = true; btn.setAttribute("aria-busy", "true"); }
    try { await callApi("./api/lock", { method: "POST", skipAuthRedirect: true }); } catch (_) {}
    if (btn) btn.setAttribute("aria-busy", "false");
    closeDrawer(); syncMode("locked", state.deadboltEnabled); if (typeof state.onLocked === "function") state.onLocked();
  }
  function handleToggleDemo() {
    if (isStaticDemo()) return;
    const u = new URL(globalScope.location.href);
    if (isDemoMode()) { if (typeof state.onExitDemo === "function") { state.onExitDemo(); return; } u.searchParams.delete("demo"); globalScope.location.assign("./" + u.search + u.hash); return; }
    u.searchParams.set("demo", "1"); globalScope.location.assign(u.pathname + u.search + u.hash);
  }
  async function openDrawer() {
    const dlg = $("userProfileDrawer"), triggerBtn = $("userProfileBtn"), passkeysApi = globalScope.NetUtilsPasskeys;
    if (!dlg) return;
    clearCloseWait(); dlg.setAttribute("closedby", "any");
    if (!dlg.open) { if (typeof dlg.showModal === "function") dlg.showModal(); else dlg.setAttribute("open", ""); }
    if (triggerBtn) triggerBtn.setAttribute("aria-expanded", "true");
    setText("trustedIPActionMsg", ""); renderAll();
    const refreshed = await refreshProfile();
    activateProfileTab(state.activeTab || "settings", false);
    if (!refreshed && state.activeTab !== "newsfeed") syncNewsStats();
    if (isDemoMode()) { if (passkeysApi && typeof passkeysApi.loadPasskeys === "function") await passkeysApi.loadPasskeys({ mode: "demo" }); }
    else if (!state.locked && state.mode === "live") await Promise.all([loadTrustedIPs(), passkeysApi && typeof passkeysApi.loadPasskeys === "function" ? passkeysApi.loadPasskeys({ mode: "live" }) : Promise.resolve()]);
  }
  function finishClose(dlg) {
    clearCloseWait(); if (dlg) { if (typeof dlg.close === "function" && dlg.open) dlg.close(); else dlg.removeAttribute("open"); }
    if ($("userProfileBtn")) $("userProfileBtn").setAttribute("aria-expanded", "false");
    stopCountdown();
  }
  function closeDrawer() {
    const dlg = $("userProfileDrawer"); stopCountdown();
    if ($("userProfileBtn")) $("userProfileBtn").setAttribute("aria-expanded", "false");
    if (!dlg || (!dlg.open && !dlg.hasAttribute("open")) || dlg.getAttribute("data-closing") === "true") return;
    if (prefersReducedMotion() || supportsTopLayerExit() || typeof dlg.close !== "function") { finishClose(dlg); return; }
    dlg.setAttribute("data-closing", "true");
    const onEnd = (ev) => { if (ev.target === dlg) finishClose(dlg); };
    state.closeTransitionHandler = onEnd; dlg.addEventListener("transitionend", onEnd);
    state.closeTimerId = globalScope.setTimeout(() => finishClose(dlg), 280);
  }
  const isOutsideDialog = (dlg, ev) => { if (!dlg || ev.target !== dlg) return false; const r = dlg.getBoundingClientRect(); return ev.clientX < r.left || ev.clientX > r.right || ev.clientY < r.top || ev.clientY > r.bottom; };
  function syncMode(mode, deadboltEnabled) {
    if (deadboltEnabled !== undefined) state.deadboltEnabled = Boolean(deadboltEnabled);
    const next = isStaticDemo() ? "demo" : (mode || "locked"); state.mode = next; state.locked = next === "locked";
    if (state.locked) { state.unlockMethod = "locked"; resetLockedFields(); stopCountdown(); setText("trustedIPActionMsg", ""); }
    else if (next === "demo") { applyStatusPayload(Object.assign({ mode: "demo" }, DEMO_PROFILE)); return; }
    renderAll(); syncNewsStats();
  }
  function bindTabEvents(dlg) {
    const tabsEl = $("profileSectionTabs");
    if (tabsEl) {
      tabsEl.addEventListener("click", (ev) => { const b = ev.target.closest("[data-profile-tab]"); if (b) activateProfileTab(b.getAttribute("data-profile-tab"), false); });
      tabsEl.addEventListener("keydown", (ev) => {
        const cur = ev.target.closest('[role="tab"][data-profile-tab]'); if (!cur) return;
        const tabs = Array.from(tabsEl.querySelectorAll('[role="tab"][data-profile-tab]')), idx = tabs.indexOf(cur); if (idx < 0) return;
        const nextIdx = ev.key === "ArrowRight" ? (idx + 1) % tabs.length : ev.key === "ArrowLeft" ? (idx - 1 + tabs.length) % tabs.length : ev.key === "Home" ? 0 : ev.key === "End" ? tabs.length - 1 : -1;
        if (nextIdx < 0) return;
        ev.preventDefault(); activateProfileTab(tabs[nextIdx].getAttribute("data-profile-tab"), true);
      });
    }
    if (dlg) dlg.querySelectorAll(".profile-tabpanel").forEach((panel) => {
      panel.addEventListener("beforematch", () => { const tab = tabsEl ? tabsEl.querySelector('[aria-controls="' + panel.id + '"]') : null; const name = tab && tab.getAttribute("data-profile-tab"); if (name) activateProfileTab(name, false); });
    });
  }
  function bindEvents() {
    if (state.bound) return;
    state.bound = true;
    const on = (id, ev, fn) => { const n = $(id); if (n) n.addEventListener(ev, fn); }, dlg = $("userProfileDrawer");
    on("userProfileBtn", "click", () => (isDrawerOpen() ? closeDrawer() : openDrawer())); on("drawerCloseBtn", "click", () => closeDrawer());
    if (dlg) {
      dlg.setAttribute("closedby", "any");
      dlg.addEventListener("pointerdown", (ev) => { state.pointerDownOutside = isOutsideDialog(dlg, ev); });
      dlg.addEventListener("pointerup", (ev) => { const hit = state.pointerDownOutside && isOutsideDialog(dlg, ev); state.pointerDownOutside = false; if (hit) closeDrawer(); });
      dlg.addEventListener("cancel", (ev) => { ev.preventDefault(); closeDrawer(); });
      dlg.addEventListener("close", () => { state.pointerDownOutside = false; clearCloseWait(); stopCountdown(); if ($("userProfileBtn")) $("userProfileBtn").setAttribute("aria-expanded", "false"); });
    }
    bindTabEvents(dlg);
    on("profileLockStudioBtn", "click", () => handleLockStudio()); on("profileToggleDemoBtn", "click", () => handleToggleDemo());
    on("unlockTimeoutGroup", "click", (ev) => { const b = ev.target.closest("[data-timeout-sec]"); if (b && !b.disabled) handleTimeoutSelect(Number(b.getAttribute("data-timeout-sec")), b); });
    on("telemetryOptInInput", "change", () => handleTelemetryToggle());
    on("trustCurrentIPBtn", "click", () => handleTrustCurrentIP()); on("trustedIPForm", "submit", handleTrustedIPSubmit);
    globalScope.addEventListener("netutils:passkeys-changed", () => { if (isDrawerOpen() && !isDemoMode() && !state.locked) refreshProfile(); });
  }
  function init(opts) {
    const cfg = opts || {}; ["apiFetch", "onLocked", "onExitDemo", "announce"].forEach((k) => { if (typeof cfg[k] === "function") state[k] = cfg[k]; });
    if (cfg.deadboltEnabled !== undefined) state.deadboltEnabled = Boolean(cfg.deadboltEnabled);
    (globalScope.StudioNewsStats || globalScope.NetUtilsNewsStats)?.init?.({
      apiFetch: state.apiFetch || callApi, mode: cfg.mode || state.mode,
      locked: (cfg.mode || state.mode) === "locked", deadboltEnabled: state.deadboltEnabled, demoSnapshot: state.demoSnapshot,
      onRefreshPulse: () => { if (typeof state.announce === "function") state.announce("News and releases refreshed."); }
    });
    if (cfg.mode) syncMode(cfg.mode, cfg.deadboltEnabled);
    bindEvents(); renderAll(); return globalScope.NetUtilsProfile;
  }
  globalScope.NetUtilsProfile = { init, openDrawer, closeDrawer, applyStatusPayload, refreshProfile, syncMode, setDemoSnapshot, activateProfileTab };
})(typeof window !== "undefined" ? window : globalThis);
