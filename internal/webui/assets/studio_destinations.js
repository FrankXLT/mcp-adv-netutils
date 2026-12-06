(function (globalScope) {
  "use strict";

  const MAC_RE = /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i;
  const state = { mode: "locked", items: [], sweepResults: [], deps: null, lastSaveError: "", returnToManager: false, refreshSeq: 0 };
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  };
  const progressApi = () => globalScope.NetUtilsStudioProgress || null;
  const targetComboApi = () => globalScope.NetUtilsTargetCombobox || globalScope.NetutilsTargetCombobox;
  const isAborted = (err, prog) => {
    const api = progressApi();
    if (api && typeof api.isAbortError === "function" && api.isAbortError(err, prog)) return true;
    return Boolean((err && err.name === "AbortError") || (prog && prog.signal && prog.signal.aborted));
  };

  /** Normalize Gboard/mobile target strings while preserving URL path, query, and hash case. */
  function normalizeTargetInput(raw) {
    const s = String(raw ?? "").trim().replace(/^[,;]+|[\s,;]+$/g, "");
    if (!s) return "";
    const schemeMatch = s.match(/^(https?:\/\/)(.*)$/i);
    const scheme = schemeMatch ? schemeMatch[1].toLowerCase() : "";
    const body = schemeMatch ? schemeMatch[2] : s;
    const splitMatch = body.match(/^([^/?#]*)(.*)$/);
    const hostPart = splitMatch ? splitMatch[1] : body;
    const rest = splitMatch ? splitMatch[2] : "";
    const atIdx = hostPart.lastIndexOf("@");
    const userInfo = atIdx >= 0 ? hostPart.slice(0, atIdx + 1) : "";
    const rawHost = atIdx >= 0 ? hostPart.slice(atIdx + 1) : hostPart;
    const host = rawHost.trim().replace(/[ \t]*\.[ \t]*/g, ".").replace(/\.+$/g, "").toLowerCase();
    return scheme + userInfo + host + rest;
  }

  /** Split and normalize comma/whitespace-separated comparison URLs or hosts. */
  function normalizeCompareTargets(raw) {
    return String(raw ?? "")
      .split(/\s*,\s*|\s+(?=https?:\/\/)/i)
      .map((part) => normalizeTargetInput(part))
      .flatMap((part) => part.split(/\s+/))
      .filter(Boolean);
  }

  function makeChip(label, attr, val, title) {
    const chip = el("button", "va-pill", label);
    chip.type = "button"; chip.setAttribute("data-variant", "chip"); chip.setAttribute(attr, val);
    if (title) chip.title = title;
    return chip;
  }

  function populateCheckSelect() {
    const sel = $("destCheckSelect"), catalog = state.deps && state.deps.getCheckCatalog ? state.deps.getCheckCatalog() : [];
    if (!sel || !catalog.length) return;
    const groups = new Map();
    catalog.forEach((item) => {
      if (item.allowSavedDest === false) return;
      if (!groups.has(item.groupLabel)) groups.set(item.groupLabel, []);
      groups.get(item.groupLabel).push(item);
    });
    const frag = document.createDocumentFragment();
    groups.forEach((list, label) => {
      const og = document.createElement("optgroup"); og.label = label;
      list.forEach((item) => { const opt = document.createElement("option"); opt.value = item.id; opt.textContent = item.label; og.appendChild(opt); });
      frag.appendChild(og);
    });
    sel.replaceChildren(frag);
  }

  function renderPinnedBar() {
    const listEl = $("pinnedList"), card = $("pinnedBarCard");
    if (!listEl) return;
    const pinned = state.items.filter((d) => Boolean(d.pinned));
    if (card) card.setAttribute("data-pinned-count", String(pinned.length));
    if (!pinned.length) return listEl.replaceChildren();
    const frag = document.createDocumentFragment();
    pinned.forEach((d) => frag.appendChild(makeChip(d.name, "data-dest-id", d.id, d.target + " · " + state.deps.getCheckLabel(d.default_check))));
    listEl.replaceChildren(frag);
  }

  function isVirtualMac(mac) {
    const clean = String(mac || "").trim().replace(/[:.-]/g, "");
    if (!/^[0-9a-f]{12}$/i.test(clean)) return false;
    const b = parseInt(clean.slice(0, 2), 16);
    return Number.isFinite(b) && (b & 0x02) !== 0;
  }

  function renderWakeChips() {
    const wrap = $("wakeMacChips");
    if (!wrap) return;
    const withMac = state.items.filter((d) => d.mac && String(d.mac).trim() !== "" && d.category !== "Containers" && !isVirtualMac(d.mac));
    if (!withMac.length) return wrap.replaceChildren(el("span", "card-meta", "Save a device with a MAC address to see quick wake chips here."));
    const frag = document.createDocumentFragment();
    withMac.forEach((d) => frag.appendChild(makeChip(d.name + " (" + d.mac + ")", "data-wake-id", d.id)));
    wrap.replaceChildren(frag);
  }

  function formatScheduleLabel(raw) {
    const expr = String(raw || "").trim(), parts = expr.split(/\s+/);
    if (parts.length !== 5) return expr || "Every 5m";
    const [min, hr, dom, mon, dow] = parts;
    if (dom === "*" && mon === "*" && dow === "*") {
      const mStep = min.match(/^\*\/(\d+)$/), hStep = hr.match(/^\*\/(\d+)$/);
      if (mStep && hr === "*") return "Every " + mStep[1] + "m";
      if (/^\d+$/.test(min) && hStep) return "Every " + hStep[1] + "h";
      if (/^\d+$/.test(min) && /^\d+$/.test(hr)) return "Daily " + hr.padStart(2, "0") + ":" + min.padStart(2, "0");
      if (min === "0" && hr === "*") return "Hourly";
    }
    return expr;
  }

  function makeActionBtn(label, cls, action, id) {
    const btn = el("button", cls, label);
    btn.type = "button"; btn.setAttribute("data-dest-action", action); btn.setAttribute("data-dest-id", id);
    return btn;
  }

  function renderDestinationsTable() {
    const body = $("savedDestBody"), empty = $("savedDestEmpty"), wrap = $("savedDestTableWrap"), countEl = $("savedDestCount");
    if (!body) return;
    const list = state.items;
    if (countEl) countEl.textContent = list.length + (list.length === 1 ? " destination" : " destinations");
    if (empty) empty.hidden = list.length > 0;
    if (wrap) wrap.hidden = list.length === 0;
    if (!list.length) return body.replaceChildren();
    state.deps.renderTableRows(body, list, (d) => {
      const nameCell = el("div", "dest-name-cell"), subParts = [d.target, d.category || "Core"];
      if (d.mac) subParts.push("MAC " + d.mac);
      nameCell.append(el("strong", "", d.name), el("span", "dest-sub", subParts.join(" · ")));
      const pinBtn = makeActionBtn(d.pinned ? "Pinned" : "Pin", "va-btn va-btn-xs va-btn-ghost", "toggle-pin", d.id);
      pinBtn.setAttribute("aria-pressed", d.pinned ? "true" : "false");
      const monBtn = makeActionBtn(d.monitor_enabled ? formatScheduleLabel(d.monitor_schedule) : "Paused", "va-btn va-btn-xs va-btn-ghost", "toggle-monitor", d.id);
      monBtn.setAttribute("aria-pressed", d.monitor_enabled ? "true" : "false");
      const actions = el("div", "row-actions");
      actions.append(
        makeActionBtn("Run Now", "va-btn va-btn-xs va-btn-secondary", "run", d.id),
        makeActionBtn("Edit", "va-btn va-btn-xs va-btn-ghost", "edit", d.id),
        makeActionBtn("Delete", "va-btn va-btn-xs va-btn-ghost va-btn-danger-ghost", "delete", d.id)
      );
      return { cells: [["Destination", nameCell], ["Default Check", state.deps.getCheckLabel(d.default_check)], ["Pinned", pinBtn], ["Schedule", monBtn], ["Actions", actions]] };
    });
  }

  function renderSweepSummary(results) {
    const strip = $("pinnedSweepSummary");
    if (!strip) return;
    state.sweepResults = Array.isArray(results) ? results : [];
    if (!state.sweepResults.length) {
      strip.replaceChildren(el("span", "card-meta", "No pinned destinations found to scan."));
      strip.hidden = false; return;
    }
    let okCount = 0, warnCount = 0, failCount = 0;
    const frag = document.createDocumentFragment();
    for (let i = 0; i < state.sweepResults.length; i += 1) {
      const r = state.sweepResults[i], out = r.outcome || {}, st = r.error ? "FAIL" : String(out.status || "OK").toUpperCase();
      let dotState = "ok";
      if (st === "FAIL" || st === "ERROR") { failCount += 1; dotState = "fault"; }
      else if (st === "WARN" || st === "WARNING") { warnCount += 1; dotState = "warn"; }
      else okCount += 1;
      const dur = out.duration_ms ? " · " + out.duration_ms + " ms" : "";
      const chip = makeChip("", "data-sweep-index", String(i));
      const dot = el("span", "quiet-status-dot", st);
      dot.setAttribute("data-state", dotState);
      chip.append(dot, " · " + (r.destination ? r.destination.name : "Target") + dur);
      frag.appendChild(chip);
    }
    strip.replaceChildren(el("strong", "", "Pinned Sweep: " + okCount + " OK, " + warnCount + " Warning, " + failCount + " Failed —"), frag);
    strip.hidden = false;
  }

  function renderAll() {
    renderPinnedBar(); renderWakeChips(); renderDestinationsTable();
    if (state.deps && state.deps.onDestinationsChanged) state.deps.onDestinationsChanged(state.items);
  }

  function setDestinations(items) { state.items = Array.isArray(items) ? items.slice() : []; renderAll(); }

  async function refresh() {
    if (state.mode !== "live") return renderAll();
    const seq = state.refreshSeq;
    const r = await state.deps.apiFetch("./api/destinations");
    if (state.mode !== "live" || seq !== state.refreshSeq) return;
    if (r.res.ok) {
      if (Array.isArray(r.data && r.data.destinations)) setDestinations(r.data.destinations);
      targetComboApi()?.setServerRecents(Array.isArray(r.data && r.data.recent_targets) ? r.data.recent_targets : []);
    }
  }

  async function saveDestinationObj(payload) {
    const cleanTarget = payload ? normalizeTargetInput(payload.target) : "";
    if (!payload || !String(payload.name || "").trim() || !cleanTarget) {
      state.lastSaveError = "Enter a display name and target."; return false;
    }
    const cleanPayload = Object.assign({}, payload, { target: cleanTarget });
    if (cleanPayload.assertions === undefined || (cleanPayload.assertions !== null && (typeof cleanPayload.assertions !== "object" || !Object.keys(cleanPayload.assertions).length))) delete cleanPayload.assertions;
    if (state.mode === "demo") {
      const nowSec = Math.floor(Date.now() / 1000);
      const copy = Object.assign({ category: "Core", mac: "", default_check: "recipe_diff_ping", pinned: false, monitor_enabled: false, monitor_schedule: "*/5 * * * *", created_at: nowSec, updated_at: nowSec }, cleanPayload, { id: cleanPayload.id || ("dest_demo_" + Date.now().toString(36)) });
      const idx = state.items.findIndex((x) => x.id === copy.id);
      if (idx >= 0) { state.items[idx] = Object.assign({}, state.items[idx], copy, { updated_at: nowSec }); if (!cleanPayload.assertions) delete state.items[idx].assertions; }
      else state.items.unshift(copy);
      state.items.sort((a, b) => Number(b.pinned) - Number(a.pinned) || (b.updated_at || 0) - (a.updated_at || 0));
      state.lastSaveError = ""; renderAll(); return true;
    }
    const isEdit = Boolean(cleanPayload.id), url = isEdit ? "./api/destinations/" + encodeURIComponent(cleanPayload.id) : "./api/destinations";
    try {
      const r = await state.deps.apiFetch(url, { method: isEdit ? "PUT" : "POST", bodyObj: cleanPayload });
      if (!r.res.ok) { state.lastSaveError = (r.data && r.data.error) || "Unable to save destination."; return false; }
      state.lastSaveError = "";
      if (Array.isArray(r.data.destinations)) setDestinations(r.data.destinations); else await refresh();
      return true;
    } catch (_) { state.lastSaveError = "Unable to save destination."; return false; }
  }

  async function deleteDestinationById(id) {
    if (state.mode === "demo") { setDestinations(state.items.filter((x) => x.id !== id)); return state.deps.announce("Removed saved destination."); }
    try {
      const r = await state.deps.apiFetch("./api/destinations/" + encodeURIComponent(id), { method: "DELETE" });
      if (r && r.res && r.res.ok && Array.isArray(r.data && r.data.destinations)) {
        setDestinations(r.data.destinations);
        if (state.deps.onLiveWorkspaceRefresh) state.deps.onLiveWorkspaceRefresh();
        state.deps.announce("Removed saved destination.");
      } else state.deps.announce((r && r.data && r.data.error) || "Unable to remove destination.");
    } catch (_) { state.deps.announce("Unable to remove destination."); }
  }

  function reportRunError(errMsg, runSeq) {
    if (state.deps.onRunError) state.deps.onRunError(errMsg, runSeq);
    state.deps.announce(errMsg);
  }

  async function runDestinationById(id, triggerBtn) {
    const dest = state.items.find((x) => x.id === id);
    if (!dest) return;
    const inDrawer = Boolean(triggerBtn && triggerBtn.closest && triggerBtn.closest("#jobDrawer") && $("jobDrawer") && $("jobDrawer").open);
    const surface = inDrawer ? "drawer" : "main";
    const runSeq = surface === "main" && state.deps.onBeforeRun ? state.deps.onBeforeRun(dest.default_check, dest.target, state.mode === "live") : null;
    if (state.mode === "demo") {
      const out = state.deps.runDemoTool(dest.default_check, dest.target, { mac: dest.mac });
      state.deps.onShowOutcome(out, dest, runSeq);
      return state.deps.announce("Checked " + dest.name + ".");
    }
    const api = progressApi();
    const prog = api && typeof api.beginRun === "function" ? api.beginRun({
      surface, tool: dest.default_check, target: dest.target,
      label: "Checking " + dest.name, hint: api.describeCheckHint(dest.default_check, dest.target),
      triggerBtn, runningLabel: "Running…",
      onCancel: () => { if (state.deps.onRunCancelled) state.deps.onRunCancelled(runSeq, surface); }
    }) : null;
    if (!prog && triggerBtn) triggerBtn.setAttribute("aria-busy", "true");
    try {
      const r = await state.deps.apiFetch("./api/destinations/" + encodeURIComponent(id) + "/run", {
        method: "POST", bodyObj: { style: "json" }, signal: prog ? prog.signal : undefined
      });
      if (isAborted(null, prog)) return;
      if (!r || !r.res || !r.res.ok) return reportRunError((r && r.data && r.data.error) || "Destination check failed.", runSeq);
      state.deps.onShowOutcome(r.data, dest, runSeq);
      state.deps.announce("Checked " + dest.name + ".");
      if (state.deps.onLiveWorkspaceRefresh) state.deps.onLiveWorkspaceRefresh();
    } catch (err) {
      if (isAborted(err, prog)) return;
      reportRunError((err && err.message) || "Destination check failed.", runSeq);
    } finally {
      if (prog) prog.finish(); else if (triggerBtn) triggerBtn.setAttribute("aria-busy", "false");
    }
  }

  async function scanPinned() {
    const btn = $("scanPinnedBtn"), pinned = state.items.filter((d) => Boolean(d.pinned));
    if (!pinned.length) return renderSweepSummary([]);
    const runSeq = state.deps.onBeforeRun ? state.deps.onBeforeRun("recipe_diff_ping", pinned.length + " pinned targets", state.mode === "live") : null;
    state.deps.announce("Scanning " + pinned.length + " pinned destinations...");
    if (state.mode === "demo") {
      const results = pinned.map((d) => ({ destination: d, outcome: state.deps.runDemoTool(d.default_check, d.target, { mac: d.mac }) }));
      renderSweepSummary(results);
      const focus = results.find((x) => x.outcome && x.outcome.status !== "OK") || results.find((x) => x.outcome);
      if (focus && focus.outcome) state.deps.onShowOutcome(focus.outcome, focus.destination, runSeq);
      return state.deps.announce("Completed pinned destination scan.");
    }
    const api = progressApi();
    const prog = api && typeof api.beginRun === "function" ? api.beginRun({
      surface: "main", tool: "pinned_sweep", target: pinned.length + " pinned targets",
      label: "Scanning " + pinned.length + " Pinned Destinations",
      hint: "Checking " + pinned.length + " pinned targets in parallel...",
      triggerBtn: btn, runningLabel: "Scanning…",
      onCancel: () => { if (state.deps.onRunCancelled) state.deps.onRunCancelled(runSeq, "main"); }
    }) : null;
    if (!prog && btn) btn.setAttribute("aria-busy", "true");
    try {
      const r = await state.deps.apiFetch("./api/scan-pinned", {
        method: "POST", bodyObj: { style: "json" }, signal: prog ? prog.signal : undefined
      });
      if (isAborted(null, prog)) return;
      if (!r || !r.res || !r.res.ok) return reportRunError((r && r.data && r.data.error) || "Pinned scan failed.", runSeq);
      const results = Array.isArray(r.data.results) ? r.data.results : [];
      renderSweepSummary(results);
      const focus = results.find((x) => x.outcome && x.outcome.status !== "OK") || results.find((x) => x.outcome);
      if (state.deps.onLiveWorkspaceRefresh) state.deps.onLiveWorkspaceRefresh();
      if (!focus || !focus.outcome) return reportRunError((results[0] && results[0].error) || "Pinned scan failed.", runSeq);
      state.deps.onShowOutcome(focus.outcome, focus.destination, runSeq);
      state.deps.announce("Completed pinned destination scan.");
    } catch (err) {
      if (isAborted(err, prog)) return;
      reportRunError((err && err.message) || "Pinned scan failed.", runSeq);
    } finally {
      if (prog) prog.finish(); else if (btn) btn.setAttribute("aria-busy", "false");
    }
  }

  function showDialog(dlg) {
    if (!dlg) return;
    dlg.returnValue = "";
    if (typeof dlg.showModal === "function") { if (!dlg.open) dlg.showModal(); } else dlg.setAttribute("open", "");
  }

  function closeDialog(dlg, reason) {
    if (!dlg) return;
    if (typeof dlg.close === "function") dlg.close(reason);
    else { dlg.removeAttribute("open"); resetEditorState(); }
  }

  const focusById = (id) => { const n = $(id); if (n && typeof n.focus === "function") n.focus(); };
  function setAssertError(msg, badIds) {
    const errEl = $("destAssertError"), bad = new Set(badIds || []);
    if (errEl) errEl.textContent = msg || "";
    ["destAssertStatusInput", "destAssertTlsInput", "destAssertRegexInput"].forEach((id) => {
      const inp = $(id); if (!inp) return;
      const isBad = Boolean(msg) && bad.has(id);
      if (typeof inp.setCustomValidity === "function") inp.setCustomValidity(isBad ? msg : "");
      inp.setAttribute("aria-invalid", isBad ? "true" : "false");
      inp.setAttribute("aria-describedby", isBad ? "destAssertHint destAssertError" : "destAssertHint");
    });
    if (msg && $("destAssertionsDetails")) $("destAssertionsDetails").open = true;
    return !msg;
  }
  const clearFormErrors = () => {
    if (state.deps && state.deps.syncValidity) ["destNameInput", "destTargetInput", "destMacInput"].forEach((id) => state.deps.syncValidity($(id), ""));
    setAssertError("");
  };
  function readAndValidateAssertions() {
    const method = (($("destAssertMethodSelect") && $("destAssertMethodSelect").value) || "GET").trim().toUpperCase() || "GET";
    const status = ($("destAssertStatusInput") && $("destAssertStatusInput").value.trim()) || "";
    const tlsRaw = ($("destAssertTlsInput") && $("destAssertTlsInput").value.trim()) || "";
    const body = ($("destAssertBodyInput") && $("destAssertBodyInput").value.trim()) || "";
    const regex = ($("destAssertRegexInput") && $("destAssertRegexInput").value.trim()) || "";
    const node = ($("destAssertNodeInput") && $("destAssertNodeInput").value.trim()) || "";
    if (status) {
      const tokens = status.split(",").map((s) => s.trim());
      const okStatus = tokens.length > 0 && tokens.every((tok) => {
        const m = tok.match(/^(\d{3})(?:\s*-\s*(\d{3}))?$/), s1 = m ? Number(m[1]) : 0, s2 = m ? Number(m[2] || m[1]) : 0;
        return Boolean(m) && s1 >= 100 && s1 <= 599 && s2 >= 100 && s2 <= 599 && s1 <= s2;
      });
      if (!okStatus) { setAssertError("Expected status must be 100–599, a range (200-299), or comma-separated list (200,204).", ["destAssertStatusInput"]); focusById("destAssertStatusInput"); return { ok: false }; }
    }
    const tlsDays = tlsRaw !== "" ? Number(tlsRaw) : 0;
    if (tlsRaw !== "" && (!/^\d+$/.test(tlsRaw) || !Number.isFinite(tlsDays) || tlsDays < 0 || tlsDays > 3650)) { setAssertError("Min TLS days must be between 0 and 3650.", ["destAssertTlsInput"]); focusById("destAssertTlsInput"); return { ok: false }; }
    if (regex) {
      if (regex.length > 256) { setAssertError("Body regex must be 256 characters or fewer.", ["destAssertRegexInput"]); focusById("destAssertRegexInput"); return { ok: false }; }
      try { new RegExp(regex); } catch (_) { setAssertError("Enter a valid regular expression.", ["destAssertRegexInput"]); focusById("destAssertRegexInput"); return { ok: false }; }
    }
    setAssertError("");
    if (!status && !(tlsDays > 0) && !body && !regex && !node && method === "GET") return { ok: true, assertions: null };
    const a = {};
    if (method && method !== "GET") a.http_method = method;
    if (status) a.expected_status = status;
    if (tlsDays > 0) a.min_tls_days = tlsDays;
    if (body) a.body_contains = body;
    if (regex) a.body_regex = regex;
    if (node) a.node = node;
    return { ok: true, assertions: a };
  }

  function resetEditorState() {
    if ($("destEditorPanel")) $("destEditorPanel").hidden = true;
    if ($("destAssertionsDetails")) $("destAssertionsDetails").open = false;
    state.returnToManager = false; clearFormErrors();
  }
  function openManager() { const dlg = $("savedDestsDialog"); if (!dlg) return; resetEditorState(); showDialog(dlg); focusById(state.items.length ? "savedDestsCloseBtn" : "addDestinationBtn"); }
  function finishEditor(reason) { if (state.returnToManager) { resetEditorState(); return focusById("addDestinationBtn"); } closeDialog($("savedDestsDialog"), reason); }

  function openEditor(prefill, opts) {
    const p = prefill || {}, dlg = $("savedDestsDialog"), a = (p.assertions && typeof p.assertions === "object") ? p.assertions : {};
    if (!dlg) return;
    populateCheckSelect(); state.returnToManager = Boolean(opts && opts.returnToManager);
    state.editingSchedule = p.id ? String(p.monitor_schedule || "").trim() : "";
    if ($("destEditorPanel")) $("destEditorPanel").hidden = false;
    $("destDialogTitle").textContent = p.id ? "Edit Destination" : "Save Destination";
    const vals = { destIdInput: p.id || "", destNameInput: p.name || "", destTargetInput: p.target || "", destCategorySelect: p.category || "Core", destMacInput: p.mac || "", destAssertStatusInput: a.expected_status || "", destAssertTlsInput: Number(a.min_tls_days) > 0 ? String(a.min_tls_days) : "", destAssertBodyInput: a.body_contains || "", destAssertRegexInput: a.body_regex || "", destAssertNodeInput: a.node || "" };
    Object.keys(vals).forEach((id) => { if ($(id)) $(id).value = vals[id]; });
    const mSel = $("destAssertMethodSelect"), wantM = String(a.http_method || "GET").trim().toUpperCase();
    if (mSel) mSel.value = Array.from(mSel.options).some((o) => o.value === wantM) ? wantM : "GET";
    if ($("destAssertionsDetails")) $("destAssertionsDetails").open = Boolean(a.expected_status || Number(a.min_tls_days) > 0 || a.body_contains || a.body_regex || a.node || (a.http_method && wantM !== "GET"));
    const checkSel = $("destCheckSelect"), wantedCheck = p.default_check || "recipe_diff_ping";
    if (Array.from(checkSel.options).some((o) => o.value === wantedCheck)) checkSel.value = wantedCheck;
    $("destPinnedCheck").checked = Boolean(p.pinned); $("destMonitorCheck").checked = Boolean(p.monitor_enabled);
    if ($("destMonitorLabel")) $("destMonitorLabel").textContent = state.editingSchedule ? ("Monitor automatically (" + formatScheduleLabel(state.editingSchedule) + ")") : "Monitor on recurring schedule";
    clearFormErrors(); showDialog(dlg);
    const focusName = () => focusById("destNameInput");
    if (typeof globalScope.requestAnimationFrame === "function") globalScope.requestAnimationFrame(focusName); else focusName();
  }

  async function handleDestFormSubmit(ev) {
    ev.preventDefault();
    const nameEl = $("destNameInput"), targetEl = $("destTargetInput"), macEl = $("destMacInput"), normTarget = normalizeTargetInput(targetEl.value);
    if (normTarget !== targetEl.value) targetEl.value = normTarget;
    const name = nameEl.value.trim(), target = normTarget, mac = (macEl.value || "").trim();
    if (!state.deps.syncValidity(nameEl, name ? "" : "Enter a display name.")) return nameEl.focus();
    if (!state.deps.syncValidity(targetEl, target ? "" : "Enter a host, IP, or URL.")) return targetEl.focus();
    if (!state.deps.syncValidity(macEl, !mac || MAC_RE.test(mac) ? "" : "Enter a valid MAC address (XX:XX:XX:XX:XX:XX).")) return macEl.focus();
    const assertRes = readAndValidateAssertions();
    if (!assertRes.ok) return;

    const saveBtn = $("destSaveBtn");
    saveBtn.setAttribute("aria-busy", "true");
    try {
      const editId = ($("destIdInput").value || "").trim();
      const schedule = (editId && state.editingSchedule) ? state.editingSchedule : "*/5 * * * *";
      const payload = { id: editId, name, target, mac, category: $("destCategorySelect").value, default_check: $("destCheckSelect").value, pinned: $("destPinnedCheck").checked, monitor_enabled: $("destMonitorCheck").checked, monitor_schedule: schedule };
      if (assertRes.assertions) payload.assertions = assertRes.assertions;
      else if (payload.id) payload.assertions = null;
      const ok = await saveDestinationObj(payload);
      if (!ok) return state.deps.syncValidity(targetEl, state.lastSaveError || "Unable to save destination.");
      finishEditor("saved");
      if (state.mode === "live" && state.deps.onLiveWorkspaceRefresh) state.deps.onLiveWorkspaceRefresh();
      state.deps.announce("Saved destination " + name + ".");
    } finally { saveBtn.setAttribute("aria-busy", "false"); }
  }

  function handleTableAction(ev) {
    const btn = ev.target.closest("[data-dest-action]");
    if (!btn) return;
    const action = btn.getAttribute("data-dest-action"), id = btn.getAttribute("data-dest-id"), dest = state.items.find((x) => x.id === id);
    if (!dest) return;
    const dlg = $("savedDestsDialog");
    if (action === "run") { if (dlg && (dlg.open || (typeof dlg.hasAttribute === "function" && dlg.hasAttribute("open")))) closeDialog(dlg, "run"); return runDestinationById(id, btn); }
    if (action === "edit") return openEditor(dest, { returnToManager: Boolean(btn.closest("#savedDestsDialog")) });
    if (action === "toggle-pin" || action === "toggle-monitor") {
      const isPin = action === "toggle-pin", nextVal = isPin ? !dest.pinned : !dest.monitor_enabled;
      return saveDestinationObj(Object.assign({}, dest, isPin ? { pinned: nextVal } : { monitor_enabled: nextVal })).then((ok) => {
        if (!ok) return state.deps.announce(state.lastSaveError || "Unable to update destination.");
        if (!isPin && state.mode === "live" && state.deps.onLiveWorkspaceRefresh) state.deps.onLiveWorkspaceRefresh();
        state.deps.announce(isPin ? (nextVal ? "Pinned " : "Unpinned ") + dest.name + "." : (nextVal ? "Enabled monitoring (" + formatScheduleLabel(dest.monitor_schedule) + ") for " : "Paused monitoring for ") + dest.name + ".");
      });
    }
    if (action === "delete") {
      if (btn.dataset.confirm !== "1") { btn.dataset.confirm = "1"; btn.textContent = "Confirm?"; globalScope.setTimeout(() => { if (btn.isConnected && btn.dataset.confirm === "1") { delete btn.dataset.confirm; btn.textContent = "Delete"; } }, 3500); return; }
      deleteDestinationById(id);
    }
  }

  function bindEvents() {
    const on = (id, ev, fn) => { const n = $(id); if (n) n.addEventListener(ev, fn); };
    on("pinnedList", "click", (ev) => { const chip = ev.target.closest("[data-dest-id]"); const dest = chip && state.items.find((x) => x.id === chip.getAttribute("data-dest-id")); if (dest && state.deps.onSelectPinned) state.deps.onSelectPinned(dest); });
    on("pinnedSweepSummary", "click", (ev) => { const chip = ev.target.closest("[data-sweep-index]"); const item = chip && state.sweepResults[Number(chip.getAttribute("data-sweep-index"))]; if (item && item.outcome) state.deps.onShowOutcome(item.outcome, item.destination); });
    on("wakeMacChips", "click", (ev) => { const chip = ev.target.closest("[data-wake-id]"); const dest = chip && state.items.find((x) => x.id === chip.getAttribute("data-wake-id")); if (dest && state.deps.onSelectWakeMac) state.deps.onSelectWakeMac(dest); });
    on("scanPinnedBtn", "click", scanPinned);
    on("topAddDestBtn", "click", () => openEditor({}, { returnToManager: false }));
    ["addDestinationBtn", "emptyAddDestBtn"].forEach((id) => on(id, "click", () => openEditor({}, { returnToManager: true })));
    on("enableMonitoringBtn", "click", () => openEditor({ monitor_enabled: true }, { returnToManager: false }));
    on("pinnedManageBtn", "click", openManager);
    on("savedDestBody", "click", handleTableAction);
    on("destForm", "submit", handleDestFormSubmit);
    on("savedDestsCloseBtn", "click", () => closeDialog($("savedDestsDialog"), "close"));
    on("destCancelBtn", "click", () => finishEditor("cancel"));
    state.deps.wireRequired($("destNameInput"), "Enter a display name.");
    state.deps.wireRequired($("destTargetInput"), "Enter a host, IP, or URL.");
    on("destMacInput", "input", () => { const val = $("destMacInput").value.trim(); if (!val || MAC_RE.test(val)) state.deps.syncValidity($("destMacInput"), ""); });
    ["destAssertStatusInput", "destAssertTlsInput", "destAssertBodyInput", "destAssertRegexInput", "destAssertNodeInput"].forEach((id) => on(id, "input", () => setAssertError("")));
    on("destAssertMethodSelect", "change", () => setAssertError(""));
    const dlg = $("savedDestsDialog");
    state.deps.bindDialogDismiss(dlg);
    if (dlg) dlg.addEventListener("close", resetEditorState);
  }

  function setMode(mode) {
    state.mode = mode;
    if (mode !== "locked") return;
    state.refreshSeq += 1; const dlg = $("savedDestsDialog");
    if (dlg && (dlg.open || (typeof dlg.hasAttribute === "function" && dlg.hasAttribute("open")))) closeDialog(dlg, "locked");
    state.sweepResults = []; if ($("pinnedSweepSummary")) { $("pinnedSweepSummary").replaceChildren(); $("pinnedSweepSummary").hidden = true; }
    setDestinations([]); targetComboApi()?.setMode("locked");
  }
  function init(deps) { state.deps = deps; populateCheckSelect(); bindEvents(); }
  const apiObj = { init, setMode, setDestinations, formatScheduleLabel, getDestinations: () => state.items.slice(), openManager, openEditor, openAddModal: (prefill) => openEditor(prefill, { returnToManager: false }), renderAll, refresh, normalizeTargetInput, normalizeCompareTargets };
  globalScope.NetutilsDestinations = apiObj; globalScope.NetUtilsDestinations = apiObj; globalScope.StudioDestinations = apiObj; globalScope.normalizeTargetInput = normalizeTargetInput;
})(typeof window !== "undefined" ? window : globalThis);
