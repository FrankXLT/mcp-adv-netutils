(function (globalScope) {
  "use strict";

  const B64U_RE = /^[A-Za-z0-9_-]+$/;
  const DEMO_PASSKEYS = [
    { id: "demo-passkey-1", name: "Workstation Touch ID", device_type: "multiDevice", backed_up: true, created_at: 1735689600, last_used_at: 1736294400 },
    { id: "demo-passkey-2", name: "Hardware Security Key", device_type: "singleDevice", backed_up: false, created_at: 1735862400, last_used_at: 0 }
  ];
  const state = { mode: "locked", apiFetch: null, onUnlocked: null, lastStatus: null, capabilities: null, bound: false };

  const $ = (id) => document.getElementById(id);
  const setText = (id, msg) => { const n = $(id); if (n) n.textContent = msg ? String(msg) : ""; };
  const errText = (resp, fb) => (resp && resp.data && (resp.data.error || resp.data.message)) || fb;

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function isValidBase64Url(s) {
    return typeof s === "string" && s.length > 0 && !/=/.test(s) && B64U_RE.test(s) && s.length % 4 !== 1;
  }

  function base64UrlToBytes(s) {
    if (!isValidBase64Url(s)) throw new Error("Invalid Base64URL value.");
    const norm = s.replace(/-/g, "+").replace(/_/g, "/");
    const bin = globalScope.atob(norm + "=".repeat((4 - (norm.length % 4)) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToBase64Url(buf) {
    if (!buf) return "";
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf instanceof ArrayBuffer ? buf : buf.buffer);
    let bin = "";
    for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
    return globalScope.btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function isWebAuthnSupported() {
    return Boolean(globalScope.isSecureContext && globalScope.navigator && globalScope.navigator.credentials && typeof globalScope.PublicKeyCredential !== "undefined");
  }

  async function detectCapabilities() {
    const PK = globalScope.PublicKeyCredential;
    if (typeof PK === "undefined") {
      state.capabilities = { supported: false, signalUnknownCredential: false, signalAllAcceptedCredentials: false };
      return state.capabilities;
    }
    try {
      if (typeof PK.getClientCapabilities === "function") {
        const caps = await PK.getClientCapabilities();
        state.capabilities = Object.assign({ supported: isWebAuthnSupported() }, caps || {});
        return state.capabilities;
      }
    } catch (err) {
      console.warn("WebAuthn getClientCapabilities failed:", err);
    }
    state.capabilities = {
      supported: isWebAuthnSupported(),
      signalUnknownCredential: typeof PK.signalUnknownCredential === "function",
      signalAllAcceptedCredentials: typeof PK.signalAllAcceptedCredentials === "function"
    };
    return state.capabilities;
  }

  async function callApi(url, opts) {
    const fn = state.apiFetch || (globalScope.NetUtilsStudio && globalScope.NetUtilsStudio.apiFetch);
    if (typeof fn === "function") return fn(url, opts);
    const cfg = opts || {}, headers = { Accept: "application/json" }, req = { method: cfg.method || "GET", headers, credentials: "same-origin" };
    if (cfg.bodyObj !== undefined) { headers["Content-Type"] = "application/json"; req.body = JSON.stringify(cfg.bodyObj); }
    const res = await globalScope.fetch(url, req), raw = await res.text();
    let data = {};
    if (raw) { try { data = JSON.parse(raw); } catch (_) { data = { raw }; } }
    return { res, data };
  }

  function extractRpId(payload) {
    if (!payload || typeof payload !== "object") return "";
    const pk = payload.publicKey && typeof payload.publicKey === "object" ? payload.publicKey : payload;
    const id = (pk.rp && pk.rp.id) || pk.rpId || payload.rp_id || "";
    return typeof id === "string" ? id.trim() : "";
  }

  function mapDescriptors(list) {
    return Array.isArray(list) ? list.map((d) => Object.assign({}, d, { id: typeof d.id === "string" ? base64UrlToBytes(d.id) : d.id })) : [];
  }

  function parseCreationOptions(raw) {
    const src = raw && raw.publicKey ? raw.publicKey : raw, PK = globalScope.PublicKeyCredential;
    if (PK && typeof PK.parseCreationOptionsFromJSON === "function") return PK.parseCreationOptionsFromJSON(src);
    return Object.assign({}, src, {
      challenge: base64UrlToBytes(src.challenge),
      user: Object.assign({}, src.user, { id: base64UrlToBytes(src.user && src.user.id) }),
      excludeCredentials: mapDescriptors(src.excludeCredentials)
    });
  }

  function parseRequestOptions(raw) {
    const src = raw && raw.publicKey ? raw.publicKey : raw, PK = globalScope.PublicKeyCredential;
    if (PK && typeof PK.parseRequestOptionsFromJSON === "function") return PK.parseRequestOptionsFromJSON(src);
    const out = Object.assign({}, src, { challenge: base64UrlToBytes(src.challenge) });
    if (Array.isArray(src.allowCredentials)) out.allowCredentials = mapDescriptors(src.allowCredentials);
    return out;
  }

  function serializeCredential(cred) {
    if (cred && typeof cred.toJSON === "function") return cred.toJSON();
    const resp = cred.response || {};
    const out = {
      id: cred.id, rawId: bytesToBase64Url(cred.rawId), type: cred.type || "public-key",
      clientExtensionResults: typeof cred.getClientExtensionResults === "function" ? cred.getClientExtensionResults() : {}, response: {}
    };
    if (cred.authenticatorAttachment) out.authenticatorAttachment = cred.authenticatorAttachment;
    if (resp.clientDataJSON) out.response.clientDataJSON = bytesToBase64Url(resp.clientDataJSON);
    if (resp.attestationObject) {
      out.response.attestationObject = bytesToBase64Url(resp.attestationObject);
      if (typeof resp.getTransports === "function") out.response.transports = resp.getTransports();
    } else if (resp.authenticatorData) {
      out.response.authenticatorData = bytesToBase64Url(resp.authenticatorData);
      if (resp.signature) out.response.signature = bytesToBase64Url(resp.signature);
      if (resp.userHandle) out.response.userHandle = bytesToBase64Url(resp.userHandle);
    }
    return out;
  }

  async function signalUnknown(rpId, credentialId) {
    const PK = globalScope.PublicKeyCredential;
    if (!rpId || !isValidBase64Url(credentialId) || !PK || typeof PK.signalUnknownCredential !== "function") return;
    try { await PK.signalUnknownCredential({ rpId, credentialId }); } catch (err) { console.warn("Passkey signalUnknownCredential failed:", err); }
  }

  async function signalAllAccepted(rpId, userId, passkeys) {
    const PK = globalScope.PublicKeyCredential;
    if (!rpId || !isValidBase64Url(userId) || !Array.isArray(passkeys) || !PK || typeof PK.signalAllAcceptedCredentials !== "function") return;
    const allAcceptedCredentialIds = passkeys.map((p) => (p && typeof p.id === "string" ? p.id : "")).filter(isValidBase64Url);
    try { await PK.signalAllAcceptedCredentials({ rpId, userId, allAcceptedCredentialIds }); } catch (err) { console.warn("Passkey signalAllAcceptedCredentials failed:", err); }
  }

  function dispatchStudioEvent(name, detail) {
    if (typeof globalScope.CustomEvent === "function") globalScope.dispatchEvent(new globalScope.CustomEvent(name, { detail: detail || {} }));
  }

  function clearRendered() {
    const listEl = $("passkeysList"), emptyEl = $("passkeysEmpty"), nameInput = $("passkeyRegisterName");
    if (listEl) { listEl.replaceChildren(); listEl.hidden = true; }
    if (emptyEl) emptyEl.hidden = false;
    setText("passkeysActionMsg", "");
    if (nameInput) nameInput.value = "";
  }

  function applyStatusPayload(status) {
    state.lastStatus = status || null;
    if (status && status.mode) state.mode = status.mode;
    const section = $("passkeyLockSection"), btn = $("unlockPasskeyBtn"), note = $("passkeyUnsupportedNote");
    if (!status || !status.locked) {
      if (section) section.hidden = true;
      if (btn) btn.hidden = true;
      if (note) { note.hidden = true; note.textContent = ""; }
      setText("passkeyError", "");
      return;
    }
    clearRendered();
    const eligible = Boolean(status.passkeys_eligible), count = Number(status.passkey_count || 0), supported = isWebAuthnSupported();
    if (eligible && count > 0 && supported) {
      if (section) section.hidden = false;
      if (btn) { btn.hidden = false; btn.disabled = false; }
      if (note) { note.hidden = true; note.textContent = ""; }
      return;
    }
    if (!eligible || !globalScope.isSecureContext || !globalScope.navigator || !globalScope.navigator.credentials) {
      if (section) section.hidden = false;
      if (btn) btn.hidden = true;
      if (note) { note.hidden = false; note.textContent = status.passkeys_reason || "Passkeys require HTTPS or localhost; use Trusted Local IP or Passphrase below."; }
      return;
    }
    if (section) section.hidden = true;
    if (btn) btn.hidden = true;
    if (note) { note.hidden = true; note.textContent = ""; }
  }

  async function authenticate() {
    setText("passkeyError", "");
    if (!isWebAuthnSupported()) { setText("passkeyError", "Passkeys require HTTPS or localhost in a supported browser."); return false; }
    const btn = $("unlockPasskeyBtn");
    if (btn) { btn.disabled = true; btn.setAttribute("aria-busy", "true"); }
    try {
      const optResp = await callApi("./api/passkeys/login/options", { method: "POST", bodyObj: {}, skipAuthRedirect: true });
      if (!optResp.res.ok) { setText("passkeyError", errText(optResp, "Unable to start passkey sign-in.")); return false; }
      const rpId = extractRpId(optResp.data), publicKey = parseRequestOptions(optResp.data);
      const cred = await globalScope.navigator.credentials.get({ publicKey });
      if (!cred) { setText("passkeyError", "No passkey credential returned."); return false; }
      const serialized = serializeCredential(cred);
      const verifyBody = Object.assign({}, serialized, { credential: serialized });
      if (optResp.data && optResp.data.challenge_id) verifyBody.challenge_id = optResp.data.challenge_id;
      const verResp = await callApi("./api/passkeys/login/verify", { method: "POST", bodyObj: verifyBody, skipAuthRedirect: true });
      if (verResp.res.status === 404) {
        await signalUnknown(rpId, serialized.id || cred.id);
        setText("passkeyError", errText(verResp, "This passkey is no longer registered here. Use another passkey or your passphrase."));
        return false;
      }
      if (!verResp.res.ok || (verResp.data && verResp.data.locked === true)) {
        setText("passkeyError", errText(verResp, "Passkey verification failed."));
        return false;
      }
      if (typeof state.onUnlocked === "function") state.onUnlocked(verResp.data);
      dispatchStudioEvent("netutils:unlocked", verResp.data || {});
      return true;
    } catch (err) {
      const cancelled = err && (err.name === "AbortError" || err.name === "NotAllowedError");
      setText("passkeyError", cancelled ? "Passkey prompt cancelled." : ((err && err.message) || "Passkey sign-in failed."));
      return false;
    } finally {
      if (btn) { btn.disabled = false; btn.setAttribute("aria-busy", "false"); }
    }
  }

  function formatPasskeyDate(val) {
    if (!val) return "Never";
    const num = Number(val), ms = Number.isFinite(num) && num > 0 ? (num < 1e12 ? num * 1000 : num) : Date.parse(String(val));
    return Number.isFinite(ms) ? new Date(ms).toISOString().replace("T", " ").slice(0, 16) + "Z" : String(val);
  }

  function renderPasskeyRow(item, opts) {
    const row = el("li", "passkey-row");
    row.setAttribute("data-passkey-id", item.id || "");
    const main = el("div", "passkey-row-main"), info = el("div", "passkey-info"), head = el("div", "passkey-row-head");
    const synced = item.device_type === "multiDevice" || Boolean(item.backed_up);
    const badge = el("span", "va-pill", synced ? "Synced" : "This Device");
    badge.setAttribute("data-variant", "tag");
    head.append(el("span", "passkey-name", item.name || "Passkey"), badge);
    info.append(head, el("div", "passkey-meta", "Added " + formatPasskeyDate(item.created_at) + " · Last used " + formatPasskeyDate(item.last_used_at)));
    main.appendChild(info);
    row.appendChild(main);
    if (opts && opts.readOnly) return row;

    const actions = el("div", "passkey-row-actions"), renameBox = el("div", "passkey-rename-form");
    renameBox.hidden = true;
    const renameBtn = el("button", "va-btn va-btn-ghost va-btn-xs", "Rename"), delBtn = el("button", "va-btn va-btn-danger-ghost va-btn-xs", "Delete");
    const saveBtn = el("button", "va-btn va-btn-secondary va-btn-xs", "Save"), cancelBtn = el("button", "va-btn va-btn-ghost va-btn-xs", "Cancel");
    [renameBtn, delBtn, saveBtn, cancelBtn].forEach((b) => { b.type = "button"; });
    const renameInput = el("input", "va-input passkey-rename-input");
    renameInput.type = "text"; renameInput.maxLength = 64; renameInput.value = item.name || ""; renameInput.setAttribute("aria-label", "Passkey device name");
    actions.append(renameBtn, delBtn);
    renameBox.append(renameInput, saveBtn, cancelBtn);
    main.appendChild(actions);
    row.appendChild(renameBox);

    renameBtn.addEventListener("click", () => { renameInput.value = item.name || ""; renameBox.hidden = false; renameInput.focus(); });
    cancelBtn.addEventListener("click", () => { renameBox.hidden = true; });
    saveBtn.addEventListener("click", async () => {
      const nextName = renameInput.value.trim();
      if (!nextName) return;
      saveBtn.disabled = true;
      const r = await callApi("./api/passkeys/" + encodeURIComponent(item.id), { method: "PATCH", bodyObj: { name: nextName } });
      saveBtn.disabled = false;
      if (!r.res.ok) { setText("passkeysActionMsg", errText(r, "Unable to rename passkey.")); return; }
      setText("passkeysActionMsg", "Passkey renamed.");
      renameBox.hidden = true;
      await loadPasskeys({ mode: "live" });
      dispatchStudioEvent("netutils:passkeys-changed", { action: "rename", id: item.id });
    });
    delBtn.addEventListener("click", async () => {
      delBtn.disabled = true;
      const r = await callApi("./api/passkeys/" + encodeURIComponent(item.id), { method: "DELETE" });
      delBtn.disabled = false;
      if (!r.res.ok) { setText("passkeysActionMsg", errText(r, "Unable to delete passkey.")); return; }
      const nextList = Array.isArray(r.data && r.data.passkeys) ? r.data.passkeys : opts.allPasskeys.filter((p) => p.id !== item.id);
      await signalAllAccepted((r.data && r.data.rp_id) || opts.rpId, (r.data && r.data.user_id) || opts.userId, nextList);
      setText("passkeysActionMsg", "Passkey deleted.");
      await loadPasskeys({ mode: "live" });
      dispatchStudioEvent("netutils:passkeys-changed", { action: "delete", id: item.id });
    });
    return row;
  }

  function renderPasskeysList(items, opts) {
    const listEl = $("passkeysList"), emptyEl = $("passkeysEmpty");
    if (!listEl) return;
    const frag = document.createDocumentFragment();
    items.forEach((item) => frag.appendChild(renderPasskeyRow(item, opts)));
    listEl.replaceChildren(frag);
    listEl.hidden = items.length === 0;
    if (emptyEl) emptyEl.hidden = items.length > 0;
  }

  async function loadPasskeys(opts) {
    const mode = (opts && opts.mode) || state.mode, regBtn = $("passkeyRegisterBtn"), hint = $("passkeysHint");
    if (mode === "demo" || globalScope.NETUTILS_STATIC_DEMO === true) {
      setText("passkeysActionMsg", "");
      if (hint) hint.textContent = "Demo mode: sample passkeys are read-only.";
      if (regBtn) regBtn.disabled = true;
      renderPasskeysList(DEMO_PASSKEYS, { readOnly: true });
      return { passkeys: DEMO_PASSKEYS, demo: true };
    }
    const r = await callApi("./api/passkeys", { method: "GET" });
    if (!r.res.ok) { setText("passkeysActionMsg", errText(r, "Unable to load passkeys.")); return null; }
    const data = r.data || {}, passkeys = Array.isArray(data.passkeys) ? data.passkeys : [], rpId = extractRpId(data);
    const userId = typeof data.user_id === "string" ? data.user_id.trim() : "", eligible = data.passkeys_eligible !== false && isWebAuthnSupported();
    if (regBtn) regBtn.disabled = !eligible;
    if (hint) hint.textContent = !eligible ? (data.passkeys_reason || "Passkeys require HTTPS or localhost in a supported browser.") : "Sign in faster using your device biometrics or hardware security key.";
    renderPasskeysList(passkeys, { readOnly: false, rpId, userId, allPasskeys: passkeys });
    await signalAllAccepted(rpId, userId, passkeys);
    return data;
  }

  async function registerPasskey() {
    setText("passkeysActionMsg", "");
    if (!isWebAuthnSupported()) { setText("passkeysActionMsg", "Passkeys require HTTPS or localhost in a supported browser."); return false; }
    const btn = $("passkeyRegisterBtn"), nameInput = $("passkeyRegisterName"), label = nameInput ? nameInput.value.trim() : "";
    if (btn) { btn.disabled = true; btn.setAttribute("aria-busy", "true"); }
    try {
      const optResp = await callApi("./api/passkeys/register/options", { method: "POST", bodyObj: label ? { name: label } : {} });
      if (!optResp.res.ok) { setText("passkeysActionMsg", errText(optResp, "Unable to start passkey registration.")); return false; }
      const publicKey = parseCreationOptions(optResp.data);
      const cred = await globalScope.navigator.credentials.create({ publicKey });
      if (!cred) { setText("passkeysActionMsg", "No passkey credential created."); return false; }
      const serialized = serializeCredential(cred), verifyBody = Object.assign({}, serialized, { credential: serialized });
      if (label) verifyBody.name = label;
      if (optResp.data && optResp.data.challenge_id) verifyBody.challenge_id = optResp.data.challenge_id;
      const verResp = await callApi("./api/passkeys/register/verify", { method: "POST", bodyObj: verifyBody });
      if (!verResp.res.ok) { setText("passkeysActionMsg", errText(verResp, "Passkey registration failed.")); return false; }
      if (nameInput) nameInput.value = "";
      setText("passkeysActionMsg", "Passkey registered.");
      await loadPasskeys({ mode: "live" });
      dispatchStudioEvent("netutils:passkeys-changed", { action: "register" });
      return true;
    } catch (err) {
      const msg = err && (err.name === "AbortError" || err.name === "NotAllowedError") ? "Passkey registration cancelled."
        : err && err.name === "InvalidStateError" ? "This passkey is already registered on this device."
        : ((err && err.message) || "Passkey registration failed.");
      setText("passkeysActionMsg", msg);
      return false;
    } finally {
      if (btn) { btn.disabled = false; btn.setAttribute("aria-busy", "false"); }
    }
  }

  function init(opts) {
    const cfg = opts || {};
    if (typeof cfg.apiFetch === "function") state.apiFetch = cfg.apiFetch;
    if (typeof cfg.onUnlocked === "function") state.onUnlocked = cfg.onUnlocked;
    if (cfg.mode) state.mode = cfg.mode;
    if (!state.bound) {
      state.bound = true;
      const unlockBtn = $("unlockPasskeyBtn"), regBtn = $("passkeyRegisterBtn"), nameInput = $("passkeyRegisterName");
      if (unlockBtn) unlockBtn.addEventListener("click", () => { authenticate(); });
      if (regBtn) regBtn.addEventListener("click", () => { registerPasskey(); });
      if (nameInput) nameInput.addEventListener("keydown", (ev) => { if (ev.key === "Enter") { ev.preventDefault(); registerPasskey(); } });
    }
    detectCapabilities();
    return globalScope.NetUtilsPasskeys;
  }

  globalScope.NetUtilsPasskeys = { init, applyStatusPayload, loadPasskeys, authenticate, registerPasskey, isWebAuthnSupported, clearRendered };
})(typeof window !== "undefined" ? window : globalThis);
