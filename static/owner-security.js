/* Owner-only browser ceremonies. Credentials and recovery codes never enter storage. */
(() => {
  "use strict";
  const $ = selector => document.querySelector(selector);
  const dialog = $("#owner-security-dialog");
  if (!dialog) return;
  const message = $("#owner-security-status"), signinOptions = $("#owner-signin-options");
  let busy = false, currentCodes = [], passkeysConfigured = false, epoch = 0;
  const owner = () => typeof currentRole !== "undefined" && currentRole === "owner";
  const current = generation => owner() && generation === portalGeneration && dialog.open;
  const say = (text, error = false) => { message.textContent = text; message.dataset.state = error ? "error" : "info"; };
  const errorCopy = code => ({
    owner_reauthentication_required: "Confirm your current password, then try again.",
    passkeys_not_configured: "Passkeys need the portal's public HTTPS origin and RP domain configured by its operator.",
    passkey_limit: "Up to ten passkeys can be registered. Remove an unused one first.",
    credentials_invalid: "The owner identity or authentication proof was not accepted. Start again.",
    too_many_attempts: "Too many authentication attempts. Try again after the rate-limit window.",
    owner_session_limit: "The owner session limit was reached. Revoke an unused session first.",
    authentication_required: "Your session ended. Sign in again."
  })[code] || "The security action could not be completed. Refresh and try again.";
  async function api(path, method = "GET", body) {
    const response = await fetch(path, { method, cache: "no-store", credentials: "same-origin",
      headers: { ...(method !== "GET" ? { "x-csrf-token": csrfToken } : {}), ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    const data = response.status === 204 ? null : await response.json();
    if (!response.ok) throw new Error(data?.error || "owner_security_unavailable");
    return data;
  }
  function clearSecrets() {
    epoch++; busy = false; currentCodes = [];
    for (const button of dialog.querySelectorAll("button")) button.disabled = false;
    $("#owner-recovery-codes").textContent = "";
    $("#owner-passkey-list").replaceChildren();
    $("#owner-session-list").replaceChildren();
    $("#owner-recovery-count").textContent = "";
    message.textContent = "";
    $("#owner-recovery-disclosure").hidden = true;
    $("#owner-security-reauth").reset();
    $("#owner-recovery-login").reset();
  }
  function encode(buffer) {
    let text = ""; for (const byte of new Uint8Array(buffer)) text += String.fromCharCode(byte);
    return btoa(text).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
  }
  function decode(value) {
    const text = atob(value.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - value.length % 4) % 4));
    return Uint8Array.from(text, character => character.charCodeAt(0));
  }
  function options(value, registering) {
    const result = structuredClone(value.publicKey);
    result.challenge = decode(result.challenge);
    if (registering) result.user.id = decode(result.user.id);
    for (const key of ["allowCredentials", "excludeCredentials"]) if (result[key]) result[key] = result[key].map(item => ({ ...item, id: decode(item.id) }));
    return { publicKey: result };
  }
  function credentialJson(credential) {
    const response = { clientDataJSON: encode(credential.response.clientDataJSON) };
    for (const key of ["attestationObject", "authenticatorData", "signature", "userHandle"]) {
      if (key in credential.response) response[key] = credential.response[key] ? encode(credential.response[key]) : null;
    }
    if (credential.response.getTransports) response.transports = credential.response.getTransports();
    return { id: credential.id, rawId: encode(credential.rawId), type: credential.type, response,
      clientExtensionResults: credential.getClientExtensionResults() };
  }
  function item(title, detail, action, callback) {
    const li = document.createElement("li"), copy = document.createElement("div"), name = document.createElement("strong"), note = document.createElement("small"), button = document.createElement("button");
    name.textContent = title; note.textContent = detail; copy.append(name, note);
    button.type = "button"; button.className = "secondary-button"; button.textContent = action;
    button.addEventListener("click", callback); li.append(copy, button); return li;
  }
  async function refresh() {
    const generation = portalGeneration, requestEpoch = epoch;
    if (!current(generation)) return;
    const state = await api("/api/owner/security");
    if (!current(generation) || requestEpoch !== epoch) return;
    passkeysConfigured = state.passkeys_configured;
    $("#owner-security-reauth-copy").textContent = state.recently_authenticated ? "Sensitive changes are authorized for five minutes after authentication." : "Confirm your password before managing owner access.";
    $("#owner-passkeys-copy").textContent = passkeysConfigured ? "Use your device unlock or security key. Password sign-in remains available." : "Passkeys are not configured. Set OWNER_WEBAUTHN_ORIGIN and OWNER_WEBAUTHN_RP_ID for this deployment. Password sign-in remains available.";
    $("#owner-passkey-register").hidden = !passkeysConfigured;
    $("#owner-recovery-count").textContent = state.recovery_codes_remaining + " unused recovery codes.";
    const keys = $("#owner-passkey-list"), sessions = $("#owner-session-list"); keys.replaceChildren(); sessions.replaceChildren();
    for (const key of state.passkeys) keys.append(item(key.name, key.last_used_at ? "Last used " + new Date(key.last_used_at * 1000).toLocaleString() : "Not used yet", "Remove", () => action(async () => {
      if (!confirm("Remove this passkey and revoke portal sessions created with it?")) return;
      await api("/api/owner/security/passkeys/" + encodeURIComponent(key.id), "DELETE");
      say("Passkey removed. Password sign-in remains available."); await refresh();
    })));
    for (const session of state.sessions) sessions.append(item(session.current ? "This browser" : session.device, "Signed in with " + session.method + " · Last active " + new Date(session.last_seen_at * 1000).toLocaleString(), session.current ? "Sign out here" : "Revoke", () => action(async () => {
      if (!confirm(session.current ? "End this portal session?" : "Revoke this portal session? VPN tunnels stay connected.")) return;
      await api("/api/owner/security/sessions/" + encodeURIComponent(session.id), "DELETE");
      if (session.current) { dialog.close(); await initializePortal(); } else { say("Portal session revoked."); await refresh(); }
    })));
  }
  async function action(run) {
    if (busy || !owner() || !dialog.open) return;
    const generation = portalGeneration, actionEpoch = epoch; busy = true;
    for (const button of dialog.querySelectorAll("button")) button.disabled = true;
    try { await run(); } catch (error) { if (current(generation) && actionEpoch === epoch) say(errorCopy(error.message), true); }
    finally { if (actionEpoch === epoch) { busy = false; for (const button of dialog.querySelectorAll("button")) button.disabled = false; } }
  }
  $("#open-owner-security").addEventListener("click", () => { if (!owner()) return; clearSecrets(); dialog.showModal(); say("Loading security settings…"); void action(async () => { await refresh(); say("Manage owner access. VPN client accounts are separate."); }); });
  $("#close-owner-security").addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", clearSecrets);
  $("#owner-security-refresh").addEventListener("click", () => void action(refresh));
  $("#owner-security-reauth").addEventListener("submit", event => {
    event.preventDefault(); const password = new FormData(event.currentTarget).get("password"); event.currentTarget.reset();
    void action(async () => { await api("/api/owner/security/reauth", "POST", { password }); await refresh(); say("Password confirmed for five minutes."); });
  });
  $("#owner-passkey-register").addEventListener("submit", event => {
    event.preventDefault(); const name = new FormData(event.currentTarget).get("name");
    void action(async () => {
      const generation = portalGeneration, ceremonyEpoch = epoch;
      const start = await api("/api/owner/security/passkeys/register/start", "POST", { name });
      if (!current(generation) || ceremonyEpoch !== epoch) return;
      const credential = await navigator.credentials.create(options(start.options, true));
      if (!credential || !current(generation) || ceremonyEpoch !== epoch) return;
      await api("/api/owner/security/passkeys/register/finish", "POST", { challenge_id: start.challenge_id, credential: credentialJson(credential) });
      if (!current(generation)) return;
      $("#owner-passkey-register").reset(); await refresh(); say("Passkey registered. Store recovery codes privately as a fallback.");
    });
  });
  $("#owner-generate-codes").addEventListener("click", () => void action(async () => {
    if (!confirm("Generate ten new recovery codes? All previous recovery codes will stop working.")) return;
    const generation = portalGeneration, disclosureEpoch = epoch;
    const result = await api("/api/owner/security/recovery-codes", "POST");
    if (!current(generation) || disclosureEpoch !== epoch) return;
    currentCodes = result.codes; $("#owner-recovery-codes").textContent = currentCodes.join("\n");
    $("#owner-recovery-disclosure").hidden = false; await refresh(); say("Recovery codes shown once. Save them privately before closing.");
  }));
  $("#owner-download-codes").addEventListener("click", () => {
    if (!owner() || !dialog.open || !currentCodes.length) return;
    const url = URL.createObjectURL(new Blob(["VPN Portal owner recovery codes\nKeep private. Each code works once.\n\n" + currentCodes.join("\n") + "\n"], { type: "text/plain" }));
    const link = document.createElement("a"); link.href = url; link.download = "vpn-portal-owner-recovery-codes.txt"; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  let signingIn = false;
  async function signin(run) {
    if (signingIn || currentRole) return;
    const generation = portalGeneration; signingIn = true;
    for (const control of $("#signin-form").querySelectorAll("input, button")) control.disabled = true;
    try { await run(generation); } catch (error) { if (generation === portalGeneration && !currentRole) setStatus(error.name === "NotAllowedError" ? "Passkey request cancelled or timed out. Password sign-in remains available." : errorCopy(error.message), "error"); }
    finally { signingIn = false; if (!currentRole) for (const control of $("#signin-form").querySelectorAll("input, button")) control.disabled = false; }
  }
  $("#owner-passkey-signin").addEventListener("click", () => void signin(async generation => {
    const identity = $("#signin-form [name=identity]").value;
    const start = await api("/api/owner/security/passkeys/login/start", "POST", { identity });
    if (generation !== portalGeneration || currentRole) return;
    const credential = await navigator.credentials.get(options(start.options, false));
    if (!credential || generation !== portalGeneration || currentRole) return;
    await api("/api/owner/security/passkeys/login/finish", "POST", { challenge_id: start.challenge_id, credential: credentialJson(credential) });
    if (generation === portalGeneration && !currentRole) await initializePortal();
  }));
  $("#owner-recovery-login").addEventListener("submit", event => {
    event.preventDefault(); const code = new FormData(event.currentTarget).get("code"); event.currentTarget.reset();
    void signin(async generation => { await api("/api/owner/security/recovery-login", "POST", { identity: $("#signin-form [name=identity]").value, code }); if (generation === portalGeneration && !currentRole) await initializePortal(); });
  });
  function lifecycle() {
    if (!owner() && dialog.open) dialog.close();
    if (!owner()) clearSecrets();
    signinOptions.hidden = !!currentRole || $("#signin-form").hidden;
    if (signinOptions.hidden) signinOptions.open = false;
    $("#owner-passkey-signin").hidden = !passkeysConfigured || !window.PublicKeyCredential || !window.isSecureContext;
  }
  new MutationObserver(lifecycle).observe(document.body, { attributes: true, attributeFilter: ["class"], subtree: false });
  new MutationObserver(lifecycle).observe($("#signin-form"), { attributes: true, attributeFilter: ["hidden"] });
  void fetch("/api/owner/security/options", { cache: "no-store" }).then(response => response.ok ? response.json() : null).then(result => { passkeysConfigured = !!result?.passkeys_configured; lifecycle(); }).catch(() => lifecycle());
})();
