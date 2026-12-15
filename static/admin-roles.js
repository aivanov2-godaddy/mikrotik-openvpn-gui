/* Owner-managed staff accounts. Passwords remain only in the open form. */
(() => {
  "use strict";
  const $ = selector => document.querySelector(selector);
  const dialog = $("#administrators-dialog");
  if (!dialog) return;
  const form = $("#administrator-form"), list = $("#administrator-list"), status = $("#administrator-status");
  const field = name => $("#administrator-" + name);
  let epoch = 0, actionSerial = 0, busy = false, accounts = [];
  const owner = () => currentRole === "owner";
  const current = (generation, request) => owner() && dialog.open && generation === portalGeneration && request === epoch;
  const message = (text, error = false) => { status.textContent = text; status.dataset.state = error ? "error" : "info"; };
  const copy = code => ({
    owner_reauthentication_required: "Confirm your current owner password above, then save again.",
    administrator_identity_reserved: "That email already belongs to an owner, administrator or VPN user.",
    administrator_invalid: "Use a valid email address and choose Viewer or Operator.",
    administrator_limit: "Up to 50 staff accounts are supported. Delete an unused account first.",
    passwords_do_not_match: "The new passwords do not match.",
    password_length_invalid: "Use a password of 12–128 characters without control characters.",
    credentials_invalid: "The owner password was not accepted.",
    too_many_attempts: "Too many attempts. Try again after the rate-limit window.",
    authentication_required: "Your session ended. Sign in again."
  })[code] || "The administrator action could not be completed. Refresh and try again.";
  async function api(path, method = "GET", body) {
    const response = await fetch(path, { method, cache: "no-store", credentials: "same-origin",
      headers: { ...(method !== "GET" ? { "x-csrf-token": csrfToken } : {}), ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    const data = response.status === 204 || response.status === 201 ? null : await response.json();
    if (!response.ok) throw new Error(data?.error || "administrators_unavailable");
    return data;
  }
  function controls(value) {
    busy = value;
    for (const element of dialog.querySelectorAll("input,select,button")) element.disabled = value;
  }
  function clearForm() {
    form.reset(); field("id").value = ""; field("email").readOnly = false;
    field("password").required = true; field("confirmation").required = true;
    field("enabled").checked = true; $("#administrator-delete").hidden = true;
    $("#administrator-form-title").textContent = "Add administrator";
  }
  function reset() {
    epoch++; actionSerial++; busy = false; accounts = []; clearForm(); controls(false);
    $("#administrator-reauth").reset(); list.replaceChildren(); message("");
    if (dialog.open) dialog.close();
  }
  function render() {
    list.replaceChildren();
    for (const account of accounts) {
      const item = document.createElement("li"), label = document.createElement("span"), edit = document.createElement("button");
      label.textContent = `${account.email} · ${account.role === "operator" ? "Operator" : "Viewer"} · ${account.enabled ? "Enabled" : "Disabled"}`;
      edit.type = "button"; edit.className = "secondary-button"; edit.textContent = "Edit";
      edit.addEventListener("click", () => {
        if (!owner() || busy) return;
        clearForm(); field("id").value = account.id; field("email").value = account.email; field("email").readOnly = true;
        field("role").value = account.role; field("enabled").checked = account.enabled;
        field("password").required = false; field("confirmation").required = false;
        $("#administrator-delete").hidden = false; $("#administrator-form-title").textContent = "Edit administrator";
        field("role").focus();
      });
      item.append(label, edit); list.append(item);
    }
    if (!accounts.length) { const item = document.createElement("li"); item.textContent = "No staff administrators. Only the owner has management access."; list.append(item); }
  }
  async function refresh() {
    const generation = portalGeneration, request = ++epoch;
    if (!owner() || !dialog.open) return;
    message("Reading administrators…");
    try { const data = await api("/api/administrators"); if (!current(generation, request)) return; accounts = data; render(); message("Staff sign in with their email. Saving changes ends their existing portal sessions."); }
    catch (error) { if (current(generation, request)) { accounts = []; list.replaceChildren(); message(copy(error.message), true); } }
  }
  async function change(path, method, body, success) {
    if (!owner() || busy || !dialog.open) return;
    const generation = portalGeneration, request = ++epoch, action = ++actionSerial;
    controls(true);
    try {
      await api(path, method, body);
      if (!current(generation, request)) return;
      clearForm(); await refresh();
      if (owner() && generation === portalGeneration && dialog.open && action === actionSerial) message(success);
    } catch (error) { if (current(generation, request)) message(copy(error.message), true); }
    finally {
      // Always erase secrets after submitting, including rejected requests.
      if (owner() && generation === portalGeneration && dialog.open && action === actionSerial) {
        field("password").value = ""; field("confirmation").value = ""; controls(false);
      }
    }
  }
  $("#open-administrators").addEventListener("click", () => { if (!owner()) return; reset(); dialog.showModal(); void refresh(); });
  $("#close-administrators").addEventListener("click", reset);
  $("#administrator-new").addEventListener("click", () => { if (owner() && !busy) clearForm(); });
  $("#administrator-refresh").addEventListener("click", () => { if (!busy) void refresh(); });
  dialog.addEventListener("close", reset);
  dialog.addEventListener("cancel", event => { if (busy) event.preventDefault(); });
  form.addEventListener("submit", event => {
    event.preventDefault(); if (!owner() || busy || !form.reportValidity()) return;
    const id = field("id").value, password = field("password").value, confirmation = field("confirmation").value;
    const payload = { role: field("role").value, ...(id ? { enabled: field("enabled").checked } : { email: field("email").value }) };
    if (!id || password || confirmation) { payload.password = password; payload.password_confirmation = confirmation; }
    void change("/api/administrators" + (id ? "/" + encodeURIComponent(id) : ""), id ? "PUT" : "POST", payload, id ? "Administrator updated. Existing sessions have ended." : "Administrator created. Share the password privately.");
  });
  $("#administrator-delete").addEventListener("click", () => {
    const id = field("id").value;
    if (!owner() || busy || !id || !window.confirm(`Delete administrator ${field("email").value}? Their portal sessions will end.`)) return;
    void change("/api/administrators/" + encodeURIComponent(id), "DELETE", undefined, "Administrator deleted and portal sessions ended.");
  });
  $("#administrator-reauth").addEventListener("submit", async event => {
    event.preventDefault(); if (!owner() || busy) return;
    const generation = portalGeneration, request = ++epoch, action = ++actionSerial;
    controls(true);
    try { await api("/api/owner/security/reauth", "POST", { password: field("owner-password").value }); if (current(generation, request)) message("Owner confirmed. You can manage administrators for five minutes."); }
    catch (error) { if (current(generation, request)) message(copy(error.message), true); }
    finally { if (owner() && generation === portalGeneration && dialog.open && action === actionSerial) { field("owner-password").value = ""; controls(false); } }
  });
  const lifecycle = () => { if (!owner() || portalCard.hidden) reset(); };
  new MutationObserver(lifecycle).observe(document.body, { attributes: true, attributeFilter: ["class"] });
  new MutationObserver(lifecycle).observe(portalCard, { attributes: true, attributeFilter: ["hidden"] });
  globalThis.portalAdministrators = { reset };
})();
