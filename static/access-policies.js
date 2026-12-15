/* Owner-only access-policy UI. All asynchronous results are bound to the current role/generation. */
(() => {
  "use strict";
  const form = document.querySelector("#policy-form");
  if (!form) return;
  const list = document.querySelector("#policy-list"), status = document.querySelector("#policy-status");
  const fields = Object.fromEntries(["id", "name", "base", "upload", "download", "session"].map(key => [key, document.querySelector("#policy-" + key)]));
  let policies = [], requestId = 0, available = false, busy = false;
  const errors = {
    access_policy_invalid: "Use a name, an existing base profile, and positive whole-number limits. Leave limits empty for unlimited.",
    access_policy_name_exists: "That policy name already exists, or its pending operation must be retried using Edit.",
    access_policy_in_use: "This policy is still assigned to a PPP user or a server default. Reassign them before deleting it.",
    access_policy_usage_unverified: "The router could not confirm that this profile is unused. It has not been deleted.",
    access_policy_scripted_base_unsupported: "This base profile uses connection scripts. Use a base without on-up/on-down scripts; scripts are never copied.",
    access_policy_base_invalid: "Choose an available base PPP profile.",
    access_policy_routeros_mismatch: "The router profile no longer matches this portal's ownership marker. No change was made to it.",
    access_policy_write_unverified: "The router change could not be verified. The policy remains pending; refresh, then use Edit and save to reconcile it.",
  };
  const current = generation => ["owner", "operator", "viewer"].includes(currentRole) && generation === portalGeneration;
  function message(text) { status.textContent = text; }
  function controls() { for (const element of form.querySelectorAll("input,select,button")) element.disabled = currentRole !== "owner" || busy || !available; }
  function clearForm() { form.reset(); fields.id.value = ""; }
  function cell(text) { const td = document.createElement("td"); td.textContent = text; return td; }
  function render() {
    list.replaceChildren();
    for (const policy of policies) {
      const row = document.createElement("tr");
      row.append(cell(policy.name), cell(`${policy.upload_mbps ?? "Unlimited"} / ${policy.download_mbps ?? "Unlimited"}`), cell(policy.session_minutes ? `${policy.session_minutes} minutes` : "Unlimited"), cell(policy.status));
      const actions = document.createElement("td");
      for (const [label, fn] of [["Edit", () => edit(policy)], ["Delete", () => remove(policy)]]) {
        const button = document.createElement("button"); button.type = "button"; button.className = "secondary-button";
        button.textContent = label; button.disabled = currentRole !== "owner" || busy || !available; button.addEventListener("click", fn); actions.append(button);
      }
      row.append(actions); list.append(row);
      const detail = document.createElement("tr"), td = cell(`Router profile: ${policy.profile_name} · Base: ${policy.base_profile}`);
      td.colSpan = 5; td.className = "policy-detail"; detail.append(td); list.append(detail);
    }
    if (!policies.length) { const row = document.createElement("tr"), td = cell("No policies created. Choose a template or enter your own limits."); td.colSpan = 5; row.append(td); list.append(row); }
  }
  async function responseData(response) {
    const data = response.status === 204 ? {} : await response.json();
    if (!response.ok) throw new Error(data.error || "access_policy_unavailable");
    return data;
  }
  async function open() {
    const generation = portalGeneration, id = ++requestId;
    if (!current(generation)) return;
    form.hidden = currentRole !== "owner";
    document.querySelector(".policy-presets").hidden = currentRole !== "owner";
    message("Reading policies and base profiles…");
    try {
      const response = await fetch("/api/access-policies", { cache: "no-store" });
      if (!current(generation) || id !== requestId) return;
      const data = await responseData(response);
      if (!current(generation) || id !== requestId) return;
      policies = Array.isArray(data.policies) ? data.policies : []; available = data.routeros_available === true;
      const previous = fields.base.value; fields.base.replaceChildren();
      const prompt = document.createElement("option"); prompt.value = ""; prompt.textContent = "Choose an existing working profile…"; fields.base.append(prompt);
      for (const name of data.base_profiles || []) { const option = document.createElement("option"); option.value = name; option.textContent = name; fields.base.append(option); }
      if ([...fields.base.options].some(option => option.value === previous)) fields.base.value = previous;
      controls(); render(); message(available ? "Assign a saved policy's router profile from VPN users → Edit. Limits apply on the next VPN connection; existing sessions are not disconnected." : "Router unavailable. Policies are read-only until their router state can be checked.");
    } catch (error) {
      if (!current(generation) || id !== requestId) return;
      available = false; controls(); list.replaceChildren(); message(errors[error.message] || "Policies are unavailable. Refresh and try again.");
    }
  }
  function edit(policy) {
    if (busy || currentRole !== "owner" || !available) return;
    fields.id.value = policy.id; fields.name.value = policy.name; fields.base.value = policy.base_profile;
    fields.upload.value = policy.upload_mbps ?? ""; fields.download.value = policy.download_mbps ?? ""; fields.session.value = policy.session_minutes ?? "";
    fields.name.focus(); message("Editing this shared policy changes limits for every user assigned to its router profile on their next connection.");
  }
  async function mutate(path, method, body) {
    const generation = portalGeneration;
    if (currentRole !== "owner" || !current(generation) || busy || !available) return;
    busy = true; controls(); render();
    try {
      const response = await fetch(path, { method, cache: "no-store", headers: { "content-type": "application/json", "x-csrf-token": csrfToken || "" }, ...(body ? { body: JSON.stringify(body) } : {}) });
      if (!current(generation)) return;
      await responseData(response);
      if (!current(generation)) return;
      clearForm(); await open();
    } catch (error) {
      if (current(generation)) { await open(); if (current(generation)) message(errors[error.message] || "The policy operation could not be completed. Refresh before retrying."); }
    } finally { if (current(generation)) { busy = false; controls(); render(); } }
  }
  async function remove(policy) {
    if (currentRole !== "owner" || busy || !available) return;
    if (!window.confirm(`Delete “${policy.name}”? Its owned router profile will be removed only if it is unused.`)) return;
    await mutate("/api/access-policies/" + encodeURIComponent(policy.id), "DELETE");
  }
  form.addEventListener("submit", event => {
    event.preventDefault();
    const number = field => field.value === "" ? null : Number(field.value);
    const body = { name: fields.name.value, base_profile: fields.base.value, upload_mbps: number(fields.upload), download_mbps: number(fields.download), session_minutes: number(fields.session) };
    void mutate("/api/access-policies" + (fields.id.value ? "/" + encodeURIComponent(fields.id.value) : ""), fields.id.value ? "PUT" : "POST", body);
  });
  document.querySelector("#policy-new").addEventListener("click", () => { if (!busy && currentRole === "owner") clearForm(); });
  document.querySelector("#policy-refresh").addEventListener("click", () => { if (!busy) void open(); });
  for (const button of document.querySelectorAll("[data-policy-template]")) button.addEventListener("click", () => {
    if (busy || currentRole !== "owner" || !available) return;
    clearForm(); const presets = { guest: ["Guest", 5, 20, 120], standard: ["Standard", 20, 100, null], unlimited: ["Unlimited", null, null, null] };
    const [name, up, down, duration] = presets[button.dataset.policyTemplate];
    fields.name.value = name; fields.upload.value = up ?? ""; fields.download.value = down ?? ""; fields.session.value = duration ?? "";
    message("Template filled only. Choose your existing base profile, review the limits and select Save policy to create it.");
  });
  window.portalPolicies = { open, label(profile) { const policy = policies.find(item => item.profile_name === profile); return policy ? policy.name + " · " + profile : profile; }, reset() { requestId++; policies = []; available = false; busy = false; clearForm(); list.replaceChildren(); fields.base.replaceChildren(); message(""); controls(); } };
})();
