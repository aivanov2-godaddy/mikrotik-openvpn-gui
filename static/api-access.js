/* Owner-only API token management. Full tokens live only in this page's disclosure. */
(() => {
  "use strict";
  const $ = id => document.getElementById(id), panel = $("api-panel");
  if (!panel) return;
  let epoch = 0, controller = null, busy = false, settings = null;
  const owner = () => currentRole === "owner";
  const current = (generation, request) => owner() && !panel.hidden && generation === portalGeneration && request === epoch;
  const say = (text, error = false) => { $("api-status").textContent = text; $("api-status").dataset.state = error ? "error" : "info"; };
  const errorCopy = code => ({
    owner_reauthentication_required: "Confirm your current owner password in step 1, then retry your action.",
    credentials_invalid: "The owner password was not accepted.",
    api_token_invalid: "Check the token name, expiry and selected permissions.",
    api_token_name_invalid: "Enter a token name between 1 and 64 characters without control characters.",
    api_token_expiry_invalid: "Choose No Expire or an expiry between 1 and 365 days.",
    api_token_scopes_invalid: "Choose at least one of the available permissions.",
    api_token_limit: "The token limit was reached. Revoke an unused token before creating another.",
    api_token_limit_reached: "The token limit was reached. Revoke an unused token before creating another.",
    api_token_not_found: "This token is no longer available. Refresh the list.",
    api_tokens_unavailable: "API token storage is unavailable. Try again shortly.",
    api_unavailable: "API token storage is unavailable. Try again shortly.",
    too_many_attempts: "Too many confirmation attempts. Wait before retrying.",
    authentication_required: "Your session ended. Sign in again.",
    owner_access_required: "Owner access ended. Sign in as the owner again.",
    csrf_token_invalid: "Refresh your session before retrying this action.",
  })[code] || "The API action could not be completed. Refresh and try again.";
  function clearToken() {
    $("api-new-token").value = "";
    $("api-token-disclosure").hidden = true;
  }
  function controls(value) {
    busy = value;
    for (const control of panel.querySelectorAll("input,select,button,textarea")) control.disabled = value;
    if (!value) $("api-generate").disabled = !settings;
  }
  function reset() {
    epoch++; controller?.abort(); controller = null; settings = null;
    clearToken(); $("api-reauth").reset(); $("api-create").reset();
    $("api-scopes").replaceChildren(); $("api-token-list").replaceChildren();
    $("api-rate-copy").textContent = ""; controls(false);
    say("API tokens have not been loaded.");
  }
  async function api(path, method = "GET", body, signal) {
    const response = await fetch(path, { method, cache: "no-store", credentials: "same-origin", signal,
      headers: { ...(method !== "GET" ? { "x-csrf-token": csrfToken || "" } : {}), ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    const data = response.status === 204 ? null : await response.json();
    if (!response.ok) throw new Error(data?.error || "api_tokens_unavailable");
    return data;
  }
  async function run(work, success) {
    if (!owner() || panel.hidden || busy) return;
    const generation = portalGeneration, request = ++epoch;
    controller?.abort(); controller = new AbortController(); clearToken(); controls(true);
    const valid = () => current(generation, request);
    try { await work(valid, controller.signal); if (valid() && success) say(success); }
    catch (error) {
      if (valid()) {
        if (["authentication_required", "owner_access_required"].includes(error.message)) reset();
        say(errorCopy(error.message), true);
        if (error.message === "owner_reauthentication_required") {
          $("api-owner-password").disabled = false; $("api-owner-password").focus();
        }
      }
    } finally {
      if (current(generation, request)) { $("api-owner-password").value = ""; controls(false); }
    }
  }
  function element(tag, text, className) {
    const item = document.createElement(tag);
    if (text !== undefined) item.textContent = text;
    if (className) item.className = className;
    return item;
  }
  const date = value => Number.isSafeInteger(value) ? new Date(value * 1000).toLocaleString() : "—";
  function renderTokens() {
    const list = $("api-token-list"); list.replaceChildren();
    if (!settings.tokens.length) { list.append(element("p", "No API tokens yet. Generate one above to connect your first integration.")); return; }
    for (const entry of settings.tokens) {
      const card = element("article", undefined, "api-token-card"), heading = element("div", undefined, "api-token-heading");
      heading.append(element("h4", entry.name));
      const revoked = entry.revoked_at != null, expired = entry.expires_at !== null && entry.expires_at <= Date.now() / 1000;
      heading.append(element("span", revoked ? "Revoked" : expired ? "Expired" : "Active", "group-badge")); card.append(heading);
      card.append(element("p", "Prefix: " + entry.prefix, "api-token-meta"));
      card.append(element("p", "Permissions: " + entry.scopes.join(", ")));
      card.append(element("p", "Created " + date(entry.created_at) + " · " + (entry.expires_at === null ? "No Expire" : "Expires " + date(entry.expires_at)), "api-token-meta"));
      card.append(element("p", "Last used: " + (entry.last_used_at === null ? "Never" : date(entry.last_used_at)) + " · Requests: " + (Number.isSafeInteger(entry.request_count) ? entry.request_count.toLocaleString() : "Unavailable"), "api-token-meta"));
      if (!revoked) {
        const revoke = element("button", "Revoke token", "delete-button"); revoke.type = "button";
        revoke.addEventListener("click", () => {
          if (!owner() || panel.hidden || busy || !confirm("Revoke this API token? Its integrations will lose access. A replacement token can be generated.")) return;
          void run(async (valid, signal) => {
            await api("/api/owner/api-tokens/" + encodeURIComponent(entry.id), "DELETE", undefined, signal);
            if (!valid()) return;
            settings.tokens = settings.tokens.map(token => token.id === entry.id ? { ...token, revoked_at: Math.floor(Date.now() / 1000) } : token);
            renderTokens();
            try {
              const data = await api("/api/owner/api-tokens", "GET", undefined, signal);
              if (valid()) { render(data); say("API token revoked."); }
            } catch (error) {
              if (valid()) {
                if (["authentication_required", "owner_access_required"].includes(error.message)) {
                  reset(); say("API token revoked. Owner access ended; sign in again.", true);
                } else say("API token revoked. The refreshed list is unavailable; select Refresh tokens to reload it.", true);
              }
            }
          });
        });
        card.append(revoke);
      }
      list.append(card);
    }
  }
  function render(data) {
    if (!Array.isArray(data?.tokens) || !Array.isArray(data?.scopes)) throw new Error("api_tokens_unavailable");
    settings = data;
    const scopes = $("api-scopes"); scopes.replaceChildren();
    for (const scope of data.scopes) {
      const label = element("label", undefined, "api-scope"), checkbox = element("input"), copy = element("span");
      checkbox.type = "checkbox"; checkbox.value = scope.id;
      copy.append(element("strong", scope.label), element("small", scope.description)); label.append(checkbox, copy); scopes.append(label);
    }
    $("api-rate-copy").textContent = "Each token is limited to " + data.rate_limit_per_minute + " requests per minute. Choose an expiry up to " + data.max_expires_in_days + " days or No Expire. Up to " + data.max_active_tokens + " active tokens can be issued, including tokens without expiry.";
    renderTokens();
  }
  async function open() {
    await run(async (valid, signal) => {
      const data = await api("/api/owner/api-tokens", "GET", undefined, signal);
      if (valid()) render(data);
    }, "Create scoped tokens for your integrations. Confirm your password before generating or revoking a token.");
  }
  $("api-refresh").addEventListener("click", () => { void open(); });
  $("api-create").addEventListener("submit", event => {
    event.preventDefault();
    if (!owner() || panel.hidden || busy || !settings || !$("api-create").reportValidity()) return;
    const scopes = Array.from($("api-scopes").querySelectorAll("input")).filter(item => item.checked).map(item => item.value);
    if (!scopes.length) { say("Choose at least one permission for this token.", true); return; }
    const payload = { name: $("api-token-name").value.trim(), scopes, expires_in_days: Number($("api-token-days").value) };
    void run(async (valid, signal) => {
      const data = await api("/api/owner/api-tokens", "POST", payload, signal);
      if (!valid()) return;
      if (typeof data?.token !== "string" || data.token.length > 512 || !data.entry?.id) throw new Error("api_tokens_unavailable");
      settings.tokens = [data.entry, ...settings.tokens]; renderTokens();
      $("api-create").reset();
      $("api-new-token").value = data.token; $("api-token-disclosure").hidden = false;
      $("api-new-token").disabled = false;
      $("api-new-token").focus();
    }, "Token generated and shown once below. Save it privately now.");
  });
  $("api-reauth").addEventListener("submit", event => {
    event.preventDefault();
    const password = $("api-owner-password").value;
    void run(async (_valid, signal) => { await api("/api/owner/security/reauth", "POST", { password }, signal); }, "Password confirmed for five minutes. Generate or revoke your token now.");
  });
  $("api-clear-token").addEventListener("click", () => { clearToken(); });
  $("api-copy-token").addEventListener("click", () => {
    if (!owner() || panel.hidden || busy || $("api-token-disclosure").hidden || !$("api-new-token").value) return;
    const generation = portalGeneration, request = epoch, value = $("api-new-token").value;
    const valid = () => current(generation, request) && $("api-new-token").value === value;
    void (async () => {
      try {
        if (!globalThis.navigator?.clipboard?.writeText) throw new Error("clipboard_unavailable");
        await navigator.clipboard.writeText(value);
        if (valid()) say("Token copied. Store it privately; clearing this page does not clear your clipboard.");
      } catch {
        if (valid()) { $("api-new-token").focus(); $("api-new-token").select(); say("Copy is unavailable. Copy the selected token manually and store it privately."); }
      }
    })();
  });
  const origin = globalThis.location?.origin || "https://your-portal.example";
  $("api-base-url").textContent = origin + "/api/v1";
  $("api-example").textContent = 'curl --fail-with-body \\\n  --header "Authorization: Bearer $PORTAL_API_TOKEN" \\\n  "' + origin + '/api/v1/info"';
  const lifecycle = () => { if (!owner() || portalCard.hidden) reset(); };
  new MutationObserver(lifecycle).observe(document.body, { attributes: true, attributeFilter: ["class"] });
  new MutationObserver(lifecycle).observe(portalCard, { attributes: true, attributeFilter: ["hidden"] });
  new MutationObserver(() => { if (panel.hidden) reset(); }).observe(panel, { attributes: true, attributeFilter: ["hidden"] });
  globalThis.portalApi = { open, reset };
})();
