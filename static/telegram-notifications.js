/* Owner-only Telegram setup. Tokens never enter browser state. */
(() => {
  "use strict";
  const $ = id => document.getElementById(id), panel = $("notifications-panel");
  if (!panel) return;
  const form = $("telegram-form");
  let epoch = 0, controller = null, busy = false, settings = null, pairing = null, matched = false;
  const owner = () => currentRole === "owner";
  const current = (generation, request) => owner() && !panel.hidden && generation === portalGeneration && request === epoch;
  const message = (text, error = false) => { $("telegram-status").textContent = text; $("telegram-status").dataset.state = error ? "error" : "info"; };
  const explain = code => ({
    telegram_token_not_configured: "Install the private bot-token file and restart the portal before connecting Telegram.",
    telegram_settings_unavailable: "Saved Telegram preferences could not be read. Refresh and retry.",
    telegram_settings_invalid: "Check the alert thresholds and connect a private chat before enabling alerts.",
    telegram_setup_required: "Connect your private chat and save settings before enabling alerts or sending a test.",
    telegram_pairing_waiting: "Tap Start using the current bot link, check the chat, then save settings.",
    telegram_pairing_rate_limited: "Wait briefly before checking the chat or creating another link.",
    telegram_webhook_in_use: "This bot already uses a webhook. Create a dedicated notification bot instead.",
    telegram_test_rate_limited: "Wait one minute before sending another test message.",
    telegram_rate_limited: "Telegram requested a pause. Delivery will retry after that pause.",
    telegram_bot_identity_invalid: "This token did not identify a valid Telegram bot. Check its private token file.",
    telegram_recipient_invalid: "The saved recipient is not a valid private chat. Connect your chat again.",
    telegram_delivery_rejected: "Telegram rejected the message. Check the token and whether the bot is blocked, then retry.",
    owner_reauthentication_required: "Confirm your current owner password below, then try again.",
    telegram_not_configured: "Install the private bot-token file and restart the portal before connecting Telegram.",
    telegram_unavailable: "Telegram could not be reached. Check the token and internet connection, then retry.",
    telegram_invalid: "Check the alert thresholds and connect a private Telegram chat before enabling alerts.",
    telegram_pairing_expired: "This link has expired. Select Connect Telegram to create a new link.",
    telegram_pairing_invalid: "The pairing is no longer available. Create a new Connect Telegram link.",
    telegram_webhook_active: "This bot is already using a webhook. Create a dedicated notification bot instead.",
    telegram_recipient_required: "Connect your private chat and save settings before sending a test.",
    telegram_test_cooldown: "Wait one minute before sending another test message.",
    telegram_config_conflict: "Settings changed in another session. Refresh and review them again.",
    telegram_settings_changed: "Settings changed in another session. Refresh and review them again.",
    credentials_invalid: "The owner password was not accepted.",
    too_many_attempts: "Too many attempts. Wait before retrying.",
    authentication_required: "Your session ended. Sign in again."
  })[code] || "Telegram setup could not be completed. Refresh and try again.";
  async function api(path, method = "GET", body, signal) {
    const response = await fetch(path, { method, cache: "no-store", credentials: "same-origin", signal,
      headers: { ...(method !== "GET" ? { "x-csrf-token": csrfToken || "" } : {}), ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    const data = response.status === 204 ? null : await response.json();
    if (!response.ok) throw new Error(data?.error || "telegram_unavailable");
    return data;
  }
  function controls(value) {
    busy = value;
    for (const element of panel.querySelectorAll("input,select,button")) element.disabled = value;
    if (!value) {
      $("telegram-pair").disabled = !settings?.token_configured;
      $("telegram-check-pair").disabled = !pairing || matched;
      $("telegram-test").disabled = !settings?.token_configured || !settings?.chat_id;
    }
  }
  function reset() {
    epoch++; controller?.abort(); controller = null; settings = null; pairing = null; matched = false;
    form.reset(); $("telegram-reauth").reset(); controls(false);
    $("telegram-pairing").hidden = true; $("telegram-start-link").removeAttribute("href");
    for (const id of ["telegram-token-state", "telegram-recipient", "telegram-delivery", "telegram-pairing-copy"]) $(id).textContent = "";
    $("telegram-bot-name").textContent = "Not connected"; message("Telegram settings have not been loaded.");
  }
  function render(data) {
    settings = data;
    $("telegram-enabled").checked = data.enabled;
    for (const [id, key] of [["router", "router_alerts"], ["storage", "storage_alerts"], ["certificate", "certificate_alerts"], ["expiry", "account_expiry_alerts"]]) $("telegram-" + id).checked = data[key];
    for (const [id, key] of [["storage-min", "storage_min_mib"], ["certificate-days", "certificate_days"], ["expiry-days", "account_expiry_days"], ["cooldown", "cooldown_minutes"]]) $("telegram-" + id).value = String(data[key]);
    $("telegram-bot-name").textContent = data.bot_username ? "@" + data.bot_username : "Bot identity is verified when you connect";
    $("telegram-token-state").textContent = data.token_configured ? "Private bot token is installed. It is never shown in the portal." : "Private bot token is not configured. Complete step 3 to connect.";
    $("telegram-recipient").textContent = data.chat_id ? "Saved private recipient: " + (data.recipient_username ? "@" + data.recipient_username + " · " : "") + data.chat_id : "No private recipient connected yet.";
    const when = Number.isSafeInteger(data.last_delivery_at) ? new Date(data.last_delivery_at * 1000).toLocaleString() : "—";
    const delivery = { sent: "Delivered", retrying: "Retry pending", failed: "Could not deliver" };
    $("telegram-delivery").textContent = `Last delivery: ${Object.hasOwn(delivery, data.last_delivery_status) ? delivery[data.last_delivery_status] : "None yet"} · ${when}. Pending: ${Number.isSafeInteger(data.pending_count) ? data.pending_count : 0}.`;
  }
  async function run(work, success) {
    if (!owner() || panel.hidden || busy) return;
    const generation = portalGeneration, request = ++epoch;
    controller?.abort(); controller = new AbortController(); controls(true);
    const valid = () => current(generation, request);
    try { await work(valid, controller.signal); if (valid() && success) message(success); }
    catch (error) { if (valid()) message(explain(error.message), true); }
    finally { if (owner() && generation === portalGeneration && request === epoch) { $("telegram-owner-password").value = ""; controls(false); } }
  }
  async function open() {
    await run(async (valid, signal) => {
      const data = await api("/api/notifications/telegram", "GET", undefined, signal);
      if (valid()) render(data);
    }, "Preferences loaded. Save after connecting a new recipient or changing alert rules.");
  }
  $("telegram-refresh").addEventListener("click", () => { void open(); });
  $("telegram-pair").addEventListener("click", () => {
    void run(async (valid, signal) => {
      const data = await api("/api/notifications/telegram/pair", "POST", {}, signal);
      if (!valid()) return;
      const url = new URL(data.start_url);
      if (url.origin !== "https://t.me" || !/^\/[A-Za-z0-9_]{5,32}$/u.test(url.pathname) || !url.searchParams.get("start")) throw new Error("telegram_unavailable");
      pairing = data; matched = false;
      $("telegram-start-link").href = url.href; $("telegram-pairing").hidden = false;
      $("telegram-bot-name").textContent = "@" + data.bot_username;
      $("telegram-pairing-copy").textContent = "Open this link, tap Start in Telegram, then check the chat here. Link expires " + new Date(data.expires_at * 1000).toLocaleTimeString() + ".";
    }, "Telegram link created. The recipient is not saved until you confirm it with Save settings.");
  });
  $("telegram-check-pair").addEventListener("click", () => {
    if (!pairing) return;
    void run(async (valid, signal) => {
      const data = await api("/api/notifications/telegram/pair/check", "POST", { pairing_id: pairing.pairing_id }, signal);
      if (!valid()) return;
      matched = data.status === "matched";
      $("telegram-pairing-copy").textContent = matched ? "Private chat found: " + (data.recipient_username ? "@" + data.recipient_username + " · " : "") + data.chat_id + ". Verify this is your account, then select Save settings to confirm." : "No matching Start message yet. Open the link above and tap Start, then check again.";
      message(matched ? "Private chat matched. Review the recipient above, then save settings." : "Waiting for your Start message.");
    });
  });
  form.addEventListener("submit", event => {
    event.preventDefault(); if (!form.reportValidity() || !settings) return;
    const payload = { revision: settings.revision, enabled: $("telegram-enabled").checked,
      router_alerts: $("telegram-router").checked, storage_alerts: $("telegram-storage").checked,
      certificate_alerts: $("telegram-certificate").checked, account_expiry_alerts: $("telegram-expiry").checked,
      storage_min_mib: Number($("telegram-storage-min").value), certificate_days: Number($("telegram-certificate-days").value),
      account_expiry_days: Number($("telegram-expiry-days").value), cooldown_minutes: Number($("telegram-cooldown").value),
      ...(matched && pairing ? { recipient_pairing_id: pairing.pairing_id } : {}) };
    void run(async (valid, signal) => {
      const data = await api("/api/notifications/telegram", "PUT", payload, signal);
      if (!valid()) return;
      render(data); pairing = null; matched = false; $("telegram-pairing").hidden = true; $("telegram-start-link").removeAttribute("href"); $("telegram-pairing-copy").textContent = "";
    }, "Telegram settings saved.");
  });
  $("telegram-test").addEventListener("click", () => { void run(async (_valid, signal) => { await api("/api/notifications/telegram/test", "POST", {}, signal); }, "Test message sent to your saved private Telegram chat."); });
  $("telegram-reauth").addEventListener("submit", event => {
    event.preventDefault(); const password = $("telegram-owner-password").value;
    void run(async (_valid, signal) => { await api("/api/owner/security/reauth", "POST", { password }, signal); }, "Owner confirmed for five minutes. Retry your Telegram action.");
  });
  const lifecycle = () => { if (!owner() || portalCard.hidden) reset(); };
  new MutationObserver(lifecycle).observe(document.body, { attributes: true, attributeFilter: ["class"] });
  new MutationObserver(lifecycle).observe(portalCard, { attributes: true, attributeFilter: ["hidden"] });
  new MutationObserver(() => { if (panel.hidden) reset(); }).observe(panel, { attributes: true, attributeFilter: ["hidden"] });
  globalThis.portalTelegram = { open, reset };
})();
