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
    owner_reauthentication_required: "Return to step 1 and confirm your current owner password, then retry your action.",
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
      $("telegram-copy-command").disabled = !pairing || matched || !$("telegram-start-command").value;
      $("telegram-test").disabled = !settings?.token_configured || !settings?.chat_id || Boolean(pairing);
      $("telegram-test-help").textContent = pairing
        ? "Finish checking the new chat and save settings in step 3 before sending a test. Refresh to discard this connection attempt."
        : settings?.token_configured && settings?.chat_id
        ? "This sends to the saved private recipient shown in step 2. Check that Telegram chat after sending. You can test even when automatic alerts are off."
        : "Connect your private chat and save settings in step 3 to enable the test.";
    }
  }
  function clearPairing() {
    pairing = null; matched = false;
    $("telegram-pairing").hidden = true; $("telegram-start-link").removeAttribute("href");
    $("telegram-start-command").value = ""; $("telegram-copy-command").disabled = true;
    $("telegram-pairing-copy").textContent = "";
  }
  function reset() {
    epoch++; controller?.abort(); controller = null; settings = null; pairing = null; matched = false;
    form.reset(); $("telegram-reauth").reset(); controls(false);
    clearPairing();
    for (const id of ["telegram-token-state", "telegram-recipient", "telegram-delivery", "telegram-pairing-copy", "telegram-confirmation-status"]) $(id).textContent = "";
    $("telegram-bot-name").textContent = "Not connected"; message("Telegram settings have not been loaded.");
  }
  function render(data) {
    settings = data;
    $("telegram-enabled").checked = data.enabled;
    for (const [id, key] of [["router", "router_alerts"], ["storage", "storage_alerts"], ["certificate", "certificate_alerts"], ["expiry", "account_expiry_alerts"]]) $("telegram-" + id).checked = data[key];
    for (const [id, key] of [["storage-min", "storage_min_mib"], ["certificate-days", "certificate_days"], ["expiry-days", "account_expiry_days"], ["cooldown", "cooldown_minutes"]]) $("telegram-" + id).value = String(data[key]);
    $("telegram-bot-name").textContent = data.bot_username ? "@" + data.bot_username : "Bot identity is verified when you connect";
    $("telegram-token-state").textContent = data.token_configured ? "Private bot token is installed. It is never shown in the portal." : "Private bot token is not configured. Open the bot setup instructions below before connecting.";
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
    catch (error) { if (valid()) {
      if (["telegram_pairing_expired", "telegram_pairing_invalid"].includes(error.message)) clearPairing();
      if (error.message === "owner_reauthentication_required") {
        $("telegram-confirmation-status").textContent = "Confirm your password again to continue. Your previous action has not been retried.";
        $("telegram-owner-password").disabled = false; $("telegram-owner-password").focus();
      }
      message(explain(error.message), true);
    } }
    finally { if (owner() && generation === portalGeneration && request === epoch) { $("telegram-owner-password").value = ""; controls(false); } }
  }
  async function open() {
    await run(async (valid, signal) => {
      clearPairing();
      const data = await api("/api/notifications/telegram", "GET", undefined, signal);
      if (valid()) render(data);
    }, "Preferences loaded. Save after connecting a new recipient or changing alert rules.");
  }
  $("telegram-refresh").addEventListener("click", () => { void open(); });
  $("telegram-pair").addEventListener("click", () => {
    void run(async (valid, signal) => {
      clearPairing();
      const data = await api("/api/notifications/telegram/pair", "POST", {}, signal);
      if (!valid()) return;
      const url = new URL(data.start_url);
      const code = url.searchParams.get("start");
      if (url.origin !== "https://t.me" || url.username || url.password || url.hash ||
          !/^\/[A-Za-z0-9_]{5,32}$/u.test(url.pathname) || url.pathname !== "/" + data.bot_username ||
          Array.from(url.searchParams.keys()).length !== 1 || !/^[a-f0-9]{32}$/u.test(code || "") ||
          !Number.isSafeInteger(data.expires_at)) throw new Error("telegram_unavailable");
      pairing = data; matched = false;
      $("telegram-start-command").value = "/start " + code;
      $("telegram-start-link").href = url.href; $("telegram-pairing").hidden = false;
      $("telegram-bot-name").textContent = "@" + data.bot_username;
      $("telegram-pairing-copy").textContent = "Tap Start using this link, or copy and send the complete command below in the bot's private chat. A plain /start cannot connect your account. The bot does not reply during pairing; return here and check the chat. This command expires " + new Date(data.expires_at * 1000).toLocaleTimeString() + ".";
    }, "Telegram link created. The recipient is not saved until you confirm it with Save settings.");
  });
  $("telegram-copy-command").addEventListener("click", () => {
    if (!owner() || panel.hidden || busy || !pairing || matched || !$("telegram-start-command").value) return;
    const generation = portalGeneration, request = epoch, id = pairing.pairing_id, command = $("telegram-start-command").value;
    const valid = () => current(generation, request) && pairing?.pairing_id === id;
    void (async () => {
      try {
        if (!globalThis.navigator?.clipboard?.writeText) throw new Error("clipboard_unavailable");
        await navigator.clipboard.writeText(command);
        if (valid()) message("Command copied. Paste and send it in the bot's private chat, then return here and select Check chat. The bot will not reply during pairing.");
      } catch {
        if (valid()) { $("telegram-start-command").focus(); $("telegram-start-command").select(); message("Copy is unavailable. Copy the complete selected command manually, send it to the bot, then select Check chat."); }
      }
    })();
  });
  $("telegram-check-pair").addEventListener("click", () => {
    if (!pairing) return;
    void run(async (valid, signal) => {
      const data = await api("/api/notifications/telegram/pair/check", "POST", { pairing_id: pairing.pairing_id }, signal);
      if (!valid()) return;
      matched = data.status === "matched";
      $("telegram-pairing-copy").textContent = matched ? "Private chat found: " + (data.recipient_username ? "@" + data.recipient_username + " · " : "") + data.chat_id + ". Verify this is your account, then select Save settings to confirm." : "No matching connection command yet. Telegram Web may send only /start. Copy and send the complete /start command below, including its code, then check again. The bot does not reply during pairing.";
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
      render(data); clearPairing();
    }, "Telegram settings saved.");
  });
  $("telegram-test").addEventListener("click", () => {
    if (!settings?.token_configured || !settings?.chat_id || pairing) return;
    void run(async (_valid, signal) => { await api("/api/notifications/telegram/test", "POST", {}, signal); }, "Test message sent to your saved private Telegram chat.");
  });
  $("telegram-reauth").addEventListener("submit", event => {
    event.preventDefault(); const password = $("telegram-owner-password").value;
    void run(async (valid, signal) => {
      $("telegram-confirmation-status").textContent = "";
      await api("/api/owner/security/reauth", "POST", { password }, signal);
      if (valid()) $("telegram-confirmation-status").textContent = "Password confirmed. Continue to step 2, or step 4 if your chat and settings are already saved. You may be asked to confirm again after five minutes.";
    }, "Owner confirmed for five minutes. Continue with the numbered steps below.");
  });
  const lifecycle = () => { if (!owner() || portalCard.hidden) reset(); };
  new MutationObserver(lifecycle).observe(document.body, { attributes: true, attributeFilter: ["class"] });
  new MutationObserver(lifecycle).observe(portalCard, { attributes: true, attributeFilter: ["hidden"] });
  new MutationObserver(() => { if (panel.hidden) reset(); }).observe(panel, { attributes: true, attributeFilter: ["hidden"] });
  globalThis.portalTelegram = { open, reset };
})();
