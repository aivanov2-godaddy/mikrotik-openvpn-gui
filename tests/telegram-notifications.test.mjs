import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/telegram-notifications.js", import.meta.url), "utf8");
const flush = () => new Promise(resolve => setImmediate(resolve));
const settings = overrides => ({ revision: 12, enabled: false, token_configured: true,
  bot_username: "MikrotikPortal_bot", chat_id: "123456", recipient_username: "nullcx",
  router_alerts: true, storage_alerts: true, certificate_alerts: true, account_expiry_alerts: true,
  storage_min_mib: 128, certificate_days: 14, account_expiry_days: 7, cooldown_minutes: 60,
  last_delivery_at: null, last_delivery_status: null, pending_count: 0, ...overrides });
const pairing = overrides => ({ pairing_id: "session-bound-pair", start_url: "https://t.me/MikrotikPortal_bot?start=0123456789abcdef0123456789abcdef",
  bot_username: "MikrotikPortal_bot", expires_at: 1893456000, ...overrides });
const reply = (data, status = 200) => ({ status, ok: status >= 200 && status < 300, json: async () => data });

function node(tag = "div") {
  return {
    tagName: tag.toUpperCase(), textContent: "", dataset: {}, hidden: false, disabled: false,
    value: "", checked: false, href: undefined, children: [], listeners: new Map(),
    append(...children) { this.children.push(...children); },
    addEventListener(type, callback) { this.listeners.set(type, callback); },
    removeAttribute(key) { delete this[key]; },
    querySelectorAll(selector) {
      const tags = selector.split(",").map(item => item.trim().toUpperCase()), found = [];
      const visit = parent => { for (const child of parent.children) { if (tags.includes(child.tagName)) found.push(child); visit(child); } };
      visit(this); return found;
    },
    reset() { for (const field of this.querySelectorAll("input,select")) { field.value = ""; field.checked = false; } },
    reportValidity() { return true; },
    focus() { this.focused = true; }, select() { this.selected = true; },
    trigger(type = "click") { return this.listeners.get(type)?.({ preventDefault() {} }); },
    set innerHTML(_) { throw new Error("Notification content must stay text-only"); },
  };
}

function harness(role = "owner") {
  const nodes = new Map(), observers = [], calls = [];
  const inputs = new Set(["telegram-enabled", "telegram-router", "telegram-storage", "telegram-certificate", "telegram-expiry", "telegram-storage-min", "telegram-certificate-days", "telegram-expiry-days", "telegram-cooldown", "telegram-owner-password", "telegram-start-command"]);
  const buttons = new Set(["telegram-refresh", "telegram-pair", "telegram-check-pair", "telegram-test", "telegram-save", "telegram-reauth-submit", "telegram-copy-command"]);
  const get = id => { if (!nodes.has(id)) nodes.set(id, node(inputs.has(id) ? "input" : buttons.has(id) ? "button" : id === "telegram-form" || id === "telegram-reauth" ? "form" : "div")); return nodes.get(id); };
  const panel = get("notifications-panel");
  for (const id of inputs) (id === "telegram-owner-password" ? get("telegram-reauth") : get("telegram-form")).append(get(id));
  get("telegram-form").append(get("telegram-save")); get("telegram-reauth").append(get("telegram-reauth-submit"));
  panel.append(get("telegram-form"), get("telegram-reauth"));
  for (const id of ["telegram-refresh", "telegram-pair", "telegram-check-pair", "telegram-test"]) panel.append(get(id));
  get("telegram-pairing").hidden = true;
  const context = {
    currentRole: role, portalGeneration: 1, csrfToken: "fixture-csrf", portalCard: node(),
    AbortController, URL, Date, document: { getElementById: get, body: node() },
    MutationObserver: class { constructor(callback) { observers.push(callback); } observe() {} },
    fetch(path, options) { return new Promise(resolve => calls.push({ path, options, resolve })); },
    localStorage: new Proxy({}, { get() { throw new Error("Telegram setup must not access localStorage"); } }),
    sessionStorage: new Proxy({}, { get() { throw new Error("Telegram setup must not access sessionStorage"); } }),
    console: new Proxy({}, { get() { throw new Error("Telegram setup must not log credentials or settings"); } }),
  };
  vm.createContext(context); vm.runInContext(source, context);
  const respond = (index, data, status) => { assert.ok(calls[index], `Missing request ${index}`); calls[index].resolve(reply(data, status)); };
  return {
    context, get, nodes, calls, respond, hook: context.portalTelegram,
    transition(nextRole) { context.currentRole = nextRole; context.portalGeneration++; for (const callback of observers) callback(); },
    async load(data = settings()) { const index = calls.length, pending = context.portalTelegram.open(); respond(index, data); await pending; },
    async pair(data = pairing()) { const index = calls.length; get("telegram-pair").trigger(); respond(index, data); await flush(); },
    async check(data = { status: "matched", chat_id: "987654", recipient_username: "new_recipient" }) { const index = calls.length; get("telegram-check-pair").trigger(); respond(index, data); await flush(); },
  };
}

function assertNoPrivateCopy(h) {
  const copy = [...h.nodes.values()].map(item => item.textContent + " " + item.value + " " + (item.href || "")).join(" ");
  assert.doesNotMatch(copy, /nullcx|123456|987654|new_recipient|session-bound-pair|0123456789abcdef0123456789abcdef/u);
}

test("Telegram settings and all actions deny clients, staff, signed-out roles and hidden panels", async () => {
  for (const role of [null, "client", "viewer", "operator", "unsupported"]) {
    const h = harness(role);
    await h.hook.open();
    for (const id of ["telegram-refresh", "telegram-pair", "telegram-check-pair", "telegram-test"]) h.get(id).trigger();
    h.get("telegram-form").trigger("submit"); h.get("telegram-reauth").trigger("submit");
    await flush(); assert.equal(h.calls.length, 0, String(role));
  }
  const h = harness(); h.get("notifications-panel").hidden = true;
  await h.hook.open(); h.get("telegram-pair").trigger(); h.get("telegram-test").trigger();
  await flush(); assert.equal(h.calls.length, 0);
});

test("owner settings use private no-store requests and render recipient text without markup", async () => {
  const h = harness();
  await h.load(settings({ recipient_username: '<img src=x onerror="x">', bot_username: "<script>bot</script>" }));
  assert.equal(h.calls[0].path, "/api/notifications/telegram");
  assert.equal(h.calls[0].options.cache, "no-store");
  assert.equal(h.calls[0].options.credentials, "same-origin");
  assert.equal(h.get("telegram-bot-name").textContent, "@<script>bot</script>");
  assert.match(h.get("telegram-recipient").textContent, /<img src=x onerror="x">/u);
  assert.equal(h.get("telegram-pair").disabled, false);
  assert.equal(h.get("telegram-test").disabled, false);
  assert.equal(h.get("telegram-check-pair").disabled, true);
  assert.equal(h.get("telegram-storage-min").value, "128");
});

test("missing token or recipient disables Connect and Test without any token input or storage access", async () => {
  const h = harness(); await h.load(settings({ token_configured: false, chat_id: null, recipient_username: null }));
  assert.equal(h.get("telegram-pair").disabled, true);
  assert.equal(h.get("telegram-test").disabled, true);
  assert.match(h.get("telegram-token-state").textContent, /not configured/u);
  assert.equal([...h.nodes.entries()].filter(([id, element]) => /token/iu.test(id) && element.tagName === "INPUT").length, 0);
  assert.doesNotMatch(source, /localStorage|sessionStorage|console\.(?:log|debug|info)/u);
});

test("late settings and pairing responses cannot reveal private setup after logout", async () => {
  for (const action of ["settings", "pairing"]) {
    const h = harness();
    if (action === "pairing") await h.load();
    const index = h.calls.length;
    const pending = action === "settings" ? h.hook.open() : (h.get("telegram-pair").trigger(), null);
    h.transition(null);
    h.respond(index, action === "settings" ? settings() : pairing());
    if (pending) await pending; else await flush();
    assert.equal(h.calls[index].options.signal.aborted, true);
    assert.equal(h.get("telegram-pairing").hidden, true);
    assert.equal(h.get("telegram-start-link").href, undefined);
    assertNoPrivateCopy(h);
  }
});

test("late matched-chat checks cannot expose recipient or carry pairing into a client session", async () => {
  const h = harness(); await h.load(); await h.pair();
  const index = h.calls.length; h.get("telegram-check-pair").trigger();
  assert.deepEqual(JSON.parse(h.calls[index].options.body), { pairing_id: "session-bound-pair" });
  h.transition("client");
  h.respond(index, { status: "matched", chat_id: "987654", recipient_username: "new_recipient" }); await flush();
  assertNoPrivateCopy(h);
  h.get("telegram-form").trigger("submit"); await flush(); assert.equal(h.calls.length, index + 1);
});

test("JSON already being parsed cannot repopulate private Telegram data after a client transition", async () => {
  for (const operation of ["settings", "pair", "check", "save"]) {
    const h = harness();
    if (operation !== "settings") await h.load();
    if (operation === "check") await h.pair();
    const index = h.calls.length;
    let pending;
    if (operation === "settings") pending = h.hook.open();
    else if (operation === "pair") h.get("telegram-pair").trigger();
    else if (operation === "check") h.get("telegram-check-pair").trigger();
    else h.get("telegram-form").trigger("submit");
    let resolveJson, parsingStarted = false;
    const delayedJson = new Promise(resolve => { resolveJson = resolve; });
    h.calls[index].resolve({ ok: true, status: 200, json: () => { parsingStarted = true; return delayedJson; } });
    await flush(); assert.equal(parsingStarted, true);
    h.transition("client");
    resolveJson(operation === "pair" ? pairing() : operation === "check" ? { status: "matched", chat_id: "987654", recipient_username: "new_recipient" } : settings());
    if (pending) await pending; else await flush();
    assertNoPrivateCopy(h);
    assert.equal(h.get("telegram-pairing").hidden, true);
    assert.equal(h.get("telegram-start-link").href, undefined);
  }
});

test("Connect accepts only HTTPS t.me bot links and rejects foreign or malformed destinations", async () => {
  for (const start_url of ["https://evil.example/MikrotikPortal_bot?start=a", "https://t.me.evil.example/MikrotikPortal_bot?start=a", "http://t.me/MikrotikPortal_bot?start=a", "javascript:alert(1)", "https://t.me/MikrotikPortal_bot/extra?start=a", "https://t.me/MikrotikPortal_bot", "https://t.me/MikrotikPortal_bot?start="]) {
    const h = harness(); await h.load(); await h.pair(pairing({ start_url }));
    assert.equal(h.get("telegram-start-link").href, undefined, start_url);
    assert.equal(h.get("telegram-pairing").hidden, true, start_url);
    assert.equal(h.get("telegram-status").dataset.state, "error", start_url);
  }
  const h = harness(); await h.load(); await h.pair();
  assert.equal(h.get("telegram-start-link").href, pairing().start_url);
  assert.equal(h.get("telegram-pairing").hidden, false);
  assert.match(h.get("telegram-status").textContent, /recipient is not saved/u);
});

test("pairing does not save a recipient until matched chat is explicitly consumed by Save settings", async () => {
  const h = harness(); await h.load(settings({ chat_id: null, recipient_username: null })); await h.pair();
  assert.equal(h.get("telegram-test").disabled, true);
  await h.check({ status: "waiting", chat_id: null, recipient_username: null });
  const unpairedIndex = h.calls.length; h.get("telegram-form").trigger("submit");
  const unpaired = JSON.parse(h.calls[unpairedIndex].options.body);
  assert.equal(unpaired.revision, 12); assert.equal(Object.hasOwn(unpaired, "recipient_pairing_id"), false);
  h.respond(unpairedIndex, settings({ revision: 13, chat_id: null, recipient_username: null })); await flush();
  await h.pair(pairing({ pairing_id: "new-pair" })); await h.check();
  assert.match(h.get("telegram-pairing-copy").textContent, /Verify this is your account/u);
  assert.equal(h.get("telegram-test").disabled, true);
  h.get("telegram-enabled").checked = true;
  const index = h.calls.length; h.get("telegram-form").trigger("submit");
  const request = h.calls[index], payload = JSON.parse(request.options.body);
  assert.equal(request.options.method, "PUT");
  assert.equal(request.options.headers["x-csrf-token"], "fixture-csrf");
  assert.equal(payload.revision, 13); assert.equal(payload.recipient_pairing_id, "new-pair");
  assert.equal(payload.enabled, true);
  for (const forbidden of ["token", "bot_token", "chat_id", "recipient_username"]) assert.equal(Object.hasOwn(payload, forbidden), false);
  assert.equal(h.get("telegram-save").disabled, true);
  h.get("telegram-form").trigger("submit"); assert.equal(h.calls.length, index + 1);
  h.respond(index, settings({ revision: 14, enabled: true, chat_id: "987654", recipient_username: "new_recipient" })); await flush();
  assert.equal(h.get("telegram-pairing").hidden, true);
  assert.equal(h.get("telegram-start-link").href, undefined);
  assert.equal(h.get("telegram-check-pair").disabled, true);
  const next = h.calls.length; h.get("telegram-form").trigger("submit");
  const savedAgain = JSON.parse(h.calls[next].options.body);
  assert.equal(savedAgain.revision, 14); assert.equal(Object.hasOwn(savedAgain, "recipient_pairing_id"), false);
  h.respond(next, settings({ revision: 15 })); await flush();
});

test("old Save response cannot populate the next owner session or release its pending controls", async () => {
  const h = harness(); await h.load();
  const old = h.calls.length; h.get("telegram-form").trigger("submit");
  h.transition(null); h.context.currentRole = "owner";
  const fresh = h.calls.length, pending = h.hook.open();
  h.respond(old, settings({ revision: 99, recipient_username: "old_private_recipient" })); await flush();
  assert.equal(h.get("telegram-save").disabled, true);
  assert.equal(h.get("telegram-recipient").textContent, "");
  h.respond(fresh, settings({ revision: 20, recipient_username: "current_recipient" })); await pending;
  assert.match(h.get("telegram-recipient").textContent, /current_recipient/u);
  assert.doesNotMatch(h.get("telegram-recipient").textContent, /old_private_recipient/u);
  assert.equal(h.get("telegram-save").disabled, false);
});

test("late Test and reauthentication completions cannot alter a reopened owner panel", async () => {
  for (const operation of ["test", "reauth"]) {
    const h = harness(); await h.load();
    h.get("telegram-owner-password").value = "old-private-password";
    const old = h.calls.length;
    if (operation === "test") h.get("telegram-test").trigger(); else h.get("telegram-reauth").trigger("submit");
    assert.equal(h.calls[old].path, operation === "test" ? "/api/notifications/telegram/test" : "/api/owner/security/reauth");
    if (operation === "reauth") assert.deepEqual(JSON.parse(h.calls[old].options.body), { password: "old-private-password" });
    h.transition(null); assert.equal(h.get("telegram-owner-password").value, "");
    h.context.currentRole = "owner";
    const fresh = h.calls.length, pending = h.hook.open();
    h.get("telegram-owner-password").value = "new-owner-draft";
    h.respond(old, null, 204); await flush();
    assert.equal(h.get("telegram-owner-password").value, "new-owner-draft");
    assert.equal(h.get("telegram-save").disabled, true);
    assert.doesNotMatch(h.get("telegram-status").textContent, /Test message sent|Owner confirmed/u);
    h.respond(fresh, settings()); await pending;
    assert.equal(h.get("telegram-owner-password").value, "");
    assert.equal(h.get("telegram-save").disabled, false);
  }
});

test("navigating away while a request completes cannot leave Telegram controls permanently busy", async () => {
  const h = harness(), pending = h.hook.open();
  h.get("notifications-panel").hidden = true;
  h.respond(0, settings()); await pending;
  assert.equal(h.get("telegram-save").disabled, false);
  h.get("notifications-panel").hidden = false;
  const refreshed = h.hook.open();
  assert.equal(h.calls.length, 2);
  h.respond(1, settings({ revision: 21 })); await refreshed;
  assert.equal(h.get("telegram-save").disabled, false);
});

test("current Test and reauthentication operations use CSRF and clear owner password after completion", async () => {
  const h = harness(); await h.load();
  h.get("telegram-owner-password").value = "private-owner-password";
  const index = h.calls.length; h.get("telegram-reauth").trigger("submit");
  assert.equal(h.calls[index].options.headers["x-csrf-token"], "fixture-csrf");
  h.respond(index, null, 204); await flush();
  assert.equal(h.get("telegram-owner-password").value, "");
  assert.match(h.get("telegram-status").textContent, /Owner confirmed/u);
  assert.match(h.get("telegram-confirmation-status").textContent, /Password confirmed/u);
  const next = h.calls.length; h.get("telegram-test").trigger();
  assert.deepEqual(JSON.parse(h.calls[next].options.body), {});
  assert.equal(h.calls[next].options.headers["x-csrf-token"], "fixture-csrf");
  h.respond(next, null, 204); await flush();
  assert.match(h.get("telegram-status").textContent, /saved private Telegram chat/u);
});

test("expired owner confirmation focuses step 1 without retrying a sensitive action", async () => {
  const h = harness(); await h.load();
  const index = h.calls.length; h.get("telegram-test").trigger();
  h.respond(index, { error: "owner_reauthentication_required" }, 403); await flush();
  assert.match(h.get("telegram-status").textContent, /step 1/u);
  assert.equal(h.get("telegram-owner-password").focused, true);
  assert.equal(h.get("telegram-owner-password").disabled, false);
  assert.equal(h.calls.length, index + 1);
  assert.doesNotMatch(h.get("telegram-confirmation-status").textContent, /Password confirmed/u);
  h.transition(null);
  assert.equal(h.get("telegram-confirmation-status").textContent, "");
});

test("pending new chat cannot test an old recipient and the test becomes available only after save or discard", async () => {
  const h = harness(); await h.load(); await h.pair(); await h.check();
  assert.equal(h.get("telegram-test").disabled, true);
  assert.match(h.get("telegram-test-help").textContent, /save settings in step 3/u);
  const before = h.calls.length; h.get("telegram-test").trigger();
  assert.equal(h.calls.length, before);
  h.get("telegram-form").trigger("submit");
  h.respond(before, settings({ chat_id: "987654", recipient_username: "new_recipient", revision: 13 })); await flush();
  assert.equal(h.get("telegram-test").disabled, false);
  assert.match(h.get("telegram-test-help").textContent, /saved private recipient/u);
  await h.pair(); await h.load();
  assert.equal(h.get("telegram-test").disabled, false);
});

test("exact backend setup, rate-limit and revision errors show actionable guidance", async () => {
  for (const [error, copy] of [
    ["telegram_token_not_configured", /token/iu],
    ["telegram_settings_invalid", /threshold|setting/iu],
    ["telegram_setup_required", /connect|recipient|setup/iu],
    ["telegram_pairing_waiting", /Start|waiting|chat/iu],
    ["telegram_pairing_rate_limited", /wait|retry/iu],
    ["telegram_webhook_in_use", /webhook|dedicated/iu],
    ["telegram_test_rate_limited", /wait|minute/iu],
    ["telegram_settings_changed", /changed|refresh/iu],
  ]) {
    const h = harness(); await h.load(); const index = h.calls.length;
    h.get("telegram-pair").trigger(); h.respond(index, { error }, 409); await flush();
    assert.equal(h.get("telegram-status").dataset.state, "error", error);
    assert.match(h.get("telegram-status").textContent, copy, error);
    assert.doesNotMatch(h.get("telegram-status").textContent, /^Telegram setup could not be completed/u, error);
  }
});


test("Telegram Web fallback copies the full one-time command and explains the silent pairing flow", async () => {
  const h = harness(), copied = [];
  h.context.navigator = { clipboard: { writeText: async value => copied.push(value) } };
  await h.load(); await h.pair();
  const command = "/start 0123456789abcdef0123456789abcdef";
  assert.equal(h.get("telegram-start-command").value, command);
  assert.equal(h.get("telegram-copy-command").disabled, false);
  assert.match(h.get("telegram-pairing-copy").textContent, /plain \/start cannot/);
  h.get("telegram-copy-command").trigger(); await flush();
  assert.deepEqual(copied, [command]);
  assert.match(h.get("telegram-status").textContent, /will not reply during pairing/);
  await h.check({ status: "waiting" });
  assert.match(h.get("telegram-pairing-copy").textContent, /including its code/);
});

test("unavailable clipboard selects the command for manual copying without sending any request", async () => {
  const h = harness(); await h.load(); await h.pair();
  const calls = h.calls.length;
  h.get("telegram-copy-command").trigger(); await flush();
  assert.equal(h.get("telegram-start-command").selected, true);
  assert.match(h.get("telegram-status").textContent, /manually/);
  assert.equal(h.calls.length, calls);
});

test("late clipboard success and failure cannot change a different session", async () => {
  for (const fail of [false, true]) {
    const h = harness(); let resolve, reject;
    h.context.navigator = { clipboard: { writeText: () => new Promise((ok, no) => { resolve = ok; reject = no; }) } };
    await h.load(); await h.pair(); h.get("telegram-copy-command").trigger();
    h.transition(null);
    if (fail) reject(new Error("denied")); else resolve();
    await flush();
    assertNoPrivateCopy(h);
    assert.equal(h.get("telegram-start-command").focused, undefined);
    assert.doesNotMatch(h.get("telegram-status").textContent, /copied|selected command/);
  }
});

test("a failed new connection attempt removes the previous link and command before its response", async () => {
  const h = harness(); await h.load(); await h.pair();
  const next = h.calls.length; h.get("telegram-pair").trigger();
  assert.equal(h.get("telegram-start-command").value, "");
  assert.equal(h.get("telegram-start-link").href, undefined);
  assert.equal(h.get("telegram-copy-command").disabled, true);
  h.respond(next, { error: "telegram_unavailable" }, 503); await flush();
  assert.equal(h.get("telegram-pairing").hidden, true);
  assert.equal(h.get("telegram-start-command").value, "");
});

test("connection commands reject injected, ambiguous and non-backend link payloads", async () => {
  const code = "0123456789abcdef0123456789abcdef";
  for (const start_url of [
    `https://user@t.me/MikrotikPortal_bot?start=${code}`,
    `https://t.me/MikrotikPortal_bot?start=${code}#fragment`,
    `https://t.me/MikrotikPortal_bot?start=${code}&start=${code}`,
    `https://t.me/MikrotikPortal_bot?start=${code}&extra=1`,
    "https://t.me/MikrotikPortal_bot?start=bad%20command",
    "https://t.me/MikrotikPortal_bot?start=%3Cscript%3E",
    `https://t.me/AnotherPortal_bot?start=${code}`,
  ]) {
    const h = harness(); await h.load(); await h.pair(pairing({ start_url }));
    assert.equal(h.get("telegram-start-command").value, "");
    assert.equal(h.get("telegram-pairing").hidden, true);
  }
});


test("clipboard completion cannot replace a new same-owner pairing or focus a reopened panel", async () => {
  for (const replace of [false, true]) {
    const h = harness(); let reject;
    h.context.navigator = { clipboard: { writeText: () => new Promise((_ok, no) => { reject = no; }) } };
    await h.load(); await h.pair(); h.get("telegram-copy-command").trigger();
    if (replace) await h.pair(pairing({ pairing_id: "replacement-pair", start_url: "https://t.me/MikrotikPortal_bot?start=abcdef0123456789abcdef0123456789" }));
    else { h.get("notifications-panel").hidden = true; h.hook.reset(); h.get("notifications-panel").hidden = false; await h.load(); }
    const status = h.get("telegram-status").textContent, command = h.get("telegram-start-command").value;
    reject(new Error("denied")); await flush();
    assert.equal(h.get("telegram-status").textContent, status);
    assert.equal(h.get("telegram-start-command").value, command);
    assert.equal(h.get("telegram-start-command").focused, undefined);
  }
});
