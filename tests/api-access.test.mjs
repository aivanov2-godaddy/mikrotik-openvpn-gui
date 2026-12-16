import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/api-access.js", import.meta.url), "utf8");
const flush = () => new Promise(resolve => setImmediate(resolve));
const entry = overrides => ({ id: "fixed-token-id", name: "Monitoring", prefix: "mtapi_public-id", scopes: ["router:read"], created_at: 1700000000, expires_at: 4102444800, last_used_at: null, revoked_at: null, request_count: 0, ...overrides });
const settings = overrides => ({ tokens: [entry()], scopes: [{ id: "router:read", label: "Read router", description: "Read router inventory." }], base_path: "/api/v1", rate_limit_per_minute: 120, max_active_tokens: 20, max_expires_in_days: 365, ...overrides });
const secret = "mtapi_0123456789abcdef0123456789abcdef_" + "b".repeat(64);
function node(tag = "div") {
  return { tagName: tag.toUpperCase(), textContent: "", dataset: {}, hidden: false, disabled: false, value: "", checked: false, children: [], listeners: new Map(),
    append(...children) { this.children.push(...children); }, replaceChildren(...children) { this.children = children; },
    addEventListener(type, callback) { this.listeners.set(type, callback); },
    querySelectorAll(selector) { const tags = selector.split(",").map(item => item.trim().toUpperCase()), found = []; const visit = parent => { for (const child of parent.children) { if (tags.includes(child.tagName)) found.push(child); visit(child); } }; visit(this); return found; },
    reset() { for (const field of this.querySelectorAll("input,select")) { field.value = ""; field.checked = false; } }, reportValidity() { return true; },
    focus() { if (!this.disabled) this.focused = true; }, select() { this.selected = true; }, trigger(type = "click") { this.listeners.get(type)?.({ preventDefault() {} }); },
    set innerHTML(_) { throw new Error("API management must render server values as text"); },
  };
}
function harness(role = "owner") {
  const nodes = new Map(), calls = [], observers = [];
  const tags = { "api-owner-password": "input", "api-token-name": "input", "api-token-days": "select", "api-new-token": "textarea", "api-create": "form", "api-reauth": "form" };
  const get = id => { if (!nodes.has(id)) nodes.set(id, node(tags[id] || (/^api-(?:refresh|generate|copy-token|clear-token)$/u.test(id) ? "button" : "div"))); return nodes.get(id); };
  get("api-create").append(get("api-token-name"), get("api-token-days"), get("api-scopes"), get("api-generate"));
  get("api-reauth").append(get("api-owner-password"));
  get("api-token-disclosure").append(get("api-new-token"), get("api-copy-token"), get("api-clear-token")); get("api-token-disclosure").hidden = true;
  get("api-panel").append(get("api-create"), get("api-reauth"), get("api-refresh"), get("api-token-disclosure"), get("api-token-list"));
  const context = { currentRole: role, portalGeneration: 1, csrfToken: "fixture-csrf", portalCard: node(), AbortController, Date, location: { origin: "https://operator.example" },
    document: { getElementById: get, createElement: node, body: node() },
    MutationObserver: class { constructor(callback) { observers.push(callback); } observe() {} },
    fetch(path, options) { return new Promise(resolve => calls.push({ path, options, resolve })); }, confirm: () => true,
    localStorage: new Proxy({}, { get() { throw new Error("No API token storage"); } }), sessionStorage: new Proxy({}, { get() { throw new Error("No API token storage"); } }),
    console: new Proxy({}, { get() { throw new Error("No API token logging"); } }),
  };
  vm.createContext(context); vm.runInContext(source, context);
  const respond = (index, data, status = 200) => { assert.ok(calls[index]); calls[index].resolve({ status, ok: status >= 200 && status < 300, json: async () => data }); };
  return { context, get, nodes, calls, respond, hook: context.portalApi,
    transition(nextRole) { context.currentRole = nextRole; context.portalGeneration++; for (const callback of observers) callback(); },
    async load(data = settings()) { const index = calls.length, pending = context.portalApi.open(); respond(index, data); await pending; },
    draft() { get("api-token-name").value = "My integration"; get("api-token-days").value = "30"; get("api-scopes").querySelectorAll("input")[0].checked = true; },
    async create() { this.draft(); const index = calls.length; get("api-create").trigger("submit"); respond(index, { token: secret, entry: entry({ id: "new-token-id" }) }, 201); await flush(); },
  };
}

test("API token management never requests data for nonowners or hidden views", async () => {
  for (const role of [null, "client", "viewer", "operator"]) {
    const h = harness(role); await h.hook.open(); h.get("api-create").trigger("submit"); h.get("api-reauth").trigger("submit"); h.get("api-refresh").trigger();
    assert.equal(h.calls.length, 0);
  }
  const h = harness(); h.get("api-panel").hidden = true; await h.hook.open(); assert.equal(h.calls.length, 0);
});

test("token metadata is text-only and examples use the actual operator origin without embedding secrets", async () => {
  const h = harness(); await h.load(settings({ tokens: [entry({ name: '<img src=x onerror="x">' })] }));
  assert.equal(h.calls[0].options.cache, "no-store"); assert.equal(h.calls[0].options.credentials, "same-origin");
  const text = h.get("api-token-list").children[0].children[0].children[0].textContent;
  assert.match(text, /<img/u); assert.equal(h.get("api-generate").disabled, false);
  assert.equal(h.get("api-base-url").textContent, "https://operator.example/api/v1");
  assert.match(h.get("api-example").textContent, /Bearer \$PORTAL_API_TOKEN/u);
  assert.doesNotMatch(source, /localStorage|sessionStorage|console\.(?:log|debug|info)/u);
});

test("generation requires explicit permissions and sends CSRF, name and expiry without owner password", async () => {
  const h = harness(); await h.load(); h.get("api-create").trigger("submit"); assert.equal(h.calls.length, 1);
  h.draft(); h.get("api-owner-password").value = "private-password";
  h.get("api-create").trigger("submit");
  assert.deepEqual(JSON.parse(h.calls[1].options.body), { name: "My integration", scopes: ["router:read"], expires_in_days: 30 });
  assert.equal(h.calls[1].options.headers["x-csrf-token"], "fixture-csrf");
  h.get("api-create").trigger("submit"); assert.equal(h.calls.length, 2);
  h.respond(1, { token: secret, entry: entry({ id: "new-token" }) }, 201); await flush();
  assert.equal(h.get("api-new-token").value, secret); assert.equal(h.get("api-token-disclosure").hidden, false);
  assert.equal(h.get("api-new-token").focused, true);
  assert.equal(h.get("api-owner-password").value, "");
  h.get("api-clear-token").trigger(); assert.equal(h.get("api-new-token").value, ""); assert.equal(h.get("api-token-disclosure").hidden, true);
});

test("No Expire sends an explicit zero and renders active, identifiable and revocable after reload", async () => {
  const h = harness(); await h.load(); h.draft(); h.get("api-token-days").value = "0";
  h.get("api-create").trigger("submit");
  assert.equal(JSON.parse(h.calls[1].options.body).expires_in_days, 0);
  h.respond(1, { token: secret, entry: entry({ expires_at: null }) }, 201); await flush();
  const checkCard = () => {
    const card = h.get("api-token-list").children[0];
    assert.equal(card.children[0].children[1].textContent, "Active");
    assert.ok(card.children.some(child => /No Expire/u.test(child.textContent)));
    assert.equal(card.querySelectorAll("button")[0].textContent, "Revoke token");
  };
  checkCard(); await h.load(settings({ tokens: [entry({ expires_at: null })] })); checkCard();
  assert.match(h.get("api-rate-copy").textContent, /including tokens without expiry/u);
  await h.load(settings({ tokens: [entry({ expires_at: null, revoked_at: 1700000001 })] }));
  const card = h.get("api-token-list").children[0];
  assert.equal(card.children[0].children[1].textContent, "Revoked");
  assert.equal(card.querySelectorAll("button").length, 0);
});

test("late token responses cannot disclose a new secret after logout, another role or reopening", async () => {
  for (const operation of ["settings", "create"]) {
    const h = harness(); if (operation === "create") { await h.load(); h.draft(); }
    const index = h.calls.length, pending = operation === "settings" ? h.hook.open() : (h.get("api-create").trigger("submit"), null);
    h.transition("client");
    h.respond(index, operation === "settings" ? settings() : { token: secret, entry: entry() }, operation === "settings" ? 200 : 201);
    if (pending) await pending; else await flush();
    assert.equal(h.get("api-new-token").value, ""); assert.equal(h.get("api-token-list").children.length, 0);
    assert.equal(h.calls[index].options.signal.aborted, true);
  }
});

test("JSON parsing after signout cannot restore token metadata or one-time credentials", async () => {
  const h = harness(); await h.load(); h.draft(); h.get("api-create").trigger("submit");
  let resolve; h.calls[1].resolve({ status: 201, ok: true, json: () => new Promise(done => { resolve = done; }) }); await flush();
  h.transition(null); resolve({ token: secret, entry: entry() }); await flush();
  assert.equal(h.get("api-new-token").value, ""); assert.equal(h.get("api-token-list").children.length, 0);
});

test("leaving the API view clears token disclosure, owner password and pending requests", async () => {
  const h = harness(); await h.load(); await h.create(); h.get("api-owner-password").value = "private-password";
  h.get("api-panel").hidden = true; h.transition("owner");
  assert.equal(h.get("api-new-token").value, ""); assert.equal(h.get("api-owner-password").value, "");
  assert.equal(h.get("api-token-disclosure").hidden, true); assert.equal(h.get("api-generate").disabled, true);
});

test("reauthentication failures focus confirmation without retrying sensitive operations", async () => {
  const h = harness(); await h.load(); h.draft(); h.get("api-create").trigger("submit");
  h.respond(1, { error: "owner_reauthentication_required" }, 403); await flush();
  assert.equal(h.calls.length, 2); assert.equal(h.get("api-owner-password").focused, true);
  assert.equal(h.get("api-owner-password").disabled, false); assert.match(h.get("api-status").textContent, /step 1/u);
  h.get("api-owner-password").value = "private-password"; h.get("api-reauth").trigger("submit");
  assert.deepEqual(JSON.parse(h.calls[2].options.body), { password: "private-password" });
  h.respond(2, null, 204); await flush(); assert.equal(h.get("api-owner-password").value, "");
  assert.match(h.get("api-status").textContent, /Password confirmed/u);
});

test("revocation is explicit, CSRF protected and never automatically repeated", async () => {
  const h = harness(); await h.load(); const button = h.get("api-token-list").children[0].children.at(-1);
  h.context.confirm = () => false; button.trigger(); assert.equal(h.calls.length, 1);
  h.context.confirm = () => true; button.trigger();
  assert.equal(h.calls[1].path, "/api/owner/api-tokens/fixed-token-id"); assert.equal(h.calls[1].options.method, "DELETE");
  assert.equal(h.calls[1].options.headers["x-csrf-token"], "fixture-csrf"); button.trigger(); assert.equal(h.calls.length, 2);
  h.respond(1, null, 204); await flush(); h.respond(2, settings({ tokens: [entry({ revoked_at: 1700000001 })] })); await flush();
  assert.equal(h.get("api-token-list").children[0].querySelectorAll("button").length, 0);
});

test("clipboard fallback selects the token and late clipboard completion cannot affect another session", async () => {
  const h = harness(); await h.load(); await h.create(); h.get("api-copy-token").trigger(); await flush();
  assert.equal(h.get("api-new-token").selected, true);
  let resolve; h.context.navigator = { clipboard: { writeText: value => { assert.equal(value, secret); return new Promise(done => { resolve = done; }); } } };
  h.get("api-copy-token").trigger(); h.transition(null); resolve(); await flush();
  assert.equal(h.get("api-new-token").value, ""); assert.doesNotMatch(h.get("api-status").textContent, /Token copied/u);
});

test("successful revocation stays visibly revoked when the following list refresh fails", async () => {
  const h = harness(); await h.load(); h.get("api-token-list").children[0].children.at(-1).trigger();
  h.respond(1, null, 204); await flush();
  assert.equal(h.get("api-token-list").children[0].querySelectorAll("button").length, 0);
  h.respond(2, { error: "api_tokens_unavailable" }, 503); await flush();
  assert.match(h.get("api-status").textContent, /token revoked.*refreshed list is unavailable/u);
  assert.equal(h.calls.length, 3);
});

test("an unrevoked token remains revocable even if the browser clock considers it expired", async () => {
  const h = harness(); await h.load(settings({ tokens: [entry({ expires_at: 1 })] }));
  const button = h.get("api-token-list").children[0].querySelectorAll("button")[0];
  assert.ok(button); button.trigger();
  assert.equal(h.calls[1].options.method, "DELETE");
  h.respond(1, null, 204); await flush(); h.respond(2, settings({ tokens: [] })); await flush();
});

test("server-side loss of owner access clears already rendered private token metadata immediately", async () => {
  const h = harness(); await h.load(); await h.create();
  const index = h.calls.length, pending = h.hook.open();
  h.respond(index, { error: "authentication_required" }, 401); await pending;
  assert.equal(h.get("api-token-list").children.length, 0);
  assert.equal(h.get("api-scopes").children.length, 0);
  assert.equal(h.get("api-new-token").value, "");
  assert.equal(h.get("api-generate").disabled, true);
  assert.match(h.get("api-status").textContent, /session ended/u);
});

test("owner revocation during a post-revoke refresh clears the list without losing the successful outcome", async () => {
  const h = harness(); await h.load(); h.get("api-token-list").children[0].children.at(-1).trigger();
  h.respond(1, null, 204); await flush();
  h.respond(2, { error: "owner_access_required" }, 403); await flush();
  assert.equal(h.get("api-token-list").children.length, 0);
  assert.equal(h.get("api-generate").disabled, true);
  assert.match(h.get("api-status").textContent, /token revoked.*Owner access ended/u);
});
