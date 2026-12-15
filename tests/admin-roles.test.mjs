import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/admin-roles.js", import.meta.url), "utf8");
const tick = () => new Promise(resolve => setImmediate(resolve));
function deferred() { let resolve; const promise = new Promise(ok => { resolve = ok; }); return { promise, resolve }; }
function harness(fetch = async () => ({ ok: true, status: 200, json: async () => [] }), role = "owner") {
  const nodes = new Map(), observers = [], calls = [];
  const node = selector => {
    if (!nodes.has(selector)) nodes.set(selector, {
      textContent: "", dataset: {}, hidden: false, disabled: false, open: false, value: "", checked: false,
      children: [], listeners: new Map(),
      addEventListener(name, callback) { this.listeners.set(name, callback); },
      querySelectorAll() { return []; }, reset() {}, reportValidity() { return true; }, focus() {},
      replaceChildren(...children) { this.children = children; }, append(...children) { this.children.push(...children); },
      showModal() { this.open = true; }, close() { this.open = false; this.listeners.get("close")?.(); }
    });
    return nodes.get(selector);
  };
  node("#administrator-form").reset = () => { for (const field of ["id", "email", "password", "confirmation"]) node("#administrator-" + field).value = ""; node("#administrator-role").value = "viewer"; };
  node("#administrator-reauth").reset = () => { node("#administrator-owner-password").value = ""; };
  let created = 0;
  const context = {
    document: { querySelector: node, body: {}, createElement: () => node("generated-" + created++) },
    currentRole: role, portalGeneration: 1, csrfToken: "fixture-csrf", portalCard: { hidden: false },
    MutationObserver: class { constructor(callback) { observers.push(callback); } observe() {} },
    window: { confirm: () => true },
    fetch: async (...args) => { calls.push(args); return fetch(...args); }
  };
  vm.createContext(context); vm.runInContext(source, context);
  const dispatch = (selector, event = "click") => node(selector).listeners.get(event)({ preventDefault() {} });
  return { context, node, observers, calls, dispatch,
    logout() { context.currentRole = null; context.portalGeneration++; for (const callback of observers) callback(); }
  };
}

test("Viewer, Operator and clients cannot open or query the administrator UI", async () => {
  for (const role of ["viewer", "operator", "client", null]) {
    const h = harness(undefined, role);
    h.dispatch("#open-administrators"); h.dispatch("#administrator-refresh"); await tick();
    assert.equal(h.calls.length, 0); assert.equal(h.node("#administrators-dialog").open, false);
  }
});

test("a delayed staff list cannot populate after signout and secrets are cleared immediately", async () => {
  const pending = deferred(), h = harness(async () => ({ ok: true, status: 200, json: () => pending.promise }));
  h.dispatch("#open-administrators"); await tick();
  h.node("#administrator-password").value = "private-staff-draft";
  h.node("#administrator-owner-password").value = "private-owner-confirmation";
  h.logout(); pending.resolve([{ id: "staff", email: "private@example.test", role: "operator", enabled: true }]); await tick();
  assert.equal(h.node("#administrator-list").children.length, 0);
  assert.equal(h.node("#administrator-password").value, "");
  assert.equal(h.node("#administrator-owner-password").value, "");
  assert.equal(h.node("#administrators-dialog").open, false);
});

test("staff creation sends the chosen role with CSRF, serializes writes and clears submitted passwords", async () => {
  const pending = deferred();
  const h = harness(async (path, options) => options.method === "POST" ? pending.promise : ({ ok: true, status: 200, json: async () => [] }));
  h.dispatch("#open-administrators"); await tick();
  h.node("#administrator-email").value = "support@example.test";
  h.node("#administrator-role").value = "operator";
  h.node("#administrator-password").value = "fixture-staff-password";
  h.node("#administrator-confirmation").value = "fixture-staff-password";
  h.dispatch("#administrator-form", "submit"); h.dispatch("#administrator-form", "submit");
  const mutations = h.calls.filter(([, options]) => options.method === "POST");
  assert.equal(mutations.length, 1);
  assert.equal(mutations[0][1].headers["x-csrf-token"], "fixture-csrf");
  assert.deepEqual(JSON.parse(mutations[0][1].body), { role: "operator", email: "support@example.test", password: "fixture-staff-password", password_confirmation: "fixture-staff-password" });
  pending.resolve({ ok: true, status: 201 }); await tick();
  assert.equal(h.node("#administrator-password").value, "");
  assert.equal(h.node("#administrator-confirmation").value, "");
});

test("owner confirmation uses the existing reauthentication endpoint and erases rejected passwords", async () => {
  const h = harness(async (path, options) => options.method === "POST" ? ({ ok: false, status: 401, json: async () => ({ error: "credentials_invalid" }) }) : ({ ok: true, status: 200, json: async () => [] }));
  h.dispatch("#open-administrators"); await tick();
  h.node("#administrator-owner-password").value = "fixture-owner-password";
  h.dispatch("#administrator-reauth", "submit"); await tick();
  assert.equal(h.calls.at(-1)[0], "/api/owner/security/reauth");
  assert.equal(h.calls.at(-1)[1].headers["x-csrf-token"], "fixture-csrf");
  assert.equal(h.node("#administrator-owner-password").value, "");
  assert.equal(h.node("#administrator-status").textContent, "The owner password was not accepted.");
});

test("an old action cannot clear a reopened form or release a newer mutation", async () => {
  const first = deferred(), second = deferred(); let writes = 0;
  const h = harness(async (path, options) => options.method === "POST" ? (++writes === 1 ? first.promise : second.promise) : ({ ok: true, status: 200, json: async () => [] }));
  h.dispatch("#open-administrators"); await tick();
  h.node("#administrator-email").value = "first@example.test";
  h.node("#administrator-password").value = "first-password-fixture";
  h.node("#administrator-confirmation").value = "first-password-fixture";
  h.dispatch("#administrator-form", "submit");
  h.node("#administrators-dialog").close(); h.dispatch("#open-administrators"); await tick();
  h.node("#administrator-email").value = "second@example.test";
  h.node("#administrator-password").value = "second-password-fixture";
  h.node("#administrator-confirmation").value = "second-password-fixture";
  h.dispatch("#administrator-form", "submit");
  first.resolve({ ok: true, status: 201 }); await tick();
  assert.equal(h.node("#administrator-password").value, "second-password-fixture");
  h.dispatch("#administrator-form", "submit");
  assert.equal(writes, 2);
  second.resolve({ ok: true, status: 201 }); await tick();
  assert.equal(h.node("#administrator-password").value, "");
});

test("an old owner confirmation cannot clear a newer confirmation after reopening", async () => {
  const first = deferred(), second = deferred(); let writes = 0;
  const h = harness(async (path, options) => options.method === "POST" ? (++writes === 1 ? first.promise : second.promise) : ({ ok: true, status: 200, json: async () => [] }));
  h.dispatch("#open-administrators"); await tick();
  h.node("#administrator-owner-password").value = "first-owner-fixture";
  h.dispatch("#administrator-reauth", "submit");
  h.node("#administrators-dialog").close(); h.dispatch("#open-administrators"); await tick();
  h.node("#administrator-owner-password").value = "second-owner-fixture";
  h.dispatch("#administrator-reauth", "submit");
  first.resolve({ ok: false, status: 401, json: async () => ({ error: "credentials_invalid" }) }); await tick();
  assert.equal(h.node("#administrator-owner-password").value, "second-owner-fixture");
  h.dispatch("#administrator-reauth", "submit"); assert.equal(writes, 2);
  second.resolve({ ok: true, status: 204 }); await tick();
  assert.equal(h.node("#administrator-owner-password").value, "");
});
