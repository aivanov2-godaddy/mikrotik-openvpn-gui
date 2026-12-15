import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/bulk-users.js", import.meta.url), "utf8");
const flush = () => new Promise(resolve => setImmediate(resolve));
const accounts = [{ username: "maya", account_id: "original-maya" }, { username: "studio", account_id: "original-studio" }];

function node() {
  return {
    children: [], listeners: {}, value: "", hidden: false, disabled: false, checked: false,
    files: [], textContent: "", open: false,
    get options() { return this.children; },
    append(...items) { this.children.push(...items); }, prepend(...items) { this.children.unshift(...items); },
    replaceChildren(...items) { this.children = items; }, setAttribute(key, value) { this[key] = value; },
    addEventListener(type, callback) { this.listeners[type] = callback; },
    showModal() { this.open = true; }, close() { this.open = false; },
    click() { return this.listeners.click?.(); },
  };
}

function harness(role = "owner") {
  const nodes = new Map(), calls = [];
  const get = id => { if (!nodes.has(id)) nodes.set(id, node()); return nodes.get(id); };
  get("bulk-action").value = "suspend";
  const context = vm.createContext({
    document: { getElementById: get, createElement: node, querySelectorAll: () => [] },
    window: {}, currentRole: role, portalGeneration: 1, csrfToken: "fixture-csrf", messages: {}, userList: node(),
    fetch(path, options) { return new Promise(resolve => calls.push({ path, options, resolve })); },
    responseJson: reply => reply.json(), refreshInventory: async () => {}, initializePortal: async () => {},
    TextEncoder, AbortController, URL, Blob, setTimeout,
  });
  vm.runInContext(source, context);
  const hook = context.window.portalBulkUsers;
  hook.inventory(accounts.map(row => ({ username: row.username, managed_by_portal: true })), ["default", "limited-policy"]);
  return { context, get, hook, calls,
    respond(index, body, status = 200) { assert.ok(calls[index]); calls[index].resolve({ ok: status >= 200 && status < 300, status, json: async () => body }); },
  };
}

const preview = (rows = accounts) => ({ valid: true, rows: rows.map(row => ({ ...row, valid: true })) });

test("group policy requires a reviewed preview before any RouterOS-facing write", async () => {
  for (const role of ["owner", "operator"]) {
    const h = harness(role), pending = h.hook.reviewGroupPolicy(accounts, "limited-policy");
    assert.equal(h.calls.length, 1);
    assert.equal(h.calls[0].path, "/api/vpn-users/bulk/preview");
    assert.deepEqual(JSON.parse(h.calls[0].options.body), { action: "profile", rows: [{ username: "maya" }, { username: "studio" }], profile: "limited-policy" });
    assert.equal(h.calls[0].options.headers["x-csrf-token"], "fixture-csrf");
    assert.equal(h.get("bulk-dialog").open, false);
    h.respond(0, preview()); await pending;
    assert.equal(h.calls.length, 1);
    assert.equal(h.get("bulk-dialog").open, true);
    assert.equal(h.get("bulk-apply").disabled, false);
    h.get("bulk-apply").click(); await flush();
    assert.equal(h.calls[1].path, "/api/vpn-users/maya");
    assert.equal(h.calls[1].options.headers["x-vpn-account-id"], "original-maya");
    assert.equal(h.calls[1].options.headers["x-csrf-token"], "fixture-csrf");
    assert.deepEqual(JSON.parse(h.calls[1].options.body), { profile: "limited-policy" });
    h.get("bulk-apply").click(); assert.equal(h.calls.length, 2);
    h.respond(1, {}); await flush();
    assert.equal(h.calls[2].path, "/api/vpn-users/studio");
    assert.equal(h.calls[2].options.headers["x-vpn-account-id"], "original-studio");
    h.respond(2, {}); await flush();
    h.get("bulk-apply").click(); assert.equal(h.calls.length, 3);
    assert.match(h.get("bulk-result").textContent, /2 of 2 changes verified/u);
  }
});

test("client, Viewer and signed-out roles cannot start a group policy preview", async () => {
  for (const role of ["viewer", "client", null, "unsupported"]) {
    const h = harness(role);
    await h.hook.reviewGroupPolicy(accounts, "limited-policy");
    h.get("bulk-apply").click();
    assert.equal(h.calls.length, 0);
    assert.equal(h.get("bulk-dialog").open, false);
  }
});

test("a recreated username is rejected when preview identity differs from group selection", async () => {
  const h = harness(), pending = h.hook.reviewGroupPolicy(accounts, "limited-policy");
  h.respond(0, preview([{ ...accounts[0], account_id: "replacement-maya" }, accounts[1]])); await pending;
  assert.equal(h.get("bulk-dialog").open, false);
  assert.equal(h.get("bulk-apply").disabled, true);
  assert.match(h.get("bulk-status").textContent, /selected account was replaced/u);
  h.get("bulk-apply").click(); await flush(); assert.equal(h.calls.length, 1);
});

test("preview account order and row count must match reviewed group selection", async () => {
  for (const returned of [[accounts[1], accounts[0]], [accounts[0]], [...accounts, { username: "other", account_id: "third" }]]) {
    const h = harness(), pending = h.hook.reviewGroupPolicy(accounts, "limited-policy");
    h.respond(0, preview(returned)); await pending;
    assert.equal(h.get("bulk-apply").disabled, true);
    h.get("bulk-apply").click(); assert.equal(h.calls.length, 1);
  }
});

test("oversized, duplicate and incomplete group selections cause no preview or truncation", async () => {
  for (const invalid of [[], Array.from({ length: 26 }, (_, index) => ({ username: `user${index}`, account_id: `id${index}` })), [accounts[0], accounts[0]], [{ username: "maya" }], [{ username: "maya", account_id: "" }]]) {
    const h = harness(); await h.hook.reviewGroupPolicy(invalid, "limited-policy");
    assert.equal(h.calls.length, 0);
  }
  const h = harness(); await h.hook.reviewGroupPolicy(accounts, "removed-policy");
  assert.equal(h.calls.length, 0);
  assert.match(h.get("bulk-status").textContent, /profile is no longer available/u);
});

test("late group policy preview cannot populate a client or new administrator session", async () => {
  for (const role of ["client", "owner"]) {
    const h = harness(), pending = h.hook.reviewGroupPolicy(accounts, "limited-policy");
    h.context.currentRole = role; h.context.portalGeneration++; h.hook.reset();
    h.respond(0, preview()); await pending;
    assert.equal(h.calls[0].options.signal.aborted, true);
    assert.equal(h.get("bulk-dialog").open, false);
    assert.equal(h.get("bulk-rows").children.length, 0);
    assert.equal(h.get("bulk-apply").disabled, true);
  }
});

test("a failed identity-bound policy mutation never silently retargets the replacement", async () => {
  const h = harness(), pending = h.hook.reviewGroupPolicy([accounts[0]], "limited-policy");
  h.respond(0, preview([accounts[0]])); await pending;
  h.get("bulk-apply").click(); await flush();
  assert.equal(h.calls[1].options.headers["x-vpn-account-id"], "original-maya");
  h.respond(1, { error: "bulk_target_changed" }, 409); await flush();
  assert.equal(h.calls.length, 2);
  assert.match(h.get("bulk-rows").children[0].children[1].textContent, /account was replaced/u);
  assert.match(h.get("bulk-result").textContent, /0 of 1/u);
  h.get("bulk-apply").click(); await flush(); assert.equal(h.calls.length, 2);
});
