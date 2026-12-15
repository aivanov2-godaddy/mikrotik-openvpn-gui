import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";
const source = readFileSync(new URL("../static/access-policies.js", import.meta.url), "utf8");
const deferred = () => { let resolve; const promise = new Promise(ok => { resolve = ok; }); return { promise, resolve }; };
function node() {
  return { children: [], listeners: {}, dataset: {}, value: "", textContent: "", disabled: false,
    append(...children) { this.children.push(...children); }, replaceChildren(...children) { this.children = children; },
    get options() { return this.children; }, focus() {},
    addEventListener(type, fn) { this.listeners[type] = fn; },
  };
}
function harness(fetch) {
  const nodes = Object.fromEntries(["form","list","status","id","name","base","upload","download","session","new","refresh","presets"].map(key => [key, node()]));
  const templates = ["guest","standard","unlimited"].map(name => Object.assign(node(), { dataset: { policyTemplate: name } }));
  nodes.form.reset = () => { for (const key of ["id","name","upload","download","session"]) nodes[key].value = ""; };
  nodes.form.querySelectorAll = () => Object.values(nodes).filter(n => n !== nodes.form);
  const context = vm.createContext({ fetch, currentRole: "owner", portalGeneration: 1, csrfToken: "csrf",
    window: { confirm: () => true }, document: { createElement: node,
      querySelector: s => s === ".policy-presets" ? nodes.presets : nodes[s.replace("#policy-", "")], querySelectorAll: () => templates },
  });
  vm.runInContext(source, context);
  return { context, nodes, templates, ui: context.window.portalPolicies };
}
const policy = name => ({ id: "policy-id", name, profile_name: "vp-policy-test", base_profile: "default", upload_mbps: 5, download_mbps: 20, session_minutes: 120, status: "active" });
const response = policies => ({ ok: true, status: 200, json: async () => ({ policies, base_profiles: ["default"], routeros_available: true }) });

test("clients cannot load policies; delayed owner response cannot repopulate after logout", async () => {
  const pending = deferred(); let calls = 0;
  const h = harness(() => { calls++; return pending.promise; });
  const load = h.ui.open();
  h.context.currentRole = "client"; h.context.portalGeneration++; h.ui.reset();
  pending.resolve(response([policy("Private owner policy")])); await load;
  assert.equal(h.nodes.list.children.length, 0); assert.equal(h.nodes.status.textContent, "");
  await h.ui.open(); assert.equal(calls, 1);
});

test("late JSON cannot overwrite the next owner's policy state", async () => {
  const oldJson = deferred(); let calls = 0;
  const h = harness(async () => ++calls === 1 ? { ok: true, status: 200, json: () => oldJson.promise } : response([policy("New owner")]));
  const old = h.ui.open(); await Promise.resolve();
  h.context.portalGeneration++; h.ui.reset(); await h.ui.open();
  oldJson.resolve({ policies: [policy("Old owner")], base_profiles: ["private"], routeros_available: true }); await old;
  assert.equal(h.nodes.list.children[0].children[0].textContent, "New owner");
  assert.equal(h.nodes.base.options[1].value, "default");
});

test("template selection fills a draft without creating a router policy", async () => {
  let calls = 0;
  const h = harness(async () => { calls++; return response([]); }); await h.ui.open();
  h.templates[0].listeners.click();
  assert.equal(h.nodes.name.value, "Guest"); assert.equal(h.nodes.upload.value, 5);
  assert.equal(h.nodes.download.value, 20); assert.equal(calls, 1);
});

test("delete sends CSRF and ignores its result after role change", async () => {
  const pending = deferred(); const requests = [];
  const h = harness((path, options) => { requests.push([path, options]); return requests.length === 1 ? Promise.resolve(response([policy("Guest")])) : pending.promise; });
  await h.ui.open();
  const remove = h.nodes.list.children[0].children[4].children[1].listeners.click();
  assert.equal(requests[1][1].method, "DELETE"); assert.equal(requests[1][1].headers["x-csrf-token"], "csrf");
  h.context.currentRole = "client"; h.context.portalGeneration++; h.ui.reset();
  pending.resolve({ ok: true, status: 204 }); await remove;
  assert.equal(requests.length, 2); assert.equal(h.nodes.list.children.length, 0);
});

test("Viewer and Operator can read policies while all policy mutation controls stay unavailable", async () => {
  for (const role of ["viewer", "operator"]) {
    const calls = [];
    const h = harness(async (...args) => { calls.push(args); return response([policy("Guest")]); });
    h.context.currentRole = role;
    await h.ui.open();
    assert.equal(h.nodes.form.hidden, true);
    assert.equal(h.nodes.presets.hidden, true);
    const actions = h.nodes.list.children[0].children[4].children;
    assert.equal(actions[0].disabled, true); assert.equal(actions[1].disabled, true);
    h.templates[0].listeners.click();
    h.nodes.form.listeners.submit({ preventDefault() {} }); await Promise.resolve();
    assert.equal(calls.length, 1);
  }
});
