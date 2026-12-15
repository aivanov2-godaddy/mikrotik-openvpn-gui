import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/health-diagnostics.js", import.meta.url), "utf8");
function harness(role = "owner") {
  const nodes = new Map(), observers = [], calls = [];
  const makeNode = () => ({ textContent: "", dataset: {}, hidden: false, disabled: false, children: [], listeners: new Map(),
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; },
    addEventListener(name, callback) { this.listeners.set(name, callback); } });
  const node = selector => { if (!nodes.has(selector)) nodes.set(selector, makeNode()); return nodes.get(selector); };
  let resolveResponse;
  const context = {
    document: { querySelector: node, body: {}, createElement: makeNode },
    currentRole: role, portalGeneration: 1, AbortController, setTimeout, clearTimeout,
    MutationObserver: class { constructor(callback) { observers.push(callback); } observe() {} },
    formatBytes: value => value + " bytes",
    fetch: async (path, options) => {
      return new Promise(resolve => { calls.push({ path, options, resolve }); resolveResponse = resolve; });
    }
  };
  vm.createContext(context); vm.runInContext(source, context);
  return { context, node, calls, resolve: report => resolveResponse({ ok: true, json: async () => report }),
    respond: (index, report) => calls[index].resolve({ ok: true, json: async () => report }),
    logout() { context.currentRole = null; context.portalGeneration++; for (const observer of observers) observer(); } };
}
const report = { checked_at: 1700000000, checks: [{ component: "redis", status: "ok", summary: "Private session storage responded.", guidance: "No configuration was changed.", latency_ms: 2 }] };

test("health requests never start for unauthenticated or VPN client views", async () => {
  for (const role of [null, "client", "unsupported"]) {
    const h = harness(role);
    await h.context.portalHealth.open();
    assert.equal(h.calls.length, 0);
  }
});

test("all operational administrator roles can inspect independent component cards", async () => {
  for (const role of ["owner", "operator", "viewer"]) {
    const h = harness(role);
    const request = h.context.portalHealth.open();
    h.resolve(report); await request;
    assert.equal(h.calls.length, 1);
    assert.equal(h.calls[0].path, "/api/health-diagnostics");
    assert.equal(h.calls[0].options.cache, "no-store");
    assert.equal(h.node("#health-checks").children.length, 1);
    assert.match(h.node("#health-status").textContent, /Read-only checks/u);
  }
});

test("late health response cannot populate the next signed-out session", async () => {
  const h = harness();
  const request = h.context.portalHealth.open();
  h.logout(); h.resolve(report); await request;
  assert.equal(h.calls[0].options.signal.aborted, true);
  assert.equal(h.node("#health-checks").children.length, 0);
  assert.equal(h.node("#health-status").textContent, "Health checks have not been loaded.");
});

test("hidden panels do not fetch or accept late content", async () => {
  const h = harness();
  const request = h.context.portalHealth.open();
  h.node("#health-panel").hidden = true;
  h.resolve(report); await request;
  assert.equal(h.node("#health-checks").children.length, 0);
  await h.context.portalHealth.open();
  assert.equal(h.calls.length, 1);
});

test("component copy stays text and unknown prototype keys are ignored", async () => {
  const h = harness();
  const request = h.context.portalHealth.open();
  h.resolve({ ...report, checks: [
    { component: "constructor", status: "ok", summary: "Ignore this" },
    { component: "database", status: "__proto__", summary: '<img src=x onerror="alert(1)">', guidance: "Read-only" }
  ] }); await request;
  const cards = h.node("#health-checks").children;
  assert.equal(cards.length, 1);
  assert.equal(cards[0].dataset.state, "unknown");
  assert.equal(cards[0].children[1].textContent, '<img src=x onerror="alert(1)">');
  assert.equal(cards[0].children[1].children.length, 0);
});

test("reset permits a new request and a late previous response cannot replace it", async () => {
  const h = harness();
  const old = h.context.portalHealth.open();
  h.context.portalHealth.reset();
  assert.equal(h.calls[0].options.signal.aborted, true);
  const next = h.context.portalHealth.open();
  h.respond(1, report); await next;
  assert.equal(h.calls.length, 2);
  assert.equal(h.node("#health-checks").children.length, 1);
  h.respond(0, { ...report, checks: [{ ...report.checks[0], summary: "Stale response" }] }); await old;
  assert.equal(h.node("#health-checks").children[0].children[1].textContent, "Private session storage responded.");
  assert.equal(h.calls[1].options.signal.aborted, false);
});
