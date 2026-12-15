import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/connection-history.js", import.meta.url), "utf8");
const tick = () => new Promise(resolve => setImmediate(resolve));
function node() {
  return { children: [], textContent: "", dataset: {}, value: "", hidden: false, disabled: false, listeners: {},
    append(...children) { this.children.push(...children); }, replaceChildren(...children) { this.children = children; },
    addEventListener(event, callback) { this.listeners[event] = callback; }, reset() {},
    set innerHTML(_) { throw new Error("Unsafe HTML rendering"); }
  };
}
function data(overrides = {}) { return { collection_available: true, last_sample_at: 1700000030, next_before: 7, coverage_note: "Gaps excluded.", observations: [{ id: 8, username: "<img onerror=alert(1)>", source_ip: "203.0.113.1", assigned_ip: "10.8.0.2", first_seen_at: 1700000000, last_seen_at: 1700000030, estimated_started_at: 1699999900, router_reported_uptime_seconds: 130, upload_bytes: "1500000000", download_bytes: "1000000000000", measured_intervals: 1, excluded_intervals: 1 }], ...overrides }; }
const response = body => ({ ok: true, json: async () => body });
function harness(fetch = async () => response(data()), role = "owner") {
  const nodes = new Map(), paths = [];
  const get = selector => { if (!nodes.has(selector)) nodes.set(selector, node()); return nodes.get(selector); };
  get("#connection-days").value = "30";
  const context = vm.createContext({ document: { querySelector: get, createElement: node, createTextNode: value => ({ textContent: value }) }, currentRole: role, portalGeneration: 1, AbortController, URLSearchParams, Date, fetch: async (path, options) => { paths.push(path); return fetch(path, options); } });
  vm.runInContext(source, context);
  return { context, get, paths, open: () => context.portalConnections.open(), reset: () => context.portalConnections.reset() };
}
function text(value) { return value.textContent + value.children?.map(text).join(""); }

test("connection observations render as text with conservative labels and GB/TB", async () => {
  const h = harness(); await h.open();
  const content = text(h.get("#connection-list"));
  assert.match(content, /<img onerror=alert\(1\)>/);
  assert.match(content, /Recently observed/); assert.match(content, /1\.50 GB \/ 1\.00 TB/);
  assert.match(content, /Not full session totals/); assert.match(content, /Estimated connection start/);
  assert.equal(h.get("#connection-coverage").textContent, "Gaps excluded.");
});

test("staff roles read observations, VPN clients never make the request", async () => {
  for (const role of ["owner", "operator", "viewer"]) { const h = harness(undefined, role); await h.open(); assert.equal(h.paths.length, 1); }
  for (const role of ["client", null, "unknown"]) { const h = harness(undefined, role); await h.open(); assert.equal(h.paths.length, 0); }
});

test("delayed history cannot populate a signed-out view", async () => {
  let resolve; const h = harness(() => new Promise(ok => { resolve = ok; }));
  const pending = h.open(); h.context.currentRole = null; h.context.portalGeneration++; h.reset();
  resolve(response(data())); await pending;
  assert.equal(h.get("#connection-list").children.length, 0);
  assert.equal(h.get("#connection-coverage").textContent, "");
});

test("latest response wins and query values are encoded", async () => {
  let resolve, count = 0;
  const h = harness(() => ++count === 1 ? new Promise(ok => { resolve = ok; }) : Promise.resolve(response(data({ observations: [] }))));
  h.get("#connection-username").value = "pixel+tablet"; const pending = h.open(); await h.open();
  resolve(response(data())); await pending;
  assert.match(h.paths[0], /username=pixel%2Btablet/);
  assert.equal(h.get("#connection-list").children.length, 0);
});

test("pagination preserves filters and cannot append after filters change", async () => {
  const h = harness(); await h.open();
  h.get("#connection-more").listeners.click(); await tick();
  assert.match(h.paths[1], /before=7/);
  h.get("#connection-state").value = "uncertain";
  h.get("#connection-more").listeners.click(); await tick();
  assert.equal(h.paths.length, 2);
});

test("outages label open observations unknown and failed queries cannot paginate", async () => {
  const h = harness(async () => response(data({ collection_available: false }))); await h.open();
  assert.match(text(h.get("#connection-list")), /current state unknown/);
  assert.match(h.get("#connection-status").textContent, /unavailable or stale/);
  const denied = harness(async () => ({ ok: false, json: async () => ({ error: "connection_history_filter_invalid" }) })); await denied.open();
  assert.match(denied.get("#connection-status").textContent, /valid username/);
  assert.equal(denied.get("#connection-more").hidden, true);
});
