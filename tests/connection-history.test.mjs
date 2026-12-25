import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/connection-history.js", import.meta.url), "utf8");
const tick = () => new Promise(resolve => setImmediate(resolve));
function node(tag = "div") {
  return { tagName: tag, className: "", open: false, children: [], textContent: "", dataset: {}, value: "", hidden: false, disabled: false, listeners: {},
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
function all(value, predicate) { return [...(predicate(value) ? [value] : []), ...(value.children || []).flatMap(child => all(child, predicate))]; }
function byClass(value, name) { return all(value, child => (child.className || "").split(" ").includes(name)); }
function fact(value, label) { return all(value, child => child.tagName === "div" && child.children?.[0]?.tagName === "dt" && child.children[0].textContent === label)[0]?.children[1]?.textContent; }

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

test("session cards separate readable headers, primary facts and collapsed timing details", async () => {
  const h = harness(); await h.open();
  const card = h.get("#connection-list").children[0];
  assert.equal(card.tagName, "li"); assert.equal(card.className, "connection-card");
  const heading = byClass(card, "connection-card-heading")[0];
  assert.equal(heading.children[0].tagName, "h3");
  assert.equal(heading.children[0].textContent, "<img onerror=alert(1)>");
  assert.equal(heading.children[1].textContent, "Recently observed");
  assert.equal(heading.children[1].dataset.state, "observed");
  const primary = byClass(card, "connection-facts")[0];
  assert.equal(primary.tagName, "dl");
  assert.equal(fact(primary, "Source IP"), "203.0.113.1");
  assert.equal(fact(primary, "Assigned IP"), "10.8.0.2");
  assert.equal(fact(primary, "Last seen"), new Date(1700000030 * 1000).toLocaleString());
  assert.equal(fact(primary, "Observed upload / download"), "1.50 GB / 1.00 TB");
  assert.equal(fact(primary, "Uptime at last observation (router estimate)"), "0h 2m 10s");
  assert.equal(fact(primary, "First seen"), undefined);
  const details = byClass(card, "connection-details")[0];
  assert.equal(details.tagName, "details"); assert.equal(details.open, false);
  assert.equal(details.children[0].tagName, "summary");
  assert.equal(details.children[0].textContent, "Timing and traffic details");
  assert.equal(fact(details, "Observed span"), "0h 0m 30s");
  assert.equal(fact(details, "Measured intervals"), "1");
  assert.match(text(details), /not exact connect \/ disconnect times/);
});

test("zero measured intervals and missing counters never invent traffic or timing zeroes", async () => {
  const row = { ...data().observations[0], measured_intervals: 0, upload_bytes: "0", download_bytes: "0" };
  const h = harness(async () => response(data({ observations: [row] }))); await h.open();
  assert.equal(fact(h.get("#connection-list"), "Observed upload / download"), "No measured intervals");
  for (const bad of [null, "", false, "not-a-counter", -1]) {
    const invalid = { ...row, measured_intervals: 1, upload_bytes: bad, download_bytes: bad, first_seen_at: null, last_seen_at: null, router_reported_uptime_seconds: null, excluded_intervals: null };
    const h = harness(async () => response(data({ observations: [invalid] }))); await h.open();
    assert.equal(fact(h.get("#connection-list"), "Observed upload / download"), "Unavailable / Unavailable");
    assert.equal(fact(h.get("#connection-list"), "Observed span"), "Unavailable");
    assert.equal(fact(h.get("#connection-list"), "Last seen"), "Unavailable");
    assert.equal(fact(h.get("#connection-list"), "Excluded or baseline intervals"), "Unavailable");
    assert.doesNotMatch(text(h.get("#connection-list")), /Invalid Date/);
  }
  const h2 = harness(async () => response(data({ observations: [{ ...row, measured_intervals: null }] }))); await h2.open();
  assert.equal(fact(h2.get("#connection-list"), "Observed upload / download"), "Measurement unavailable");
});

test("long usernames and IPv6 remain literal and conservative end badges never imply live connection", async () => {
  const name = "a-long-username-with-no-short-fragments";
  const ip = "2001:0db8:1234:5678:9abc:def0:1234:5678";
  const rows = [
    { ...data().observations[0], username: name, source_ip: ip, assigned_ip: ip, end_reason: "not_observed", ended_observed_at: 1700000030 },
    { ...data().observations[0], username: "gap", end_reason: "observation_gap" },
    { ...data().observations[0], username: "reason", ended_observed_at: 1700000030, end_reason: null },
    { ...data().observations[0], username: "invalid-time", first_seen_at: Number.MAX_SAFE_INTEGER, last_seen_at: -1 },
  ];
  const h = harness(async () => response(data({ observations: rows, collection_available: false }))); await h.open();
  const cards = h.get("#connection-list").children;
  assert.equal(byClass(cards[0], "connection-account")[0].textContent, name);
  assert.equal(fact(cards[0], "Source IP"), ip);
  assert.equal(byClass(cards[0], "connection-state-badge")[0].textContent, "No longer observed");
  assert.equal(byClass(cards[1], "connection-state-badge")[0].dataset.state, "uncertain");
  assert.match(byClass(cards[2], "connection-state-badge")[0].textContent, /reason unavailable/);
  assert.equal(fact(cards[3], "Observed span"), "Unavailable");
  assert.equal(fact(cards[3], "First seen"), "Unavailable");
  assert.doesNotMatch(text(h.get("#connection-list")), /Connected|Disconnected|Invalid Date/);
});

test("history keeps the 500 observation cap and exact decimal GB to TB boundary", async () => {
  const row = { ...data().observations[0], upload_bytes: "999999999999", download_bytes: "1000000000000" };
  const rows = Array.from({ length: 510 }, (_, index) => ({ ...row, id: index + 1 }));
  const h = harness(async () => response(data({ observations: rows }))); await h.open();
  assert.equal(h.get("#connection-list").children.length, 1);
  assert.equal(byClass(h.get("#connection-list"), "connection-history-entries")[0].children.length, 499);
  assert.equal(h.get("#connection-more").hidden, true);
  assert.equal(fact(h.get("#connection-list"), "Observed upload / download"), "999.99 GB / 1.00 TB");
  assert.match(h.get("#connection-status").textContent, /Showing at most 500 observations/);
});

test("groups loaded observations by account across pages without merging their session data", async () => {
  const first = { ...data().observations[0], id: 8, username: "Phone", last_seen_at: 1700000030, source_ip: "203.0.113.1" };
  const older = { ...first, id: 7, username: "phone", last_seen_at: 1700000000, source_ip: "203.0.113.2", end_reason: "observation_gap" };
  const other = { ...first, id: 6, username: "Laptop", source_ip: "203.0.113.3" };
  let page = 0;
  const h = harness(async () => response(++page === 1 ? data({ observations: [first], next_before: 7 }) : data({ observations: [older, other], next_before: null })));
  await h.open();
  h.get("#connection-more").listeners.click(); await tick();
  const cards = h.get("#connection-list").children;
  assert.equal(cards.length, 2);
  assert.equal(byClass(cards[0], "connection-account")[0].textContent, "Phone");
  assert.equal(fact(cards[0], "Source IP"), "203.0.113.1");
  const history = byClass(cards[0], "connection-history")[0];
  assert.equal(history.open, false);
  assert.equal(history.children[0].textContent, "Past observations loaded (1)");
  assert.equal(fact(history, "Source IP"), "203.0.113.2");
  assert.match(text(history), /Collection gap — end unknown/);
  assert.match(h.get("#connection-status").textContent, /2 accounts, 3 observations/);
  assert.equal(h.get("#connection-more").hidden, true);
});

test("pagination preserves an expanded history and keeps unknown accounts separate", async () => {
  const base = data().observations[0];
  let page = 0;
  const h = harness(async () => response(++page === 1 ? data({ observations: [{ ...base, id: 9 }, { ...base, id: 8 }], next_before: 8 }) : data({ observations: [{ ...base, id: 7 }, { ...base, username: null }, { ...base, username: null }], next_before: null })));
  await h.open();
  byClass(h.get("#connection-list"), "connection-history")[0].open = true;
  h.get("#connection-more").listeners.click(); await tick();
  assert.equal(h.get("#connection-list").children.length, 3);
  assert.equal(byClass(h.get("#connection-list"), "connection-history")[0].open, true);
  assert.equal(byClass(h.get("#connection-list"), "connection-history")[0].children[0].textContent, "Past observations loaded (2)");
});

test("unknown and prototype end-reason keys use the conservative uncertain label", async () => {
  for (const reason of ["constructor", "__proto__", "toString", "new_unknown_reason"]) {
    const row = { ...data().observations[0], end_reason: reason };
    const h = harness(async () => response(data({ observations: [row] }))); await h.open();
    const badge = byClass(h.get("#connection-list"), "connection-state-badge")[0];
    assert.equal(badge.textContent, "End uncertain"); assert.equal(badge.dataset.state, "uncertain");
  }
});

test("Connections owns cascade specificity and keeps complete coverage behind native disclosure", () => {
  const html = readFileSync(new URL("../static/index.html", import.meta.url), "utf8");
  const css = readFileSync(new URL("../static/themes.css", import.meta.url), "utf8");
  const panel = html.split('id="connections-panel"')[1].split('id="history-panel"')[0];
  assert.match(panel, /class="connection-intro">Sampled observations, not live status or exact disconnect times/);
  assert.match(panel, /Traffic covers measured intervals, not full session totals/);
  assert.match(panel, /<details class="connection-methodology"><summary>How these observations are collected<\/summary><p id="connection-coverage"><\/p><\/details>/);
  assert.doesNotMatch(panel, /<details[^>]*\bopen\b/);
  assert.ok(html.indexOf('href="/themes.css"') > html.indexOf('href="/styles.css"'));
  assert.match(css, /#connections-panel #connection-list > \.connection-card\s*\{[^}]*display:\s*block;[^}]*min-width:\s*0;/);
  assert.match(css, /#connections-panel \.connection-facts\s*\{[^}]*grid-template-columns:\s*repeat\(2, minmax\(0, 1fr\)\)/);
  assert.match(css, /#connections-panel \.connection-account\s*\{[^}]*min-width:\s*0;[^}]*overflow-wrap:\s*anywhere/);
  assert.match(css, /#connections-panel \.connection-details summary:focus-visible/);
  const scoped = css.slice(css.indexOf("/* Connections owns its layout."));
  assert.ok(css.indexOf("/* Connections owns its layout.") > css.indexOf('html[data-theme="orbit"] .server-status li'));
  assert.match(scoped, /@media \(max-width: 540px\)[\s\S]*grid-template-columns: minmax\(0, 1fr\)/);
  // An ID-scoped card selector outranks both inherited class-only flex rules.
  const cardSelector = "#connections-panel #connection-list > .connection-card";
  for (const legacy of [".server-status li", 'html[data-theme="orbit"] .server-status li']) {
    assert.ok((cardSelector.match(/#/g) || []).length > (legacy.match(/#/g) || []).length);
  }
});
