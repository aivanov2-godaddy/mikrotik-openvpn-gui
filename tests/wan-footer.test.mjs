import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/app.js", import.meta.url), "utf8");
const roleSource = source.slice(source.indexOf("function isAdminRole("), source.indexOf("let portalGeneration"));
const footerSource = source.slice(source.indexOf("function setFooterStatus("), source.indexOf("async function initializePortal()"));
const statsSource = source.slice(source.indexOf("function formatBytes("), source.indexOf("function setActiveView("));
const refreshSource = source.slice(source.indexOf("async function refreshInventory()"), source.indexOf('setupForm.addEventListener("submit",'));

function node() {
  return {
    children: [], dataset: {}, hidden: false, value: "",
    set textContent(value) { this.value = value; this.children = []; },
    get textContent() { return this.value + this.children.map(child => child.textContent).join(" "); },
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.value = ""; this.children = children; },
  };
}

function harness(fetch = async () => ({ status: 200, ok: true, json: async () => inventory("1073741824") })) {
  const context = vm.createContext({
    currentRole: "owner", activeView: "overview", portalGeneration: 1, inventoryRequestId: 0, openDevicesUsername: null,
    fetch, document: { createElement: node }, responseJson: response => response.json(),
    setServerReadiness() {}, setRouterState() {}, refreshOpenVpnSetup: async () => {},
  });
  for (const name of ["footerStatus", "footerStatusCopy", "routerModel", "routerVersion", "routerUptime", "serverList", "userList", "userCount", "sessionCount", "liveSessionList", "noticeTitle", "portalNotice", "noticeCopy", "noticeDiagnose", "routerSummary"]) {
    context[name] = node();
  }
  context.noticeDiagnose.hidden = true;
  for (const name of ["sessionUsageState", "sessionUpdatedAt", "sessionTotalTraffic", "sessionTrafficUsers"]) context[name] = node();
  vm.runInContext(roleSource + footerSource + statsSource + refreshSource, context);
  context.initializePortal = async () => {
    context.portalGeneration++;
    context.currentRole = null;
    context.setFooterStatus("unknown", "Signed out");
  };
  return context;
}

function inventory(tx, rx = "2147483648") {
  return { router: {
    model: "Test router", version: "test", uptime: "1d2h",
    cpu_usage_percent: 5, memory_used_bytes: 256 * 1048576, memory_total_bytes: 1024 * 1048576,
    wan_tx_bytes: tx, wan_rx_bytes: rx,
  }, ovpn_servers: [], vpn_users: [], active_sessions: [] };
}

function response(data) { return { status: 200, ok: true, json: async () => data }; }
function deferred() { let resolve; let reject; const promise = new Promise((ok, fail) => { resolve = ok; reject = fail; }); return { promise, resolve, reject }; }
function readings(context) { return context.footerStatusCopy.children.map(item => item.children.map(child => child.textContent)); }

test("VPN user rows separate connection and access states and retain expiry", async () => {
  const data = inventory("0");
  data.vpn_users = [
    { username: "online", profile: "default", active: true, enabled: true },
    { username: "offline", profile: "default", active: false, enabled: false, expires_at: 1 },
    { username: "unknown", profile: "default", active: false, enabled: null },
  ];
  const context = harness(async () => response(data));
  await context.refreshInventory();
  const rows = context.userList.children;
  assert.equal(rows.length, 3);
  assert.equal(rows[0].children.length, 5);
  assert.equal(rows[0].children[2].children[0].textContent, "Online");
  assert.equal(rows[0].children[2].children[0].dataset.state, "online");
  assert.equal(rows[0].children[3].textContent, "Enabled");
  assert.equal(rows[1].children[2].children[0].textContent, "Offline");
  assert.equal(rows[1].children[2].children[0].dataset.state, "offline");
  assert.match(rows[1].children[3].textContent, /^Disabled · Expired /);
  assert.equal(rows[2].children[3].textContent, "Unknown");
});

test("the empty VPN user row spans all five columns", async () => {
  const context = harness();
  await context.refreshInventory();
  assert.equal(context.userList.children[0].children[0].colSpan, 5);
});

test("formats cumulative counters in decimal GB/TB without losing unsigned 64-bit precision", () => {
  const context = harness();
  for (const [value, expected] of [
    ["0", "0.00 GB"], ["1", "0.00 GB"], ["1000000000", "1.00 GB"],
    ["1500000000", "1.50 GB"], ["999000000000", "999.00 GB"],
    ["1000000000000", "1.00 TB"], ["1250000000000", "1.25 TB"],
    ["18446744073709551615", "18446744.07 TB"],
  ]) assert.equal(context.formatByteCount(value), expected);
  for (const invalid of [null, undefined, "", "-1", "+1", " 1", "1.5", "1e3", "18446744073709551616", -1, NaN, Number.MAX_SAFE_INTEGER + 1]) {
    assert.equal(context.formatByteCount(invalid), "—");
  }
});

test("places WAN Tx/Rx Bytes between RAM and uptime and retains each metric as a wrapping item", () => {
  const context = harness();
  context.renderRouterFooter(inventory("1073741824").router);
  assert.deepEqual(readings(context), [
    ["Test router · test"], ["CPU", "5%"], ["RAM", "256 / 1024 MiB (25%)"],
    ["Tx/Rx Bytes", "1.07 GB / 2.15 GB"], ["Uptime", "1d2h"],
  ]);
  assert.equal(context.footerStatusCopy.children[3].className, "statusbar-item statusbar-wan");
});

test("unknown fresh counters replace prior totals and never become zero", async () => {
  const context = harness(async () => response(inventory(null, null)));
  context.renderRouterFooter(inventory("1073741824").router);
  await context.refreshInventory();
  assert.deepEqual(readings(context)[3], ["Tx/Rx Bytes", "— / —"]);
  context.renderRouterFooter(inventory("0", null).router);
  assert.deepEqual(readings(context)[3], ["Tx/Rx Bytes", "0.00 GB / —"]);
  context.renderRouterFooter(inventory("999000000000", "1000000000000").router);
  assert.deepEqual(readings(context)[3], ["Tx/Rx Bytes", "999.00 GB / 1.00 TB"]);
});

test("connection failure clears prior router and WAN readings", async () => {
  const context = harness(async () => { throw new Error("offline"); });
  context.renderRouterFooter(inventory("1073741824").router);
  await context.refreshInventory();
  assert.equal(context.noticeDiagnose.hidden, false);
  assert.equal(context.footerStatus.dataset.state, "error");
  assert.equal(context.footerStatusCopy.children.length, 0);
  assert.equal(context.footerStatusCopy.textContent, "RouterOS unavailable · state unverified");
  assert.equal(context.routerSummary.hidden, false, "owner History navigation stays usable during router outage");
  assert.equal(context.routerModel.textContent, "Unavailable");
  assert.equal(context.liveSessionList.children[0].textContent, "Live session data unavailable.");
});

test("the next successful poll restores router state and hides recovery guidance", async () => {
  let requests = 0;
  const context = harness(async () => ++requests === 1
    ? Promise.reject(new Error("offline"))
    : response(inventory("1000000000")));
  await context.refreshInventory();
  assert.equal(context.noticeDiagnose.hidden, false);
  await context.refreshInventory();
  assert.equal(context.noticeDiagnose.hidden, true);
  assert.equal(context.portalNotice.dataset.state, "ready");
  assert.equal(context.routerModel.textContent, "Test router");
});

test("an older owner refresh cannot overwrite newer WAN readings", async () => {
  const older = deferred();
  const newer = deferred();
  let requests = 0;
  const context = harness(() => (++requests === 1 ? older.promise : newer.promise));
  const first = context.refreshInventory();
  const second = context.refreshInventory();
  newer.resolve(response(inventory("3221225472")));
  await second;
  older.resolve(response(inventory("1073741824")));
  await first;
  assert.deepEqual(readings(context)[3], ["Tx/Rx Bytes", "3.22 GB / 2.15 GB"]);
});

test("an older successful refresh cannot revive WAN readings after the latest failure", async () => {
  const older = deferred();
  let requests = 0;
  const context = harness(() => (++requests === 1 ? older.promise : Promise.reject(new Error("offline"))));
  const first = context.refreshInventory();
  await context.refreshInventory();
  older.resolve(response(inventory("1073741824")));
  await first;
  assert.equal(context.footerStatus.dataset.state, "error");
  assert.equal(context.footerStatusCopy.children.length, 0);
});

test("client views cannot query global WAN inventory or accept a stale owner response", async () => {
  const pending = deferred();
  let requests = 0;
  const context = harness(() => { requests++; return pending.promise; });
  const first = context.refreshInventory();
  context.portalGeneration++;
  context.currentRole = "client";
  context.setFooterStatus("ready", "Client connection status");
  pending.resolve(response(inventory("1073741824")));
  await first;
  await context.refreshInventory();
  assert.equal(requests, 1);
  assert.equal(context.footerStatusCopy.textContent, "Client connection status");
});
