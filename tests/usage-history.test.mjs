import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/app.js", import.meta.url), "utf8");
const roleSource = source.slice(source.indexOf("function isAdminRole("), source.indexOf("let portalGeneration"));
const features = source.slice(source.indexOf("// Persistent usage"), source.lastIndexOf("initializePortal();"));
const counters = source.slice(source.indexOf("function formatBytes("), source.indexOf("function setActiveView("));
function node() {
  return { children: [], dataset: {}, value: "", checked: false, disabled: false, textContent: "",
    append(...items) { this.children.push(...items); }, replaceChildren(...items) { this.children = items; },
    setAttribute(name, value) { this[name] = value; }, addEventListener(name, callback) { this[name] = callback; },
    reportValidity() { return true; }, click() { this.clicked = true; },
  };
}
function deferred() { let resolve; const promise = new Promise(ok => { resolve = ok; }); return { promise, resolve }; }
function harness(fetch = async () => ({ ok: true, json: async () => data() })) {
  const context = vm.createContext({ fetch, document: { createElement: node, createElementNS: node },
    currentRole: "owner", portalGeneration: 1, usageRequestId: 0, exportRequestId: 0,
    responseJson: r => r.json(), URLSearchParams, URL: { createObjectURL() { context.downloads++; return "blob:private"; }, revokeObjectURL() {} },
    setTimeout() {}, downloads: 0, window: { confirm() { return true; } }, profileEditingUsername: "pixel", Date,
    runVpnUserEditorAction: async (...args) => { context.action = args; }, initializePortal: async () => {},
  });
  for (const name of ["sessionUsageState", "sessionUpdatedAt", "sessionTotalTraffic", "sessionTrafficUsers", "usageUsers", "usageDaily", "usageChart", "usageStatus", "usageCoverage", "usageDays", "usageUser", "loadUsageButton", "usageFilters", "exportHistoryButton", "historyStatus", "historyAction", "historyOutcome", "historyUsername", "historyFrom", "historyUntil", "disconnectUserButton", "userExpiryForm", "userExpiryInput", "userProfileDialog", "userProfileStatus"]) context[name] = node();
  context.usageDays.value = "30";
  vm.runInContext(roleSource + counters + features, context);
  return context;
}
function data() { return { users: [{ username: "pixel", upload_bytes: "1500000000", download_bytes: "1000000000000" }], daily: [{ day: "2026-12-14", username: "pixel", upload_bytes: "1500000000", download_bytes: "1000000000000" }], last_sample_at: 1797240000, sampling_interval_seconds: 30, coverage_note: "Collection gaps are not recovered." }; }

test("recorded traffic uses GB until 1000 GB and exposes daily chart values without HTML injection", () => {
  const context = harness();
  assert.equal(context.formatUsageBytes("999000000000"), "999.00 GB");
  assert.equal(context.formatUsageBytes("1000000000000"), "1.00 TB");
  assert.equal(context.formatUsageBytes(null), "Unavailable");
  const body = data(); body.users[0].username = "<img onerror=alert(1)>";
  context.renderUsageHistory(body);
  assert.equal(context.usageUsers.children[0].children[0].textContent, "<img onerror=alert(1)>");
  assert.equal(context.usageUsers.children[0].children[2].textContent, "1.00 TB");
  assert.equal(context.usageDaily.children[0].children[0].textContent, "2026-12-14");
  assert.equal(context.usageChart.children[0].children.length, 3);
  assert.match(context.usageCoverage.textContent, /gaps/);
});

test("delayed usage cannot expose previous owner's traffic after a role change", async () => {
  const delayed = deferred(); const context = harness(() => delayed.promise);
  const pending = context.loadUsage();
  context.currentRole = "client"; context.portalGeneration++;
  delayed.resolve({ ok: true, json: async () => data() }); await pending;
  assert.equal(context.usageUsers.children.length, 0);
  assert.equal(context.usageChart.children.length, 0);
});

test("usage filters are encoded and latest response wins", async () => {
  const delayed = deferred(); let calls = 0; const paths = [];
  const context = harness(path => { paths.push(path); return ++calls === 1 ? delayed.promise : Promise.resolve({ ok: true, json: async () => ({ ...data(), users: [], daily: [] }) }); });
  context.usageUser.value = "pixel+tablet"; context.usageDays.value = "7";
  const first = context.loadUsage(); await context.loadUsage();
  delayed.resolve({ ok: true, json: async () => data() }); await first;
  assert.match(paths[0], /days=7&username=pixel%2Btablet/);
  assert.match(context.usageUsers.children[0].children[0].textContent, /No recorded/);
});

test("filtered export cannot download a delayed secret blob after signout", async () => {
  const delayed = deferred(); let requested;
  const context = harness(async path => { requested = path; return { ok: true, blob: () => delayed.promise }; });
  context.historyUsername.value = "pixel"; context.historyFrom.value = "2026-12-01"; context.historyUntil.value = "2026-12-14";
  const pending = context.exportHistory(); await Promise.resolve();
  context.currentRole = null; context.portalGeneration++;
  delayed.resolve({}); await pending;
  assert.match(requested, /username=pixel&from=2026-12-01&until=2026-12-14/);
  assert.equal(context.downloads, 0);
});

test("expiry save sends unix seconds and clearing leaves activation unchanged", async () => {
  const context = harness();
  context.userExpiryInput.value = "2099-12-14T12:00";
  await context.userExpiryForm.submit({ preventDefault() {} });
  assert.equal(context.action[2], "/expiry");
  assert.equal(context.action[3].expires_at, Math.floor(new Date("2099-12-14T12:00").getTime() / 1000));
  context.userExpiryInput.value = "";
  await context.userExpiryForm.submit({ preventDefault() {} });
  assert.equal(context.action[3].expires_at, null);
  assert.match(context.action[4], /activation is unchanged/);
});


test("calendar month selection requests a UTC month period", async () => {
  let path;
  const context = harness(async request => { path = request; return { ok: true, json: async () => data() }; });
  context.usageDays.value = "month";
  await context.loadUsage();
  assert.match(path, /period=month/);
  assert.doesNotMatch(path, /days=/);
});
