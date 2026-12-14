import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/app.js", import.meta.url), "utf8");
const downloadSource = source.slice(
  source.indexOf("function cancelClientProfileDownload()"),
  source.indexOf("async function refreshClientDevices()"),
);
const signoutSource = source.slice(
  source.indexOf('signoutButton.addEventListener("click",'),
  source.indexOf('addUserButton.addEventListener("click",'),
);
const clientStatusSource = source.slice(
  source.indexOf("async function refreshClientStatus()"),
  source.indexOf("function cancelClientProfileDownload()"),
);
const clientDevicesSource = source.slice(
  source.indexOf("async function refreshClientDevices()"),
  source.indexOf("function formattedDeviceDate("),
);

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((ok, fail) => { resolve = ok; reject = fail; });
  return { promise, resolve, reject };
}

function harness(fetch) {
  const clicks = [];
  const urls = [];
  const timers = [];
  const context = vm.createContext({
    AbortController, fetch,
    currentRole: "client", portalGeneration: 1, profileDownloadController: null,
    csrfToken: "test-csrf", inventoryTimer: null,
    clientProfileDownloadButton: { disabled: false },
    clientProfileStatus: { dataset: {}, textContent: "" },
    signoutButton: { addEventListener(_type, callback) { this.click = callback; } },
    portalCard: {}, routerSummary: {}, authCard: {}, noticeCopy: {},
    noticeTitle: { textContent: "New account status" }, portalNotice: { dataset: {} },
    setFooterStatus() {}, clearOwnerFeatureState() {}, clientDevicePanel: { hidden: true },
    clientDeviceTableWrap: { hidden: true },
    clientDeviceList: { replacements: 0, replaceChildren() { this.replacements++; } },
    clientDevicesStatus: { dataset: {}, textContent: "New account devices" },
    document: { createElement: () => ({ click() { clicks.push(this.download); } }) },
    URL: {
      createObjectURL(blob) { urls.push(blob); return "blob:test"; },
      revokeObjectURL() {},
    },
    setTimeout(callback) { timers.push(callback); }, clearInterval() {},
    responseJson: (response) => response.json(),
  });
  vm.runInContext(downloadSource + signoutSource + clientStatusSource + clientDevicesSource, context);
  context.initializePortal = async () => {
    context.portalGeneration++;
    context.currentRole = null;
    context.cancelClientProfileDownload();
  };
  return { context, clicks, urls, timers };
}

function response(overrides = {}) {
  return {
    status: 200, ok: true,
    blob: async () => new Blob(["private profile"]),
    headers: { get: () => 'attachment; filename="client-one.ovpn"' },
    ...overrides,
  };
}

test("current client downloads exactly one profile and releases the button", async () => {
  const h = harness(async () => response());
  await h.context.downloadClientProfile();
  assert.deepEqual(h.clicks, ["client-one.ovpn"]);
  assert.equal(h.context.clientProfileStatus.dataset.state, "success");
  assert.equal(h.context.clientProfileDownloadButton.disabled, false);
  assert.equal(h.context.profileDownloadController, null);
  assert.equal(h.timers.length, 1);
});

test("owner and signed-out views cannot start a credential download", async () => {
  let requests = 0;
  const h = harness(async () => { requests++; return response(); });
  for (const role of ["owner", null]) {
    h.context.currentRole = role;
    await h.context.downloadClientProfile();
  }
  assert.equal(requests, 0);
});

test("a delayed response cannot download after the client view changes", async () => {
  const pending = deferred();
  const h = harness(() => pending.promise);
  const download = h.context.downloadClientProfile();
  h.context.portalGeneration++;
  h.context.currentRole = "owner";
  h.context.cancelClientProfileDownload();
  pending.resolve(response());
  await download;
  assert.equal(h.clicks.length, 0);
  assert.equal(h.urls.length, 0);
});

test("a delayed secret blob cannot download after account change", async () => {
  const pendingBlob = deferred();
  const h = harness(async () => response({ blob: () => pendingBlob.promise }));
  const download = h.context.downloadClientProfile();
  await Promise.resolve();
  h.context.portalGeneration++;
  h.context.cancelClientProfileDownload();
  h.context.clientProfileStatus.textContent = "New account status";
  pendingBlob.resolve(new Blob(["old account credential"]));
  await download;
  assert.equal(h.clicks.length, 0);
  assert.equal(h.urls.length, 0);
  assert.equal(h.context.clientProfileStatus.textContent, "New account status");
});

test("stale errors and completion cannot overwrite a newer active download", async () => {
  const oldResponse = deferred();
  const newResponse = deferred();
  let requests = 0;
  const h = harness(() => (++requests === 1 ? oldResponse.promise : newResponse.promise));
  const oldDownload = h.context.downloadClientProfile();
  h.context.portalGeneration++;
  h.context.cancelClientProfileDownload();
  const newDownload = h.context.downloadClientProfile();
  const active = h.context.profileDownloadController;
  oldResponse.reject(new Error("old download failed"));
  await oldDownload;
  assert.equal(h.context.profileDownloadController, active);
  assert.equal(h.context.clientProfileDownloadButton.disabled, true);
  assert.equal(h.context.clientProfileStatus.dataset.state, "info");
  newResponse.resolve(response());
  await newDownload;
  assert.equal(h.clicks.length, 1);
});

test("logout immediately aborts the download while session deletion is pending", async () => {
  const pendingProfile = deferred();
  const pendingLogout = deferred();
  let profileSignal;
  const h = harness((url, options) => {
    if (url === "/api/me/profile") { profileSignal = options.signal; return pendingProfile.promise; }
    return pendingLogout.promise;
  });
  const download = h.context.downloadClientProfile();
  const logout = h.context.signoutButton.click();
  assert.equal(profileSignal.aborted, true);
  assert.equal(h.context.currentRole, null);
  pendingProfile.resolve(response());
  await download;
  assert.equal(h.clicks.length, 0);
  assert.equal(h.context.clientProfileDownloadButton.disabled, true);
  pendingLogout.resolve({ ok: true });
  await logout;
});

test("a stale JSON error cannot replace the new view's status", async () => {
  const body = deferred();
  const h = harness(async () => response({ ok: false, status: 503, json: () => body.promise }));
  const download = h.context.downloadClientProfile();
  await Promise.resolve();
  h.context.portalGeneration++;
  h.context.cancelClientProfileDownload();
  h.context.clientProfileStatus.textContent = "New view";
  body.resolve({ error: "routeros_unavailable" });
  await download;
  assert.equal(h.context.clientProfileStatus.textContent, "New view");
  assert.equal(h.clicks.length, 0);
});

for (const method of ["refreshClientStatus", "refreshClientDevices"]) {
  test(`${method} ignores an old account's delayed JSON`, async () => {
    const body = deferred();
    const h = harness(async () => response({ json: () => body.promise }));
    const request = h.context[method]();
    await Promise.resolve();
    h.context.portalGeneration++;
    h.context.currentRole = "owner";
    body.resolve({ connected: true, devices: [{ device_name: "Old private device" }] });
    await request;
    assert.equal(h.context.noticeTitle.textContent, "New account status");
    assert.equal(h.context.clientDevicePanel.hidden, true);
    assert.equal(h.context.clientDeviceList.replacements, 0);
    assert.equal(h.context.clientDevicesStatus.textContent, "New account devices");
  });

  test(`${method} ignores stale failures and cannot start in an owner view`, async () => {
    const pending = deferred();
    let requests = 0;
    const h = harness(() => { requests++; return pending.promise; });
    const request = h.context[method]();
    h.context.portalGeneration++;
    h.context.currentRole = "owner";
    pending.reject(new Error("old account request failed"));
    await request;
    await h.context[method]();
    assert.equal(requests, 1);
    assert.equal(h.context.noticeTitle.textContent, "New account status");
    assert.equal(h.context.clientDevicesStatus.textContent, "New account devices");
  });
}

test("an old client's delayed 401 cannot reinitialize the new view", async () => {
  const pending = deferred();
  const h = harness(() => pending.promise);
  const request = h.context.refreshClientStatus();
  h.context.portalGeneration = 2;
  h.context.currentRole = "owner";
  pending.resolve(response({ status: 401, ok: false }));
  await request;
  assert.equal(h.context.portalGeneration, 2);
  assert.equal(h.context.currentRole, "owner");
});
