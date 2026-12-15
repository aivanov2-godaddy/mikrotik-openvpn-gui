import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/app.js", import.meta.url), "utf8");
const roleSource = source.slice(source.indexOf("function isAdminRole("), source.indexOf("let portalGeneration"));
const clearSource = source.slice(source.indexOf("function clearOwnerFeatureState()"), source.indexOf("async function initializePortal()"));
const historySource = source.slice(source.indexOf("async function loadHistory("), source.indexOf('userProfileDialog.addEventListener("cancel",'));
const editorSource = source.slice(source.indexOf("function resetVpnUserEditor()"), source.indexOf("async function loadHistory("));
function node() {
  return {
    children: [], dataset: {}, hidden: false, value: "", textContent: "", disabled: false,
    elements: { password: { value: "", focus() {} }, password_confirmation: { value: "" } },
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; },
    reset() { this.value = ""; for (const element of Object.values(this.elements)) element.value = ""; },
    close() { this.open = false; }, showModal() { this.open = true; }, reportValidity() { return true; },
    setAttribute(name, value) { this[name] = value; }, focus() {},
    addEventListener(type, callback) { this[type] = callback; },
  };
}
function deferred() { let resolve; const promise = new Promise(ok => { resolve = ok; }); return { promise, resolve }; }
function harness(fetch) {
  const context = vm.createContext({
    fetch, currentRole: "owner", portalGeneration: 1, historyRequestId: 0,
    historyCursor: null, historyHasMore: false, historyFilterKey: "", usageRequestId: 0, exportRequestId: 0, profileEditingUsername: "test", passwordEditingUsername: "test", editorEnabled: true, editorSerial: 0, openDevicesUsername: null, window: { confirm() { return true; } },
    csrfToken: "csrf", URLSearchParams, document: { createElement: node, querySelector() { return node(); } },
    responseJson: response => response.json(), setFormEnabled(form, enabled) { form.disabled = !enabled; },
    setUsersStatus() {}, refreshInventory: async () => {}, messages: { passwords_do_not_match: "Mismatch" },
  });
  for (const key of ["historyUsername", "historyFrom", "historyUntil", "exportHistoryButton", "usageUsers", "usageDaily", "usageChart", "usageUser", "usageFilters", "usageStatus", "usageCoverage", "loadUsageButton", "userExpiryForm", "userExpiryInput", "disconnectUserButton", "disconnectOnSuspend", "disconnectOnPassword", "historyList", "historyFilters", "historyStatus", "historyButton", "loadMoreHistoryButton", "historyAction", "historyOutcome", "liveSessionList", "sessionTrafficUsers", "sessionCount", "sessionUpdatedAt", "sessionTotalTraffic", "sessionUsageState", "userProfileDialog", "userProfileForm", "userProfileStatus", "userPasswordForm", "userPasswordStatus", "userProfileSelect", "userProfileDialogCopy", "userPasswordDialogCopy", "editUserPasswordButton", "toggleUserStateButton", "deleteEditorUserButton", "closeUserEditorButton", "saveUserProfileButton"]) context[key] = node();
  context.initializePortal = async () => { context.portalGeneration++; context.currentRole = null; context.clearOwnerFeatureState(); };
  vm.runInContext(roleSource + clearSource + historySource + editorSource, context);
  return context;
}
function historyResponse(events = [{ created_at: "now", actor: "owner@example.invalid", action: "sign_in", outcome: "success" }]) { return { ok: true, status: 200, json: async () => ({ events, next_before: null }) }; }

test("owner history response cannot repopulate DOM after signout or role change", async () => {
  const delayed = deferred();
  const context = harness(() => delayed.promise);
  const loading = context.loadHistory(true);
  context.portalGeneration++;
  context.currentRole = "client";
  context.clearOwnerFeatureState();
  delayed.resolve(historyResponse());
  await loading;
  assert.equal(context.historyList.children.length, 0);
  assert.equal(context.historyList.hidden, true);
  assert.equal(context.historyButton.disabled, false);
});

test("delayed history JSON cannot overwrite a newer owner's refreshed page", async () => {
  const json = deferred(); let calls = 0;
  const context = harness(async () => ++calls === 1 ? { ok: true, status: 200, json: () => json.promise } : historyResponse());
  const first = context.loadHistory(true);
  await Promise.resolve();
  context.portalGeneration++;
  context.clearOwnerFeatureState();
  await context.loadHistory(true);
  json.resolve({ events: [{ actor: "stale-private-owner", action: "delete_user" }], next_before: 50 });
  await first;
  assert.equal(context.historyList.children.length, 1);
  assert.match(context.historyList.children[0].textContent, /owner@example.invalid/);
  assert.equal(context.historyCursor, null);
});

test("owner transition clears password inputs, open dialogs, traffic and audit content", () => {
  const context = harness();
  context.userProfileDialog.open = true;
  context.userPasswordForm.elements.password.value = "sensitive-password";
  context.userProfileDialog.dataset.busy = "true";
  context.historyList.append(node());
  context.sessionTrafficUsers.append(node());
  context.clearOwnerFeatureState();
  assert.equal(context.userProfileDialog.open, false);
  assert.equal(context.userPasswordForm.elements.password.value, "");
  assert.equal(context.passwordEditingUsername, null);
  assert.equal(context.userProfileDialog.dataset.busy, undefined);
  assert.equal(context.historyList.children.length, 0);
  assert.equal(context.sessionTrafficUsers.children.length, 0);
});

test("client cannot query owner history or submit a stale password dialog", async () => {
  let requests = 0;
  const context = harness(async () => { requests++; return historyResponse(); });
  context.currentRole = "client";
  await context.loadHistory(true);
  let prevented = false;
  await context.userPasswordForm.submit({ preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(requests, 0);
});

test("password changes validate ready-import limits before sending a request", async () => {
  let requests = 0;
  const context = harness(async () => { requests++; return historyResponse(); });
  for (const password of ["x".repeat(128), "too-short", "printable-\npassword", "printable-é-password", "abc</auth-user-pass>xyz"]) {
    context.userPasswordForm.elements.password.value = password;
    context.userPasswordForm.elements.password_confirmation.value = password;
    await context.userPasswordForm.submit({ preventDefault() {} });
    assert.equal(context.userPasswordStatus.dataset.state, "error");
  }
  assert.equal(requests, 0);
});

test("late password response cannot reset a different account's dialog", async () => {
  const delayed = deferred();
  const context = harness(() => delayed.promise);
  context.userPasswordForm.elements.password.value = "valid-test-password";
  context.userPasswordForm.elements.password_confirmation.value = "valid-test-password";
  const saving = context.userPasswordForm.submit({ preventDefault() {} });
  context.portalGeneration++;
  context.clearOwnerFeatureState();
  context.userPasswordForm.elements.password.value = "new-dialog-password";
  delayed.resolve({ ok: true, json: async () => ({}) });
  await saving;
  assert.equal(context.userPasswordForm.elements.password.value, "new-dialog-password");
});


test("single editor keeps account actions available without profiles and serializes inline changes", async () => {
  const delayed = deferred();
  let requests = 0;
  const context = harness(() => { requests++; return delayed.promise; });
  context.openVpnUserProfileEditor("test", "current-profile", [], true);
  assert.equal(context.userProfileDialog.open, true);
  assert.equal(context.saveUserProfileButton.disabled, true);
  assert.equal(context.editUserPasswordButton.disabled, false);
  assert.equal(context.toggleUserStateButton.disabled, false);
  await context.changeVpnUserPassword("test");
  assert.equal(context.userPasswordForm.hidden, false);
  assert.equal(context.userProfileDialog.open, true);
  const pending = context.setVpnUserEnabled("test", false);
  await context.deleteVpnUser("test");
  assert.equal(requests, 1, "a pending state save blocks another dialog action");
  assert.equal(context.closeUserEditorButton.disabled, true);
  delayed.resolve({ ok: true, json: async () => ({}) });
  await pending;
  assert.equal(context.userProfileDialog.open, true, "state action stays in the same editor");
  assert.equal(context.toggleUserStateButton.textContent, "Activate");
  assert.equal(context.saveUserProfileButton.disabled, true);
});


test("disconnect opt-in is explicit on suspension and password saves", async () => {
  const requests = [];
  const context = harness(async (path, options) => { requests.push([path, JSON.parse(options.body)]); return { ok: true, json: async () => ({}) }; });
  context.disconnectOnSuspend.checked = true;
  await context.setVpnUserEnabled("test", false);
  assert.equal(requests[0][1].disconnect_sessions, true);
  context.disconnectOnPassword.checked = true;
  context.userPasswordForm.elements.password.value = "new-valid-password";
  context.userPasswordForm.elements.password_confirmation.value = "new-valid-password";
  await context.userPasswordForm.submit({ preventDefault() {} });
  assert.equal(requests[1][1].disconnect_sessions, true);
});

test("changing History filters while paginating starts a new result set", async () => {
  const paths = [];
  const context = harness(async path => { paths.push(path); return historyResponse(); });
  context.historyCursor = 42;
  context.historyUsername.value = "pixel";
  context.historyFrom.value = "2026-12-01";
  context.historyUntil.value = "2026-12-14";
  await context.loadHistory(false);
  assert.match(paths[0], /username=pixel&from=2026-12-01&until=2026-12-14/);
  assert.doesNotMatch(paths[0], /before=/);
});


test("partial suspension keeps the editor state consistent with the saved disable", async () => {
  const context = harness(async () => ({ ok: false, json: async () => ({ error: "vpn_user_disconnect_unverified" }) }));
  context.openVpnUserProfileEditor("test", "default", ["default"], true);
  context.disconnectOnSuspend.checked = true;
  await context.setVpnUserEnabled("test", false);
  assert.equal(context.toggleUserStateButton.textContent, "Activate");
  assert.match(context.userProfileDialogCopy.textContent, /Suspended/);
  assert.match(context.userProfileStatus.textContent, /suspended.*could not be verified/);
});
