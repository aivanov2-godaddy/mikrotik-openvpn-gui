import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/app.js", import.meta.url), "utf8");
const clearSource = source.slice(source.indexOf("function clearOwnerFeatureState()"), source.indexOf("async function initializePortal()"));
const historySource = source.slice(source.indexOf("async function loadHistory("), source.indexOf("for (const [dialog, form, status, resetTarget]"));
const passwordSource = source.slice(source.indexOf('userPasswordForm.addEventListener("submit",'), source.indexOf("async function loadHistory("));
function node() {
  return {
    children: [], dataset: {}, hidden: false, value: "", textContent: "", disabled: false,
    elements: { password: { value: "" }, password_confirmation: { value: "" } },
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; },
    reset() { this.value = ""; for (const element of Object.values(this.elements)) element.value = ""; },
    close() { this.open = false; }, reportValidity() { return true; },
    addEventListener(type, callback) { this[type] = callback; },
  };
}
function deferred() { let resolve; const promise = new Promise(ok => { resolve = ok; }); return { promise, resolve }; }
function harness(fetch) {
  const context = vm.createContext({
    fetch, currentRole: "owner", portalGeneration: 1, historyRequestId: 0,
    historyCursor: null, historyHasMore: false, profileEditingUsername: "test", passwordEditingUsername: "test",
    csrfToken: "csrf", URLSearchParams, document: { createElement: node },
    responseJson: response => response.json(), setFormEnabled(form, enabled) { form.disabled = !enabled; },
    setUsersStatus() {}, refreshInventory: async () => {}, messages: { passwords_do_not_match: "Mismatch" },
  });
  for (const key of ["historyList", "historyFilters", "historyStatus", "historyButton", "loadMoreHistoryButton", "historyAction", "historyOutcome", "liveSessionList", "sessionTrafficUsers", "sessionCount", "sessionUpdatedAt", "sessionTotalTraffic", "sessionUsageState", "userProfileDialog", "userProfileForm", "userProfileStatus", "userPasswordDialog", "userPasswordForm", "userPasswordStatus"]) context[key] = node();
  context.initializePortal = async () => { context.portalGeneration++; context.currentRole = null; context.clearOwnerFeatureState(); };
  vm.runInContext(clearSource + historySource + passwordSource, context);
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
  context.userPasswordDialog.open = true;
  context.userPasswordForm.elements.password.value = "sensitive-password";
  context.userPasswordForm.dataset.busy = "true";
  context.historyList.append(node());
  context.sessionTrafficUsers.append(node());
  context.clearOwnerFeatureState();
  assert.equal(context.userPasswordDialog.open, false);
  assert.equal(context.userPasswordForm.elements.password.value, "");
  assert.equal(context.passwordEditingUsername, null);
  assert.equal(context.userPasswordForm.dataset.busy, undefined);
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
