import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/user-groups.js", import.meta.url), "utf8");
const appSource = readFileSync(new URL("../static/app.js", import.meta.url), "utf8");
const editorSource = appSource.slice(appSource.indexOf("function resetVpnUserEditor()"), appSource.indexOf("async function loadHistory("));
const sessionActions = appSource.slice(appSource.indexOf('disconnectUserButton.addEventListener("click",'), appSource.lastIndexOf("initializePortal();"));
const flush = () => new Promise(resolve => setImmediate(resolve));
const response = (data, status = 200) => ({ ok: status >= 200 && status < 300, status, json: async () => data });
const groups = [{ id: "family-id", name: "Family", revision: 3, member_count: 1 }];
const account = (number = 1, overrides = {}) => ({ account_id: `account-${number}`, username: `user${number}`, group_id: "family-id", group_name: "Family", notes: `Private note ${number}`, revision: 7, ...overrides });

function node(tag = "div") {
  return {
    tagName: tag.toUpperCase(), textContent: "", dataset: {}, hidden: false, disabled: false,
    children: [], listeners: new Map(), value: "", checked: false, open: false,
    get options() { return this.children; },
    set innerHTML(_) { throw new Error("User content must never enter innerHTML"); },
    append(...children) { const empty = !this.children.length; this.children.push(...children); if (this.tagName === "SELECT" && empty && children.length) this.value = children[0].value; },
    replaceChildren(...children) { this.children = []; this.value = ""; this.append(...children); },
    addEventListener(type, callback) { this.listeners.set(type, callback); },
    setAttribute(name, value) { this[name] = value; },
    querySelectorAll(selector) {
      const tags = selector.split(",").map(item => item.trim().toUpperCase());
      const output = [];
      const visit = parent => { for (const child of parent.children) { if (tags.includes(child.tagName)) output.push(child); visit(child); } };
      visit(this); return output;
    },
    click() { return this.listeners.get("click")?.({ preventDefault() {} }); },
    trigger(type) { return this.listeners.get(type)?.({ preventDefault() {} }); },
    close() { this.open = false; }, showModal() { this.open = true; }, focus() {},
    reset() { for (const field of this.querySelectorAll("input,select,textarea")) field.value = field.tagName === "SELECT" ? field.options[0]?.value || "" : ""; },
    reportValidity() { return true; },
  };
}

function harness(role = "owner") {
  const nodes = new Map(), observers = [], calls = [], reviews = [], views = [];
  const selectIds = new Set(["groups-filter", "groups-policy", "user-organization-group"]);
  const inputIds = new Set(["groups-search", "group-manager-name"]);
  const get = id => {
    if (!nodes.has(id)) nodes.set(id, node(selectIds.has(id) ? "select" : inputIds.has(id) ? "input" : id === "user-organization-notes" ? "textarea" : id.includes("form") || id === "groups-filters" ? "form" : "div"));
    return nodes.get(id);
  };
  get("groups-filters").append(get("groups-search"), get("groups-filter"));
  get("user-organization-form").append(get("user-organization-group"), get("user-organization-notes"), node("button"));
  get("group-manager-form").append(get("group-manager-name"), node("button"));
  get("group-manager-dialog").append(get("group-manager-form"), get("group-manager-list"));
  const context = {
    document: { getElementById: get, createElement: node, body: node() },
    currentRole: role, portalGeneration: 1, profileEditingUsername: "user1", csrfToken: "fixture-csrf",
    portalCard: node(), AbortController, URLSearchParams,
    MutationObserver: class { constructor(callback) { observers.push(callback); } observe() {} },
    setActiveView(view) { views.push(view); },
    openVpnUserProfileEditor(username) { context.profileEditingUsername = username; get("user-profile-dialog").open = true; },
    setVpnUserEditorBusy(busy) { if (busy) get("user-profile-dialog").dataset.busy = "true"; else delete get("user-profile-dialog").dataset.busy; context.portalGroups.editorBusy(busy); },
    portalBulkUsers: { async reviewGroupPolicy(accounts, profile) { reviews.push({ accounts: JSON.parse(JSON.stringify(accounts)), profile }); } },
    window: { confirm() { return true; } },
    fetch(path, options) { return new Promise(resolve => calls.push({ path, options, resolve })); },
  };
  vm.createContext(context); vm.runInContext(source, context);
  const respond = (index, data, status) => { assert.ok(calls[index], `Missing request ${index}`); calls[index].resolve(response(data, status)); };
  return {
    context, get, calls, reviews, views, respond, hook: context.portalGroups,
    transition(nextRole) { context.currentRole = nextRole; context.portalGeneration++; for (const observer of observers) observer(); },
    async load(users = [account()], nextAfter = null) {
      const first = calls.length, pending = context.portalGroups.open();
      respond(first, { groups }); await flush(); respond(first + 1, { users, next_after: nextAfter }); await pending;
    },
    async edit(user = account(), expectedId = null) {
      get("user-profile-dialog").open = true; context.profileEditingUsername = user.username;
      const first = calls.length, pending = context.portalGroups.openEditor(user.username, expectedId);
      respond(first, { groups }); respond(first + 1, user); await pending;
    },
  };
}

const rowCheckbox = row => row.children[0].children[0].children[0];
const allText = element => element.textContent + element.children.map(allText).join(" ");

test("groups and notes never fetch for clients, anonymous roles or hidden panels", async () => {
  for (const role of [null, "client", "unsupported"]) {
    const h = harness(role);
    await h.hook.open();
    h.get("user-profile-dialog").open = true;
    await h.hook.openEditor("user1");
    h.get("groups-manage").click();
    await h.get("user-organization-form").trigger("submit");
    assert.equal(h.calls.length, 0);
    assert.equal(h.get("group-manager-dialog").open, false);
  }
  const h = harness(); h.get("groups-panel").hidden = true;
  await h.hook.open(); assert.equal(h.calls.length, 0);
});

test("Viewer can read notes but has no edit, selection or policy action", async () => {
  const h = harness("viewer"); await h.load();
  const row = h.get("groups-users").children[0];
  assert.equal(row.children[2].textContent, "Private note 1");
  assert.equal(row.children[3].textContent, "Read only");
  assert.equal(row.children[0].children[0].children[0].tagName, "STRONG");
  assert.equal(h.get("groups-manage").hidden, true);
  assert.equal(h.get("groups-policy-controls").hidden, true);
  h.get("groups-select-page").click(); h.get("groups-policy-review").click();
  assert.equal(h.reviews.length, 0);
});

test("late group response cannot start notes fetch after client or signed-out transition", async () => {
  for (const nextRole of [null, "client"]) {
    const h = harness(), pending = h.hook.open();
    h.transition(nextRole); h.respond(0, { groups }); await pending;
    assert.equal(h.calls.length, 1);
    assert.equal(h.calls[0].options.signal.aborted, true);
    assert.equal(h.get("groups-users").children.length, 0);
    assert.equal(h.get("group-manager-list").children.length, 0);
  }
});

test("late note JSON and editor results cannot repopulate DOM after logout", async () => {
  const h = harness(), pending = h.hook.open();
  h.respond(0, { groups }); await flush();
  h.transition("client"); h.respond(1, { users: [account()], next_after: null }); await pending;
  assert.equal(h.get("groups-users").children.length, 0);
  assert.doesNotMatch(h.get("groups-status").textContent, /Private note/u);
  const editor = harness(); editor.get("user-profile-dialog").open = true;
  const editing = editor.hook.openEditor("user1");
  editor.transition(null); editor.respond(0, { groups }); editor.respond(1, account()); await editing;
  assert.equal(editor.get("user-organization-notes").value, "");
  assert.equal(editor.get("user-organization-group").children.length, 0);
  assert.equal(editor.calls[0].options.signal.aborted, true);
});

test("notes, group names and usernames remain text rather than markup", async () => {
  const h = harness(), notes = '<img src=x onerror="alert(1)">';
  await h.load([account(1, { username: "<script>user</script>", group_name: "<b>Family</b>", notes })]);
  const row = h.get("groups-users").children[0];
  assert.equal(row.children[2].textContent, notes);
  assert.equal(row.children[2].children.length, 0);
  assert.equal(row.children[1].children[0].textContent, "<b>Family</b>");
  assert.equal(row.children[0].children[0].children[1].textContent, "<script>user</script>");
});

test("group editor rejects a replaced immutable account before exposing or saving notes", async () => {
  const h = harness();
  await h.edit(account(1, { account_id: "replacement-account", notes: "Replacement private note" }), "original-account");
  assert.equal(h.get("user-organization-notes").value, "");
  assert.match(h.get("user-organization-status").textContent, /account was replaced/u);
  const count = h.calls.length;
  h.get("user-organization-notes").value = "Misrouted overwrite";
  await h.get("user-organization-form").trigger("submit");
  assert.equal(h.calls.length, count);
});

test("notes save preserves original identity and revision and cannot submit twice", async () => {
  const h = harness("operator"); h.get("groups-panel").hidden = true;
  await h.edit(account(), "account-1");
  h.get("user-organization-notes").value = "Updated note";
  h.get("user-organization-group").value = "";
  const pending = h.get("user-organization-form").trigger("submit");
  assert.equal(h.calls.length, 3);
  const request = h.calls[2];
  assert.equal(request.path, "/api/vpn-user-metadata/user1");
  assert.equal(request.options.method, "PUT");
  assert.equal(request.options.cache, "no-store");
  assert.equal(request.options.headers["x-csrf-token"], "fixture-csrf");
  assert.deepEqual(JSON.parse(request.options.body), { expected_account_id: "account-1", expected_revision: 7, group_id: null, notes: "Updated note" });
  await h.get("user-organization-form").trigger("submit"); assert.equal(h.calls.length, 3);
  h.respond(2, { error: "user_organization_changed" }, 409); await pending;
  assert.equal(h.get("user-organization-notes").value, "Updated note");
  assert.equal(h.get("user-organization-status").dataset.state, "error");
  assert.match(h.get("user-organization-status").textContent, /Close and reopen Edit/u);
  assert.equal(h.get("user-profile-dialog").dataset.busy, undefined);
});

test("late notes write cannot replace another account editor or release its controls", async () => {
  const h = harness(); h.get("groups-panel").hidden = true;
  await h.edit(account());
  h.get("user-organization-notes").value = "Old outgoing note";
  const first = h.get("user-organization-form").trigger("submit");
  h.hook.resetEditor(); delete h.get("user-profile-dialog").dataset.busy;
  await h.edit(account(2, { revision: 4 }));
  h.get("user-organization-notes").value = "New account draft";
  const second = h.get("user-organization-form").trigger("submit");
  h.respond(2, account(1, { notes: "Old saved note", revision: 8 })); await first;
  assert.equal(h.get("user-organization-notes").value, "New account draft");
  assert.equal(h.get("user-profile-dialog").dataset.busy, "true");
  h.respond(5, account(2, { notes: "New account draft", revision: 5 })); await second;
  assert.equal(h.get("user-profile-dialog").dataset.busy, undefined);
});

test("more than 25 loaded users never silently truncates a Select page batch", async () => {
  const h = harness();
  await h.load(Array.from({ length: 25 }, (_, index) => account(index + 1)), "user25");
  const start = h.calls.length; h.get("groups-more").click();
  h.respond(start, { groups }); await flush();
  assert.match(h.calls[start + 1].path, /after=user25/u);
  h.respond(start + 1, { users: [account(26)], next_after: null }); await flush();
  assert.equal(h.get("groups-users").children.length, 26);
  h.get("groups-select-page").click();
  assert.match(h.get("groups-status").textContent, /More than 25/u);
  assert.match(h.get("groups-selection-copy").textContent, /^0 selected/u);
  const rows = h.get("groups-users").children;
  for (const row of rows) { const check = rowCheckbox(row); check.checked = true; check.trigger("change"); }
  assert.equal(rowCheckbox(rows[25]).checked, false);
  assert.match(h.get("groups-selection-copy").textContent, /^25 selected/u);
});

test("group policy review carries exact selected immutable account IDs and no notes", async () => {
  const h = harness();
  h.hook.inventory([{ username: "user1", managed_by_portal: true }], ["limited-policy"]);
  await h.load([account(1), account(2)]);
  h.get("groups-policy").value = "limited-policy";
  h.get("groups-select-page").click();
  h.get("groups-policy-review").click();
  assert.deepEqual(h.views, ["users"]);
  assert.deepEqual(h.reviews, [{ profile: "limited-policy", accounts: [
    { username: "user1", account_id: "account-1" }, { username: "user2", account_id: "account-2" },
  ] }]);
  assert.doesNotMatch(JSON.stringify(h.reviews), /Private note|revision|group_name/u);
});

test("a reset stops old same-role responses from replacing the refreshed group view", async () => {
  const h = harness(), old = h.hook.open();
  h.hook.reset();
  await h.load([account(2)]);
  h.respond(0, { groups: [{ ...groups[0], name: "Old private group" }] }); await old;
  assert.equal(h.get("groups-users").children.length, 1);
  assert.match(allText(h.get("groups-users")), /user2/u);
  assert.doesNotMatch(allText(h.get("groups-users")), /Old private group/u);
});

function commonEditorHarness() {
  const calls = [];
  const cancel = node("button");
  const context = {
    currentRole: "owner", portalGeneration: 1, editorSerial: 0, editorAccountId: null,
    editorIdentityVerified: true, profileEditingUsername: null, passwordEditingUsername: null,
    editorEnabled: null, openDevicesUsername: null, csrfToken: "fixture-csrf", messages: {},
    document: { createElement: node, querySelector: () => cancel }, window: { confirm: () => true },
    canManageUsers: () => ["owner", "operator"].includes(context.currentRole),
    setFormEnabled(form, enabled) { form.disabled = !enabled; }, setUsersStatus() {},
    refreshInventory: async () => {}, initializePortal: async () => {}, responseJson: reply => reply.json(),
    fetch: async (path, options) => { calls.push({ path, options }); return response({}); },
  };
  for (const id of ["userProfileDialog", "userProfileForm", "userPasswordForm", "userExpiryForm", "userExpiryInput", "disconnectOnSuspend", "disconnectOnPassword", "userProfileStatus", "userPasswordStatus", "userProfileDialogCopy", "userPasswordDialogCopy", "userProfileSelect", "saveUserProfileButton", "editUserPasswordButton", "toggleUserStateButton", "disconnectUserButton", "deleteEditorUserButton", "closeUserEditorButton"]) {
    context[id] = node();
  }
  context.userPasswordForm.elements = { password: node("input"), password_confirmation: node("input") };
  context.userPasswordForm.reset = () => { for (const element of Object.values(context.userPasswordForm.elements)) element.value = ""; };
  vm.createContext(context); vm.runInContext(editorSource + sessionActions, context);
  context.openVpnUserProfileEditor("user1", "default", ["default", "limited-policy"], true, null, "original-account");
  return { context, calls };
}

const commonActions = [
  { name: "profile", method: "PATCH", suffix: "", async invoke(h) { h.userProfileSelect.value = "limited-policy"; await h.userProfileForm.trigger("submit"); } },
  { name: "password", method: "PUT", suffix: "/password", async invoke(h) { await h.changeVpnUserPassword("user1"); h.userPasswordForm.elements.password.value = h.userPasswordForm.elements.password_confirmation.value = "fixture-new-password"; await h.userPasswordForm.trigger("submit"); } },
  { name: "suspend", method: "PATCH", suffix: "/state", async invoke(h) { await h.setVpnUserEnabled("user1", false); } },
  { name: "disconnect", method: "POST", suffix: "/disconnect", async invoke(h) { await h.disconnectUserButton.trigger("click"); } },
  { name: "expiry", method: "PATCH", suffix: "/expiry", async invoke(h) { h.userExpiryInput.value = ""; await h.userExpiryForm.trigger("submit"); } },
  { name: "delete", method: "DELETE", suffix: "", async invoke(h) { await h.deleteVpnUser("user1"); } },
];

test("the actual common VPN editor blocks every router action until its group account identity is verified", async () => {
  for (const action of commonActions) {
    const h = commonEditorHarness();
    assert.equal(h.context.editorIdentityVerified, false);
    for (const key of ["saveUserProfileButton", "editUserPasswordButton", "toggleUserStateButton", "disconnectUserButton", "deleteEditorUserButton"]) assert.equal(h.context[key].disabled, true, `${action.name}: ${key}`);
    assert.equal(h.context.closeUserEditorButton.disabled, false);
    h.context.confirmVpnUserEditorIdentity("user1", "replacement-account");
    h.context.confirmVpnUserEditorIdentity("other-user", "original-account");
    assert.equal(h.context.editorIdentityVerified, false);
    await action.invoke(h.context);
    assert.equal(h.calls.length, 0, `${action.name} reached a router action before identity verification`);
  }
});

test("all actual common editor mutations preserve verified immutable identity and CSRF headers", async () => {
  for (const action of commonActions) {
    const h = commonEditorHarness();
    h.context.confirmVpnUserEditorIdentity("user1", "original-account");
    assert.equal(h.context.editorIdentityVerified, true);
    await action.invoke(h.context);
    assert.equal(h.calls.length, 1, action.name);
    assert.equal(h.calls[0].path, `/api/vpn-users/user1${action.suffix}`, action.name);
    assert.equal(h.calls[0].options.method, action.method, action.name);
    assert.equal(h.calls[0].options.headers["x-vpn-account-id"], "original-account", action.name);
    assert.equal(h.calls[0].options.headers["x-csrf-token"], "fixture-csrf", action.name);
  }
});

test("role changes and editor resets cannot reuse a verified group account for new writes", async () => {
  for (const action of commonActions) {
    const h = commonEditorHarness();
    h.context.confirmVpnUserEditorIdentity("user1", "original-account");
    h.context.currentRole = "client"; h.context.portalGeneration++;
    await action.invoke(h.context); assert.equal(h.calls.length, 0, action.name);
    h.context.resetVpnUserEditor();
    assert.equal(h.context.editorAccountId, null);
    assert.equal(h.context.profileEditingUsername, null);
  }
});
