import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/client-onboarding.js", import.meta.url), "utf8");
const revision = (character) => character.repeat(64);
const metadata = (account = "account-one", version = "a") => ({ account_id: account, profile_revision: revision(version) });
const response = (value) => ({ ok: true, json: async () => value });
const tick = () => new Promise((resolve) => setImmediate(resolve));
function deferred() { let resolve, reject; const promise = new Promise((ok, fail) => { resolve = ok; reject = fail; }); return { promise, resolve, reject }; }

function harness(fetcher = async () => response(metadata()), { blockedStorage = false, agent = "Android", platform = "Linux", touch = 0 } = {}) {
  const ids = ["client-onboarding", "onboarding-platform", "onboarding-steps", "onboarding-device-hint", "profile-freshness", "check-profile-updates", "onboarding-guide-link"];
  const nodes = new Map(ids.map((id) => [id, { hidden: true, dataset: {}, textContent: "", value: "", children: [], listeners: new Map(),
    addEventListener(name, fn) { this.listeners.set(name, fn); }, append(child) { this.children.push(child); }, replaceChildren() { this.children = []; },
  }]));
  const values = new Map(), writes = [], requests = [], intervals = new Map(); let nextTimer = 0;
  const context = vm.createContext({
    navigator: { userAgent: agent, platform, maxTouchPoints: touch },
    document: { hidden: false, querySelector: (selector) => nodes.get(selector.slice(1)), createElement: () => ({ textContent: "" }), addEventListener() {} },
    currentRole: null, portalGeneration: 1, AbortController,
    fetch: (...args) => { requests.push(args); return fetcher(...args); },
    setInterval(fn) { intervals.set(++nextTimer, fn); return nextTimer; }, clearInterval(id) { intervals.delete(id); },
  });
  Object.defineProperty(context, "localStorage", { get() {
    if (blockedStorage) throw new Error("storage disabled");
    return { getItem: (key) => values.get(key) ?? null, setItem(key, value) { values.set(key, value); writes.push([key, value]); } };
  } });
  vm.runInContext(source, context);
  return { context, nodes, writes, requests, values, intervals, api: context.portalOnboarding,
    show(role = "client") { context.currentRole = role; context.portalGeneration++; context.portalOnboarding.show({ role }); },
  };
}

test("onboarding detects Android and iPad and supports a manual device choice without exposing credentials", async () => {
  const h = harness(); h.show(); await tick();
  assert.equal(h.nodes.get("onboarding-platform").value, "android");
  assert.match(h.nodes.get("onboarding-steps").children[0].textContent, /Google Play/u);
  const picker = h.nodes.get("onboarding-platform"); picker.value = "linux"; picker.listeners.get("change")();
  assert.match(h.nodes.get("onboarding-steps").children[1].textContent, /without saved login/u);
  assert.match(h.nodes.get("onboarding-guide-link").href, /linux/u);
  picker.value = "toString"; picker.listeners.get("change")();
  assert.match(h.nodes.get("onboarding-device-hint").textContent, /Another device/u);
  const ipad = harness(undefined, { agent: "Safari", platform: "MacIntel", touch: 5 }); ipad.show(); await tick();
  assert.equal(ipad.nodes.get("onboarding-platform").value, "ios");
  assert.equal(h.requests[0][0], "/api/me/onboarding");
  assert.equal(h.requests[0][1].cache, "no-store");
});

test("owner/signed-out views never fetch client metadata or record downloads", () => {
  const h = harness(); h.show("owner");
  h.api.downloaded(revision("a"), "account-one");
  assert.equal(h.requests.length, 0); assert.equal(h.writes.length, 0);
  assert.equal(h.intervals.size, 0); assert.equal(h.nodes.get("client-onboarding").hidden, true);
});

test("a delayed client response cannot reveal metadata after signout or overwrite a new account", async () => {
  const first = deferred(); let calls = 0;
  const h = harness(() => ++calls === 1 ? first.promise : Promise.resolve(response(metadata("account-two", "b"))));
  h.show(); h.api.reset(); h.context.currentRole = null; h.context.portalGeneration++;
  assert.equal(h.requests[0][1].signal.aborted, true);
  first.resolve(response(metadata("account-one"))); await tick();
  assert.equal(h.nodes.get("profile-freshness").hidden, true);
  h.show(); await tick(); h.api.downloaded(revision("b"), "account-two"); await tick();
  assert.equal(h.writes.length, 1);
  assert.match(h.writes[0][0], /account-two$/u);
  assert.match(h.nodes.get("profile-freshness").textContent, /matches the current settings/u);
});

test("download markers bind to returned account/revision and changed settings request a fresh import", async () => {
  let version = "a"; const h = harness(async () => response(metadata("account-one", version)));
  h.show(); await tick();
  assert.equal(h.nodes.get("profile-freshness").dataset.state, "new");
  h.api.downloaded("invalid", "account-one"); h.api.downloaded(revision("a"), "another-account");
  assert.equal(h.writes.length, 0);
  h.api.downloaded(revision("a"), "account-one"); await tick();
  assert.equal(h.nodes.get("profile-freshness").dataset.state, "current");
  assert.match(h.nodes.get("profile-freshness").textContent, /cannot verify import/u);
  version = "b"; h.nodes.get("check-profile-updates").listeners.get("click")(); await tick();
  assert.equal(h.nodes.get("profile-freshness").dataset.state, "updated");
  assert.equal(h.values.get("vpn-portal-profile-revision:account-one"), revision("a"));
});

test("a fast download before metadata resolves is recorded by its own account header", async () => {
  const pending = deferred(); let calls = 0;
  const h = harness(() => ++calls === 1 ? pending.promise : Promise.resolve(response(metadata())));
  h.show(); h.api.downloaded(revision("a"), "account-one"); await tick();
  assert.equal(h.nodes.get("profile-freshness").dataset.state, "current");
  pending.resolve(response(metadata("account-other", "f"))); await tick();
  assert.equal(h.nodes.get("profile-freshness").dataset.state, "current");
  assert.equal(h.writes.length, 1);
});

test("blocked storage keeps per-page freshness; stale failures cannot replace newer account status", async () => {
  const pending = deferred(); let calls = 0;
  const h = harness(() => ++calls === 1 ? pending.promise : Promise.resolve(response(metadata())), { blockedStorage: true });
  h.show(); h.api.downloaded(revision("a"), "account-one"); await tick();
  assert.equal(h.nodes.get("profile-freshness").dataset.state, "current");
  pending.reject(new Error("old network failure")); await tick();
  assert.equal(h.nodes.get("profile-freshness").dataset.state, "current");
  h.api.reset(); assert.equal(h.intervals.size, 0);
  assert.equal(h.nodes.get("profile-freshness").textContent, "");
});
