import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/owner-security.js", import.meta.url), "utf8");
const tick = () => new Promise(resolve => setImmediate(resolve));
function harness() {
  const nodes = new Map(), observers = [];
  const node = selector => {
    if (!nodes.has(selector)) nodes.set(selector, {
      textContent: "", dataset: {}, hidden: false, disabled: false, open: false, listeners: new Map(),
      addEventListener(name, callback) { this.listeners.set(name, callback); },
      querySelectorAll() { return []; }, reset() {}, replaceChildren() {}, append() {},
      showModal() { this.open = true; }, close() { this.open = false; this.listeners.get("close")?.(); }
    });
    return nodes.get(selector);
  };
  let resolveCodes;
  const context = {
    document: { querySelector: node, body: {}, createElement: () => node("generated") },
    window: { PublicKeyCredential: {}, isSecureContext: true },
    currentRole: "owner", portalGeneration: 1, csrfToken: "fixture-csrf", confirm: () => true,
    MutationObserver: class { constructor(callback) { observers.push(callback); } observe() {} },
    fetch: async path => ({ ok: true, status: 200, json: async () => {
      if (path.endsWith("/options")) return { passkeys_configured: false };
      if (path.endsWith("/recovery-codes")) return new Promise(resolve => { resolveCodes = resolve; });
      return { passkeys_configured: false, recently_authenticated: true, recovery_codes_remaining: 0, passkeys: [], sessions: [] };
    } }),
    Blob, URL: { createObjectURL() { throw new Error("Unexpected download"); } },
    setTimeout, structuredClone, Uint8Array, FormData, navigator: { credentials: {} }
  };
  vm.createContext(context); vm.runInContext(source, context);
  return { context, node, observers, resolveCodes: value => resolveCodes(value),
    click: selector => node(selector).listeners.get("click")(),
    logout() { context.currentRole = null; context.portalGeneration++; for (const callback of observers) callback(); }
  };
}

test("delayed recovery-code disclosure cannot populate a signed-out view", async () => {
  const h = harness(); await tick();
  h.click("#open-owner-security"); await tick();
  h.click("#owner-generate-codes"); await tick();
  h.logout();
  h.resolveCodes({ codes: ["private-fixture-code"] }); await tick();
  assert.equal(h.node("#owner-recovery-codes").textContent, "");
  assert.equal(h.node("#owner-recovery-disclosure").hidden, true);
  assert.equal(h.node("#owner-security-dialog").open, false);
});

test("closing the security dialog clears disclosed codes and invalidates pending disclosure", async () => {
  const h = harness(); await tick();
  h.click("#open-owner-security"); await tick();
  h.click("#owner-generate-codes"); await tick();
  h.resolveCodes({ codes: ["private-fixture-code"] }); await tick();
  assert.equal(h.node("#owner-recovery-codes").textContent, "private-fixture-code");
  h.node("#owner-security-dialog").close();
  assert.equal(h.node("#owner-recovery-codes").textContent, "");
  assert.equal(h.node("#owner-recovery-disclosure").hidden, true);
});
