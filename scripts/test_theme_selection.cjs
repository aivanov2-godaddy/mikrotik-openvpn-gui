"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const source = fs.readFileSync(path.join(__dirname, "..", "static", "theme-selection.js"), "utf8");

function createPreview(saved, denied = false) {
  const root = { dataset: {} };
  const cards = ["orbit", "status", "three-d", "neon", "signal", "aurora", "graphite", "cosmos", "vegas", "botanical", "arctic", "ember"].map(name => ({
    dataset: { themeOption: name }, attrs: {}, addEventListener(_type, fn) { this.click = fn; },
    setAttribute(key, value) { this.attrs[key] = value; },
  }));
  const inputs = ["light", "dark", "gray"].map(value => ({
    value, checked: false, addEventListener(_type, fn) { this.change = fn; },
  }));
  const label = { textContent: "" };
  const events = [];
  let stored = saved;
  const localStorage = {
    getItem() { if (denied) throw Error("storage unavailable"); return stored; },
    setItem(_key, value) { if (denied) throw Error("storage unavailable"); stored = value; },
  };
  const document = {
    documentElement: root,
    querySelectorAll(selector) { return selector === "[data-theme-option]" ? cards : inputs; },
    querySelector() { return label; },
    dispatchEvent(event) { events.push(event.type); },
  };
  const window = {};
  vm.runInNewContext(source, { document, localStorage, window, Event: class { constructor(type) { this.type = type; } } });
  return { root, cards, inputs, label, events, window, stored: () => stored };
}

test("all themes and appearances update the interface and persist", () => {
  const ui = createPreview(null);
  for (const card of ui.cards) {
    card.click();
    assert.equal(ui.root.dataset.style, card.dataset.themeOption);
    assert.equal(card.attrs["aria-pressed"], "true");
    assert.equal(ui.cards.filter(item => item.attrs["aria-pressed"] === "true").length, 1);
    for (const input of ui.inputs) {
      input.checked = true;
      input.change();
      assert.equal(ui.root.dataset.tone, input.value);
      assert.deepEqual(JSON.parse(ui.stored()), { style: card.dataset.themeOption, tone: input.value });
    }
  }
  assert.ok(ui.events.includes("portal-theme-change"));
});

test("invalid stored settings fall back to Orbit dark", () => {
  for (const value of ["not-json", 'null', '{"style":"unknown","tone":"invalid"}']) {
    const ui = createPreview(value);
    assert.deepEqual({ ...ui.root.dataset }, { style: "orbit", tone: "dark" });
  }
});

test("appearance remains usable when browser storage is blocked", () => {
  const ui = createPreview(null, true);
  ui.cards[1].click();
  ui.inputs[0].checked = true;
  ui.inputs[0].change();
  assert.deepEqual({ ...ui.root.dataset }, { style: "status", tone: "light" });
});

test("custom theme preview does not persist until applied and keeps the brand revision", () => {
  const ui = createPreview('{"style":"status","tone":"light"}');
  const original = ui.stored();
  ui.window.portalTheme.set("custom", "light", false);
  assert.equal(ui.root.dataset.style, "custom");
  assert.equal(ui.stored(), original);
  ui.window.portalTheme.set("status", "light", false);
  assert.equal(ui.root.dataset.style, "status");
  ui.window.portalTheme.setRevision("brand-revision-1");
  ui.window.portalTheme.set("custom", "light", true);
  assert.deepEqual(JSON.parse(ui.stored()), { style: "custom", tone: "light", brandRevision: "brand-revision-1" });
});

test("NEON follows 3D OVPN and survives reload in every tone", () => {
  const html = fs.readFileSync(path.join(__dirname, "..", "static", "index.html"), "utf8");
  const order = Array.from(html.matchAll(/data-theme-option="([^"]+)"/g), match => match[1]);
  assert.deepEqual(order.slice(2, 6), ["three-d", "neon", "signal", "aurora"]);
  for (const tone of ["light", "dark", "gray"]) {
    const ui = createPreview(null);
    ui.window.portalTheme.set("neon", tone);
    const reloaded = createPreview(ui.stored());
    assert.deepEqual({ ...reloaded.root.dataset }, { style: "neon", tone });
    assert.equal(reloaded.cards[3].attrs["aria-pressed"], "true");
  }
});

test("NEON enhances the shared login without replacing or hiding authentication", () => {
  const read = file => fs.readFileSync(path.join(__dirname, "..", "static", file), "utf8");
  const html = read("index.html");
  assert.doesNotMatch(html, /id="neon-(landing|preview)"/);
  assert.match(html, /<section class="orbit-intro"[^>]*>\s*<div id="neon-scene" aria-hidden="true"><\/div>/);
  assert.equal(html.match(/id="signin-form"/g).length, 1);
  assert.doesNotMatch(read("neon-theme.css"), /neon-open|#neon-landing/);
  const auth = { hidden: true, addEventListener() {}, style: {removeProperty() {}} };
  const host = { dataset: {} };
  const document = {
    documentElement: { dataset: {style: "neon"} },
    getElementById(id) { return { "auth-card": auth, "neon-scene": host }[id]; },
    addEventListener() {},
  };
  vm.runInNewContext(read("neon-loader.js"), {
    document, matchMedia: () => ({addEventListener() {}}),
    MutationObserver: class { observe(element) { assert.equal(element, auth); } },
    cancelAnimationFrame() {},
  });
  assert.equal(auth.hidden, true);
  assert.deepEqual(host.dataset, {});
});

test("new themes are selectable, persistent and precede Custom", () => {
  const html = fs.readFileSync(path.join(__dirname, "..", "static", "index.html"), "utf8");
  const order = Array.from(html.matchAll(/data-theme-option="([^"]+)"/g), match => match[1]);
  assert.deepEqual(order.slice(-6), ["cosmos", "vegas", "botanical", "arctic", "ember", "custom"]);
  for (const style of order.slice(-6, -1)) for (const tone of ["light", "dark", "gray"]) {
    const ui = createPreview(null);
    ui.window.portalTheme.set(style, tone);
    assert.deepEqual({ ...createPreview(ui.stored()).root.dataset }, { style, tone });
  }
});
