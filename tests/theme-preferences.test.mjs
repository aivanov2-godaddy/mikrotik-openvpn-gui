import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/theme.js", import.meta.url), "utf8");
function harness({ saved = {}, blockedStorage = false, reduced = false, webgl = true } = {}) {
  const callbacks = new Map(), writes = [], frames = new Map();
  let nextFrame = 0, contextCalls = 0, draws = 0;
  const node = () => ({ dataset: {}, hidden: false, value: "", attributes: {}, listeners: new Map(),
    setAttribute(k, v) { this.attributes[k] = v; }, addEventListener(k, fn) { this.listeners.set(k, fn); },
  });
  const root = node(), picker = node(), motion = node(), canvas = node(), span = { textContent: "" };
  motion.querySelector = () => span;
  canvas.parentElement = node(); canvas.getBoundingClientRect = () => ({ width: 900, height: 800 });
  const gl = {
    createShader: () => ({}), shaderSource() {}, compileShader() {}, getShaderParameter: () => true,
    deleteShader() {}, createProgram: () => ({}), attachShader() {}, linkProgram() {},
    getProgramParameter: () => true, useProgram() {}, createBuffer: () => ({}), bindBuffer() {},
    bufferData() {}, getAttribLocation: () => 0, enableVertexAttribArray() {}, vertexAttribPointer() {},
    getUniformLocation: () => ({}), viewport() {}, uniform2f() {}, uniform1f() {}, drawArrays() { draws++; },
  };
  canvas.getContext = () => { contextCalls++; return webgl ? gl : null; };
  const media = { matches: reduced, addEventListener(k, fn) { callbacks.set("media:" + k, fn); } };
  const document = { documentElement: root, hidden: false,
    querySelector: s => ({ "#portal-theme": picker, "#portal-motion": motion, "#orbit-scene": canvas })[s],
    addEventListener(k, fn) { callbacks.set("document:" + k, fn); },
  };
  const window = { devicePixelRatio: 3, innerWidth: 1440, innerHeight: 1000,
    matchMedia: () => media, addEventListener(k, fn) { callbacks.set("window:" + k, fn); },
  };
  const context = { document, window, Float32Array, performance: { now: () => 0 },
    requestAnimationFrame(fn) { frames.set(++nextFrame, fn); return nextFrame; },
    cancelAnimationFrame(id) { frames.delete(id); },
  };
  Object.defineProperty(context, "localStorage", { get() {
    if (blockedStorage) throw new Error("storage disabled");
    return { getItem: k => saved[k] ?? null, setItem(k, v) { saved[k] = v; writes.push([k, v]); } };
  } });
  vm.runInNewContext(source, context);
  return { root, picker, motion, canvas, document, media, callbacks, frames, writes,
    get contextCalls() { return contextCalls; }, get draws() { return draws; },
    select(value) { picker.value = value; picker.listeners.get("change")(); },
    clickMotion() { motion.listeners.get("click")(); },
  };
}

test("Default does not initialize WebGL; invalid saved themes fail to Default", () => {
  const h = harness({ saved: { "vpn-portal-theme": "unexpected" } });
  assert.equal(h.root.dataset.theme, "default");
  assert.equal(h.contextCalls, 0);
  assert.equal(h.frames.size, 0);
  assert.equal(h.motion.hidden, true);
});

test("appearance works when browser storage is blocked and WebGL unavailable", () => {
  const h = harness({ blockedStorage: true, webgl: false });
  h.select("orbit");
  assert.equal(h.root.dataset.theme, "orbit");
  assert.equal(h.canvas.parentElement.dataset.renderer, "fallback");
  assert.equal(h.frames.size, 0);
  h.select("default");
  assert.equal(h.root.dataset.theme, "default");
});

test("motion pauses/resumes and hidden pages stop scheduling frames", () => {
  const h = harness({ saved: { "vpn-portal-theme": "orbit" } });
  assert.equal(h.frames.size, 1);
  assert.ok(h.canvas.width <= 720 && h.canvas.height <= 720);
  h.clickMotion();
  assert.equal(h.frames.size, 0);
  assert.equal(h.root.dataset.motion, "paused");
  h.clickMotion();
  assert.equal(h.frames.size, 1);
  h.document.hidden = true;
  h.callbacks.get("document:visibilitychange")();
  assert.equal(h.frames.size, 0);
  h.document.hidden = false;
  h.callbacks.get("document:visibilitychange")();
  assert.equal(h.frames.size, 1);
  h.select("default");
  assert.equal(h.frames.size, 0);
  assert.ok(h.writes.every(([key]) => ["vpn-portal-theme", "vpn-portal-motion"].includes(key)));
});

test("device reduced-motion preference renders a still scene and overrides saved animation", () => {
  const h = harness({ saved: { "vpn-portal-theme": "orbit" }, reduced: true });
  assert.equal(h.root.dataset.motion, "paused");
  assert.equal(h.frames.size, 0);
  assert.ok(h.draws > 0);
  assert.equal(h.motion.disabled, true);
  h.media.matches = false;
  h.callbacks.get("media:change")();
  assert.equal(h.motion.disabled, false);
  assert.equal(h.frames.size, 1);
});
