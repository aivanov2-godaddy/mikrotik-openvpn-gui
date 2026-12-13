import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../static/app.js", import.meta.url), "utf8");
const statsSource = source.slice(source.indexOf("function formatBytes("), source.indexOf("function setActiveView("));

function node() {
  return {
    children: [], dataset: {}, textContent: "",
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; },
  };
}

function harness() {
  const context = vm.createContext({ document: { createElement: node } });
  context.sessionUsageState = node();
  context.sessionUpdatedAt = node();
  context.sessionTotalTraffic = node();
  context.sessionTrafficUsers = node();
  vm.runInContext(statsSource, context);
  return context;
}

test("formats 64-bit counters exactly with decimal units", () => {
  const context = harness();
  assert.equal(context.formatBytes("1000000000"), "1.00 GB");
  assert.equal(context.formatBytes("1000000000000"), "1.00 TB");
  assert.equal(context.formatBytes("18446744073709551615"), "18.45 EB");
  assert.equal(context.formatBytes("not-a-counter"), "Unavailable");
});

test("shows per-user and aggregate traffic without treating missing counters as zero", () => {
  const context = harness();
  context.renderSessionTraffic([
    { username: "pixel", upload_bytes: "1000", download_bytes: "2500" },
    { username: "pixel", upload_bytes: "500", download_bytes: "500" },
    { username: "tablet", upload_bytes: null, download_bytes: "10000" },
  ]);
  assert.equal(context.sessionTotalTraffic.textContent,
    "All active sessions · Uploaded Unavailable · Downloaded 13.00 KB");
  const rows = context.sessionTrafficUsers.children.map(row => row.children.map(cell => cell.textContent));
  assert.deepEqual(rows, [
    ["pixel", "2", "1.50 KB", "3.00 KB"],
    ["tablet", "1", "Unavailable", "10.00 KB"],
  ]);
  assert.equal(context.sessionUsageState.textContent, "Some counters unavailable");
  assert.equal(context.sessionUsageState.dataset.state, "unknown");
});

test("empty live inventory reports known zero active-session traffic", () => {
  const context = harness();
  context.renderSessionTraffic([]);
  assert.equal(context.sessionTotalTraffic.textContent,
    "All active sessions · Uploaded 0 B · Downloaded 0 B");
  assert.equal(context.sessionTrafficUsers.children.length, 1);
  assert.equal(context.sessionUsageState.textContent, "Live session counters");
});
