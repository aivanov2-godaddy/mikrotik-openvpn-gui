import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const document = JSON.parse(readFileSync(new URL("../static/openapi.json", import.meta.url), "utf8"));
const methods = new Set(["get", "post", "put", "patch", "delete", "head", "options", "trace"]);
const operations = Object.entries(document.paths).flatMap(([path, item]) => Object.entries(item).filter(([method]) => methods.has(method)).map(([method, operation]) => ({ path, method, operation })));
function resolve(ref) {
  assert.ok(ref.startsWith("#/"), "API specification references must remain local");
  return ref.slice(2).split("/").map(part => part.replaceAll("~1", "/").replaceAll("~0", "~")).reduce((value, key) => { assert.ok(value && Object.hasOwn(value, key), ref); return value[key]; }, document);
}

test("the public API specification resolves all references and keeps operation IDs unique", () => {
  assert.equal(document.openapi, "3.1.0");
  assert.deepEqual(document.servers.map(server => server.url), ["/"]);
  const seen = new Set(); let references = 0;
  const visit = value => {
    if (!value || typeof value !== "object") return;
    if (value.$ref) { resolve(value.$ref); references++; }
    for (const child of Object.values(value)) visit(child);
  };
  visit(document); assert.ok(references > 100);
  for (const { operation } of operations) { assert.ok(operation.operationId); assert.equal(seen.has(operation.operationId), false); seen.add(operation.operationId); }
});

test("owner token administration uses browser security while v1 uses bearer security", () => {
  assert.deepEqual(document.security, [{ BearerAuth: [] }]);
  for (const { path, method, operation } of operations) {
    const security = operation.security || document.security;
    if (path.startsWith("/api/owner/")) {
      assert.deepEqual(security, [{ OwnerSession: [] }]);
      if (method !== "get") assert.ok(operation.parameters.some(parameter => {
        const definition = parameter.$ref ? resolve(parameter.$ref) : parameter;
        return definition.in === "header" && definition.name.toLowerCase() === "x-csrf-token" && definition.required;
      }));
    } else {
      assert.ok(path.startsWith("/api/v1/")); assert.deepEqual(security, [{ BearerAuth: [] }]);
      assert.ok(operation.responses["401"]); assert.ok(operation.responses["429"]); assert.ok(operation.responses["504"]);
    }
    const placeholders = [...path.matchAll(/\{([^}]+)\}/gu)].map(match => match[1]);
    for (const name of placeholders) assert.ok(operation.parameters.some(parameter => {
      const definition = parameter.$ref ? resolve(parameter.$ref) : parameter;
      return definition.in === "path" && definition.name === name && definition.required;
    }), `${method} ${path}: ${name}`);
  }
});

test("documented versioned operations and permissions match the server's explicit allowlist", () => {
  const source = readFileSync(new URL("../src/management_api.rs", import.meta.url), "utf8");
  const block = source.match(/const OPERATIONS[\s\S]*?=\s*&\[([\s\S]*?)\];/u)?.[1]; assert.ok(block);
  const actual = [...block.matchAll(/Operation\s*\{\s*method:\s*"([^"]+)",\s*path:\s*"([^"]+)",\s*scope:\s*"([^"]*)"\s*,?\s*\}/gu)].map(([, method, path, scope]) => `${method} /api/v1${path} ${scope}`).sort();
  const described = operations.filter(({ path }) => path.startsWith("/api/v1/")).map(({ method, path, operation }) => `${method.toUpperCase()} ${path} ${(operation["x-required-scopes"] || []).join(",")}`).sort();
  assert.ok(actual.length > 30); assert.deepEqual(described, actual);
  const known = new Set([...source.match(/const SCOPES[\s\S]*?=\s*&\[([\s\S]*?)\];/u)[1].matchAll(/id:\s*"([^"]+)"/gu)].map(match => match[1]));
  const describedScopes = new Set(operations.flatMap(({ operation }) => operation["x-required-scopes"] || []));
  assert.equal(known.size, 18); assert.deepEqual(describedScopes, known);
});
