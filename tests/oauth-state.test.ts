import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/** An OAuth callback with some lines between reading the parameters and trading the code for a token. */
function isReported(lines: string): boolean {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-state-"));
  try {
    const source = `export async function callback(request, store) {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  ${lines}
  return exchangeCode({ grant_type: "authorization_code", code });
}
`;
    fs.writeFileSync(path.join(dir, "callback.js"), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-010"] }).findings.length > 0;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("MCP-010 accepts a callback that turns away a state nobody stored", () => {
  assert.ok(!isReported('const login = await store.consumeLogin(state);\n  if (!login) throw new Error("expired");'));
  assert.ok(!isReported("const login = store.get(state);\n  if (!login || login.used) {\n    log();\n    return refuse();\n  }"));
});

test("MCP-010 still reports a state that is read but settles nothing", () => {
  for (const lines of [
    "",
    "console.log(state);",
    'if (!state) throw new Error("missing");',
    "const login = await store.consumeLogin(state);",
    "const login = await store.consumeLogin(state);\n  if (!login) console.log('unknown');",
    "const login = await store.consumeLogin(state);\n  if (!login && strict) throw new Error();",
    "const login = await store.consumeLogin(code);\n  if (!login) throw new Error();",
    "const text = decodeURIComponent(state);\n  if (!text) throw new Error();",
    "const text = store.format(state);\n  if (!text) throw new Error();"
  ])
    assert.ok(isReported(lines), lines);
});
