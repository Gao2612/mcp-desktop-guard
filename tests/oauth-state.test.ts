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

test("MCP-010 does not take another comparison for a check of state", () => {
  for (const lines of [
    // The state of a connection, a machine or a page.
    "if (store.mode === State.Closed) throw new Error();",
    "if (store.mode !== ConnectionState.OPEN) throw new Error();",
    "if (store.connectionState === ConnectionState.Open) await store.ready();",
    'if (document.readyState === "complete") start();',
    "if (store.state === 1) await store.ready();",
    // Present is not the same as right.
    "if (state === null) throw new Error();",
    'if (url.searchParams.get("state") === null) throw new Error();',
    'if (url.searchParams.get("state") == undefined) throw new Error();',
    'if (state === "") throw new Error();',
    'if (typeof state !== "string") throw new Error();'
  ])
    assert.ok(isReported(lines), lines);
});

test("MCP-010 accepts state compared with a stored value, on either side", () => {
  for (const lines of [
    'if (url.searchParams.get("state") !== store.nonce) throw new Error();',
    'if (store.nonce !== url.searchParams.get("state")) throw new Error();',
    "if (state !== store.saved) throw new Error();",
    "if (store.saved != state) throw new Error();",
    "if (store.savedState !== returned) throw new Error();",
    'if ((state ?? "") !== store.saved) throw new Error();',
    'const returned = url.searchParams.get("state");\n  if (returned !== store.nonce) throw new Error();',
    'if (state === null || state !== store.saved) throw new Error();'
  ])
    assert.ok(!isReported(lines), lines);
});

test("MCP-010 reads the same difference in Python", () => {
  const reported = (check: string) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-state-"));
    try {
      fs.writeFileSync(
        path.join(dir, "callback.py"),
        `def callback():\n    code = request.args.get("code")\n    state = request.args.get("state")\n    if ${check}:\n        abort(400)\n    return trade(grant_type="authorization_code", code=code)\n`,
        "utf8"
      );
      return scanDirectory({ targetDir: dir, ruleIds: ["MCP-010"] }).findings.length > 0;
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  };
  for (const check of ["conn.mode == State.CLOSED", "state == None", 'state == ""', 'request.args.get("state") == None']) assert.ok(reported(check), check);
  for (const check of ['state != session["nonce"]', 'session["nonce"] != state', 'request.args.get("state") != session["nonce"]', 'session["state"] != returned']) assert.ok(!reported(check), check);
});
