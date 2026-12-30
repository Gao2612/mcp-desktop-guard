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

function countIn(source: string): number {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-state-"));
  try {
    fs.writeFileSync(path.join(dir, "callback.py"), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-010"] }).findings.length;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** A callback in Python that reads `code` and exchanges it, with `check` in between. */
const inPython = (check: string, names = 'state = request.query_params.get("state")') =>
  countIn([
    "class Proxy:",
    "    async def callback(self, request):",
    '        code = request.query_params.get("code")',
    `        ${names}`,
    ...check.split("\n").map((line) => `        ${line}`),
    '        return await self.http.post(self.token_endpoint, data={"grant_type": "authorization_code", "code": code})'
  ].join("\n"));

test("MCP-010 knows a Python callback that looks the state up and turns away what is not there", () => {
  for (const check of [
    'login = await self.logins.get(key=state) if state else None\nif not state or not login:\n    return HTMLResponse("Expired", status_code=400)',
    "login = self.logins.pop(state, None)\nif login is None:\n    raise HTTPException(400)",
    "login = await self.store.consume(state)\nif not login:\n    log.error('unknown login')\n    return error()",
    "if state not in self.logins:\n    raise HTTPException(400)\nlogin = self.logins[state]"
  ])
    assert.equal(inPython(check), 0, check);
  assert.equal(inPython("login = self.logins.pop(request.args.get('state'), None)\nif not login:\n    abort_login()\n    return None", "pass"), 0);
  assert.equal(inPython("login = self.logins.pop(txn, None)\nif not login:\n    return error()", 'txn = request.query_params["state"]'), 0);
});

test("MCP-010 still reports a Python callback that only reads, requires or logs the state", () => {
  for (const check of [
    "pass",
    "if not state:\n    return error()",
    "log.info('login %s', state)",
    "login = self.logins.get(state)",
    "login = self.logins.get(state)\nif not login:\n    log.warning('unknown login')",
    "login = self.logins.get(state)\nif login:\n    return error()",
    "login = self.logins.get(state)\nif not login and self.strict:\n    return error()",
    "login = self.logins.get(self.user)\nif not login:\n    return error()",
    "text = state.replace('-', '')\nif not text:\n    return error()",
    "if state in self.blocked:\n    return error()"
  ])
    assert.equal(inPython(check), 1, check);
});

test("MCP-010 still reports a Python callback whose check of the state lets some requests through", () => {
  const check = "login = self.logins.get(state)\nif not login:\n    return error()";
  for (const [lines, names] of [
    // What is looked up is never empty, or not what is checked.
    ['login = self.logins.get(state, {"x": 1})\nif not login:\n    return error()'],
    ['login = self.logins.get(state, self.default)\nif not login:\n    return error()'],
    ['login = self.logins.get(state, {})\nif login is None:\n    return error()'],
    ['login = self.logins.get(state) if state else "none"\nif not login:\n    return error()'],
    ['login = self.logins.get(state) or self.default\nif not login:\n    return error()'],
    ['login = self.logins.get(state)\nlogin = "x"\nif not login:\n    return error()'],
    ['login = self.logins.get(state)\nlogin: str = "x"\nif not login:\n    return error()'],
    ['login = self.logins.get(state)\nif self.open:\n    login = {"x": 1}\nif not login:\n    return error()'],
    ['login = self.logins.get(state)\n(login, other) = self.defaults\nif not login:\n    return error()'],
    ['login = self.logins.get(state)\nlogin += "x"\nif not login:\n    return error()'],
    [check, 'state = request.query_params.get("state")\nstate = "x"'],
    ["self.logins[state] = {}\nif state not in self.logins:\n    return error()"],
    ["self.logins.setdefault(state, code)\n" + check],
    ["login = request.query_params.get(state)\nif not login:\n    return error()"],
    ["if state not in request.query_params:\n    return error()"],
    // Only some requests are checked.
    ["if self.strict:\n    if state not in self.logins:\n        return error()"],
    ["if self.strict:\n    log.info('x')\nelif state not in self.logins:\n    return error()"],
    ["try:\n    if state not in self.logins:\n        raise KeyError(state)\nexcept KeyError:\n    log.info('unknown')"],
    ["for name in self.names:\n    if state not in self.logins:\n        return error()"],
    ["with suppress(KeyError):\n    login = self.logins.pop(state)\n    if not login:\n        return error()"],
    // Too late.
    ["tokens = await self.trade(code)\n" + check],
    ['form = {"code": code}\ntokens = await self.http.post(self.url, data=form)\n' + check],
    ["self.code = code\\nawait self.finish()\\n" + check],
    ["tokens = await self.oauth.authorize_access_token(request)\n" + check],
    ["async def finish():\n    return await self.trade(code)\ntokens = await finish()\n" + check]
  ])
    assert.equal(inPython(lines, names?.replace("\n", "\n        ")), 1, lines);
});

test("MCP-010 knows more ways to turn a request without a known state away in Python", () => {
  for (const lines of [
    "login = None\nif state:\n    login = self.logins.get(state)\nif not login:\n    return error()",
    "login: Login = await self.store.load(state, self.db)\nif login is None:\n    raise Unknown()",
    "login = self.logins.pop(state, {})\nif not login:\n    return error()",
    "async with self.lock:\n    login = self.logins.pop(state, None)\n    if not login:\n        return error()",
    "if request.query_params.get('error'):\n    return error()\nelif state not in self.logins:\n    return error()",
    'login = self.logins.get(state)\nif not login:\n    log.error("no login for %s", code)\n    return error()\nlogin = "x"',
    'form = {"code": code}\nlogin = self.logins.get(state)\nif not login:\n    return error()'
  ])
    assert.equal(inPython(lines), 0, lines);
});

test("MCP-010 asks for the check in the function that trades the code", () => {
  const callback = (check: string) => [
    "def callback():",
    '    code = request.args.get("code")',
    ...check.split("\n").map((line) => `    ${line}`),
    '    return requests.post(URL, data={"grant_type": "authorization_code", "code": code})'
  ];
  const other = ["def status():", '    state = request.args.get("state")', "    if state not in logins:", "        return None", "    return logins[state]"];
  assert.equal(countIn([...callback("pass"), ...other].join("\n")), 1);
  const good = callback('state = request.args.get("state")\nif state not in logins:\n    return None');
  assert.equal(countIn(good.join("\n")), 0);
  // One that checks does not speak for one that does not.
  assert.equal(countIn([...good, ...callback("pass")].join("\n").replace(/callback(?=[^]*callback)/, "first")), 1);
});
