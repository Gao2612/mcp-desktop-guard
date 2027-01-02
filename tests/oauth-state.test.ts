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
    ["tokens = await self.client.exchange_code(request)\n" + check],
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

const LOOK_UP = 'const login = store.get(state);\n  if (!login) throw new Error("unknown");';

test("MCP-010 still reports a callback whose check of the state lets some requests through", () => {
  for (const lines of [
    // What is looked up is never empty, or not what is checked.
    'let login = store.get(state);\n  login = "x";\n  if (!login) throw new Error();',
    'let login = store.get(state);\n  if (store.open) login = { user: 1 };\n  if (!login) throw new Error();',
    "let login = store.get(state);\n  login ||= store.fallback;\n  if (!login) throw new Error();",
    "let login = store.get(state);\n  [login] = store.all;\n  if (!login) throw new Error();",
    "let login = store.get(state);\n  store.each((item) => { login = item; });\n  if (!login) throw new Error();",
    "const login = store.get(state) ?? {};\n  if (!login) throw new Error();",
    'const login = state ? store.get(state) : "none";\n  if (!login) throw new Error();',
    "const login = store.get(state, { default: {} });\n  if (!login) throw new Error();",
    "const login = url.searchParams.get(state);\n  if (!login) throw new Error();",
    "if (!url.searchParams.has(state)) throw new Error();",
    `store.set(state, {});\n  ${LOOK_UP}`,
    `logins[state] = {};\n  ${LOOK_UP}`,
    // Only some requests are checked.
    `if (store.strict) {\n    ${LOOK_UP}\n  }`,
    "if (store.strict) log();\n  else if (!store.has(state)) throw new Error();",
    `try {\n    ${LOOK_UP}\n  } catch (error) {\n    log(error);\n  }`,
    `for (const name of store.names) {\n    ${LOOK_UP}\n  }`,
    `store.names.forEach(() => {\n    ${LOOK_UP}\n  });`,
    // Too late.
    `const tokens = await exchangeCode({ code });\n  ${LOOK_UP}`,
    `const tokens = await store.client.exchange(request);\n  ${LOOK_UP}`,
    `const form = new URLSearchParams();\n  form.set("code", code);\n  const tokens = await fetch(store.url, { body: form });\n  ${LOOK_UP}`,
    `const { value } = { value: code };\n  const tokens = await send(value);\n  ${LOOK_UP}`,
    `const finish = () => send(code);\n  const tokens = await finish();\n  ${LOOK_UP}`
  ])
    assert.ok(isReported(lines), lines);
});

test("MCP-010 knows more ways to turn a request without a known state away", () => {
  for (const lines of [
    LOOK_UP,
    'const login = await store.get(state, { type: "json" });\n  if (!login) return refuse();',
    "let login;\n  if (state) login = await store.get(state);\n  if (!login) return refuse();",
    "const login = state ? await store.get(state) : null;\n  if (login == null) return refuse();",
    "if (!code || !state || !store.has(state)) return refuse();",
    'if (url.searchParams.get("error")) return refuse();\n  else if (!store.has(state)) return refuse();',
    `console.log("code", code);\n  if (!isValid(code)) return refuse();\n  ${LOOK_UP}`,
    `const form = new URLSearchParams();\n  form.set("code", code);\n  ${LOOK_UP}`,
    `${LOOK_UP}\n  store.set(state, null);`,
    "const { login } = store;\n  if (!store.has(state)) throw new Error();"
  ])
    assert.ok(!isReported(lines), lines);
});

test("MCP-010 asks for the check where the code is traded", () => {
  const countInJs = (source: string) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-state-"));
    try {
      fs.writeFileSync(path.join(dir, "callback.ts"), source, "utf8");
      return scanDirectory({ targetDir: dir, ruleIds: ["MCP-010"] }).findings.map(({ line }) => line);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  };
  const trade = 'const code = url.searchParams.get("code");\n  return exchangeCode({ code });\n}\n';
  const check = `const state = url.searchParams.get("state");\n  ${LOOK_UP}\n  `;
  assert.deepEqual(countInJs(`function status(url) {\n  ${check}return login;\n}\nfunction callback(url) {\n  ${trade}`), [8]);
  assert.deepEqual(countInJs(`function first(url) {\n  ${check}${trade}function second(url) {\n  ${trade}`), [9]);
  // One that is only called after the check.
  const finish = `function finish(url, login) {\n  ${trade}`;
  assert.deepEqual(countInJs(`function callback(url) {\n  ${check}return finish(url, login);\n}\n${finish}`), []);
  assert.deepEqual(countInJs(`function callback(url) {\n  ${check}return finish(url, login);\n}\n${finish}finish(location);\n`), [8]);
  assert.deepEqual(countInJs('app.get("/callback", async (req, res) => {\n  const { code, state } = req.query;\n  if (!logins.has(state)) return res.sendStatus(400);\n  await exchangeCode(req.query.code);\n});\n'), []);
});

test("MCP-010 does not count a comparison of state that comes after the code is traded", () => {
  const compare = "if (state !== store.saved) throw new Error();";
  for (const lines of [
    `const tokens = await exchangeCode({ code });\n  ${compare}`,
    `const tokens = await fetch(store.url, { body: new URLSearchParams({ grant_type: "authorization_code", code }) });\n  if (tokens.ok) {\n    ${compare}\n  }`,
    `await store.client.getToken(code);\n  try {\n    ${compare}\n  } finally {\n    log();\n  }`
  ])
    assert.ok(isReported(lines), lines);
  for (const lines of [
    `const known = await store.getTokens(state);\n  ${compare}`,
    `const finish = () => exchangeCode({ code });\n  ${compare}`,
    `if (store.isDevice) {\n    const tokens = await exchangeCode({ code });\n    return tokens;\n  }\n  ${compare}`,
    `${compare}\n  const tokens = await exchangeCode({ code });\n  if (tokens.state !== store.saved) throw new Error();`
  ])
    assert.ok(!isReported(lines), lines);
});

test("MCP-010 accepts a check in a block that every request leaves past it", () => {
  for (const lines of [
    `try {\n    ${LOOK_UP}\n  } catch (error) {\n    throw error;\n  }`,
    `try {\n    ${LOOK_UP}\n  } catch (error) {\n    console.error(error);\n    return refuse();\n  }`,
    `try {\n    ${LOOK_UP}\n  } finally {\n    log();\n  }`,
    `if (state) {\n    ${LOOK_UP}\n  } else {\n    return refuse();\n  }`,
    `if (!state) {\n    return refuse();\n  } else {\n    ${LOOK_UP}\n  }`
  ])
    assert.ok(!isReported(lines), lines);
  for (const lines of [
    `try {\n    ${LOOK_UP}\n  } catch (error) {\n    console.error(error);\n  }`,
    `try {\n    ${LOOK_UP}\n  } catch (error) {\n    if (store.strict) throw error;\n  }`,
    `try {\n    connect();\n  } catch (error) {\n    ${LOOK_UP}\n  }`,
    `if (state) {\n    ${LOOK_UP}\n  }`,
    `if (state) {\n    ${LOOK_UP}\n  } else {\n    log();\n  }`
  ])
    assert.ok(isReported(lines), lines);
  const inTry = (last: string, more = "") => inPython(`try:\n    login = self.logins[self.key]\n    if state not in self.logins:\n        raise KeyError(state)\nexcept KeyError:\n    log.info("unknown")\n    ${last}${more}`);
  assert.equal(inTry("return error()"), 0);
  assert.equal(inTry("raise"), 0);
  assert.equal(inTry("pass"), 1);
  assert.equal(inTry("return error()", "\nexcept ValueError:\n    pass"), 1);
  assert.equal(inPython("if state:\n    if state not in self.logins:\n        return error()\nelse:\n    return error()"), 0);
});

test("MCP-010 looks at what the code does, not at the names in it", () => {
  for (const lines of [
    "const tokens = await exchangeCode({ code });\n  if (state !== request.session.state) throw new Error();",
    'if (state !== request.session.state) console.warn("state mismatch");',
    'if (state !== store.storedState) {\n    logger.warn("mismatch");\n    this.log.info(state);\n  }',
    "const expectedState = request.cookies.state;",
    "request.session.state = undefined;",
    "const { storedState } = store;\n  log(storedState);",
    'const message = "oauthState";',
    "const tokens = await exchangeCode({ code });\n  verifyState(state);",
    "function verifyState() {}",
    "store.callback(url, { state });",
    "const { state: given } = request.query;\n  store.callback(url, { state: given });"
  ])
    assert.ok(isReported(lines), lines);
  for (const lines of [
    "if (state !== request.session.state) throw new Error();",
    "if (state !== request.session.state) {\n    console.warn(state);\n    return refuse();\n  }",
    'if (state !== request.session.state) refuse();\n  else log("fine");',
    "const isSame = state === store.saved;\n  if (!isSame) return refuse();",
    "if (!verifyState(state)) return refuse();",
    "await validateOAuthState(request);",
    "if (!isValidState(request, state)) return refuse();",
    "if (!timingSafeEqual(Buffer.from(state), Buffer.from(store.saved))) return refuse();",
    "const claims = jwt.verify(state, store.secret);",
    "return client.callback(store.uri, params, { state: request.session.state });",
    "return client.authorizationCodeGrant(store.config, url, { expectedState: store.saved });",
    "const params = client.validateAuthResponse(server, client, url, expectedState);",
    'const form = new URLSearchParams();\n  form.set("grant_type", "authorization_code");\n  if (state !== store.saved) throw new Error();',
    "const stored = await env.KV.get(`oauth:${state}`);\n  if (!stored) return refuse();",
    'const stored = await env.KV.get("oauth:" + state);\n  if (!stored) return refuse();',
    "if (!store.pending.delete(state)) return refuse();"
  ])
    assert.ok(!isReported(lines), lines);
});

const SAVED = 'request.session["state"]';

test("MCP-010 looks at what Python does with the state, not at the names in it", () => {
  for (const check of [
    `tokens = await self.exchange_code(code)\nif state != ${SAVED}:\n    return error()`,
    `tokens = await self.http.post(self.url, data={"grant_type": "authorization_code", "code": code})\nif tokens:\n    if state != ${SAVED}:\n        return error()`,
    `if state != ${SAVED}:\n    log.warning("mismatch")`,
    `if state != ${SAVED}:\n    pass`,
    "expectedState = self.saved",
    "session.state = None",
    "# verify_state(state) and state != session.state",
    'text = "if state != session.state: abort()"',
    "def verify_state(value):\n    return True",
    "tokens = await self.exchange_code(code)\nself.verify_state(state)",
    "data = json.loads(base64.b64decode(state))",
    "tokens = await self.client.fetch_token(self.url, state=state)",
    'if state != State.CLOSED:\n    return error()'
  ])
    assert.equal(inPython(check), 1, check);
  for (const check of [
    `if state != ${SAVED}:\n    return error()`,
    `if (state or "") != ${SAVED}:\n    log.warning("mismatch")\n    return error()`,
    `if str(state) != self.saved_state:\n    abort(400)`,
    `assert state == ${SAVED}`,
    `is_same = state == ${SAVED}\nif not is_same:\n    return error()`,
    'if state != request.session.pop("oauth_state", None):\n    return error()',
    "if not hmac.compare_digest(state.encode(), self.saved.encode()):\n    return error()",
    "if not self._verify_state(state):\n    return error()",
    "if not is_valid_state(state):\n    return error()",
    "claims = jwt.decode(state, self.key)",
    "claims = self.serializer.loads(state)",
    "tokens = await self.oauth.google.authorize_access_token(request)",
    `flow = Flow.from_client_config(self.config, state=${SAVED})`,
    `form = {}\nform.update(grant_type="authorization_code", code=code)\nif state != ${SAVED}:\n    return error()`
  ])
    assert.equal(inPython(check), 0, check);
});

test("MCP-010 reports a check that is skipped when nothing was stored, or when the state is left out", () => {
  const saved = "request.session.state";
  for (const lines of [
    `if (${saved} && state !== ${saved}) throw new Error();`,
    `if (state !== ${saved} && ${saved}) return refuse();`,
    `if (request.session?.state != null && state !== ${saved}) throw new Error();`,
    `if (state && state !== ${saved}) throw new Error();`,
    `if (!!${saved} && state !== ${saved}) throw new Error();`,
    `if (${saved}) {\n    if (state !== ${saved}) throw new Error();\n  }`,
    `const isWrong = ${saved} && state !== ${saved};\n  if (isWrong) throw new Error();`,
    // Without a state, the code is still traded below.
    `if (state) {\n    if (state !== ${saved}) throw new Error();\n    return exchangeCode({ code });\n  }`
  ])
    assert.ok(isReported(lines), lines);
  for (const lines of [
    `if (!${saved} || state !== ${saved}) throw new Error();`,
    `if (!${saved}) return refuse();\n  if (${saved} && state !== ${saved}) throw new Error();`,
    `if (!code || !state) return refuse();\n  if (state && state !== ${saved}) throw new Error();`,
    `if (${saved} === undefined) return refuse();\n  if (${saved} && state !== ${saved}) throw new Error();`,
    `if (${saved}) {\n    if (state !== ${saved}) throw new Error();\n  } else {\n    return refuse();\n  }`,
    `if (store.isReady && state !== ${saved}) throw new Error();`,
    `if (${saved} && state === ${saved}) return exchangeCode({ code });`
  ])
    assert.ok(!isReported(lines), lines);
  for (const check of [
    `if ${SAVED} and state != ${SAVED}:\n    return error()`,
    `if state and state != ${SAVED}:\n    return error()`,
    `if self.saved_state is not None and state != self.saved_state:\n    return error()`,
    `if self.saved_state:\n    if state != self.saved_state:\n        return error()`
  ])
    assert.equal(inPython(check), 1, check);
  for (const check of [
    `if not self.saved_state or state != self.saved_state:\n    return error()`,
    `if not state:\n    return error()\nif state and state != ${SAVED}:\n    return error()`,
    `if not all([code, state]):\n    return error()\nif state and state != ${SAVED}:\n    return error()`,
    `if self.saved_state is None:\n    abort(400)\nif self.saved_state and state != self.saved_state:\n    return error()`,
    `if state:\n    if state != ${SAVED}:\n        return error()\n    return await self.exchange_code(code)`
  ])
    // The last one still trades the code below, for a request without a state.
    assert.equal(inPython(check), check.endsWith("(code)") ? 1 : 0, check);
});

test("MCP-010 does not count a state that is compared with itself", () => {
  const read = 'url.searchParams.get("state")';
  for (const lines of [
    `if (state !== ${read}) throw new Error();`,
    `if (${read} !== ${read}) throw new Error();`,
    "const given = state;\n  if (given !== state) throw new Error();",
    `const given = ${read} ?? "";\n  const again = given;\n  if (again !== state) throw new Error();`,
    "if (state === state) log();\n  if (timingSafeEqual(state, state)) log();"
  ])
    assert.ok(isReported(lines), lines);
  for (const lines of [
    "let given = state;\n  given = store.saved;\n  if (given !== state) throw new Error();",
    `const check = (saved) => {\n    if (saved !== ${read}) throw new Error();\n  };\n  check(store.saved);`,
    `const saved = store.state;\n  if (saved !== ${read}) throw new Error();`
  ])
    assert.ok(!isReported(lines), lines);
  for (const check of ['if state != request.query_params.get("state"):\n    return error()', "given = state\nif given != state:\n    return error()", "if not compare_digest(state, state):\n    return error()"]) assert.equal(inPython(check), 1, check);
  for (const check of ["given = state\ngiven = self.saved\nif given != state:\n    return error()", 'saved = self.state\nif saved != request.query_params.get("state"):\n    return error()']) assert.equal(inPython(check), 0, check);
});

test("MCP-010 knows a comparison with undefined or null, and a trade only for a login that is there", () => {
  const trade = "return exchangeCode({ code });";
  for (const lines of [
    "const login = store.get(state);\n  if (login === undefined) throw new Error();",
    "const login = await store.get(state);\n  if (login === null) return refuse();",
    'const login = store.get(state);\n  if (typeof login === "undefined") return refuse();',
    "const login = await store.get(state);\n  if (undefined === login || login.used) return refuse();",
    "const login = store.get(state);\n  if (login !== undefined) {\n    log();\n  } else {\n    return refuse();\n  }"
  ])
    assert.ok(!isReported(lines), lines);
  for (const lines of [
    // A Map has undefined for what it does not hold, a key-value store null.
    "const logins = new Map();\n  const login = logins.get(state);\n  if (login === null) throw new Error();",
    "const login = await env.KV.get(state);\n  if (login === undefined) throw new Error();",
    "let login;\n  if (state) login = await store.get(state);\n  if (login === null) throw new Error();",
    "let login = null;\n  if (state) login = await store.get(state);\n  if (login === undefined) throw new Error();",
    "const login = store.get(state);\n  if (login !== undefined) throw new Error();",
    'const login = store.get(state);\n  if (typeof login !== "undefined") return refuse();',
    'const login = await env.KV.get(state);\n  if (typeof login === "undefined") return refuse();',
    "const login = store.get(state);\n  if (login) log();"
  ])
    assert.ok(isReported(lines), lines);
  // The line that follows these is the only other trade, so it is left out.
  const only = (lines: string) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-state-"));
    try {
      const source = `export async function callback(request, store) {\n  const url = new URL(request.url);\n  const code = url.searchParams.get("code");\n  const state = url.searchParams.get("state");\n  const login = store.get(state);\n  ${lines}\n  return refuse();\n}\n`;
      fs.writeFileSync(path.join(dir, "callback.js"), source, "utf8");
      return scanDirectory({ targetDir: dir, ruleIds: ["MCP-010"] }).findings.length;
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  };
  for (const lines of [`if (login) {\n    ${trade}\n  }`, `if (login && !login.used) ${trade}`, `if (login !== undefined) ${trade}`, `if (store.has(state)) ${trade}`, `if (!login) log();\n  else ${trade}`, "const tokens = login ? await exchangeCode({ code }) : null;", "return login && exchangeCode({ code });"])
    assert.equal(only(lines), 0, lines);
  for (const lines of [`if (login || store.isOpen) ${trade}`, `if (login) log();\n  ${trade}`, `if (!login) ${trade}`, `if (login) {\n    ${trade}\n  } else {\n    ${trade}\n  }`, "const tokens = login ? null : await exchangeCode({ code });", "return login || exchangeCode({ code });"])
    assert.equal(only(lines), 1, lines);
  const inPy = (lines: string) =>
    countIn(["def callback():", '    code = request.args.get("code")', '    state = request.args.get("state")', "    login = logins.get(state)", ...lines.split("\n").map((line) => `    ${line}`), "    return error()"].join("\n"));
  const post = 'return requests.post(URL, data={"grant_type": "authorization_code", "code": code})';
  for (const lines of [`if login:\n    ${post}`, `if login is not None and not login.used:\n    ${post}`, `if state in logins:\n    ${post}`, `if not login:\n    log.info("x")\nelse:\n    ${post}`]) assert.equal(inPy(lines), 0, lines);
  for (const lines of [`if login or DEBUG:\n    ${post}`, `if login:\n    log.info("x")\n${post}`, `if login:\n    ${post}\nelse:\n    ${post}`]) assert.equal(inPy(lines), 1, lines);
});

test("MCP-010 reads code that does not parse as well as it can", () => {
  const broken = (lines: string) => isReported(`${lines}\n  const = ;`);
  for (const lines of ["", 'const message = "oauthState";', "const tokens = await exchangeCode({ code });\n  if (state !== request.session.state) throw new Error();", 'if (state !== request.session.state) console.warn("mismatch");']) assert.ok(broken(lines), lines);
  assert.ok(!broken("if (state !== request.session.state) throw new Error();"));
  // Python 2, which no Python 3 parses.
  const old = (check: string) => inPython(`${check}\nprint "done"`);
  for (const check of ["pass", "expectedState = 1", "# if state != session.state", "def verify_state(value):\n    pass"]) assert.equal(old(check), 1, check);
  for (const check of ["if state != session.state:\n    return error()", 'if state != session["state"]:\n    return error()', "verify_state(state)"]) assert.equal(old(check), 0, check);
});

test("MCP-010 stays fast on a callback with thousands of checks", () => {
  const started = Date.now();
  const skipped = "if (saved && state !== saved) throw new Error();\n".repeat(4000);
  assert.ok(isReported(skipped));
  assert.equal(inPython("if self.saved and state != self.saved:\n    return error()\n".repeat(4000).trimEnd()), 1);
  // A name of its own in each check: neither the number of names nor the length of a condition may multiply the time.
  const each = (count: number, write: (name: string) => string) => Array.from({ length: count }, (_, index) => write(`saved${index}`)).join("");
  assert.ok(isReported(each(4000, (name) => `if (session.${name} && state !== session.${name}) throw new Error();\n`)));
  assert.ok(isReported(`if (${each(3000, (name) => `session.${name} && state !== session.${name} && `)}true) throw new Error();`));
  // Python that takes too long is read as text, where this passes for a check.
  assert.equal(inPython(each(4000, (name) => `if self.${name} and state != self.${name}:\n    return error()\n`).trimEnd()), 1);
  assert.equal(inPython(`if ${each(4000, (name) => `self.${name} and state != self.${name} and `)}True:\n    return error()`), 1);
  // The same for a result that is thrown away thousands of times.
  assert.ok(isReported(`let isSame;\n${"isSame = state === session.state;\nconsole.log(isSame);\n".repeat(6000)}`));
  assert.ok(isReported("try { if (state !== session.state) throw new Error(); } catch { console.log(1); }\n".repeat(3000)));
  assert.equal(inPython(Array.from({ length: 3000 }, () => `try:\n    if state != ${SAVED}:\n        raise ValueError()\nexcept ValueError:\n    pass`).join("\n")), 1);
  assert.ok(Date.now() - started < 20_000, `${Date.now() - started} ms`);
});

test("MCP-010 knows a stored state that is found with an object or a condition", () => {
  const required = "if (!code || !state) return refuse();\n  ";
  const refused = "if (!login) return refuse();";
  for (const lines of [
    `const login = await db.login.findUnique({ where: { state } });\n  ${refused}`,
    `const login = await db.login.findUnique({ where: { provider_state: { provider: "x", state } } });\n  if (login === null) throw new Error();`,
    `${required}const login = await db.login.findFirst({ where: { state, usedAt: null }, orderBy: { id: "desc" } });\n  ${refused}`,
    `${required}const login = await db.login.findFirst({ where: { AND: [{ provider: "x" }, { state: { equals: state } }] } });\n  ${refused}`,
    `${required}const login = await logins.findOne({ state });\n  ${refused}`,
    `${required}const login = await logins.findOneAndDelete({ state: state });\n  ${refused}`,
    `if (typeof state !== "string") return refuse();\n  const login = await logins.findOneBy({ state });\n  ${refused}`,
    `const login = await db.query.logins.findFirst({ where: eq(logins.state, state) });\n  ${refused}`,
    `const login = await db.query.logins.findFirst({ where: and(eq(logins.state, state), gt(logins.until, now)) });\n  if (login === undefined) throw new Error();`,
    `const login = await db.query.logins.findFirst({ where: (login, { eq }) => eq(login.state, state) });\n  ${refused}`,
    "await db.login.findUniqueOrThrow({ where: { state } });",
    "const login = await db.login.findUniqueOrThrow({ where: { state } });\n  log(login);"
  ])
    assert.ok(!isReported(lines), lines);
  for (const lines of [
    // Some libraries leave a condition out if its value is missing, and then find any login.
    `const login = await db.login.findFirst({ where: { state } });\n  ${refused}`,
    `const login = await logins.findOneBy({ state });\n  ${refused}`,
    // ?state[not]=x is an object by the time it gets there.
    `if (!request.query.state) return refuse();\n  const login = await logins.findOne({ state: request.query.state });\n  ${refused}`,
    `${required}const login = await db.login.findFirst({ where: { OR: [{ state }, { provider: "x" }] } });\n  ${refused}`,
    `${required}const login = await db.login.findFirst({ where: { NOT: { state } } });\n  ${refused}`,
    `${required}const login = await db.login.findFirst({ where: { state: { not: state } } });\n  ${refused}`,
    `${required}const login = await logins.findOne({ state: { $ne: state } });\n  ${refused}`,
    `${required}const login = await db.login.findFirst({ where: { code }, select: { state } });\n  ${refused}`,
    `${required}const login = await db.query.logins.findFirst({ where: or(eq(logins.state, state), eq(logins.code, code)) });\n  ${refused}`,
    // A list is there even if it is empty.
    `${required}const login = await db.login.findMany({ where: { state } });\n  ${refused}`,
    // Put there by the callback itself.
    `await db.login.create({ data: { state } });\n  const login = await db.login.findUnique({ where: { state } });\n  ${refused}`,
    // One library has null for what it does not find, the other undefined.
    "const login = await db.login.findUnique({ where: { state } });\n  if (login === undefined) throw new Error();",
    "const login = await db.query.logins.findFirst({ where: eq(logins.state, state) });\n  if (login === null) throw new Error();",
    "const login = await db.login.findUnique({ where: { state } });\n  if (!login) log();",
    "try {\n    await db.login.findUniqueOrThrow({ where: { state } });\n  } catch (error) {\n    log(error);\n  }",
    "if (strict) await db.login.findUniqueOrThrow({ where: { state } });"
  ])
    assert.ok(isReported(lines), lines);
});

test("MCP-010 knows a login that falls back to null", () => {
  for (const lines of [
    "const login = logins.get(state) ?? null;\n  if (login === null) return refuse();",
    "const login = (await logins.take(state)) ?? undefined;\n  if (login === undefined) return refuse();",
    "const login = logins.get(state) || null;\n  if (!login) return refuse();",
    'const login = logins.get(state ?? "");\n  if (!login) return refuse();',
    'const login = await db.login.findUnique({ where: { state: state || "" } });\n  if (!login) return refuse();',
    "const logins = new Map();\n  const login = logins.get(state) ?? null;\n  if (login === null) return refuse();"
  ])
    assert.ok(!isReported(lines), lines);
  for (const lines of [
    "const login = logins.get(state) ?? null;\n  if (login === undefined) return refuse();",
    "const login = logins.get(state) ?? { user: null };\n  if (!login) return refuse();",
    "const login = logins.get(state) ?? makeLogin();\n  if (login === null) return refuse();",
    "const login = logins.get(code) ?? null;\n  if (login === null) return refuse();",
    'const login = logins.get(state ?? "default");\n  if (!login) return refuse();'
  ])
    assert.ok(isReported(lines), lines);
});

test("MCP-010 does not count a comparison that changes nothing", () => {
  const same = "state === request.session.state";
  const fail = 'throw new Error("state")';
  for (const lines of [
    `const isSame = ${same};`,
    `${same};`,
    `const isSame = ${same};\n  console.log("same", isSame);`,
    `const isSame = ${same};\n  if (!isSame) console.warn(\`state: \${isSame}\`);`,
    `let isWrong = false;\n  if (!(${same})) isWrong = true;`,
    `let isWrong = false;\n  if (!(${same})) {\n    isWrong = true;\n    console.warn("state");\n  }\n  console.info(isWrong);`,
    `if (${same}) console.info("fine");\n  else console.warn("state");`,
    `try {\n    if (!(${same})) ${fail};\n  } catch {}`,
    `try {\n    if (!(${same})) ${fail};\n  } catch (error) {\n    console.error(error);\n  }`,
    "try {\n    verifyState(state);\n  } catch (error) {\n    console.error(error);\n  }",
    `const isSame = ${same};\n  const tokens = await exchangeCode({ code });\n  if (!isSame) ${fail};`
  ])
    assert.ok(isReported(lines), lines);
  for (const lines of [
    `const isSame = ${same};\n  if (!isSame) ${fail};`,
    `const isSame = ${same};\n  const isFine = isSame && !!code;\n  if (!isFine) return refuse();`,
    `let isWrong = false;\n  if (!(${same})) isWrong = true;\n  if (isWrong) ${fail};`,
    `let problem;\n  if (!(${same})) problem = "state";\n  if (problem) return refuse(problem);`,
    `const problems = [];\n  if (!(${same})) problems.push("state");\n  if (problems.length) ${fail};`,
    `this.isSame = ${same};`,
    `${same} || refuse();`,
    `assert(${same});`,
    `try {\n    if (!(${same})) ${fail};\n  } catch (error) {\n    return refuse(error);\n  }`,
    `let isWrong = false;\n  try {\n    if (!(${same})) ${fail};\n  } catch {\n    isWrong = true;\n  }\n  if (isWrong) return refuse();`,
    `try {\n    if (!(${same})) ${fail};\n    return await exchangeCode({ code });\n  } catch (error) {\n    console.error(error);\n    return refuse();\n  }`,
    "verifyState(state);",
    "const claims = verifyState(state);"
  ])
    assert.ok(!isReported(lines), lines);

  for (const check of [
    `is_same = state == ${SAVED}`,
    `state == ${SAVED}`,
    `is_same = state == ${SAVED}\nlog.info("same: %s", is_same)`,
    `is_same = state == ${SAVED}\nif not is_same:\n    log.warning(f"same: {is_same}")`,
    `is_same = hmac.compare_digest(state, ${SAVED})`,
    `is_wrong = False\nif state != ${SAVED}:\n    is_wrong = True`,
    `is_wrong = False\nif state != ${SAVED}:\n    log.warning("state")\n    is_wrong = True\nlog.info(is_wrong)`,
    `if state != ${SAVED}:\n    log.warning("state")\nelse:\n    log.info("fine")`,
    `try:\n    if state != ${SAVED}:\n        raise ValueError("state")\nexcept:\n    pass`,
    `try:\n    if state != ${SAVED}:\n        raise ValueError("state")\nexcept Exception as error:\n    log.warning(error)`,
    `try:\n    if state != ${SAVED}:\n        raise ValueError("state")\nexcept (KeyError, ValueError):\n    pass`,
    `try:\n    if state != ${SAVED}:\n        abort(400)\nexcept HTTPException:\n    pass`,
    `try:\n    assert state == ${SAVED}\nexcept AssertionError:\n    pass`,
    "try:\n    verify_state(state)\nexcept Exception:\n    log.warning('state')",
    `with contextlib.suppress(Exception):\n    if state != ${SAVED}:\n        raise ValueError("state")`,
    `is_same = state == ${SAVED}\ntokens = await self.exchange_code(code)\nif not is_same:\n    return error()`
  ])
    assert.equal(inPython(check), 1, check);
  for (const check of [
    `is_same = state == ${SAVED}\nif not is_same:\n    return error()`,
    `is_wrong = False\nif state != ${SAVED}:\n    is_wrong = True\nif is_wrong:\n    return error()`,
    `problem = None\nif state != ${SAVED}:\n    problem = "state"\nif problem is not None:\n    raise ValueError(problem)`,
    `problems = []\nif state != ${SAVED}:\n    problems.append("state")\nif problems:\n    return error()`,
    `self.is_same = state == ${SAVED}`,
    `state == ${SAVED} or abort(400)`,
    `try:\n    if state != ${SAVED}:\n        raise ValueError("state")\nexcept ValueError:\n    return error()`,
    `try:\n    if state != ${SAVED}:\n        raise ValueError("state")\nexcept KeyError:\n    pass`,
    `is_wrong = False\ntry:\n    if state != ${SAVED}:\n        raise ValueError("state")\nexcept ValueError:\n    is_wrong = True\nif is_wrong:\n    return error()`,
    `try:\n    if state != ${SAVED}:\n        return error()\nexcept Exception:\n    pass`,
    "try:\n    claims = jwt.decode(state, self.key)\nexcept Exception:\n    claims = None\nif claims is None:\n    return error()",
    "verify_state(state)"
  ])
    assert.equal(inPython(check), 0, check);
});

test("MCP-010 sees that a check is skipped, however the stored state is read", () => {
  for (const check of [
    `if request.session.get("state") is not None:\n    if state != ${SAVED}:\n        return error()`,
    `if "state" in request.session and state != ${SAVED}:\n    return error()`,
    `if "state" in request.session:\n    if state != request.session.pop("state"):\n        return error()`,
    `if ${SAVED} and state != request.session.get("state"):\n    return error()`
  ])
    assert.equal(inPython(check), 1, check);
  for (const check of [
    `if "state" not in request.session or state != ${SAVED}:\n    return error()`,
    `if "state" not in request.session:\n    return error()\nif request.session.get("state") and state != ${SAVED}:\n    return error()`,
    `if "user" in request.session and state != ${SAVED}:\n    return error()`,
    `if "state" in request.cookies and state != ${SAVED}:\n    return error()`
  ])
    // The last two are skipped as well, but by something that is not what is compared.
    assert.equal(inPython(check), 0, check);
  assert.ok(isReported('if ("state" in request.session && state !== request.session.state) return refuse();'));
  assert.ok(!isReported('if (!("state" in request.session) || state !== request.session.state) return refuse();'));
});

test("MCP-010 knows a stored state that is taken away or marked as used, which fails if there is none", () => {
  const required = "if (!code || !state) return refuse();\n  ";
  for (const lines of [
    "await db.login.delete({ where: { state } });",
    "const login = await db.login.delete({ where: { state } });\n  log(login);",
    "const login = await db.login.delete({ where: { state } });\n  if (!login) return refuse();",
    "await db.login.update({ where: { state, usedAt: null }, data: { usedAt: new Date() } });",
    "try {\n    await db.login.delete({ where: { state } });\n  } catch {\n    return refuse();\n  }"
  ])
    assert.ok(!isReported(lines), lines);
  for (const lines of [
    // These only say how many there were, or nothing at all.
    `${required}await db.login.deleteMany({ where: { state } });`,
    `${required}await logins.delete({ state });`,
    `${required}await db.login.updateMany({ where: { state }, data: { usedAt: new Date() } });`,
    "db.login.delete({ where: { state } });",
    "await db.login.delete({ where: { id: login.id } });",
    "await db.login.update({ where: { id: login.id }, data: { state } });",
    "await db.login.delete({ where: { state } }).catch(() => null);",
    "try {\n    await db.login.delete({ where: { state } });\n  } catch (error) {\n    console.warn(error);\n  }",
    "await db.login.create({ data: { state } });\n  await db.login.delete({ where: { state } });",
    "const login = await db.login.delete({ where: { state } }).catch(() => null);\n  if (login === undefined) return refuse();"
  ])
    assert.ok(isReported(lines), lines);
});

test("MCP-010 knows a lookup whose error is turned into nothing", () => {
  const required = "if (!code || !state) return refuse();\n  ";
  for (const lines of [
    "const login = await db.login.delete({ where: { state } }).catch(() => null);\n  if (!login) return refuse();",
    "const login = await db.login.delete({ where: { state } }).catch(() => null);\n  if (login === null) return refuse();",
    "const login = await db.login.findUniqueOrThrow({ where: { state } }).catch(() => undefined);\n  if (!login) return refuse();",
    "const login = await store.take(state).catch(() => null);\n  if (!login) return refuse();",
    "const login = await store.take(state).catch(() => null);\n  if (login == null) return refuse();",
    "const login = await store.take(state).catch(() => {});\n  if (!login) return refuse();",
    "const login = await store.take(state).catch((error) => {\n    log(error);\n    return null;\n  });\n  if (!login) return refuse();",
    "const login = await store.take(state).catch((error) => {\n    if (error.code !== 404) throw error;\n  });\n  if (!login) return refuse();",
    "const login = await store.take(state).catch(function () {\n    return false;\n  });\n  if (!login) return refuse();",
    "const login = await store.take(state).catch(console.error);\\n  if (!login) return refuse();",
    "const login = await store.take(state).catch((error) => console.warn(error));\\n  if (!login) return refuse();",
    "const login = await (state ? db.login.findUnique({ where: { state } }) : null);\\n  if (!login) return refuse();",
    "const login = (await store.take(state).catch(() => undefined)) ?? null;\n  if (login === null) return refuse();",
    `${required}const login = await db.login.findFirst({ where: { state } }).catch(() => null);\n  if (!login) return refuse();`
  ])
    assert.ok(!isReported(lines), lines);
  for (const lines of [
    "const login = await store.take(state).catch(() => null);",
    "const login = await store.take(state).catch(() => ({}));\n  if (!login) return refuse();",
    "const login = await store.take(state).catch(() => fallback);\n  if (!login) return refuse();",
    "const login = await store.take(state).catch(fallback);\n  if (!login) return refuse();",
    "const login = await store.take(state).catch((error) => {\n    if (error.code === 404) return { user: 1 };\n    return null;\n  });\n  if (!login) return refuse();",
    "const login = await store.take(state).catch(async () => other.first());\n  if (!login) return refuse();",
    // A promise is always something.
    "const login = store.take(state).catch(() => null);\n  if (!login) return refuse();",
    "const login = db.login.delete({ where: { state } });\n  if (!login) return refuse();",
    "const login = db.login.findUnique({ where: { state } });\n  if (!login) return refuse();",
    // The store may say undefined, the error null.
    "const login = await store.take(state).catch(() => undefined);\n  if (login === null) return refuse();",
    "const login = await db.login.delete({ where: { state } }).catch(() => undefined);\n  if (login === null) return refuse();",
    "const login = await db.login.delete({ where: { state } }).catch((error) => {\n    if (error.code === 404) return null;\n  });\n  if (login === null) return refuse();",
    "const login = await db.login.deleteMany({ where: { state } }).catch(() => null);\n  if (!login) return refuse();",
    "const login = await db.login.findFirst({ where: { state } }).catch(() => null);\n  if (!login) return refuse();",
    "const login = await db.login.delete({ where: { state } }).catch(() => null);\n  if (!login) log('none');"
  ])
    assert.ok(isReported(lines), lines);
});
