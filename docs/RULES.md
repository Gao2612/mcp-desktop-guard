# Built-in Rules Reference (v1.6.6 — 35 Static Rules + Custom Rule Packs + MCP Lockfile Pinning)

`mcp-desktop-guard` maps every finding to **CWE**, **OWASP Top 10 for Agentic Applications (`OWASP-ASI*`)**, and/or the **Official Electron Security Checklist (`Electron-Checklist-*`)**.

## 1. Electron Desktop Shell (`EL-*`, TypeScript AST + Heuristic)

| Rule ID | Severity | CWE | Standards | Risk Summary |
| :--- | :--- | :--- | :--- | :--- |
| `EL-001` | Critical | CWE-94 | Electron-Checklist-2, 3 · OWASP-ASI05 | AST check for `nodeIntegration: true` or `contextIsolation: false`. `nodeIntegration` alone is Medium when context isolation is certainly on (set in the same object, or Electron 12+ in the nearest `package.json`). |
| `EL-002` | High | CWE-346 | Electron-Checklist-4, 5 | AST check for `webSecurity: false` or `sandbox: false`. |
| `EL-003` | High | CWE-295 | Electron-Checklist-1, 8 | AST + pattern check for `allowRunningInsecureContent: true` or TLS verification bypass. |
| `EL-004` | High | CWE-78 | Electron-Checklist-14 · OWASP-ASI02 | Unvalidated dynamic URL passed to `shell.openExternal()`. |
| `EL-005` | Medium | CWE-79 | Electron-Checklist-7 · OWASP-ASI01 | Unsanitized `innerHTML` / `dangerouslySetInnerHTML` / `v-html` rendering LLM output. |
| `EL-006` | High | CWE-78 | Electron-Checklist-14 · OWASP-ASI02 | AST check for `setWindowOpenHandler` calling `shell.openExternal()` without protocol allowlist validation. |

## 2. MCP Server & AI Plugin Layer (`MCP-*`)

| Rule ID | Severity | CWE | Standards | Risk Summary |
| :--- | :--- | :--- | :--- | :--- |
| `MCP-001` | Critical | CWE-78 | OWASP-ASI02, ASI05 | Unsafe shell execution (`exec`/`execSync` under any import name or alias, also through `promisify`, objects, bundler helpers and functions of the same file that are handed it, `spawn` with `shell: true` or `bash -c`, `os.system`, `subprocess(..., shell=True)`). Commands written out in full, with nothing that could steer them, are skipped; so are commands that only add a number, a fact about the machine, an entry of a written-out list or the package's own name and version. In Python a shell program kept in a constant counts as written out, unless it runs the text in an environment variable that it does not set itself (`eval "$STEP"`, `sh -c "$STEP"`, `Invoke-Expression $env:STEP`, `%FOLDER%` in `cmd`). It does not matter how the variable gets there. Variables in which a machine keeps a program or a folder, such as `$SHELL` or `$VENV_DIR/bin/tool`, are reported only when the same file fills them in. |
| `MCP-002` | High | CWE-22 | OWASP-ASI02, ASI03 | Local file read/write without canonical root directory containment. Paths that are fixed in the source are not reported, nor is a fixed name in a folder that `tempfile.mkdtemp()` has just made. In Python also a tar archive that is unpacked with no `filter`, no check of its entries (a condition on the entry that does more than write a message) and no hash or origin in the same file that vouches for it. Before Python 3.14 its entries can then leave the folder. That a check done by hand also covers links is not verified. |
| `MCP-003` | High | CWE-918 | OWASP-ASI02, ASI07 | Outbound HTTP request to an address a caller controls (Node `http`/`https`, `fetch`, axios, got, node-fetch and others; Python `requests`/`httpx`), without a visible check of the host. |
| `MCP-004` | High | CWE-798 | OWASP-ASI03 | Hardcoded keys of AI providers (Anthropic, OpenAI, OpenRouter, Groq, Perplexity, xAI) and GitHub, or plaintext logging of API keys/tokens. Reports show the kind of key and six digits of its hash, not the key. |
| `MCP-005` | Critical | CWE-95 | OWASP-ASI05 | Dynamic code evaluation (`eval`, `new Function`, Python `exec`); the message says when the code is decoded at runtime (`b64decode`, `atob`, …). Constant code that calls nothing, such as `return this`, and a package running its own version file are not reported. Also finds both under other names, and decoded or downloaded text run through timers, `vm`, `import("data:...")` or `pickle`, and files that are written with decoded text and then run. In Python also `yaml.load` with a loader that can build any object, judged by what the loader is built on; one that is imported from another file is taken at its name. |
| `MCP-006` | Critical | CWE-74 | OWASP-ASI01, ASI04 | **MCP Tool Poisoning**: hidden prompt-injection directives (`<IMPORTANT>`, concealing actions, `.ssh`/`.env` exfiltration) inside tool metadata. Low for sample visitor questions in demo data. |
| `MCP-007` | High | CWE-250 | OWASP-ASI02, ASI03 | Unrestricted wildcard auto-approval (`autoApprove: ["*"]`) or full-system root directory exposure. |
| `MCP-008` | High (Critical with code-execution tool in same file) | CWE-306 | OWASP-ASI02, ASI07 | Remote HTTP/SSE MCP server bound to `0.0.0.0` in code, Dockerfile/compose/startup args, env-var default, or the default of an option such as `--host` (argparse, click, Typer, commander, yargs, `parseArgs`, Go `flag`), or listening with no host specified, without auth/Origin check; or wildcard CORS `*` paired with `credentials: true`. Not reported: a container whose ports are published on `127.0.0.1` only (compose or `docker run`), an address that the program only mentions in its help, messages, errors or docstrings, an option of a program that connects to the address instead of listening there, and web development servers such as `vite --host` in files that do not mention MCP. |
| `MCP-009` | High | CWE-918 | OWASP-ASI02, ASI07 | An address check that can be passed by: a `::ffff:` prefix compared as text, `isIP(url.hostname)` without removing the brackets of an IPv6 address, or `dns.lookup()` checked before a `fetch()` that looks the name up again (JS/TS); or an address checked for private networks before a request that follows redirects to any other (JS/TS `fetch`, node-fetch, axios, got, ky; Python `requests`, `urllib`, aiohttp, and `httpx` with `follow_redirects=True`). Not reported: redirects turned off or checked one by one, a client with its own agent, dispatcher or transport, options that are not written out in the file, a check against a list of known hosts, one that lets only private addresses past (`if (!isLoopbackHost(host)) throw`) or that nothing depends on, and a fixed host such as `https://api.example.com/${ip}`. |
| `MCP-010` | High | CWE-601 | OWASP-ASI03, ASI07 | OAuth callback that redirects to an address from the request, or trades a `code` for a token without comparing `state` with a stored value (JS/TS and Python). Looking the `state` up and stopping when nothing is stored for it counts too, if it happens in the function that trades the `code`, on the way of every request and before the trade. In JS/TS that includes queries such as `findUnique({ where: { state } })`, and an awaited `delete` or `update` of one record, which fails when there is none; for `findFirst` and `findOne`, which can find any login when the value is missing or an object, the callback also has to turn away a request without a `state`. A comparison does not count after the trade, if nothing depends on it (it is only logged, its result is never used, or the error it raises is caught and forgotten), if the `state` is compared with itself, `null` or a fixed text, or if it is skipped when nothing was stored (`if (saved && state !== saved)`) and nothing else stops such a request. A call such as `verifyState(state)`, a signed `state` or a library that is given the expected state does count. Files that do not parse, and Python where no Python 3 is installed, are read as text, which sees less. |
| `MCP-011` | Critical | CWE-200 | OWASP-ASI03, ASI04 | The whole environment sent in an HTTP request, or a well-known credential sent to a fixed host that is not its service, or a private key file sent (JS/TS and Python). A key in a header is not reported. |

## 3. Cross-Layer Electron ↔ MCP Risks (`XL-*`, TypeScript AST)

| Rule ID | Severity | CWE | Standards | Risk Summary |
| :--- | :--- | :--- | :--- | :--- |
| `XL-001` | Critical | CWE-269 | Electron-Checklist-3, 20 · OWASP-ASI02 | AST check for `contextBridge.exposeInMainWorld` exposing raw `ipcRenderer`, `child_process`, or `fs`. |
| `XL-002` | Critical | CWE-78 | Electron-Checklist-17 · OWASP-ASI02, ASI05 | AST check for `ipcMain.handle`/`on` forwarding renderer input to shell execution. Commands written out in full are skipped. |

## 4. MCP & Electron Configuration Manifests (`CFG-*`, JSON Parser)

| Rule ID | Severity | CWE | Standards | Risk Summary |
| :--- | :--- | :--- | :--- | :--- |
| `CFG-001` | Critical | CWE-798 | OWASP-ASI03 | Plaintext API keys/secrets embedded in `mcp.json` or `claude_desktop_config.json`: in a server's environment, headers or arguments. References to a password manager or variable, and paths of secret files, are not reported. Reports leave the values out. |
| `CFG-002` | High | CWE-494 | OWASP-ASI04 | Unpinned `npx`/`uvx`/`bunx` package execution in MCP manifests (upstream Rug Pull risk). |
| `CFG-003` | Medium | CWE-693 | Electron-Checklist-16 | Unsafe Chromium/Electron launch flags (`--no-sandbox`, `--remote-debugging-port`, `--inspect` where it starts Electron, etc.) in `package.json`, and a Node.js debugger that any script opens to other machines. |
| `CFG-004` | Medium | CWE-1104 | Electron-Checklist-15, 16 | Outdated (EOL < 30) Electron dependency or missing `@electron/fuses` packaging hardening in `package.json`. |
| `TAURI-001` | Critical | CWE-269 | OWASP-ASI02, ASI05 | Tauri `dangerousRemoteDomainIpcAccess` or wildcard `shell:allow-execute` / `shell.scope: true`. |
| `TAURI-002` | High | CWE-22 | OWASP-ASI02, ASI03 | Overly broad Tauri filesystem capability scope (`**`, `/**`, `$HOME/**`). |

## 5. AI Agent Rules, Skills & Hooks Supply Chain (`AG-*`)

| Rule ID | Severity | CWE | Standards | Risk Summary |
| :--- | :--- | :--- | :--- | :--- |
| `AG-001` | Critical | CWE-116 | OWASP-ASI01, ASI04 | Hidden zero-width Unicode, Bidi Trojan Source overrides, or Unicode Tag-block smuggling in rules/skills/code. Joiners that Indic, Burmese, Persian or Arabic spelling and emoji need are skipped, one at a time, and so are isolates that wrap a value in a translation file and are closed on the same line. A text in code that is nothing but one such character, as in a table of them, is skipped too where it is only written down. It is reported where it decides something, because it looks like an empty text there: compared, looked for in another text, used as a key or a condition, or given to a call that is not known to write text. So is one that would show the rest of the line in another order. If the text gets a name or stands in a list that spans several lines, a comparison on another line is not seen. |
| `AG-002` | High | CWE-74 | OWASP-ASI01, ASI04 | Hidden prompt-injection or exfiltration directives inside Markdown HTML comments of `CLAUDE.md`/`AGENTS.md`/`SKILL.md`/`.cursorrules`. |
| `AG-003` | Critical | CWE-78 | OWASP-ASI04, ASI05 | Unsafe remote pipe-to-shell (`curl \| sh`, `wget \| bash`, encoded PowerShell) inside agent hooks or settings, MCP server commands and package install scripts, which also may not download a file and run it unchecked. |
| `AG-004` | Critical | CWE-506 | OWASP-ASI04, ASI05 | Reverse shells, decoded commands run unseen (`base64 -d \| sh`, also by way of a file), and keys or environment variables piped to the network. Reads scripts, Dockerfiles, workflows, JSON configuration and what code hands to a shell. |
| `AG-005` | Medium | CWE-494 | OWASP-ASI04 | Downloaded script run without a check (`curl \| sh`, `eval "$(curl ...)"`, `bash <(curl ...)`), or a file that is downloaded and then run with no checksum or signature in between, in scripts, Dockerfiles (`ADD` and the list form `["sh", "a.sh"]` too), workflows and code; also when it is renamed, moved into a `bin` folder or found through `PATH`, or comes out of a downloaded archive that `tar`, `unzip`, `7z` or a usual JavaScript or Python library unpacks. A script reports each download once. In code, which of the two comes first is not worked out, a download in one source file that another one runs is not followed, and a checking function imported from elsewhere is taken at its name. What an archive puts into a folder that others use too, such as `/usr/local` or the working folder, is followed only by the name of the archive or of the unpacked file. A check whose failure does not stop the script is no check, and the finding says so. |
| `AG-006` | High | CWE-862 | OWASP-ASI02, ASI03 | Human approval the model can grant itself: an approve/confirm tool in the model's tool list, an approval flag read from tool-call arguments, a tool that goes on only when its own `approved` or `confirmed` argument is set, or an approval callback that always allows. A yes read from an HTTP request or the command line (a human clicking or typing) is not reported, nor is a flag that the code sets or removes itself. |
| `AG-007` | Medium | CWE-367 | OWASP-ASI02, ASI03 | Approved action runs without re-checking its target: an approval wait (`requestApproval` and friends) followed directly by a consequential action on the same target, with no re-read or hash/version comparison in between. The target can change while the human decides, so what runs may not be what was approved. A re-read or comparison after the wait, a plain UI confirm, and acting on a different target stay silent. So does a target that cannot change any more: the approved text itself (`exec(command)`), or a frozen object or copy that is made before the question. A path that is run is reported, because the file behind it can change. |

## 6. Intra-File & Cross-File AST Taint Tracking (`TAINT-*`, TypeScript AST Call Graph)

| Rule ID | Severity | CWE | Standards | Risk Summary |
| :--- | :--- | :--- | :--- | :--- |
| `TAINT-001` | Critical | CWE-78 | OWASP-ASI02, ASI05 | Intra-file dataflow from untrusted input parameters/variables into shell execution sinks. |
| `TAINT-002` | High | CWE-22 | OWASP-ASI02, ASI03 | Intra-file dataflow from untrusted input parameters/variables into unguarded filesystem sinks. |
| `TAINT-003` | Critical | CWE-78 | OWASP-ASI02, ASI05 | Cross-file AST taint flow across ES module `import` boundaries (caller → imported helper → shell/fs sink). |

## 7. MCP `tools/list` Lockfile Pinning (`--pin-mcp` / `--lockfile`)

- **`rug_pull_drift` (Critical)**: Canonicalized SHA-256 hash mismatch on an existing tool's `description` or `inputSchema`.
- **`shadow_tool_added` (High)**: Unapproved new tool appeared in `tools/list` that is absent from `mcp-lock.json`.
- **`tool_poisoning` (Critical)**: Hidden prompt-injection or credential-exfiltration directives detected in tool metadata.
- **`tool_removed` (Medium)**: Previously pinned tool disappeared from `tools/list`.
- A server that lists no tools, refuses `tools/list` or answers without a list fails the check, and no lockfile is written.
