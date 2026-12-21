# Auditing Real-World Electron MCP Servers: Cross-Layer Findings & Defensive Patterns

**Author**: Gao2612  
**Date**: 2026-12-21  
**Scope**: Read-only static analysis and manual source verification of four active open-source Electron + Model Context Protocol (MCP) server repositories  
**Tooling**: [`mcp-desktop-guard`](https://github.com/Gao2612/mcp-desktop-guard) (TypeScript AST + JSON manifest + heuristic rules) + manual code review

---

## 1. Motivation: The Cross-Layer Blind Spot

Electron-based AI desktop clients and Electron-controlling MCP servers sit at an unusual trust boundary:

1. **Upstream AI / Agent layer**: Accepts natural-language instructions, web pages, or untrusted repository content (subject to Indirect Prompt Injection).
2. **MCP Server / Bridge layer**: Translates tool calls into Chrome DevTools Protocol (CDP) requests, local filesystem access, or dynamic evaluation.
3. **Electron Runtime layer**: Hosts both sandboxed renderer views and a privileged Node.js main process with full OS access.

Traditional Electron auditors focus on renderer `webPreferences`, while general MCP scanners focus on tool manifests and prompt injection. In practice, many high-impact defensive gaps emerge right at the seam between the two layers.

---

## 2. Methodology & Target Cohort

We performed a **strictly read-only static audit** followed by **manual source triage** across four active public TypeScript repositories that expose Electron automation/debugging capabilities over MCP (220+ scanned files in total):

| Repository | Stars (Dec 2026) | Files Scanned | Raw Static Findings | Confirmed Defensive Hardening Opportunities |
| :--- | ---: | ---: | ---: | :--- |
| `amafjarkasi/electron-mcp-server` | 105 | 42 | 7 | 2 (unpinned `npx -y` example manifests; unguarded main-process dynamic function construction in `mockElectronApi`) |
| `halilural/electron-mcp-server` | 72 | ~40 | 1 | 0 (1 false positive on an internal security denylist string literal) |
| `ryota-murakami/electron-mcp-server` | 26 | 127 | 9 | 0 production defects (eval calls routed through `validateEvalContent`; insecure `webPreferences` confined to explicit QA fixtures; 1 denylist false positive) |
| `AgentsRoomDev/electron-mcp-for-agentsroom` | 14 | 52 | 2 | 1 (unvalidated `host` interpolation into outbound `fetch("http://${host}:${port}/json")`) |

Every raw finding was manually inspected in full source context before drawing conclusions or contacting maintainers.

---

## 3. Key Defensive Findings & Upstream Hardening

### 3.1 Unpinned `npx -y` Execution in MCP Example Configs (CWE-494 / OWASP ASI04)

In `amafjarkasi/electron-mcp-server`, both `examples/cursor-mcp.json` and `examples/npx-mcp.json` instructed users to configure MCP clients with:

```json
"command": "npx",
"args": ["-y", "electron-debug-mcp"]
```

Without a pinned version, `npx -y` silently resolves the latest upstream package on launch, exposing developers copying the example to silent package mutation (rug-pull / supply-chain compromise).

- **Defensive Fix**: Pin example manifests to an exact release version (`electron-debug-mcp@1.15.3`).
- **Upstream Contribution**: Submitted hardening PR [`amafjarkasi/electron-mcp-server#44`](https://github.com/amafjarkasi/electron-mcp-server/pull/44).

### 3.2 Unvalidated CDP Debug Host Interpolation / SSRF Surface (CWE-918 / OWASP ASI02)

In `AgentsRoomDev/electron-mcp-for-agentsroom` (`src/cdp/targets.ts`), CDP target discovery built the request URL directly via string interpolation:

```ts
const url = `http://${host}:${port}/json`;
res = await fetch(url);
```

While `host` defaults to `127.0.0.1`, accepting an unvalidated `host` string allows URL injection characters (`/`, `@`, `#`, `?`) or unintended requests to non-loopback internal/metadata IP ranges if host parameters ever flow from MCP tool inputs or untrusted configs.

- **Defensive Fix**: Validate `port` (`1–65535`), reject URL-control characters in `host`, and restrict targets to loopback addresses (`127.0.0.1`, `localhost`, `::1`) by default while preserving explicit opt-in (`ELECTRON_MCP_ALLOW_REMOTE_HOST=1`) for legitimate remote debugging.
- **Upstream Contribution**: Submitted hardening PR with unit tests [`AgentsRoomDev/electron-mcp-for-agentsroom#7`](https://github.com/AgentsRoomDev/electron-mcp-for-agentsroom/pull/7).

### 3.3 Dynamic Evaluation Boundaries in Electron Main Process (CWE-95 / OWASP ASI05)

Comparing how different Electron MCP servers handle dynamic JS evaluation revealed a clear architectural contrast:

- **Strong pattern (`ryota-murakami/electron-mcp-server`)**: Explicitly routes polling expressions (`electron_wait_for_function`) through `operationType: 'eval'` so `validateEvalContent` runs consistently across every code-evaluating tool.
- **Riskier pattern (`amafjarkasi/electron-mcp-server`)**: `mockElectronApi()` accepts an arbitrary `implementation` string, compiles it with `new Function(...)`, and executes it in the target Electron **main process** (`evalInMainProcess`). Even in debugging tools, main-process arbitrary code execution should be separated behind an explicit opt-in flag, defaulting to static JSON return mocks only.

---

## 4. Lessons Learned: Eliminating Static Scanner False Positives

Field-testing a static analyzer on real repositories is the fastest way to expose naive heuristics. Two concrete false-positive patterns surfaced during this audit and were fed directly back into [`mcp-desktop-guard v0.2.1`](https://github.com/Gao2612/mcp-desktop-guard/releases/tag/v0.2.1):

1. **Inline-commented security denylist entries**: Both `halilural/electron-mcp-server` and `ryota-murakami/electron-mcp-server` maintain denylist arrays such as:
   ```ts
   'eval(', // Direct eval calls
   ```
   A line-level rule that only strips whole-line comments mistakenly flags these defensive denylists as live `eval()` calls. Stripping trailing inline comments before checking pure string-literal lines eliminated this entire class of false positives.
2. **Test, QA playground, and build-script noise**: Unconstrained `path.join` calls inside `scripts/` or `tests/` and intentionally weakened `webPreferences` inside `playground/qa-fixture/` are non-production code. Adding an `--exclude-tests` CLI flag significantly improves signal-to-noise ratio during real-world repository triage.

---

## 5. Defensive Checklist for Electron + MCP Maintainers

1. **Pin MCP package versions** in all README and example JSON manifests (`package@x.y.z`).
2. **Restrict CDP / local debug endpoints to loopback** (`127.0.0.1` / `localhost` / `::1`) by default and validate hostnames against URL-control characters.
3. **Gate main-process evaluation behind explicit opt-in flags** and route every JS-evaluating MCP tool through a single centralized validator.
4. **Separate QA fixtures from production defaults** and run automated SARIF static checks in CI to catch regressions early.
