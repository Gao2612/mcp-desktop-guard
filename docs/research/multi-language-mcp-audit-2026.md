# Cross-Language Static Audit Across 8 High-Star MCP & Desktop AI Repositories (Dec 2026)

## Executive Summary

To validate `mcp-desktop-guard` (`v0.9.0` → `v1.0.0`) against production-scale repositories across **TypeScript, Go, and Python**, we performed a strictly read-only static audit and manual source verification across **8 active public repositories (7,300 to 41,300 stars; 4,200+ scanned source files)**.

Key outcomes:
1. **Low-noise signal on flagship servers**: Both `microsoft/playwright-mcp` (16 files) and `github/github-mcp-server` (286 Go files) produced **0 false positives (100/100 Grade A)**.
2. **Upstream defense-in-depth contribution**: Manual verification of `PrefectHQ/fastmcp`'s TypeScript OpenAPI server provider (`ts/src/server/openapi/execute.ts`) identified missing `http:`/`https:` protocol enforcement in `resolveClient()`, resulting in upstream hardening PR [`PrefectHQ/fastmcp#7636`](https://github.com/PrefectHQ/fastmcp/pull/7636).
3. **4 field-driven false-positive fixes shipped in `v1.0.0`**: Real-world patterns from `czlonkowski/n8n-mcp`, `apify/apify-mcp-server`, and `vastsa/PI-Desktop` directly improved precision for `MCP-001`, `MCP-005`, `EL-004`, and `--exclude-tests`.

---

## Audited Repositories

| Repository | Stars (Dec 2026) | Primary Languages | Files Scanned | `v0.9.0` High/Critical | Manual Verification Outcome |
| :--- | :---: | :--- | :---: | :---: | :--- |
| `microsoft/playwright-mcp` | 41.3k | TypeScript | 16 | 0 | Clean baseline; 0 false positives. |
| `github/github-mcp-server` | 35.5k | Go | 286 | 0 | Clean baseline; Go `exec.Command` rule produced 0 false positives. |
| `PrefectHQ/fastmcp` | 29.1k | Python + TypeScript | 774 | 4 | Low noise; led to defense-in-depth protocol allowlist PR (`#7636`) in TS OpenAPI `resolveClient()`. |
| `czlonkowski/n8n-mcp` | 23.4k | TypeScript | 270+ | 5 | Verified safe: `community-node-fetcher.ts` enforces `validatePackageName()` + `encodeURIComponent()`; validator regex literals triggered `MCP-005` FP (fixed in `v1.0.0`). |
| `apify/apify-mcp-server` | 21.9k | TypeScript | 268 | 2 | Dev/build-only paths (`evals/` runner and esbuild `onLoad` plugin); `--exclude-tests` updated in `v1.0.0` to include `evals/`. |
| `vastsa/PI-Desktop` | 8.7k | TypeScript (Electron) | 2,417 | 40 | Verified safe: `BrowserPane` and `safe-open-external.ts` enforce `parseAllowedExternalUrl()`; `AG-001` caught 4 genuine stray `U+200B` characters in i18n copy; TS interface `exec(...)` signature & custom URL wrappers fixed in `v1.0.0`. |
| `BrowserMCP/mcp` | 7.5k | TypeScript | 115 | 1 | Extension background connection wrapper; non-SSRF. |
| `AgentDeskAI/browser-tools-mcp` | 7.3k | TypeScript | 75 | 2 | Verified safe: `pruneAuditReports()` deletes enumerated filenames from `fs.readdirSync(auditDir)` and `readArtifact()` enforces `resolveSafeScreenshotPath()`. |

---

## Defensive Patterns Observed in Mature Repositories

1. **Centralized URL allowlist helpers (`parseAllowedExternalUrl`)**: Desktop AI clients like `PI-Desktop` route `shell.openExternal()` through a single protocol-checking helper rather than ad-hoc checks.
2. **Strict package-name validation prior to URL construction**: `n8n-mcp` validates npm package identifiers with a strict regex and `encodeURIComponent()` before constructing registry URLs.
3. **Direct argument arrays without shell interpolation**: `github-mcp-server` avoids `sh -c` shell wrappers across its Go codebase.

## Scanner Engineering Lessons Applied in `v1.0.0`

- **`MCP-001`**: Exclude TypeScript interface/abstract method signatures (`exec(cmd: string): Promise<...>`) and `execute: exec(...)` dispatcher wrappers.
- **`MCP-005`**: Ignore regex literals containing `eval(` inside security validators/linters.
- **`EL-004`**: Recognize centralized protocol-allowlist wrappers (`parseAllowedExternalUrl`, `isAllowedHttpUrl`, `safeOpenExternal`, `SAFE_LINK`).
- **`--exclude-tests`**: Include `evals/` directories commonly used for LLM evaluation harnesses.
