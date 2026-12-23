# Roadmap — mcp-desktop-guard

This roadmap tracks shipped and planned defensive capabilities for `mcp-desktop-guard` across Electron desktop shells, Model Context Protocol (MCP) servers, and AI coding-agent supply-chain artifacts.

---

## Shipped

### v0.1.0 — Initial Defensive Audit Engine
- 12 CWE-mapped static rules covering Electron shell (`EL-001`–`EL-005`), MCP tools (`MCP-001`–`MCP-005`), and cross-layer Electron ↔ MCP bridges (`XL-001`–`XL-002`).
- Console, Markdown, JSON, and SARIF 2.1.0 reporters.

### v0.2.0 & v0.2.1 — AST Engine, Config Audits, GitHub Action & Field Hardening
- TypeScript Compiler API AST checks for Electron `webPreferences`, `contextBridge`, and `ipcMain`.
- JSON manifest auditing (`CFG-001`–`CFG-003`) for `mcp.json`, `claude_desktop_config.json`, and `package.json`.
- MCP Tool Poisoning (`MCP-006`) and overly permissive auto-approval / root exposure (`MCP-007`).
- Full mapping to **CWE**, **OWASP Top 10 for Agentic Applications**, and the **Official Electron Security Checklist**.
- Composite GitHub Action (`action.yml`) and field-tested false-positive fixes (`v0.2.1`, `--exclude-tests`).

### v0.3.0 — AI Agent Rules, Skills & Hooks Supply-Chain Layer
- Markdown / rules / skill scanning (`CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.cursorrules`, `.mdc`).
- `AG-001`: Hidden Unicode / Bidi Trojan Source / Tag-block smuggling detection.
- `AG-002`: Hidden prompt-injection directives inside Markdown HTML comments.
- `AG-003`: Unsafe remote pipe-to-shell execution (`curl | sh`, `wget | bash`, encoded PowerShell) in agent hooks and settings.

### v0.4.0 – v0.5.0 — Constant Tracking, Electron EOL/Fuses, Baseline Suppression & Empirical Studies
- Intra-file boolean constant tracking in TypeScript AST (`EL-001`–`EL-003`) and `EL-006` (`setWindowOpenHandler`).
- Electron EOL major-version & `@electron/fuses` packaging hardening check (`CFG-004`).
- `.mcp-guard-ignore.json` baseline suppression for incremental CI adoption.
- Empirical research studies in `docs/research/` (Top 50 public MCP repos + 4 Electron MCP servers).

### v0.6.0 — Intra-File Taint, Python AST Bridge & Security Scoring
- Intra-file TypeScript AST taint tracking (`TAINT-001` shell, `TAINT-002` path traversal).
- Python stdlib `ast` bridge for high-precision Python MCP server auditing.
- 0–100 security score & A–F grade across Console, Markdown, and JSON outputs.

### v0.7.0 — Optional Dual-Engine LLM Semantic Triage & Zero-Install `npx`
- Optional `--llm-triage` / `--llm-filter-fp` mode (BYOK `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`) for secondary semantic false-positive triage on High/Critical findings.
- `prepare` build hook enabling zero-install execution via `npx github:Gao2612/mcp-desktop-guard`.

### v0.8.0 — Cross-File Taint, MCP Hash Pinning & Deterministic Autofix Diff
- `TAINT-003`: Cross-file AST taint tracking across ES module `import` boundaries.
- `--pin-mcp` / `--lockfile`: Canonical SHA-256 `mcp-lock.json` verification to catch MCP Rug Pull drift, shadow tools, and embedded tool poisoning.
- `--fix-diff` / `--fix-diff-out`: Read-only `git apply`-compatible Unified Diff remediation patch generator for deterministic rules (`EL-001`, `EL-002`, `EL-003`, `MCP-007`).

### v0.9.0 — Read-Only MCP Server Mode, Live Stdio/HTTP Tool Pinning & Go MCP Auditing
- Read-only stdio JSON-RPC 2.0 MCP Server mode (`--mcp-server`) exposing `scan_repository`, `generate_autofix_diff`, and `verify_mcp_lockfile`.
- Direct live stdio (`--pin-mcp-cmd`) and Streamable HTTP (`--pin-mcp-url`) MCP `tools/list` probing & SHA-256 pinning without intermediate JSON export.
- Multi-language Go MCP server auditing (`MCP-001` shell invocation checks for `exec.Command("sh", "-c", ...)` + `*_test.go` test exclusions).

### v1.0.0 — Frontier Attack Surfaces, Enterprise CI Baseline Diff, Custom Rule Packs & Field Hardening
- `MCP-008` (remote HTTP/SSE MCP auth/CORS exposure) and Tauri desktop client capability rules (`TAURI-001`, `TAURI-002`).
- Incremental CI baseline diffing (`--baseline <prev.json>`) and pluggable JSON custom rule packs (`--rules <custom-rules.json>`).
- Field-driven false-positive reductions (`MCP-001` TS interfaces, `MCP-005` regex literals, `EL-004` protocol-wrapper helpers, `evals/` exclusion) backed by the 8-repo cross-language empirical study (`docs/research/multi-language-mcp-audit-2026.md`).

### v1.1.0 — SARIF 2.1.0 Baseline Diff, CodeQL v4 CI & IDE Integration
- `--baseline` now natively supports both JSON and **SARIF 2.1.0** baseline files (`runs[].results[]`).
- Upgraded CI workflow to `github/codeql-action/upload-sarif@v4` and expanded `action.yml` with `baseline`, `rules`, and `exclude-tests` inputs.
- Added [docs/IDE_INTEGRATION.md](docs/IDE_INTEGRATION.md) for Claude Desktop, Cursor, and VS Code SARIF Viewer integration.

### v1.2.0 — Multi-Hop Cross-File Taint, Schema-Complete SARIF & MCP `readOnlyHint`
- Upgraded `TAINT-003` to track multi-hop wrapper chains (`A -> B -> C`), default imports, namespace imports, and CommonJS `require()`.
- Fixed SARIF 2.1.0 `tool.driver.rules` to dynamically include `TAINT-003` and external `--rules` custom rules.
- Added MCP `annotations: { readOnlyHint: true }` and `baselinePath` / `customRulesPath` support to `--mcp-server`, plus upgraded `docs/ci.workflow.yml.example` to CodeQL Action `v4`.

### v1.2.1 — MCP-003 Operator-Config False Positives & MCP-008 Deployment Exposure
- `MCP-003` no longer flags operator-configured API bases; `--exclude-tests` also excludes harness packages.
- `MCP-008` now scans Dockerfile/Compose/startup-script defaults and unspecified-host `listen()` binds, escalating to Critical when the same file exposes a code-execution surface.

---

## Planned

### v1.3.0 — Monorepo Fast-Parser Acceleration
- [ ] Optional WASM/NAPI fast-parser acceleration (`oxc-parser` / `tree-sitter`) for 100k-file monorepos.

---

## Companion Projects
- [`local-ai-ingestion-bench`](https://github.com/Gao2612/local-ai-ingestion-bench) — Defensive canary benchmark suite for testing local AI document/RAG ingestion pipelines against offline-to-online SSRF, rendering XSS, and archive path traversal.
