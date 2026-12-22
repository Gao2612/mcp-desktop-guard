# Roadmap — mcp-desktop-guard

This roadmap tracks planned defensive capabilities for `mcp-desktop-guard` across Electron desktop shells, Model Context Protocol (MCP) servers, and AI coding-agent supply-chain artifacts.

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

---

## Planned

### v0.4.0 — Intra-File Constant Tracking, Electron EOL/Fuses & npm Readiness
- [x] Intra-file boolean constant tracking in TypeScript AST (`const ALLOW_NODE = true; nodeIntegration: ALLOW_NODE`).
- [x] Electron EOL major-version & `@electron/fuses` packaging hardening check (`CFG-004`).
- [x] npm public package metadata (`publishConfig`, `homepage`, `bugs`) ready for `npm publish`.
- [ ] Python AST support (`python3 -m ast` bridge) for higher-precision Python MCP server auditing.

### v0.5.0 — Baseline Suppression, `setWindowOpenHandler` AST & Empirical Studies
- [x] Empirical supply-chain study across Top 50 public MCP repositories (`docs/research/top-50-mcp-supply-chain-study-2026.md`).
- [x] Baseline / suppression file (`.mcp-guard-ignore.json`) for incremental CI adoption in legacy repositories.
- [x] `EL-006` AST check for unvalidated `shell.openExternal()` inside `setWindowOpenHandler`.
- [ ] Optional MCP server mode (read-only defensive self-audit tool callable by coding agents).

---

## Companion Projects
- [`local-ai-ingestion-bench`](https://github.com/Gao2612/local-ai-ingestion-bench) — Defensive canary benchmark suite for testing local AI document/RAG ingestion pipelines against offline-to-online SSRF, rendering XSS, and archive path traversal.
