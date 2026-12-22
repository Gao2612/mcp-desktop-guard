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

---

## Planned

### v0.9.0 — Read-Only MCP Server Mode & Live Stdio/SSE Tool Pinning
- [ ] Optional read-only MCP server mode callable by coding agents for self-auditing.
- [ ] Direct stdio/HTTP MCP `tools/list` probe integration for `--pin-mcp` without intermediate JSON export.

---

## Companion Projects
- [`local-ai-ingestion-bench`](https://github.com/Gao2612/local-ai-ingestion-bench) — Defensive canary benchmark suite for testing local AI document/RAG ingestion pipelines against offline-to-online SSRF, rendering XSS, and archive path traversal.
