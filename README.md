# mcp-desktop-guard

**English** | [简体中文](README.zh-CN.md)

Defensive static & supply-chain security auditor for **Electron-based AI desktop clients**, **Model Context Protocol (MCP) servers**, and **local AI plugins**.

`mcp-desktop-guard` (`v1.6.6`) combines **TypeScript Compiler API AST + multi-hop cross-file taint analysis (ESM & CommonJS)**, **Python stdlib AST & Go MCP auditing**, **Electron, Tauri & Docker/Compose deployment auditing**, **live stdio/HTTP MCP `tools/list` SHA-256 hash pinning (anti-Rug-Pull)**, **incremental JSON & SARIF 2.1.0 CI baseline diffing (`--baseline`)**, **custom JSON rule packs (`--rules`)**, **read-only Unified Diff autofix patches**, a **built-in read-only MCP Server mode (`--mcp-server`)**, and **optional dual-engine LLM semantic triage** to catch both single-layer and cross-layer vulnerabilities across AI desktop shells and MCP tool runtimes.

---

## Key Capabilities (v1.6.6)

- **35 high-signal defensive rules** mapped to **CWE**, **OWASP Top 10 for Agentic Applications**, and the **Official Electron Security Checklist**:
  - **Electron Desktop Shell (`EL-001` – `EL-006`)**: TypeScript AST checks (with intra-file boolean constant tracking) for `nodeIntegration`/`contextIsolation`, `webSecurity`/`sandbox`, TLS bypasses, unvalidated `shell.openExternal`, unsanitized HTML rendering, and `setWindowOpenHandler`.
  - **MCP & AI Plugin Execution (`MCP-001` – `MCP-011`)**: shell command injection (Node.js, Python stdlib AST, and Go `exec.Command`), path traversal, SSRF, hardcoded/logged API keys, dynamic `eval`/`exec`, **MCP Tool Description Poisoning (`MCP-006`)**, wildcard auto-approval (`MCP-007`), **exposed remote HTTP/SSE MCP endpoints (`0.0.0.0` / unspecified-host `listen`, Dockerfile/compose/shell defaults, Critical escalation with code-exec tools) & permissive CORS (`MCP-008`)**, **SSRF filter bypasses via incomplete IPv6 checks, unpinned DNS rebinding or followed redirects (`MCP-009`)**, and **OAuth callback open redirect / missing CSRF `state` verification (`MCP-010`)**.
  - **Cross-Layer Electron ↔ MCP (`XL-001` – `XL-002`)**: AST inspection of overly permissive `contextBridge` exports and `ipcMain` handlers forwarding renderer input to shell execution.
  - **Electron & Tauri Configuration Manifests (`CFG-001` – `CFG-004`, `TAURI-001` – `TAURI-002`)**: plaintext credentials in `mcp.json`/`claude_desktop_config.json`, unpinned `npx`/`uvx` Rug Pull risk, unsafe Electron CLI flags, outdated (EOL) Electron / missing `@electron/fuses`, plus **Tauri `dangerousRemoteDomainIpcAccess`, wildcard `shell:allow-execute`, and broad `**` filesystem capabilities**.
  - **AI Agent Rules, Skills & Hooks Supply Chain (`AG-001` – `AG-007`)**: hidden zero-width/Bidi/Unicode Tag-block smuggling in rules and skills, prompt-injection directives hidden in Markdown HTML comments (`CLAUDE.md`/`AGENTS.md`/`SKILL.md`/`.cursorrules`), remote pipe-to-shell (`curl | sh`) in agent hooks, settings, MCP server commands and install scripts, reverse shells, decoded commands and key uploads in scripts, Dockerfiles, workflows and shell calls, and human-approval gates the model can grant itself (an approve/confirm tool, an approval flag in tool arguments, or an always-allow approval callback), plus approved actions that run without re-checking their target after the approval wait.
  - **Intra-File & Multi-Hop Cross-File AST Taint Tracking (`TAINT-001` – `TAINT-003`)**: tracks untrusted inputs across local variable assignments (`TAINT-001` shell, `TAINT-002` path traversal) and across **multi-hop ES module (named/default/namespace) & CommonJS `require()` boundaries** (`TAINT-003`: caller → wrapper(s) → shell/filesystem sink).
- **Live & Offline MCP `tools/list` SHA-256 Pinning (`--pin-mcp` / `--pin-mcp-cmd` / `--pin-mcp-url` / `--lockfile`)**: directly probes live stdio or Streamable HTTP MCP servers (or offline JSON) and hashes canonicalized tool names, descriptions, and `inputSchema` into `mcp-lock.json` to detect silent Rug Pull drift, unapproved shadow tools, removed tools, and embedded tool poisoning.
- **Built-In Read-Only MCP Server Mode (`--mcp-server`)**: exposes `scan_repository`, `generate_autofix_diff`, and `verify_mcp_lockfile` over stdio JSON-RPC 2.0 so Claude Desktop, Cursor, and coding agents can invoke defensive self-audits directly.
- **Deterministic Read-Only Autofix Diff (`--fix-diff` / `--fix-diff-out`)**: generates `git apply`-ready Unified Diff patches for high-certainty rules (`EL-001`, `EL-002`, `EL-003`, `MCP-007`) without mutating workspace files.
- **Optional Dual-Engine LLM Triage (`--llm-triage` / `--llm-filter-fp`)**: bring your own `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` for secondary semantic false-positive filtering on High/Critical findings. The code around a finding is sent to that provider, with known kinds of keys and the credentials of MCP manifests masked.
- **Enterprise CI Baseline Diffing (`--baseline`) & Custom Rule Packs (`--rules`)**: gate CI strictly on newly introduced findings vs a prior **JSON or SARIF 2.1.0** report, and plug in team-specific JSON rule packs without modifying source code. See [docs/IDE_INTEGRATION.md](docs/IDE_INTEGRATION.md) for Claude Desktop / Cursor / VS Code setup.
- **Rule Integrity & Planted-Fault Verification**: committed rule-definition SHA-256 snapshot (`npm run snapshot:rules`) detects quiet rule weakening or severity downgrades, backed by a planted-fault self-test (one minimal seed violation per rule) and **351 unit tests**.
- **Off-Screen Code Disclosure**: when a finding sits behind a long run of whitespace (100+ columns), the report collapses the gap, shows the code itself, and says it was out of view.
- **Unread Source Disclosure**: rules cover JavaScript/TypeScript, Python and Go, plus HTML/Vue, shell, Dockerfile and config files. Source code in any other language (Rust, Swift, Java, Kotlin, C/C++, PowerShell, ...) is counted by language in every report format, and the target gets no grade. Tauri apps contain Rust, so this applies to them: add `--exclude "*.rs"` once that code has been checked another way.
- **Baseline Suppression & Scoring**: `.mcp-guard-ignore.json` incremental CI adoption (opt-in with `--use-ignore-file`, or `use-ignore-file: "true"` in the Action; without it the scanned repository's own ignore file is reported but never applied), 0–100 security score (code that a package ships once per module format counts once, with every place listed; A–F grade; withheld, and `--fail-on` fails, when no file or not every source file could be read, or a package's program sits only in skipped build output), Console/Markdown/JSON/**SARIF 2.1.0**, and 5-line GitHub Action (`action.yml`).

See [docs/RULES.md](docs/RULES.md) for the complete rule reference and [ROADMAP.md](ROADMAP.md) for the roadmap.

## Research & Field Studies

- [Top 50 Public MCP Repositories: A Supply-Chain & Agent-Rule Security Snapshot (Dec 2026)](docs/research/top-50-mcp-supply-chain-study-2026.md) — Read-only empirical study across the top 50 MCP server repositories (96.3% unpinned `npx`/`uvx`, 58% shipping root AI agent rules, 36% missing `SECURITY.md`).
- [Auditing Real-World Electron MCP Servers: Cross-Layer Findings & Defensive Patterns (Dec 2026)](docs/research/auditing-electron-mcp-servers-2026.md) — Read-only static audit and manual verification across 4 active open-source Electron MCP servers, upstream hardening PRs, and false-positive engineering lessons.
- [Cross-Language Static Audit Across 8 High-Star MCP & Desktop AI Repositories (Dec 2026)](docs/research/multi-language-mcp-audit-2026.md) — Read-only audit across 4,200+ TypeScript, Go, and Python files in 8 flagship repositories (7.3k–41.3k stars), upstream OpenAPI hardening PR (`fastmcp#7636`), and `v1.0.0` false-positive engineering lessons.


## Upstream Contributions

Findings from audits with this tool are fed back upstream as fixes, not just reports:

- [modelcontextprotocol/inspector (`GHSA-2qr3-gwqx-23xc`)](https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-2qr3-gwqx-23xc) (published 2026-12-26) — Responsible disclosure of SIIT IPv4-translated (`::ffff:0:0:0/96`) and 6to4 (`2002::/16`) prefix gaps in OAuth `fetchGuard` `isBlockedAddress`.
- [Mintplex-Labs/anything-llm#7877](https://github.com/Mintplex-Labs/anything-llm/pull/7877) (merged 2026-12-24) — Scoped the Confluence connector's `bypassSSL` option from the process-global `NODE_TLS_REJECT_UNAUTHORIZED` flag to a per-request `https.Agent`, so disabling certificate verification for one self-hosted Confluence sync no longer races with — or weakens — every other outbound request in the collector process.

---

## Zero-Install Run via GitHub (`npx`)

```bash
# Run directly without cloning or npm registry install
npx github:Gao2612/mcp-desktop-guard /path/to/target-repo --exclude-tests
```

To keep it at hand, install it once:

```bash
npm install -g github:Gao2612/mcp-desktop-guard
mcp-desktop-guard /path/to/target-repo --exclude-tests
```

To update it, run `npm rm -g mcp-desktop-guard` first and then install it again. npm 12 takes nothing from Git unless you add `--allow-git=root`.

## GitHub Action Usage

```yaml
- name: Audit Electron & MCP security
  uses: Gao2612/mcp-desktop-guard@v1.6.6
  with:
    target: "."
    format: "sarif"
    output: "mcp-desktop-guard.sarif"
    fail-on: "high"
```

Do not use `v1.5.0` or `v1.6.0`: they can be made to run code from the repository they scan. `v1.6.1` fixed that, and `v1.6.6` corrects many of its findings. The scanned repository's own `.mcp-guard-ignore.json` is left out unless you set `use-ignore-file: "true"`; do that only for repositories you trust.

---

## Clone & Local Setup

```bash
# 1. Clone the repository
git clone https://github.com/Gao2612/mcp-desktop-guard.git
cd mcp-desktop-guard

# 2. Install dependencies
npm install

# 3. Build and run unit tests (verifies all rules, cross-file taint, MCP pinning, autofix diff & 0 false positives on safe fixtures)
npm run build
npm test
```

Optional local CLI link:

```bash
npm link
mcp-desktop-guard --list-rules
```

---

## CLI Usage

```bash
# Scan a local Electron AI client or MCP server repository (includes TAINT-001/002/003 & Python AST)
node dist/cli.js /path/to/target-repo --exclude-tests

# Export a Markdown security audit report
node dist/cli.js /path/to/target-repo --format markdown --output audit-report.md

# Export SARIF 2.1.0 and fail CI on High/Critical findings
node dist/cli.js /path/to/target-repo --format sarif --output audit.sarif --fail-on high

# Generate a read-only git-apply Unified Diff patch for deterministic rules (EL-001/002/003, MCP-007)
node dist/cli.js /path/to/target-repo --fix-diff --fix-diff-out remediation.patch

# Pin or verify an MCP server's tools/list (offline JSON, live stdio command, or Streamable HTTP URL)
node dist/cli.js --pin-mcp tools-list.json --lockfile mcp-lock.json
node dist/cli.js --pin-mcp-cmd "npx -y @modelcontextprotocol/server-filesystem /tmp" --lockfile mcp-lock.json
node dist/cli.js --pin-mcp-url "http://127.0.0.1:3000/mcp" --lockfile mcp-lock.json

# Incremental CI gate: only report findings newly introduced since baseline.json
node dist/cli.js /path/to/target-repo --baseline baseline.json --fail-on high

# Load a custom team JSON rule pack
node dist/cli.js /path/to/target-repo --rules custom-rules.json

# Start read-only stdio MCP server mode for coding agents
node dist/cli.js --mcp-server

# Optional dual-engine mode: semantic LLM triage on High/Critical findings (bring your own API key)
ANTHROPIC_API_KEY=... node dist/cli.js /path/to/target-repo --exclude-tests --llm-triage --llm-filter-fp

# Run built-in vulnerable fixtures demo
npm run scan:fixtures

# Self-audit this repository (0 findings)
npm run scan:self
```

---

## Responsible Use & Disclosure

This tool is built strictly for **defensive security auditing**, patch verification, and open-source hardening. Always verify findings manually before contacting maintainers, and disclose confirmed vulnerabilities privately via GitHub Security Advisories (GHSA). See [docs/DISCLOSURE_TEMPLATE.md](docs/DISCLOSURE_TEMPLATE.md).

## License

[MIT](LICENSE)
