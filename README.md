# mcp-desktop-guard

**English** | [简体中文](README.zh-CN.md)

Defensive static security auditor for **Electron-based AI desktop clients**, **Model Context Protocol (MCP) servers**, and **local AI plugins**.

Modern local AI desktop apps combine an Electron UI shell with local MCP servers and plugin runtimes. Security issues frequently appear both inside each layer and across the boundary between them (for example, prompt-injected Markdown/HTML or permissive IPC bridges reaching local shell execution or filesystem tools). `mcp-desktop-guard` provides fast, zero-runtime-dependency static checks mapped to CWE IDs with Console, Markdown, JSON, and **SARIF 2.1.0** outputs.

---

## Key Capabilities

- **Zero runtime dependencies** — minimal supply-chain footprint, runs on Node.js 20+.
- **12 high-signal defensive rules** across 3 layers:
  - **Electron Desktop Shell (`EL-001` – `EL-005`)**: `nodeIntegration`/`contextIsolation`, `webSecurity`/`sandbox`, TLS bypasses, unvalidated `shell.openExternal`, and unsanitized HTML rendering sinks.
  - **MCP & AI Plugin Execution (`MCP-001` – `MCP-005`)**: unsafe shell execution (Node.js & Python), file path traversal, unvalidated outbound SSRF, hardcoded/plaintext-logged API keys, and `eval`/`exec` dynamic code evaluation.
  - **Cross-Layer Electron ↔ MCP (`XL-001` – `XL-002`)**: overly permissive `contextBridge` exposure and `ipcMain` handlers forwarding renderer input directly to shell commands.
- **CI-Ready Outputs**: Console, Markdown audit report, JSON, and GitHub Code Scanning **SARIF 2.1.0**.

See [docs/RULES.md](docs/RULES.md) for the full rule catalog and CWE mappings.

---

## Clone & Local Setup

To pull this repository to your local machine and run it:

```bash
# 1. Clone the repository
git clone https://github.com/Gao2612/mcp-desktop-guard.git
cd mcp-desktop-guard

# 2. Install dev dependencies (TypeScript & Node types)
npm install

# 3. Build and run the test suite
npm run build
npm test
```

Optional global CLI link on your local machine:

```bash
npm link
mcp-desktop-guard --list-rules
```

---

## Usage

```bash
# Scan a local Electron AI client or MCP server repository
node dist/cli.js /path/to/target-repo

# Generate a Markdown security audit report
node dist/cli.js /path/to/target-repo --format markdown --output audit-report.md

# Generate SARIF 2.1.0 for GitHub Code Scanning and fail CI on High/Critical findings
node dist/cli.js /path/to/target-repo --format sarif --output audit.sarif --fail-on high

# List all built-in rules
node dist/cli.js --list-rules
```

### Demo Against Built-in Fixtures

```bash
# Scan intentionally vulnerable fixtures (triggers all 12 rules)
npm run scan:fixtures

# Self-audit this repository (0 findings)
npm run scan:self
```

---

## Responsible Use & Disclosure

This tool is built strictly for **defensive security auditing**, patch verification, and open-source hardening. When auditing third-party open-source repositories, always verify findings manually to eliminate false positives and disclose confirmed issues privately via GitHub Security Advisories (GHSA). A disclosure checklist and template are provided in [docs/DISCLOSURE_TEMPLATE.md](docs/DISCLOSURE_TEMPLATE.md).

## License

[MIT](LICENSE)
