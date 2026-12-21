# Top 50 Public MCP Repositories: A Supply-Chain & Agent-Rule Security Snapshot (Dec 2026)

**Author**: Gao2612  
**Date**: 2026-12-21  
**Sample**: Top 50 most-starred public repositories matching `"mcp server"` on GitHub (read-only API metadata & README inspection)  
**Tooling**: GitHub REST API + [`mcp-desktop-guard v0.4.0`](https://github.com/Gao2612/mcp-desktop-guard)

---

## 1. Executive Summary

To evaluate how rapidly evolving Model Context Protocol (MCP) ecosystems handle basic supply-chain and AI agent hygiene, we conducted a read-only empirical snapshot across the **50 highest-starred public MCP server repositories** on GitHub on December 21, 2026.

| Metric | Count (out of 50) | Percentage | Security Implication |
| :--- | ---: | ---: | :--- |
| Repositories with `SECURITY.md` | 32 / 50 | 64.0% | **36%** of top MCP repos still lack a documented private vulnerability disclosure channel. |
| Repositories instructing `npx` / `uvx` launch in README | 27 / 50 | 54.0% | Over half rely on ephemeral remote package execution for onboarding. |
| **Unpinned** `npx` / `uvx` commands (among the 27) | **26 / 27** | **96.3%** | Nearly every ephemeral install instruction omits an exact version pin (CWE-494 / OWASP ASI04 rug-pull risk). |
| Repositories shipping root AI agent rules (`CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.cursorrules`) | 29 / 50 | 58.0% | Agent instruction files are now mainstream in top MCP repos, expanding the prompt-supply-chain surface. |
| READMEs containing invisible zero-width / Bidi Unicode chars | 2 / 50 | 4.0% | Even benign formatting artifacts demonstrate why automated Unicode hygiene checks (`AG-001`) are needed in CI. |

---

## 2. Key Takeaways

### 2.1 Unpinned Ephemeral Runners Remain Near-Universal (96.3%)
Of the 27 top repositories recommending `npx` or `uvx` in their README quickstart, **26 do not pin an exact package version** (`package@x.y.z` or `package==x.y.z`). Because MCP servers often run locally with access to developer credentials, browsers, or filesystems, an unpinned `npx -y` invocation turns any upstream npm/PyPI account compromise into immediate local code execution across all users.

### 2.2 AI Agent Instruction Files Are Now Standard Infrastructure (58%)
More than half of the top 50 repositories already maintain root-level agent instruction files (`CLAUDE.md`, `AGENTS.md`, `SKILL.md`, or `.cursorrules`). Auditing only `.ts`/`.py` source code is no longer sufficient — CI pipelines must also inspect Markdown agent rules and hook configs for hidden Unicode smuggling (`AG-001`), HTML-comment directives (`AG-002`), and remote pipe-to-shell hooks (`AG-003`).

### 2.3 Private Disclosure Channels Lag Behind Adoption (36% Missing `SECURITY.md`)
Over one-third of top-starred MCP repositories still lack a `SECURITY.md` policy. For security researchers conducting responsible disclosure, missing disclosure guidance slows down triage and increases the chance of accidental public reporting.

---

## 3. Recommended Defensive Baseline for MCP Maintainers

1. **Pin exact versions** in every `README.md`, `mcp.json`, and `claude_desktop_config.json` snippet (`npx -y pkg@1.2.3`).
2. **Add a `SECURITY.md`** and enable GitHub Private Vulnerability Reporting (GHSA).
3. **Run automated static checks in CI** covering both source code and agent instruction files (e.g., via `Gao2612/mcp-desktop-guard@v0.4.0` with SARIF upload).
4. **Validate local file paths and outbound URLs** in tool handlers (see our companion field audit and upstream PRs in [Auditing Real-World Electron MCP Servers](auditing-electron-mcp-servers-2026.md)).
