# mcp-desktop-guard

[English](README.md) | **简体中文**

面向 **Electron AI 桌面客户端**、**MCP（Model Context Protocol）Server** 及 **本地 AI 插件** 的防御性静态安全审计工具。

`v0.4.1` 结合 **TypeScript Compiler API AST 语法树分析**、**JSON 配置文件审计**（`mcp.json`、`claude_desktop_config.json`、`package.json`）以及 **MCP Tool Poisoning（工具描述投毒）检测**，覆盖单层配置与 Electron ↔ MCP 跨层边界的高危风险。

---

## 核心特性（v0.4.1）

- **21 条高信号防御规则**，全面映射到 **CWE**、**OWASP Agentic Top 10** 与 **Electron 官方安全清单**：
  - **Electron 桌面壳层（`EL-001` – `EL-005`）**：基于 TS AST 精准检测 `nodeIntegration` / `contextIsolation`、`webSecurity` / `sandbox`、TLS 绕过、未校验协议的 `shell.openExternal`、未净化 HTML 渲染。
  - **MCP / AI 插件执行层（`MCP-001` – `MCP-007`）**：Node.js 与 Python 命令注入、路径穿越、SSRF、硬编码/明文日志泄露 API Key、`eval`/`exec`、**MCP 工具描述投毒（`MCP-006`）**、通配符免确认与根目录暴露（`MCP-007`）。
  - **跨层联动风险（`XL-001` – `XL-002`）**：基于 TS AST 检测 `contextBridge` 暴露原始 `ipcRenderer`/Node 模块、`ipcMain` 回调直接转发至 Shell 执行。
  - **配置文件审计（`CFG-001` – `CFG-004`）**：检测 `mcp.json`/`claude_desktop_config.json` 中的明文密钥、未锁定版本的 `npx`/`uvx`（Rug Pull 风险）、`package.json` 中的危险 Electron 启动参数，以及过时（EOL）Electron 版本 / 缺失 `@electron/fuses` 打包加固（`CFG-004`）。
  - **AI Agent Rules/Skills/Hooks 供应链（`AG-001` – `AG-003`）**：规则与技能文件中的隐藏零宽/Bidi/Unicode Tag 块走私、Markdown HTML 注释中隐藏的提示注入指令（`CLAUDE.md`/`AGENTS.md`/`SKILL.md`/`.cursorrules`）、以及 Agent hooks 与设置中的远程管道执行（`curl | sh`）。
- **开箱即用的 GitHub Action（`action.yml`）**：5 行 YAML 即可接入任意仓库的 PR 门禁与 SARIF 安全面板。

完整规则表见 [docs/RULES.md](docs/RULES.md)，持续演进路线见 [ROADMAP.md](ROADMAP.md)（`v0.5.0` 计划大规模实证审计、可选的只读 MCP Server 模式与基线/抑制文件）。

## 安全研究与实战案例

- [Top 50 Public MCP Repositories: A Supply-Chain & Agent-Rule Security Snapshot (2026-12)](docs/research/top-50-mcp-supply-chain-study-2026.md) — 对 GitHub Top 50 高星 MCP 仓库的只读实证安全快照（96.3% 未锁版本 `npx`/`uvx`、58% 含 AI Agent 规则文件、36% 缺失 `SECURITY.md`）。
- [Auditing Real-World Electron MCP Servers: Cross-Layer Findings & Defensive Patterns (2026-12)](docs/research/auditing-electron-mcp-servers-2026.md) — 对 4 个活跃开源 Electron MCP 仓库的只读静态审计、人工复核、上游加固 PR 与静态扫描误报优化复盘。

---

## 零安装一键运行（`npx` 直连 GitHub）

```bash
# 无需手动克隆，直接通过 npx 拉取并执行扫描
npx github:Gao2612/mcp-desktop-guard /path/to/target-repo --exclude-tests
```

## GitHub Action 快速接入

```yaml
- name: Audit Electron & MCP security
  uses: Gao2612/mcp-desktop-guard@v0.4.1
  with:
    target: "."
    format: "sarif"
    output: "mcp-desktop-guard.sarif"
    fail-on: "high"
```

---

## 拉取到本地与快速上手指南

```bash
# 1. 克隆仓库到本地
git clone https://github.com/Gao2612/mcp-desktop-guard.git
cd mcp-desktop-guard

# 2. 安装依赖
npm install

# 3. 编译并运行全部单元测试（验证全部 21 条规则检出与安全样例 0 误报）
npm run build
npm test
```

本地全局 CLI 链接（可选）：

```bash
npm link
mcp-desktop-guard --list-rules
```

---

## 常用扫描命令

```bash
# 扫描目标 Electron AI 客户端或 MCP Server 仓库
node dist/cli.js /path/to/target-repo

# 导出 Markdown 安全审计报告
node dist/cli.js /path/to/target-repo --format markdown --output audit-report.md

# 导出 SARIF 2.1.0 并在存在 High/Critical 风险时返回非零退出码
node dist/cli.js /path/to/target-repo --format sarif --output audit.sarif --fail-on high

# 可选双引擎模式：使用自有 Claude / OpenAI API Key 对 High/Critical 告警做二次语义复核与误报过滤
ANTHROPIC_API_KEY=... node dist/cli.js /path/to/target-repo --exclude-tests --llm-triage --llm-filter-fp

# 运行内置靶场演示（触发全部 21 条规则）
npm run scan:fixtures

# 仓库自身零误报自检
npm run scan:self
```

---

## 负责任披露规范

本工具仅用于**防御性安全审计、开源代码加固与补丁验证**。请先人工复核扫描结果并排除误报，再通过目标仓库的 **GitHub Security Advisories（GHSA）** 私密披露。参考模板：[docs/DISCLOSURE_TEMPLATE.md](docs/DISCLOSURE_TEMPLATE.md)。

## 开源协议

[MIT](LICENSE)
