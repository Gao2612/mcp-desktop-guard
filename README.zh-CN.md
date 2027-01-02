# mcp-desktop-guard

[English](README.md) | **简体中文**

面向 **Electron AI 桌面客户端**、**MCP（Model Context Protocol）Server** 及 **本地 AI 插件** 的防御性静态与供应链安全审计工具。

`v1.6.6` 融合 **TypeScript Compiler API AST + 单文件/多跳跨文件污点追踪（ESM 与 CommonJS）**、**Python 标准库 AST 与 Go MCP 审计**、**Electron、Tauri 与 Docker/Compose 部署配置审计**、**实时 stdio/HTTP MCP `tools/list` SHA-256 哈希锁防 Rug Pull**、**增量 JSON / SARIF 2.1.0 基线 Diff（`--baseline`）**、**外部自定义 JSON 规则包（`--rules`）**、**只读 Unified Diff 自动修复补丁生成**、**内置只读 MCP Server 自审模式（`--mcp-server`）** 以及 **可选双引擎 LLM 语义复核**，全面覆盖桌面 AI 客户端壳层与 MCP 工具执行层的跨层高危风险。

---

## 核心特性（v1.6.6）

- **35 条高信号防御规则**，全面映射到 **CWE**、**OWASP Agentic Top 10** 与 **Electron 官方安全清单**：
  - **Electron 桌面壳层（`EL-001` – `EL-006`）**：基于 TS AST（含文件内布尔常量追踪）精准检测 `nodeIntegration` / `contextIsolation`、`webSecurity` / `sandbox`、TLS 绕过、未校验协议的 `shell.openExternal`、未净化 HTML 渲染以及 `setWindowOpenHandler`。
  - **MCP / AI 插件执行层（`MCP-001` – `MCP-011`）**：Node.js、Python 标准库 AST 与 Go（`exec.Command`）命令注入、路径穿越、SSRF、硬编码/明文日志泄露 API Key、`eval`/`exec`、**MCP 工具描述投毒（`MCP-006`）**、通配符免确认（`MCP-007`）、**无鉴权 `0.0.0.0`/Dockerfile/Compose 暴露（含代码执行面自动升 Critical）与宽泛 CORS 远程 MCP 端点（`MCP-008`）**、**不完整 IPv6 校验、未固定解析 IP 的 DNS Rebinding 与检查后跟随跳转的 SSRF 绕过（`MCP-009`）**，以及 **OAuth 回调开放重定向与缺失 CSRF `state` 校验（`MCP-010`）**。
  - **跨层联动风险（`XL-001` – `XL-002`）**：基于 TS AST 检测 `contextBridge` 暴露原始 `ipcRenderer`/Node 模块、`ipcMain` 回调直接转发至 Shell 执行。
  - **Electron 与 Tauri 配置文件审计（`CFG-001` – `CFG-004`、`TAURI-001` – `TAURI-002`）**：检测 `mcp.json`/`claude_desktop_config.json` 明文密钥、未锁版本 `npx`/`uvx`、危险 Electron 启动参数、EOL 版本 / 缺失 `@electron/fuses`，以及 **Tauri `dangerousRemoteDomainIpcAccess`、通配 `shell:allow-execute` 与 `**` 宽泛文件系统权限**。
  - **AI Agent Rules/Skills/Hooks 供应链（`AG-001` – `AG-007`）**：规则与技能文件中的隐藏零宽/Bidi/Unicode Tag 块走私、Markdown HTML 注释中隐藏的提示注入指令（`CLAUDE.md`/`AGENTS.md`/`SKILL.md`/`.cursorrules`）、Agent hooks、设置、MCP 服务器命令与安装脚本中的远程管道执行（`curl | sh`），脚本、Dockerfile、工作流和 Shell 调用中的反弹 Shell、解码后执行的命令与密钥外传，以及模型能自己批准自己的人工审批门（approve/confirm 工具、工具入参里的审批标志、恒 allow 的审批回调），以及批准后不复检目标就直接执行的动作。
  - **文件内与多跳跨文件 AST 污点追踪（`TAINT-001` – `TAINT-003`）**：追踪不可信输入经局部变量传递（`TAINT-001` Shell、`TAINT-002` 路径穿越）以及**跨越 ES Module（具名/默认/命名空间）与 CommonJS `require()` 的多跳调用链**（`TAINT-003`：调用方 → 中间封装层 → Shell/文件系统 Sink）。
- **实时与离线 MCP `tools/list` SHA-256 哈希锁（`--pin-mcp` / `--pin-mcp-cmd` / `--pin-mcp-url` / `--lockfile`）**：支持直接探活本地 stdio 或 Streamable HTTP MCP Server（或离线 JSON），对规范化后的工具名、描述与 `inputSchema` 生成 `mcp-lock.json`，自动识别 Rug Pull 静默篡改、未授权影子工具新增、工具删除及内嵌投毒指令。
- **内置只读 MCP Server 自审模式（`--mcp-server`）**：通过 stdio JSON-RPC 2.0 暴露 `scan_repository`、`generate_autofix_diff`、`verify_mcp_lockfile` 三个只读防御工具，供 Claude Desktop、Cursor 及各类 Coding Agent 直接调用自检。
- **只读 Unified Diff 自动修复补丁（`--fix-diff` / `--fix-diff-out`）**：针对高确定性规则（`EL-001`、`EL-002`、`EL-003`、`MCP-007`）生成可直接 `git apply` 的标准补丁，不修改本地磁盘源码。
- **可选双引擎 LLM 语义去误报（`--llm-triage` / `--llm-filter-fp`）**：支持用户自带 `ANTHROPIC_API_KEY` 或 `OPENAI_API_KEY` 对 High/Critical 告警进行二次语义复核。发给模型的代码会遮住已知类型的密钥和 MCP 清单里的凭证。
- **企业级增量基线 Diff（`--baseline`）与自定义规则包（`--rules`）**：支持基于历史 **JSON 或 SARIF 2.1.0** 基线仅对新增告警触发 CI 门禁，支持免改源码加载团队自定义 JSON 规则包；IDE 与 Agent 接入指南见 [docs/IDE_INTEGRATION.md](docs/IDE_INTEGRATION.md)。
- **规则完整性快照与埋错自检**：内置规则定义 SHA-256 快照（`npm run snapshot:rules`）防止规则被静默弱化或降级，配合逐规则最小种子埋错自检与 **348 项单元测试** 保障零回归。
- **屏幕外代码提示**：告警代码被一长串空白（100 列以上）推到屏幕外时，报告会折叠空白、直接显示那段代码，并注明它原本看不见。
- **未读源码提示**：规则覆盖 JavaScript/TypeScript、Python、Go，以及 HTML/Vue、shell、Dockerfile 和配置文件。其他语言的源码（Rust、Swift、Java、Kotlin、C/C++、PowerShell 等）会在每种报告里按语言写明文件数，且不给评分。Tauri 应用都含 Rust，因此同样适用：用其他方式检查过这部分代码后，加 `--exclude "*.rs"` 即可。
- **基线抑制与安全评分**：支持 `.mcp-guard-ignore.json` 渐进式接入（需显式加 `--use-ignore-file`，Action 中为 `use-ignore-file: "true"`；否则只提示被扫仓库自带忽略文件，不会应用）、0–100 安全评分（包按模块格式各带一份的同一段代码只计一次，位置全部列出；A–F 等级；一个文件都没扫到、有源码文件没读到，或包的程序只在被跳过的编译目录里时不评分，`--fail-on` 会判失败）、Console/Markdown/JSON/**SARIF 2.1.0** 及 5 行 YAML GitHub Action（`action.yml`）。

完整规则表见 [docs/RULES.md](docs/RULES.md)，持续演进路线见 [ROADMAP.md](ROADMAP.md)。

## 安全研究与实战案例

- [Top 50 Public MCP Repositories: A Supply-Chain & Agent-Rule Security Snapshot (2026-12)](docs/research/top-50-mcp-supply-chain-study-2026.md) — 对 GitHub Top 50 高星 MCP 仓库的只读实证安全快照（96.3% 未锁版本 `npx`/`uvx`、58% 含 AI Agent 规则文件、36% 缺失 `SECURITY.md`）。
- [Auditing Real-World Electron MCP Servers: Cross-Layer Findings & Defensive Patterns (2026-12)](docs/research/auditing-electron-mcp-servers-2026.md) — 对 4 个活跃开源 Electron MCP 仓库的只读静态审计、人工复核、上游加固 PR 与静态扫描误报优化复盘。
- [Cross-Language Static Audit Across 8 High-Star MCP & Desktop AI Repositories (2026-12)](docs/research/multi-language-mcp-audit-2026.md) — 对 8 个 7.3k–41.3k 星跨语言（TS/Go/Python）旗舰仓库共 4,200+ 源文件的只读审计、上游加固 PR（`fastmcp#7636`）与 `v1.0.0` 去误报工程复盘。


## 上游贡献

用本工具审计出的发现会以修复形式反哺上游，而不只是报问题：

- [modelcontextprotocol/inspector（`GHSA-2qr3-gwqx-23xc`）](https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-2qr3-gwqx-23xc)（2026-12-26 正式公开）——负责任披露 OAuth `fetchGuard` `isBlockedAddress` 遗漏 SIIT IPv4 转换前缀（`::ffff:0:0:0/96`）与 6to4 前缀（`2002::/16`）的 SSRF 过滤缺口。
- [Mintplex-Labs/anything-llm#7877](https://github.com/Mintplex-Labs/anything-llm/pull/7877)（2026-12-24 合并）——把 Confluence 连接器的 `bypassSSL` 选项从进程全局的 `NODE_TLS_REJECT_UNAUTHORIZED` 开关收窄为单请求 `https.Agent`，为自托管 Confluence 同步关闭证书验证时，不再与采集进程内其他出站请求竞态、也不会削弱它们的验证。

---

## 零安装一键运行（`npx` 直连 GitHub）

```bash
# 无需手动克隆，直接通过 npx 拉取并执行扫描
npx github:Gao2612/mcp-desktop-guard /path/to/target-repo --exclude-tests
```

想留着常用，可以装一次：

```bash
npm install -g github:Gao2612/mcp-desktop-guard
mcp-desktop-guard /path/to/target-repo --exclude-tests
```

更新时先运行 `npm rm -g mcp-desktop-guard`，再重新安装。npm 12 默认不从 Git 安装，要加上 `--allow-git=root`。

## GitHub Action 快速接入

```yaml
- name: Audit Electron & MCP security
  uses: Gao2612/mcp-desktop-guard@v1.6.6
  with:
    target: "."
    format: "sarif"
    output: "mcp-desktop-guard.sarif"
    fail-on: "high"
```

请不要使用 `v1.5.0` 和 `v1.6.0`：它们可能被所扫描的仓库诱使运行其中的代码。`v1.6.1` 已修复这个问题，`v1.6.6` 又改正了它的许多误报和漏报。默认不采用被扫仓库自带的 `.mcp-guard-ignore.json`；只有信任该仓库时，才设置 `use-ignore-file: "true"`。

---

## 拉取到本地与快速上手指南

```bash
# 1. 克隆仓库到本地
git clone https://github.com/Gao2612/mcp-desktop-guard.git
cd mcp-desktop-guard

# 2. 安装依赖
npm install

# 3. 编译并运行全部单元测试（验证全部规则、跨文件污点、MCP 哈希锁、补丁生成与安全样例 0 误报）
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
# 扫描目标 Electron AI 客户端或 MCP Server 仓库（含 TAINT-001/002/003 与 Python AST）
node dist/cli.js /path/to/target-repo --exclude-tests

# 导出 Markdown 安全审计报告
node dist/cli.js /path/to/target-repo --format markdown --output audit-report.md

# 导出 SARIF 2.1.0 并在存在 High/Critical 风险时返回非零退出码
node dist/cli.js /path/to/target-repo --format sarif --output audit.sarif --fail-on high

# 为高确定性规则（EL-001/002/003、MCP-007）生成只读 git-apply Unified Diff 修复补丁
node dist/cli.js /path/to/target-repo --fix-diff --fix-diff-out remediation.patch

# 锁定或校验 MCP tools/list SHA-256 哈希（离线 JSON / 实时 stdio 命令 / 实时 Streamable HTTP）
node dist/cli.js --pin-mcp tools-list.json --lockfile mcp-lock.json
node dist/cli.js --pin-mcp-cmd "npx -y @modelcontextprotocol/server-filesystem /tmp" --lockfile mcp-lock.json
node dist/cli.js --pin-mcp-url "http://127.0.0.1:3000/mcp" --lockfile mcp-lock.json

# 增量 CI 门禁：仅对相对 baseline.json 新增的告警报错
node dist/cli.js /path/to/target-repo --baseline baseline.json --fail-on high

# 加载团队自定义 JSON 规则包
node dist/cli.js /path/to/target-repo --rules custom-rules.json

# 启动只读 stdio MCP Server 模式供 AI 编程助手直接调用自审
node dist/cli.js --mcp-server

# 可选双引擎模式：使用自有 Claude / OpenAI API Key 对 High/Critical 告警做二次语义复核与误报过滤
ANTHROPIC_API_KEY=... node dist/cli.js /path/to/target-repo --exclude-tests --llm-triage --llm-filter-fp

# 运行内置靶场演示
npm run scan:fixtures

# 仓库自身零误报自检
npm run scan:self
```

---

## 负责任披露规范

本工具仅用于**防御性安全审计、开源代码加固与补丁验证**。请先人工复核扫描结果并排除误报，再通过目标仓库的 **GitHub Security Advisories（GHSA）** 私密披露。参考模板：[docs/DISCLOSURE_TEMPLATE.md](docs/DISCLOSURE_TEMPLATE.md)。

## 开源协议

[MIT](LICENSE)
