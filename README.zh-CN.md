# mcp-desktop-guard

[English](README.md) | **简体中文**

面向 **Electron AI 桌面客户端**、**MCP（Model Context Protocol）Server** 及 **本地 AI 插件** 的防御性静态安全审计工具。

现代本地 AI 桌面应用通常由 Electron 界面层与本地 MCP/插件执行层共同组成，安全隐患往往同时出现在单层配置以及跨层边界处（例如恶意对话内容触发 XSS / 间接 Prompt 注入，经由宽松的 IPC 或 MCP 工具链导致本地命令执行或越权文件读写）。`mcp-desktop-guard` 采用零运行时外部依赖设计，内置 12 条映射到 CWE 的高信号防御规则，支持终端、Markdown、JSON 及 **SARIF 2.1.0**（兼容 GitHub Code Scanning）报告输出。

---

## 核心特性

- **零运行时依赖**：仅在开发构建期依赖 TypeScript，运行环境只需 Node.js 20+，最小化工具自身供应链风险。
- **三层 12 条防御性规则**：
  - **Electron 桌面壳层（`EL-001` – `EL-005`）**：`nodeIntegration` / `contextIsolation`、`webSecurity` / `sandbox`、TLS 证书校验绕过、未校验协议的 `shell.openExternal`、未净化的 HTML 渲染注入。
  - **MCP / AI 插件执行层（`MCP-001` – `MCP-005`）**：Node.js 与 Python 的不安全 Shell 命令执行、文件读写路径穿越、未校验目标地址的 SSRF、硬编码/明文日志泄露 API Key、动态代码执行（`eval`/`exec`）。
  - **跨层联动风险（`XL-001` – `XL-002`）**：Preload 桥接暴露原始 `ipcRenderer`/Node 模块、`ipcMain` 处理器将渲染层参数直接转发到 Shell 执行。
- **开箱即用的 CI 集成**：支持 `--fail-on` 门禁退出码与标准 SARIF 2.1.0 报告。

完整规则说明见 [docs/RULES.md](docs/RULES.md)。

---

## 拉取到本地与快速上手指南

本仓库已直接托管在 GitHub 云端。后续你在自己电脑上拉取并使用时，按以下步骤操作即可：

```bash
# 1. 克隆仓库到本地
git clone https://github.com/Gao2612/mcp-desktop-guard.git
cd mcp-desktop-guard

# 2. 安装开发依赖（TypeScript 与 @types/node）
npm install

# 3. 编译并运行全部单元测试（验证 12 条规则检出与安全样例 0 误报）
npm run build
npm test
```

如果希望在任意目录直接调用 `mcp-desktop-guard` 命令，可以执行一次本地软链：

```bash
npm link
mcp-desktop-guard --list-rules
```

---

## 常用扫描命令

```bash
# 扫描目标 Electron AI 客户端或 MCP Server 仓库
node dist/cli.js /path/to/target-repo

# 导出 Markdown 格式安全审计报告
node dist/cli.js /path/to/target-repo --format markdown --output audit-report.md

# 导出 SARIF 2.1.0 报告，并在发现 High/Critical 风险时返回非零退出码
node dist/cli.js /path/to/target-repo --format sarif --output audit.sarif --fail-on high

# 查看全部内置规则
node dist/cli.js --list-rules
```

### 运行内置靶场演示与自检

```bash
# 扫描内置漏洞靶场（触发全部 12 条规则）
npm run scan:fixtures

# 对本仓库自身源码执行安全自检（应为 0 误报）
npm run scan:self
```

---

## 负责任披露规范

本工具仅用于**防御性安全审计、开源代码加固与补丁验证**。对第三方开源项目进行审计时，请务必人工复核扫描结果、排除误报，并通过目标仓库的 **GitHub Security Advisories（GHSA）** 或官方安全通道进行私密披露。可直接参考仓库内置模板：[docs/DISCLOSURE_TEMPLATE.md](docs/DISCLOSURE_TEMPLATE.md)。

## 开源协议

[MIT](LICENSE)
