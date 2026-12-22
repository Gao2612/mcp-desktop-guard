# IDE & Coding-Agent Integration Guide (`mcp-desktop-guard v1.1.0`)

## 1. Read-Only MCP Server Mode (Claude Desktop / Cursor / Windsurf / Antigravity)

Add `mcp-desktop-guard` to your `mcp.json` or `claude_desktop_config.json` so your coding agent can invoke `scan_repository`, `generate_autofix_diff`, and `verify_mcp_lockfile` directly:

```json
{
  "mcpServers": {
    "mcp-desktop-guard": {
      "command": "npx",
      "args": ["-y", "github:Gao2612/mcp-desktop-guard#v1.1.0", "--mcp-server"]
    }
  }
}
```

## 2. VS Code Problems Panel via SARIF 2.1.0

1. Install the official **SARIF Viewer** (`MS-SarifVSCode.sarif-viewer`) extension in VS Code.
2. Generate a SARIF report (optionally diffed against a previous SARIF baseline):
   ```bash
   npx github:Gao2612/mcp-desktop-guard . --exclude-tests --format sarif --output audit.sarif
   ```
3. Open `audit.sarif` in VS Code to jump directly to highlighted findings, CWE tags, and remediation notes inside the Problems panel.
