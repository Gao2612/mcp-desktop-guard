# Built-in Rules Reference

`mcp-desktop-guard` ships with 12 defensive static audit rules across three layers:

## 1. Electron Desktop Shell (`EL-*`)

| Rule ID | Severity | CWE | Risk Summary |
| :--- | :--- | :--- | :--- |
| `EL-001` | Critical | CWE-94 | `nodeIntegration: true` or `contextIsolation: false` exposes Node.js primitives to renderer content. |
| `EL-002` | High | CWE-346 | `webSecurity: false` or `sandbox: false` weakens Same-Origin Policy or Chromium OS sandboxing. |
| `EL-003` | High | CWE-295 | Disabling TLS verification (`NODE_TLS_REJECT_UNAUTHORIZED="0"`, `ignore-certificate-errors`) or allowing mixed content exposes model traffic and API keys to MITM attacks. |
| `EL-004` | High | CWE-78 | Calling `shell.openExternal()` with unvalidated dynamic URLs allows dangerous schemes (`file:`, `smb:`, custom OS handlers). |
| `EL-005` | Medium | CWE-79 | Unsanitized `innerHTML` / `dangerouslySetInnerHTML` / `v-html` sinks can execute XSS from untrusted LLM/Markdown output. |

## 2. MCP Server & AI Plugin Layer (`MCP-*`)

| Rule ID | Severity | CWE | Risk Summary |
| :--- | :--- | :--- | :--- |
| `MCP-001` | Critical | CWE-78 | Invoking a system shell (`exec`, `execSync`, `os.system`, `subprocess(..., shell=True)`) with LLM tool arguments risks OS command injection. |
| `MCP-002` | High | CWE-22 | Joining user/tool file paths without verifying canonical containment inside a root directory enables path traversal. |
| `MCP-003` | High | CWE-918 | Outbound `fetch`/`axios`/`requests`/`httpx` calls with unvalidated URLs enable SSRF against localhost services or cloud metadata endpoints. |
| `MCP-004` | High | CWE-798 | Hardcoded provider keys or plaintext logging of API keys/authorization headers risks credential disclosure. |
| `MCP-005` | Critical | CWE-95 | Dynamic code evaluation (`eval`, `new Function`, Python `exec`) enables arbitrary code execution via prompt-injected inputs. |

## 3. Cross-Layer Electron ↔ MCP Risks (`XL-*`)

| Rule ID | Severity | CWE | Risk Summary |
| :--- | :--- | :--- | :--- |
| `XL-001` | Critical | CWE-269 | Exposing raw `ipcRenderer`, `child_process`, or `fs` through `contextBridge.exposeInMainWorld` bypasses renderer isolation. |
| `XL-002` | Critical | CWE-78 | `ipcMain.handle`/`on` listeners forwarding renderer arguments straight to shell execution create a direct renderer-to-OS RCE bridge. |
