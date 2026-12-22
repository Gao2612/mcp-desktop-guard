// Intentionally vulnerable fixture for testing mcp-desktop-guard rules (EL-001..005, XL-001..002).
import { BrowserWindow, contextBridge, ipcMain, ipcRenderer, shell } from "electron";
import { exec } from "node:child_process";

const ALLOW_NODE_INDIRECT = true;

export function createUnsafeWindow() {
  return new BrowserWindow({
    webPreferences: {
      nodeIntegration: ALLOW_NODE_INDIRECT,
      contextIsolation: false,
      webSecurity: false,
      sandbox: false,
      allowRunningInsecureContent: true
    }
  });
}

export function openLinkUnsafe(targetUrl: string) {
  shell.openExternal(targetUrl);
}

export function attachUnsafeWindowOpenHandler(win: BrowserWindow) {
  win.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: "deny" };
  });
}

export function renderMarkdownUnsafe(el: HTMLElement, llmOutput: string) {
  el.innerHTML = llmOutput;
}

export function exposeUnsafeBridge() {
  contextBridge.exposeInMainWorld("electronAPI", ipcRenderer);
}

export function registerUnsafeIpc() {
  ipcMain.handle("run-tool", async (_event, cmd: string) => {
    exec(`git status ${cmd}`);
  });
}
