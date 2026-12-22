// Hardened Electron + MCP patterns that should produce zero findings.
import { BrowserWindow, contextBridge, ipcMain, ipcRenderer, shell } from "electron";
import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const WORKSPACE_ROOT = path.resolve("/workspace");

export function createSafeWindow() {
  return new BrowserWindow({
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      webSecurity: true,
      sandbox: true
    }
  });
}

export function openLinkSafe(rawUrl: string) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "https:") {
    throw new Error("Only https links are permitted");
  }
  shell.openExternal(parsed.toString());
}

export function renderMarkdownSafe(el: HTMLElement, llmOutput: string, DOMPurify: { sanitize: (s: string) => string }) {
  const clean = DOMPurify.sanitize(llmOutput);
  el.innerHTML = clean;
}

export function exposeSafeBridge() {
  contextBridge.exposeInMainWorld("safeApi", {
    getVersion: () => ipcRenderer.invoke("app:get-version")
  });
}

export function registerSafeIpc() {
  ipcMain.handle("app:get-version", async () => "0.1.0");
}

export function readFileWithinRoot(userFile: string): string {
  const resolved = path.resolve(WORKSPACE_ROOT, userFile);
  if (!resolved.startsWith(WORKSPACE_ROOT + path.sep)) {
    throw new Error("Path escapes workspace root");
  }
  return fs.readFileSync(path.join(WORKSPACE_ROOT, path.relative(WORKSPACE_ROOT, resolved)), "utf8");
}

export function runSafeCommand(target: string) {
  execFile("git", ["status", "--", target], { shell: false });
}

export async function fetchSafe(url: string, allowedHosts: string[]) {
  const parsed = new URL(url);
  if (!allowedHosts.includes(parsed.hostname)) {
    throw new Error("Host not allowed");
  }
  return fetch(url);
}

export function logMaskedKey(apiKey: string) {
  const redacted = apiKey.slice(0, 4) + "***";
  console.log("Using masked apiKey:", redacted);
}

// Denylist patterns with trailing inline comments must not trigger false positives
export const BLOCKED_PATTERNS = [
  'eval(', // Direct eval calls
  'new Function(', // Dynamic function constructor
];

// Standard multi-codepoint emoji ZWJ sequences must not trigger AG-001 false positives
export const MAINTAINER_BADGE = "👨‍💻 Security Maintainer";

// Regex literals matching emoji ZWJ must not trigger AG-001 false positives
export const EMOJI_STRIP_REGEX =
  /\p{Extended_Pictographic}|‍/gu;

// Static log messages mentioning "authorization" without printing a variable must not trigger MCP-004
export function logAuthNotice(logger: { warn: (m: string) => void }) {
  logger.warn("[oauth] Missing authorization code");
}

// Standard subdivision flag emoji (U+1F3F4 + tag sequence) must not trigger AG-001
export const SCOTLAND_FLAG = "🏴󠁧󠁢󠁳󠁣󠁴󠁿";
