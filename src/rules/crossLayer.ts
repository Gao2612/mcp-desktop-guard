import { AuditRule } from "../types.js";
import { collectLineMatches } from "./electron.js";

export const crossLayerRules: AuditRule[] = [
  {
    id: "XL-001",
    title: "Overly Permissive Electron Preload Bridge Exposing Raw Node/IPC Primitives",
    category: "cross-layer",
    severity: "critical",
    cwe: "CWE-269",
    languages: ["javascript", "typescript"],
    description:
      "Detects preload scripts exposing raw ipcRenderer, child_process, or fs modules to the renderer world via contextBridge.",
    remediation:
      "Expose only task-specific, parameter-validated wrapper functions through `contextBridge.exposeInMainWorld` rather than forwarding raw `ipcRenderer` or Node modules.",
    evaluate(ctx) {
      return collectLineMatches(
        ctx,
        this,
        /exposeInMainWorld\s*\([^,]+,\s*(?:ipcRenderer\b|\{[^}]*\b(?:ipcRenderer|child_process|require\s*\(\s*["'](?:fs|child_process)["']\))[^}]*\})/,
        "Preload bridge exposes raw `ipcRenderer` or privileged Node.js modules directly to the renderer, breaking Electron isolation boundaries."
      );
    }
  },
  {
    id: "XL-002",
    title: "Electron IPC Handler Forwarding Renderer Input Directly to Shell Execution",
    category: "cross-layer",
    severity: "critical",
    cwe: "CWE-78",
    languages: ["javascript", "typescript"],
    description:
      "Detects ipcMain.handle/on listeners that invoke shell execution (exec/execSync/spawn with shell: true) using renderer-supplied arguments.",
    remediation:
      "Validate `event.senderFrame.url`, restrict IPC handlers to an explicit allowlist of safe actions, and never pass renderer-controlled strings to a system shell.",
    evaluate(ctx) {
      const findings = [];
      for (let i = 0; i < ctx.lines.length; i++) {
        const line = ctx.lines[i];
        if (!/\bipcMain\.(?:handle|on)\s*\(/.test(line)) continue;
        const block = ctx.lines.slice(i, Math.min(ctx.lines.length, i + 12)).join("\n");
        if (/\b(?:exec|execSync)\s*\(|\bspawn(?:Sync)?\s*\([^)]*shell\s*:\s*true/.test(block)) {
          findings.push({
            ruleId: this.id,
            title: this.title,
            category: this.category,
            severity: this.severity,
            cwe: this.cwe,
            file: ctx.relativePath,
            line: i + 1,
            column: (line.indexOf("ipcMain") >= 0 ? line.indexOf("ipcMain") : 0) + 1,
            snippet: line.trim().slice(0, 180),
            message:
              "IPC handler appears to forward renderer-controlled input into a shell execution call, creating a direct renderer-to-OS RCE bridge.",
            remediation: this.remediation
          });
        }
      }
      return findings;
    }
  }
];
