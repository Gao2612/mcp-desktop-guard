import ts from "typescript";
import { createAstFinding, visitAst } from "../ast.js";
import { runsConstantCommand } from "../constantCommand.js";
import { collectShellCalls } from "../shellCalls.js";
import { AuditRule, Finding } from "../types.js";

function nodeContainsShellCall(node: ts.Node, sourceFile: ts.SourceFile): boolean {
  return collectShellCalls(sourceFile).some(
    ({ call }) => call.pos >= node.pos && call.end <= node.end && !runsConstantCommand(sourceFile, call)
  );
}

export const crossLayerRules: AuditRule[] = [
  {
    id: "XL-001",
    title: "Overly Permissive Electron Preload Bridge Exposing Raw Node/IPC Primitives",
    category: "cross-layer",
    severity: "critical",
    cwe: "CWE-269",
    standards: ["Electron-Checklist-3", "Electron-Checklist-20", "OWASP-ASI02"],
    languages: ["javascript", "typescript"],
    description:
      "Uses TypeScript AST inspection to detect preload scripts exposing raw ipcRenderer, child_process, or fs modules via contextBridge.exposeInMainWorld.",
    remediation:
      "Expose only task-specific, parameter-validated wrapper functions through `contextBridge.exposeInMainWorld` rather than forwarding raw `ipcRenderer` or Node modules.",
    evaluate(ctx) {
      if (!ctx.ast) return [];
      const findings: Finding[] = [];
      const sf = ctx.ast;
      visitAst(sf, (node) => {
        if (!ts.isCallExpression(node)) return;
        const callee = node.expression.getText(sf);
        if (!callee.endsWith("exposeInMainWorld") || node.arguments.length < 2) return;

        const exposedArg = node.arguments[1];
        const argText = exposedArg.getText(sf);
        if (ts.isIdentifier(exposedArg) && /^(?:ipcRenderer|child_process|fs)$/.test(argText)) {
          findings.push(
            createAstFinding(
              ctx,
              this,
              node,
              "Preload bridge exposes raw `ipcRenderer` or privileged Node.js module directly to the renderer, breaking Electron isolation boundaries."
            )
          );
          return;
        }

        if (/^require\s*\(\s*["'](?:node:)?(?:fs(?:\/promises)?|child_process)["']\s*\)$/.test(argText)) {
          findings.push(createAstFinding(ctx, this, node, "Preload bridge exposes raw Node.js module directly to the renderer, breaking Electron isolation boundaries."));
          return;
        }

        if (ts.isObjectLiteralExpression(exposedArg)) {
          for (const prop of exposedArg.properties) {
            if (ts.isShorthandPropertyAssignment(prop) && /^(?:ipcRenderer|child_process|fs)$/.test(prop.name.text)) {
              findings.push(
                createAstFinding(
                  ctx,
                  this,
                  prop,
                  "Preload bridge object directly exposes raw `ipcRenderer` or privileged Node.js module."
                )
              );
            } else if (ts.isPropertyAssignment(prop)) {
              const initText = prop.initializer.getText(sf);
              if (
                /^(?:ipcRenderer|child_process|fs)$/.test(initText) ||
                /require\s*\(\s*["'](?:node:)?(?:fs(?:\/promises)?|child_process)["']\s*\)/.test(initText)
              ) {
                findings.push(
                  createAstFinding(
                    ctx,
                    this,
                    prop,
                    "Preload bridge property forwards raw `ipcRenderer` or privileged Node.js module to renderer."
                  )
                );
              }
            }
          }
        }
      });
      return findings;
    }
  },
  {
    id: "XL-002",
    title: "Electron IPC Handler Forwarding Renderer Input Directly to Shell Execution",
    category: "cross-layer",
    severity: "critical",
    cwe: "CWE-78",
    standards: ["Electron-Checklist-17", "OWASP-ASI02", "OWASP-ASI05"],
    languages: ["javascript", "typescript"],
    description:
      "Uses TypeScript AST inspection to detect ipcMain.handle/on listeners whose callback body invokes shell execution (exec/execSync/spawn with shell: true).",
    remediation:
      "Validate `event.senderFrame.url`, restrict IPC handlers to an explicit allowlist of safe actions, and never pass renderer-controlled strings to a system shell.",
    evaluate(ctx) {
      if (!ctx.ast) return [];
      const findings: Finding[] = [];
      const sf = ctx.ast;
      visitAst(sf, (node) => {
        if (!ts.isCallExpression(node)) return;
        const callee = node.expression.getText(sf);
        if (!/\bipcMain\.(?:handle|on)$/.test(callee) || node.arguments.length < 2) return;
        const handler = node.arguments[1];
        if (nodeContainsShellCall(handler, sf)) {
          findings.push(
            createAstFinding(
              ctx,
              this,
              node,
              "IPC handler forwards renderer-controlled input into a shell execution call, creating a direct renderer-to-OS RCE bridge."
            )
          );
        }
      });
      return findings;
    }
  }
];
