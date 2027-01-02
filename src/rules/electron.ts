import ts from "typescript";
import { collectBooleanConstants, createAstFinding, getPropertyName, resolveBooleanExpr, visitAst } from "../ast.js";
import { lowestElectronMajor } from "../electronVersion.js";
import { opensCheckedUrls, opensOnlyCheckedUrls } from "../externalUrl.js";
import { AuditRule, FileContext, Finding } from "../types.js";

export function isCommentLine(line: string, language: FileContext["language"]): boolean {
  const trimmed = line.trim();
  if (language === "python" || language === "dockerfile" || language === "yaml" || language === "shell") {
    return trimmed.startsWith("#");
  }
  return (
    trimmed.startsWith("//") ||
    trimmed.startsWith("/*") ||
    trimmed.startsWith("*") ||
    trimmed.startsWith("<!--")
  );
}

function isRegexLiteralLine(line: string): boolean {
  return /^\/.*\/[gimsuy]*,?$/.test(line.trim());
}

const STRING_LITERAL = ["\"", "'", "`"].map((q) => `${q}[^${q}\\\\]*(?:\\\\.[^${q}\\\\]*)*${q}`).join("|");
const PURE_LITERAL_LINE = new RegExp(`^(?:${STRING_LITERAL})(?:[\\s:+,]*(?:${STRING_LITERAL}))*[,;]*$`);

function isPureStringLiteralLine(line: string, language: FileContext["language"]): boolean {
  let trimmed = line.trim();
  // Strip trailing inline comments (e.g. `'eval(', // Direct eval calls`)
  if (language === "python" || language === "dockerfile" || language === "yaml" || language === "shell") {
    trimmed = trimmed.replace(/(?<!\s)\s+#.*$/, "").trim();
  } else {
    trimmed = trimmed.replace(/(?<!\s)\s+\/\/.*$/, "").replace(/(?<!\s)\s+\/\*(?:(?!\*\/).)*\*\/$/, "").trim();
  }
  // Every piece must be a literal: `"use strict"; eval(x); "done"` is code.
  return PURE_LITERAL_LINE.test(trimmed);
}

/**
 * Blanks block comments that open (or continue) at the start of a line and
 * close on it, so code after them is still scanned. Columns stay the same.
 */
function blankLeadingComments(line: string, language: FileContext["language"]): string {
  if (language === "python" || language === "dockerfile" || language === "yaml" || language === "shell") return line;
  const comments = /^\s*(?:\*\/|(?:\/\*|\*).*?\*\/)(?:\s*\/\*.*?\*\/)*/.exec(line);
  return comments ? " ".repeat(comments[0].length) + line.slice(comments[0].length) : line;
}

interface CodeLine {
  index: number;
  code: string;
  /** Worked out when a rule first asks. */
  isPureLiteral?: boolean;
}
let lastRead: { ctx: FileContext; lines: CodeLine[] } | undefined;

/** The lines that hold code. Kept for the file at hand, because every line rule asks for the same ones. */
function codeLinesOf(ctx: FileContext): CodeLine[] {
  if (lastRead?.ctx === ctx) return lastRead.lines;
  const lines: CodeLine[] = [];
  ctx.lines.forEach((line, index) => {
    const code = blankLeadingComments(line, ctx.language);
    if (isCommentLine(code, ctx.language) || isRegexLiteralLine(code)) return;
    lines.push({ index, code });
  });
  lastRead = { ctx, lines };
  return lines;
}

export function collectLineMatches(
  ctx: FileContext,
  rule: Omit<AuditRule, "evaluate">,
  pattern: RegExp,
  message: string,
  extraGuard?: (line: string, index: number, ctx: FileContext) => boolean,
  options?: { allowPureLiteralLines?: boolean }
): Finding[] {
  const findings: Finding[] = [];
  for (const line of codeLinesOf(ctx)) {
    const { index: i, code } = line;
    if (!options?.allowPureLiteralLines && (line.isPureLiteral ??= isPureStringLiteralLine(code, ctx.language))) continue;
    const rawLine = ctx.lines[i];
    const match = pattern.exec(code);
    if (!match) continue;
    if (extraGuard && !extraGuard(code, i, ctx)) continue;
    findings.push({
      ruleId: rule.id,
      title: rule.title,
      category: rule.category,
      severity: rule.severity,
      cwe: rule.cwe,
      standards: rule.standards,
      file: ctx.relativePath,
      line: i + 1,
      column: (match.index ?? 0) + 1,
      snippet: rawLine.trim().slice(0, 180),
      message,
      remediation: rule.remediation
    });
  }
  return findings;
}

/** Electron turned contextIsolation on by default in version 12. */
const ISOLATED_BY_DEFAULT_SINCE = 12;

/**
 * Whether the preferences object holding this property certainly keeps context
 * isolation on: set to true in it, or left out with an Electron version that
 * defaults to it. A spread, computed key or unresolved value means unknown.
 */
function isContextIsolated(ctx: FileContext, property: ts.PropertyAssignment, boolConsts: Map<string, boolean>): boolean {
  let explicit = false;
  for (const other of property.parent.properties) {
    if (!other.name || ts.isComputedPropertyName(other.name)) return false;
    if (getPropertyName(other.name) !== "contextIsolation") continue;
    if (!ts.isPropertyAssignment(other) || resolveBooleanExpr(other.initializer, boolConsts) !== true) return false;
    explicit = true;
  }
  return explicit || (lowestElectronMajor(ctx) ?? 0) >= ISOLATED_BY_DEFAULT_SINCE;
}

export const electronRules: AuditRule[] = [
  {
    id: "EL-001",
    title: "Insecure Electron Node Integration or Disabled Context Isolation",
    category: "electron",
    severity: "critical",
    cwe: "CWE-94",
    standards: ["Electron-Checklist-2", "Electron-Checklist-3", "OWASP-ASI05"],
    languages: ["javascript", "typescript"],
    description:
      "Uses TypeScript AST inspection to detect Electron BrowserWindow/WebPreferences enabling nodeIntegration or disabling contextIsolation.",
    remediation:
      "Set `nodeIntegration: false`, `contextIsolation: true`, and `sandbox: true`, exposing only narrow, validated APIs via `contextBridge.exposeInMainWorld`.",
    evaluate(ctx) {
      if (!ctx.ast) return [];
      const findings: Finding[] = [];
      const boolConsts = collectBooleanConstants(ctx.ast);
      visitAst(ctx.ast, (node) => {
        if (!ts.isPropertyAssignment(node)) return;
        const propName = getPropertyName(node.name);
        const resolved = resolveBooleanExpr(node.initializer, boolConsts);
        if (propName === "nodeIntegration" && resolved === true && isContextIsolated(ctx, node, boolConsts)) {
          findings.push({
            ...createAstFinding(
              ctx,
              this,
              node,
              "Electron renderer requests Node.js integration. Context isolation is on here, so page scripts do not get Node.js APIs, but the setting also turns off Chromium's renderer sandbox by default, and page scripts would get full Node.js access if isolation were ever switched off."
            ),
            severity: "medium"
          });
        } else if (
          (propName === "nodeIntegration" && resolved === true) ||
          (propName === "contextIsolation" && resolved === false)
        ) {
          findings.push(
            createAstFinding(
              ctx,
              this,
              node,
              "Electron renderer has Node.js integration enabled or contextIsolation disabled, allowing XSS or prompt-injected HTML to escalate to OS command execution."
            )
          );
        }
      });
      return findings;
    }
  },
  {
    id: "EL-002",
    title: "Disabled Electron Web Security or Renderer Sandbox",
    category: "electron",
    severity: "high",
    cwe: "CWE-346",
    standards: ["Electron-Checklist-4", "Electron-Checklist-5"],
    languages: ["javascript", "typescript"],
    description:
      "Uses TypeScript AST inspection to detect Electron BrowserWindow configurations with webSecurity: false or sandbox: false.",
    remediation:
      "Remove `webSecurity: false` and keep `sandbox: true` enabled so the renderer process runs within Chromium's OS sandbox and enforces Same-Origin Policy.",
    evaluate(ctx) {
      if (!ctx.ast) return [];
      const findings: Finding[] = [];
      const boolConsts = collectBooleanConstants(ctx.ast);
      visitAst(ctx.ast, (node) => {
        if (!ts.isPropertyAssignment(node)) return;
        const propName = getPropertyName(node.name);
        const resolved = resolveBooleanExpr(node.initializer, boolConsts);
        if ((propName === "webSecurity" || propName === "sandbox") && resolved === false) {
          findings.push(
            createAstFinding(
              ctx,
              this,
              node,
              "Electron webSecurity or OS-level renderer sandbox is explicitly disabled."
            )
          );
        }
      });
      return findings;
    }
  },
  {
    id: "EL-003",
    title: "Insecure TLS Validation or Mixed Content Allowed",
    category: "electron",
    severity: "high",
    cwe: "CWE-295",
    standards: ["Electron-Checklist-1", "Electron-Checklist-8"],
    languages: ["javascript", "typescript"],
    description:
      "Detects disabling TLS certificate verification or permitting insecure HTTP content inside HTTPS Electron views, resolving intra-file boolean constants for `allowRunningInsecureContent` like EL-001/EL-002.",
    remediation:
      "Never globally bypass TLS certificate errors or set NODE_TLS_REJECT_UNAUTHORIZED='0'. Pin or trust specific enterprise CA certificates instead.",
    evaluate(ctx) {
      const findings: Finding[] = [];
      if (ctx.ast) {
        const boolConsts = collectBooleanConstants(ctx.ast);
        visitAst(ctx.ast, (node) => {
          if (ts.isPropertyAssignment(node)) {
            const propName = getPropertyName(node.name);
            if (
              propName === "allowRunningInsecureContent" &&
              resolveBooleanExpr(node.initializer, boolConsts) === true
            ) {
              findings.push(
                createAstFinding(
                  ctx,
                  this,
                  node,
                  "Electron allows running insecure HTTP content inside HTTPS views (`allowRunningInsecureContent` resolves to `true`)."
                )
              );
            }
          }
        });
      }
      const patterns = [
        /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']/,
        /appendSwitch\s*\(\s*["']ignore-certificate-errors["']/,
        /setCertificateVerifyProc\s*\([^)]{0,500}=>\s*callback\s*\(\s*0\s*\)/
      ];
      for (const pattern of patterns) {
        findings.push(
          ...collectLineMatches(
            ctx,
            this,
            pattern,
            "TLS certificate validation is bypassed, exposing API keys and model traffic to MITM interception."
          )
        );
      }
      return findings;
    }
  },
  {
    id: "EL-004",
    title: "Unvalidated External URL Passed to Electron shell.openExternal",
    category: "electron",
    severity: "high",
    cwe: "CWE-78",
    standards: ["Electron-Checklist-14", "OWASP-ASI02"],
    languages: ["javascript", "typescript"],
    description:
      "Detects calls to shell.openExternal() with dynamic arguments where no explicit http/https protocol allowlist is visible nearby. A helper such as `isSafeExternalUrl(url)` counts when its body, in the same file, limits the protocol; one that is imported is reported, because its check cannot be seen.",
    remediation:
      "Parse the URL with `new URL(input)` and strictly allow only `https:` (or `http:`) before calling `shell.openExternal()`, rejecting `file:`, `smb:`, `ms-msdt:`, etc.",
    evaluate(ctx) {
      return collectLineMatches(
        ctx,
        this,
        /\bshell\.openExternal\s*\(\s*(?!["']https?:\/\/)[^)]{1,500}\)/,
        "Dynamic argument passed to `shell.openExternal()` without visible protocol allowlist validation.",
        (_line, idx, context) => {
          if (opensCheckedUrls(context.ast, idx)) return false;
          const windowStart = Math.max(0, idx - 6);
          const nearby = context.lines.slice(windowStart, idx + 1).join("\n");
          return !/\.protocol\s*(?:===|!==|==)|startsWith\s*\(\s*["']https?:\/\/|parseAllowedExternalUrl|safeOpenExternal|SAFE_LINK/i.test(
            nearby
          );
        }
      );
    }
  },
  {
    id: "EL-005",
    title: "Unsanitized HTML Injection in AI Output Renderer",
    category: "electron",
    severity: "medium",
    cwe: "CWE-79",
    standards: ["Electron-Checklist-7", "OWASP-ASI01"],
    languages: ["javascript", "typescript", "html"],
    description:
      "Detects direct HTML sink usage (innerHTML, dangerouslySetInnerHTML, v-html) without visible DOMPurify/sanitization.",
    remediation:
      "Render LLM/Markdown output through a strict sanitizer (e.g., DOMPurify with safe allowlists) or safe text nodes rather than raw HTML sinks.",
    evaluate(ctx) {
      return collectLineMatches(
        ctx,
        this,
        /(?:\.innerHTML\s*=|dangerouslySetInnerHTML\s*=|\bv-html\s*=)/,
        "Raw HTML rendering sink detected without visible sanitization; untrusted LLM or web content may trigger XSS in the desktop renderer.",
        (line, idx, context) => {
          const windowStart = Math.max(0, idx - 3);
          const nearby = context.lines.slice(windowStart, idx + 1).join("\n");
          return (
            !/DOMPurify\.sanitize|sanitizeHtml|xss\(/i.test(nearby) &&
            !/innerHTML\s*=\s*["']\s*["']/.test(line)
          );
        }
      );
    }
  },
  {
    id: "EL-006",
    title: "Unvalidated shell.openExternal Inside Electron setWindowOpenHandler",
    category: "electron",
    severity: "high",
    cwe: "CWE-78",
    standards: ["Electron-Checklist-14", "OWASP-ASI02"],
    languages: ["javascript", "typescript"],
    description:
      "Uses TypeScript AST inspection to detect Electron webContents.setWindowOpenHandler callbacks that call shell.openExternal() without enforcing an explicit http/https protocol allowlist.",
    remediation:
      "Validate `new URL(url).protocol` against an explicit allowlist (`https:`, `http:`, `mailto:`) inside `setWindowOpenHandler` before calling `shell.openExternal()`.",
    evaluate(ctx) {
      if (!ctx.ast) return [];
      const findings: Finding[] = [];
      const sf = ctx.ast;
      // Handlers are often factored out and registered by reference
      // (`setWindowOpenHandler(handler)`), so resolve intra-file callback
      // definitions — function declarations, const arrow/function
      // expressions, and simple aliases — instead of only inspecting
      // inline callbacks. Unresolved (e.g. imported) handlers stay silent.
      const callbackDefs = new Map<string, ts.Node>();
      visitAst(sf, (node) => {
        if (ts.isFunctionDeclaration(node) && node.name) {
          callbackDefs.set(node.name.text, node);
        } else if (
          ts.isVariableDeclaration(node) &&
          ts.isIdentifier(node.name) &&
          node.initializer &&
          (ts.isArrowFunction(node.initializer) ||
            ts.isFunctionExpression(node.initializer) ||
            ts.isIdentifier(node.initializer))
        ) {
          callbackDefs.set(node.name.text, node.initializer);
        }
      });
      const resolveCallback = (arg: ts.Node, seen = new Set<string>()): ts.Node | undefined => {
        if (!ts.isIdentifier(arg)) return arg;
        if (seen.has(arg.text)) return undefined;
        seen.add(arg.text);
        const def = callbackDefs.get(arg.text);
        return def && resolveCallback(def, seen);
      };
      visitAst(sf, (node) => {
        if (!ts.isCallExpression(node)) return;
        const callee = node.expression.getText(sf);
        if (!callee.endsWith("setWindowOpenHandler") || node.arguments.length === 0) return;
        const callback = resolveCallback(node.arguments[0]);
        const callbackText = callback?.getText(sf) ?? "";
        if (!callback || !/\bshell\.openExternal\s*\(/.test(callbackText)) return;
        const hasProtocolGuard =
          /\.protocol\b|allowedProtocols|openSafeExternal|startsWith\s*\(\s*["']https?:\/\//i.test(callbackText);
        if (!hasProtocolGuard && !opensOnlyCheckedUrls(sf, callback)) {
          findings.push(
            createAstFinding(
              ctx,
              this,
              node,
              "`setWindowOpenHandler` invokes `shell.openExternal()` without validating the URL protocol inside the handler callback."
            )
          );
        }
      });
      return findings;
    }
  }
];
