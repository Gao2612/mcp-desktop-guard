import { AuditRule, FileContext, Finding } from "../types.js";

function isCommentLine(line: string, language: FileContext["language"]): boolean {
  const trimmed = line.trim();
  if (language === "python") {
    return trimmed.startsWith("#");
  }
  return (
    trimmed.startsWith("//") ||
    trimmed.startsWith("/*") ||
    trimmed.startsWith("*") ||
    trimmed.startsWith("<!--")
  );
}

function isPureLiteralLine(line: string): boolean {
  const trimmed = line.trim();
  // Pure quoted string line (e.g., descriptions, help text, i18n copy)
  if (/^["'`].*["'`],?;?$/.test(trimmed) && !/^\s*(?:const|let|var|return)\b/.test(trimmed)) {
    return true;
  }
  // Pure RegExp literal line (e.g., rule pattern tables)
  if (/^\/.*\/[gimsuy]*,?$/.test(trimmed)) {
    return true;
  }
  return false;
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
  for (let i = 0; i < ctx.lines.length; i++) {
    const rawLine = ctx.lines[i];
    if (isCommentLine(rawLine, ctx.language)) continue;
    if (!options?.allowPureLiteralLines && isPureLiteralLine(rawLine)) continue;
    const match = pattern.exec(rawLine);
    if (!match) continue;
    if (extraGuard && !extraGuard(rawLine, i, ctx)) continue;
    findings.push({
      ruleId: rule.id,
      title: rule.title,
      category: rule.category,
      severity: rule.severity,
      cwe: rule.cwe,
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

export const electronRules: AuditRule[] = [
  {
    id: "EL-001",
    title: "Insecure Electron Node Integration or Disabled Context Isolation",
    category: "electron",
    severity: "critical",
    cwe: "CWE-94",
    languages: ["javascript", "typescript"],
    description:
      "Detects Electron BrowserWindow/WebPreferences enabling nodeIntegration or disabling contextIsolation.",
    remediation:
      "Set `nodeIntegration: false`, `contextIsolation: true`, and `sandbox: true`, exposing only narrow, validated APIs via `contextBridge.exposeInMainWorld`.",
    evaluate(ctx) {
      return collectLineMatches(
        ctx,
        this,
        /\b(?:nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false)\b/,
        "Electron renderer has Node.js integration enabled or contextIsolation disabled, allowing XSS or prompt-injected HTML to escalate to OS command execution."
      );
    }
  },
  {
    id: "EL-002",
    title: "Disabled Electron Web Security or Renderer Sandbox",
    category: "electron",
    severity: "high",
    cwe: "CWE-346",
    languages: ["javascript", "typescript"],
    description:
      "Detects Electron BrowserWindow configurations with webSecurity: false or sandbox: false.",
    remediation:
      "Remove `webSecurity: false` and keep `sandbox: true` enabled so the renderer process runs within Chromium's OS sandbox and enforces Same-Origin Policy.",
    evaluate(ctx) {
      return collectLineMatches(
        ctx,
        this,
        /\b(?:webSecurity\s*:\s*false|sandbox\s*:\s*false)\b/,
        "Electron webSecurity or OS-level renderer sandbox is explicitly disabled."
      );
    }
  },
  {
    id: "EL-003",
    title: "Insecure TLS Validation or Mixed Content Allowed",
    category: "electron",
    severity: "high",
    cwe: "CWE-295",
    languages: ["javascript", "typescript"],
    description:
      "Detects disabling TLS certificate verification or permitting insecure HTTP content inside HTTPS Electron views.",
    remediation:
      "Never globally bypass TLS certificate errors or set NODE_TLS_REJECT_UNAUTHORIZED='0'. Pin or trust specific enterprise CA certificates instead.",
    evaluate(ctx) {
      const patterns = [
        /\ballowRunningInsecureContent\s*:\s*true\b/,
        /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']/,
        /ignore-certificate-errors/,
        /setCertificateVerifyProc\s*\([^)]*=>\s*callback\s*\(\s*0\s*\)/
      ];
      const findings: Finding[] = [];
      for (const pattern of patterns) {
        findings.push(
          ...collectLineMatches(
            ctx,
            this,
            pattern,
            "TLS certificate validation or mixed-content protection is weakened, exposing API keys and model traffic to MITM interception."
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
    languages: ["javascript", "typescript"],
    description:
      "Detects calls to shell.openExternal() with dynamic arguments where no explicit http/https protocol allowlist is visible nearby.",
    remediation:
      "Parse the URL with `new URL(input)` and strictly allow only `https:` (or `http:`) before calling `shell.openExternal()`, rejecting `file:`, `smb:`, `ms-msdt:`, etc.",
    evaluate(ctx) {
      return collectLineMatches(
        ctx,
        this,
        /\bshell\.openExternal\s*\(\s*(?!["']https?:\/\/)[^)]+\)/,
        "Dynamic argument passed to `shell.openExternal()` without visible protocol allowlist validation.",
        (_line, idx, context) => {
          const windowStart = Math.max(0, idx - 6);
          const nearby = context.lines.slice(windowStart, idx + 1).join("\n");
          return !/\.protocol\s*(?:===|!==|==)|startsWith\s*\(\s*["']https?:\/\//.test(nearby);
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
          return !/DOMPurify\.sanitize|sanitizeHtml|xss\(/i.test(nearby) && !/innerHTML\s*=\s*["']\s*["']/.test(line);
        }
      );
    }
  }
];
