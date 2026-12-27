import path from "node:path";
import { toStrictJson } from "../json5.js";
import { splitLines } from "../readSource.js";
import { AuditRule, FileContext, Finding } from "../types.js";

function isTauriConfigFile(ctx: FileContext): boolean {
  const base = path.basename(ctx.relativePath).toLowerCase();
  const norm = ctx.relativePath.replace(/\\/g, "/").toLowerCase();
  return (
    base === "tauri.conf.json" ||
    base === "tauri.conf.json5" ||
    norm.includes("/capabilities/") ||
    norm.startsWith("capabilities/")
  );
}

/** Tauri also accepts JSON5: comments, unquoted or single-quoted keys, trailing commas. */
function readAsStrictJson(ctx: FileContext): FileContext {
  const content = toStrictJson(ctx.content);
  return { ...ctx, content, lines: splitLines(content, "json") };
}

function findLine(lines: string[], pattern: RegExp): number {
  for (let i = 0; i < lines.length; i++) {
    if (pattern.test(lines[i])) return i + 1;
  }
  return 1;
}

/**
 * Line of the first `shell:allow-execute` grant that is not limited to an empty
 * `allow` list, which permits no command at all. Without strict JSON to read
 * the list from, any mention of the grant counts.
 */
function findShellExecuteGrant(ctx: FileContext): number | undefined {
  const needle = '"shell:allow-execute"';
  const mentions = ctx.lines.flatMap((line, i) => Array<number>(line.split(needle).length - 1).fill(i + 1));
  let seen = 0;
  const visit = (value: unknown, harmless: boolean): number | undefined => {
    if (value === "shell:allow-execute") {
      seen += 1;
      return harmless ? undefined : (mentions[seen - 1] ?? 1);
    }
    if (typeof value !== "object" || value === null) return undefined;
    const allow = Array.isArray(value) ? undefined : (value as Record<string, unknown>).allow;
    const grantsNothing = Array.isArray(allow) && allow.length === 0;
    for (const [key, child] of Object.entries(value)) {
      const line = visit(child, key === "identifier" && grantsNothing);
      if (line !== undefined) return line;
    }
    return undefined;
  };
  try {
    return visit(JSON.parse(ctx.content), false);
  } catch {
    return /"shell:allow-execute"\s*(?:,|\])/.test(ctx.content) ? mentions[0] : undefined;
  }
}

export const tauriRules: AuditRule[] = [
  {
    id: "TAURI-001",
    title: "Insecure Tauri IPC Remote Domain Access or Wildcard Shell Capability",
    category: "config",
    severity: "critical",
    cwe: "CWE-269",
    standards: ["OWASP-ASI02", "OWASP-ASI05"],
    languages: ["json"],
    description:
      "Detects dangerous Tauri desktop AI client configurations: `dangerousRemoteDomainIpcAccess`, wildcard `shell:allow-execute` without command allowlists, or `shell.scope: true`.",
    remediation:
      "Remove `dangerousRemoteDomainIpcAccess` and restrict Tauri shell capabilities to explicit, non-wildcard binary allowlists.",
    evaluate(ctx) {
      if (!isTauriConfigFile(ctx)) return [];
      const config = readAsStrictJson(ctx);
      const findings: Finding[] = [];

      if (/"dangerousRemoteDomainIpcAccess"\s*:\s*\[\s*[^\s\]]/.test(config.content)) {
        const line = findLine(config.lines, /"dangerousRemoteDomainIpcAccess"\s*:/);
        findings.push({
          ruleId: this.id,
          title: this.title,
          category: this.category,
          severity: this.severity,
          cwe: this.cwe,
          standards: this.standards,
          file: ctx.relativePath,
          line,
          column: 1,
          snippet: (ctx.lines[line - 1] ?? "").trim().slice(0, 180),
          message: "Tauri `dangerousRemoteDomainIpcAccess` exposes native desktop IPC commands to remote web origins.",
          remediation: this.remediation
        });
      }

      const executeGrant = findShellExecuteGrant(config);
      if (executeGrant !== undefined || /"shell"\s*:\s*\{[^}]{0,500}"scope"\s*:\s*true/s.test(config.content)) {
        const line = executeGrant ?? findLine(config.lines, /"scope"\s*:\s*true/);
        findings.push({
          ruleId: this.id,
          title: this.title,
          category: this.category,
          severity: this.severity,
          cwe: this.cwe,
          standards: this.standards,
          file: ctx.relativePath,
          line,
          column: 1,
          snippet: (ctx.lines[line - 1] ?? "").trim().slice(0, 180),
          message: "Tauri capability grants unscoped shell execution (`shell:allow-execute` or `shell.scope: true`).",
          remediation: this.remediation
        });
      }

      return findings;
    }
  },
  {
    id: "TAURI-002",
    title: "Overly Broad Tauri Filesystem Capability Scope",
    category: "config",
    severity: "high",
    cwe: "CWE-22",
    standards: ["OWASP-ASI02", "OWASP-ASI03"],
    languages: ["json"],
    description:
      "Detects Tauri desktop client filesystem scopes granting wildcard access to the entire filesystem (`\"**\"`, `\"/**\"`, or `\"$HOME/**\"`).",
    remediation:
      "Scope Tauri filesystem capabilities strictly to `$APPDATA/**` or user-selected workspace directories rather than `**` or `$HOME/**`.",
    evaluate(ctx) {
      if (!isTauriConfigFile(ctx)) return [];
      const config = readAsStrictJson(ctx);
      const broadMatch = /"(?:allow|scope)"\s*:\s*\[[^\]]*"(?:\*\*|\/\*\*|\$HOME\/\*\*|\$ROOT\/\*\*)"/s.exec(
        config.content
      );
      if (!broadMatch) return [];
      const line = findLine(config.lines, /"(?:\*\*|\/\*\*|\$HOME\/\*\*|\$ROOT\/\*\*)"/);
      return [
        {
          ruleId: this.id,
          title: this.title,
          category: this.category,
          severity: this.severity,
          cwe: this.cwe,
          standards: this.standards,
          file: ctx.relativePath,
          line,
          column: 1,
          snippet: (ctx.lines[line - 1] ?? "").trim().slice(0, 180),
          message: "Tauri filesystem capability scope grants broad wildcard access (`**` / `/**` / `$HOME/**`).",
          remediation: this.remediation
        }
      ];
    }
  }
];
