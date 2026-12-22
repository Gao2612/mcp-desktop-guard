import path from "node:path";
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

function findLine(lines: string[], pattern: RegExp): number {
  for (let i = 0; i < lines.length; i++) {
    if (pattern.test(lines[i])) return i + 1;
  }
  return 1;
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
      const findings: Finding[] = [];

      if (/"dangerousRemoteDomainIpcAccess"\s*:\s*\[/.test(ctx.content)) {
        const line = findLine(ctx.lines, /"dangerousRemoteDomainIpcAccess"/);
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

      if (
        /"shell"\s*:\s*\{[^}]*"scope"\s*:\s*true/s.test(ctx.content) ||
        /"shell:allow-execute"\s*(?:,|\])/.test(ctx.content)
      ) {
        const line = findLine(ctx.lines, /"shell:allow-execute"|"scope"\s*:\s*true/);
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
      const broadMatch = /"(?:allow|scope)"\s*:\s*\[[^\]]*"(?:\*\*|\/\*\*|\$HOME\/\*\*|\$ROOT\/\*\*)"/s.exec(
        ctx.content
      );
      if (!broadMatch) return [];
      const line = findLine(ctx.lines, /"(?:\*\*|\/\*\*|\$HOME\/\*\*|\$ROOT\/\*\*)"/);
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
