import fs from "node:fs";
import path from "node:path";
import { collectLineMatches } from "./rules/electron.js";
import { AuditRule, RuleCategory, Severity, SupportedLanguage } from "./types.js";

export interface CustomRuleDefinition {
  id: string;
  title: string;
  category?: RuleCategory;
  severity: Severity;
  cwe?: string;
  standards?: string[];
  languages?: SupportedLanguage[];
  pattern: string;
  flags?: string;
  message?: string;
  remediation?: string;
  allowPureLiteralLines?: boolean;
}

/**
 * Loads a JSON custom rule pack (`--rules custom-rules.json`) so teams can enforce
 * internal security policies without modifying mcp-desktop-guard source code.
 */
export function loadCustomRules(rulesFilePath: string): AuditRule[] {
  const resolved = path.resolve(rulesFilePath);
  const raw = fs.readFileSync(resolved, "utf8");
  const parsed = JSON.parse(raw) as CustomRuleDefinition[] | { rules?: CustomRuleDefinition[] };
  const defs = Array.isArray(parsed) ? parsed : Array.isArray(parsed.rules) ? parsed.rules : [];

  return defs.map((def): AuditRule => {
    const regex = new RegExp(def.pattern, def.flags ?? "");
    const message = def.message ?? `Matched custom rule ${def.id}: ${def.title}`;
    return {
      id: def.id,
      title: def.title,
      category: def.category ?? "mcp",
      severity: def.severity,
      cwe: def.cwe ?? "CWE-693",
      standards: def.standards ?? ["CUSTOM"],
      languages: def.languages ?? ["javascript", "typescript", "python", "go", "json", "markdown"],
      description: def.title,
      remediation: def.remediation ?? "Review and remediate according to your team's custom security policy.",
      evaluate(ctx) {
        return collectLineMatches(ctx, this, regex, message, undefined, {
          allowPureLiteralLines: def.allowPureLiteralLines
        });
      }
    };
  });
}
