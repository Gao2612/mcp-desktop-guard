import { createHash } from "node:crypto";
import type { AuditRule } from "./types.js";
import { ALL_RULES } from "./rules/index.js";

/**
 * Canonical snapshot of every built-in rule definition.
 *
 * Purpose: a rule must never be quietly weakened. If someone lowers a
 * severity, narrows the languages a rule applies to, rewrites its
 * description/remediation, or edits the matching logic in `evaluate`,
 * the snapshot diff exposes it in review instead of letting it slip
 * through as an innocuous refactor. Intentional changes update the
 * committed snapshot (npm run snapshot:rules) in the same PR, so the
 * weakening is explicit and reviewable.
 */
export interface RuleSnapshotEntry {
  id: string;
  title: string;
  category: string;
  severity: string;
  cwe: string;
  standards: string[];
  languages: string[];
  description: string;
  remediation: string;
  /** SHA-256 of the whitespace-normalized `evaluate` function source. */
  evaluateHash: string;
}

export function hashEvaluateSource(rule: AuditRule): string {
  const normalized = rule.evaluate.toString().replace(/\s+/g, " ").trim();
  return createHash("sha256").update(normalized, "utf8").digest("hex");
}

export function buildRuleSnapshot(rules: AuditRule[] = ALL_RULES): RuleSnapshotEntry[] {
  return rules
    .map((rule) => ({
      id: rule.id,
      title: rule.title,
      category: rule.category,
      severity: rule.severity,
      cwe: rule.cwe,
      standards: [...rule.standards].sort(),
      languages: [...rule.languages].sort(),
      description: rule.description,
      remediation: rule.remediation,
      evaluateHash: hashEvaluateSource(rule)
    }))
    .sort((a, b) => a.id.localeCompare(b.id));
}

/** Human-readable list of differences between two snapshots, one per line. */
export function diffRuleSnapshots(
  before: RuleSnapshotEntry[],
  after: RuleSnapshotEntry[]
): string[] {
  const lines: string[] = [];
  const beforeById = new Map(before.map((entry) => [entry.id, entry]));
  const afterById = new Map(after.map((entry) => [entry.id, entry]));

  for (const entry of after) {
    if (!beforeById.has(entry.id)) lines.push(`${entry.id}: rule added`);
  }
  for (const entry of before) {
    const current = afterById.get(entry.id);
    if (!current) {
      lines.push(`${entry.id}: rule removed`);
      continue;
    }
    const fields = [
      "title",
      "category",
      "severity",
      "cwe",
      "standards",
      "languages",
      "description",
      "remediation",
      "evaluateHash"
    ] as const;
    for (const field of fields) {
      const oldValue = JSON.stringify(entry[field]);
      const newValue = JSON.stringify(current[field]);
      if (oldValue !== newValue) {
        lines.push(`${entry.id} ${field}: ${oldValue} -> ${newValue}`);
      }
    }
  }
  return lines.sort();
}
