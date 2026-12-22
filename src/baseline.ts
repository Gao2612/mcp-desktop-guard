import fs from "node:fs";
import path from "node:path";
import { recalculateSummary } from "./scanner.js";
import { Finding, ScanResult } from "./types.js";

function fingerprintFinding(f: Pick<Finding, "ruleId" | "file" | "snippet">): string {
  return `${f.ruleId}|${f.file.replace(/\\/g, "/")}|${f.snippet.trim()}`;
}

/**
 * Filters a ScanResult against a previously exported JSON report (`--format json`),
 * keeping only newly introduced findings for incremental CI adoption ("New Code" gate).
 */
export function filterBaselineFindings(
  current: ScanResult,
  baselineJsonPath: string
): { result: ScanResult; suppressedCount: number } {
  const resolved = path.resolve(baselineJsonPath);
  const raw = fs.readFileSync(resolved, "utf8");
  const prev = JSON.parse(raw) as { findings?: Array<Pick<Finding, "ruleId" | "file" | "snippet">> };
  const baselineCounts = new Map<string, number>();

  for (const f of prev.findings ?? []) {
    const key = fingerprintFinding(f);
    baselineCounts.set(key, (baselineCounts.get(key) ?? 0) + 1);
  }

  const remaining: Finding[] = [];
  let suppressedCount = 0;

  for (const f of current.findings) {
    const key = fingerprintFinding(f);
    const count = baselineCounts.get(key) ?? 0;
    if (count > 0) {
      baselineCounts.set(key, count - 1);
      suppressedCount++;
    } else {
      remaining.push(f);
    }
  }

  return {
    result: {
      ...current,
      findings: remaining,
      summary: recalculateSummary(current.summary.totalFilesScanned, remaining)
    },
    suppressedCount
  };
}
