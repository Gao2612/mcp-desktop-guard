import fs from "node:fs";
import path from "node:path";
import { plainSnippet } from "./hiddenCode.js";
import { recalculateSummary } from "./scanner.js";
import { Finding, ScanResult } from "./types.js";

function fingerprintWithSnippet(ruleId: string, file: string, snippet: string): string {
  return `${ruleId}|${file.replace(/\\/g, "/")}|${snippet.trim()}`;
}

function fingerprintWithLine(ruleId: string, file: string, line: number): string {
  return `${ruleId}|${file.replace(/\\/g, "/")}|L${line}`;
}

interface SarifLocation {
  physicalLocation?: {
    artifactLocation?: { uri?: string };
    region?: { startLine?: number; snippet?: { text?: string } };
  };
}

interface SarifBaselineDoc {
  version?: string;
  runs?: Array<{
    results?: Array<{
      ruleId?: string;
      locations?: SarifLocation[];
      relatedLocations?: SarifLocation[];
    }>;
  }>;
}

/**
 * Filters a ScanResult against a previously exported JSON report (`--format json`)
 * OR a SARIF 2.1.0 report (`--format sarif`), keeping only newly introduced findings
 * for incremental CI adoption ("New Code" gate).
 */
export function filterBaselineFindings(
  current: ScanResult,
  baselinePath: string
): { result: ScanResult; suppressedCount: number } {
  const resolved = path.resolve(baselinePath);
  const raw = fs.readFileSync(resolved, "utf8");
  const parsed = JSON.parse(raw) as {
    findings?: Array<Pick<Finding, "ruleId" | "file" | "snippet" | "line" | "alsoAt">>;
  } & SarifBaselineDoc;

  const snippetCounts = new Map<string, number>();
  const lineCounts = new Map<string, number>();

  if (Array.isArray(parsed.runs)) {
    // SARIF 2.1.0 baseline format
    for (const run of parsed.runs) {
      for (const r of run.results ?? []) {
        const ruleId = r.ruleId ?? "";
        for (const place of [r.locations?.[0], ...(r.relatedLocations ?? [])]) {
          const phys = place?.physicalLocation;
          const uri = phys?.artifactLocation?.uri ?? "";
          const snippet = phys?.region?.snippet?.text;
          const startLine = phys?.region?.startLine;
          if (ruleId && uri) {
            if (snippet) {
              const k = fingerprintWithSnippet(ruleId, uri, snippet);
              snippetCounts.set(k, (snippetCounts.get(k) ?? 0) + 1);
            } else if (typeof startLine === "number") {
              const k = fingerprintWithLine(ruleId, uri, startLine);
              lineCounts.set(k, (lineCounts.get(k) ?? 0) + 1);
            }
          }
        }
      }
    }
  } else {
    // Native mcp-desktop-guard JSON baseline format
    for (const f of parsed.findings ?? []) {
      for (const { file } of [f, ...(f.alsoAt ?? [])]) {
        const key = fingerprintWithSnippet(f.ruleId, file, f.snippet);
        snippetCounts.set(key, (snippetCounts.get(key) ?? 0) + 1);
      }
    }
  }

  const remaining: Finding[] = [];
  let suppressedCount = 0;

  const isKnown = (f: Finding, file: string, line: number): boolean => {
    let sKey = fingerprintWithSnippet(f.ruleId, file, f.snippet);
    const plain = plainSnippet(f);
    if (plain !== undefined && !snippetCounts.get(sKey)) sKey = fingerprintWithSnippet(f.ruleId, file, plain);
    const lKey = fingerprintWithLine(f.ruleId, file, line);
    for (const [counts, key] of [[snippetCounts, sKey], [lineCounts, lKey]] as const) {
      const count = counts.get(key) ?? 0;
      if (count === 0) continue;
      counts.set(key, count - 1);
      return true;
    }
    return false;
  };

  for (const f of current.findings) {
    // Of the same code in two module formats, one can be new.
    const [first, ...others] = [{ file: f.file, line: f.line }, ...(f.alsoAt ?? [])].filter(({ file, line }) => !isKnown(f, file, line));
    if (!first) suppressedCount++;
    else if (!f.alsoAt) remaining.push(f);
    else remaining.push({ ...f, ...first, alsoAt: others.length > 0 ? others : undefined });
  }

  return {
    result: {
      ...current,
      findings: remaining,
      summary: recalculateSummary(current.summary.totalFilesScanned, remaining, current.summary.grade !== "N/A")
    },
    suppressedCount
  };
}
