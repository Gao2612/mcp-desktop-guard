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

interface SarifBaselineDoc {
  version?: string;
  runs?: Array<{
    results?: Array<{
      ruleId?: string;
      locations?: Array<{
        physicalLocation?: {
          artifactLocation?: { uri?: string };
          region?: { startLine?: number; snippet?: { text?: string } };
        };
      }>;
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
    findings?: Array<Pick<Finding, "ruleId" | "file" | "snippet" | "line">>;
  } & SarifBaselineDoc;

  const snippetCounts = new Map<string, number>();
  const lineCounts = new Map<string, number>();

  if (Array.isArray(parsed.runs)) {
    // SARIF 2.1.0 baseline format
    for (const run of parsed.runs) {
      for (const r of run.results ?? []) {
        const ruleId = r.ruleId ?? "";
        const phys = r.locations?.[0]?.physicalLocation;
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
  } else {
    // Native mcp-desktop-guard JSON baseline format
    for (const f of parsed.findings ?? []) {
      const key = fingerprintWithSnippet(f.ruleId, f.file, f.snippet);
      snippetCounts.set(key, (snippetCounts.get(key) ?? 0) + 1);
    }
  }

  const remaining: Finding[] = [];
  let suppressedCount = 0;

  for (const f of current.findings) {
    let sKey = fingerprintWithSnippet(f.ruleId, f.file, f.snippet);
    const plain = plainSnippet(f);
    if (plain !== undefined && !snippetCounts.get(sKey)) sKey = fingerprintWithSnippet(f.ruleId, f.file, plain);
    const lKey = fingerprintWithLine(f.ruleId, f.file, f.line);
    const sCount = snippetCounts.get(sKey) ?? 0;
    const lCount = lineCounts.get(lKey) ?? 0;
    if (sCount > 0) {
      snippetCounts.set(sKey, sCount - 1);
      suppressedCount++;
    } else if (lCount > 0) {
      lineCounts.set(lKey, lCount - 1);
      suppressedCount++;
    } else {
      remaining.push(f);
    }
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
