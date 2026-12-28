import fs from "node:fs";
import path from "node:path";
import { Finding, ScanResult } from "./types.js";

function suggestLineFix(ruleId: string, line: string): string | null {
  switch (ruleId) {
    case "EL-001":
      if (/\bnodeIntegration\s*:\s*true\b/.test(line)) {
        return line.replace(/\bnodeIntegration\s*:\s*true\b/, "nodeIntegration: false");
      }
      if (/\bcontextIsolation\s*:\s*false\b/.test(line)) {
        return line.replace(/\bcontextIsolation\s*:\s*false\b/, "contextIsolation: true");
      }
      return null;
    case "EL-002":
      if (/\bwebSecurity\s*:\s*false\b/.test(line)) {
        return line.replace(/\bwebSecurity\s*:\s*false\b/, "webSecurity: true");
      }
      if (/\bsandbox\s*:\s*false\b/.test(line)) {
        return line.replace(/\bsandbox\s*:\s*false\b/, "sandbox: true");
      }
      return null;
    case "EL-003":
      if (/\ballowRunningInsecureContent\s*:\s*true\b/.test(line)) {
        return line.replace(/\ballowRunningInsecureContent\s*:\s*true\b/, "allowRunningInsecureContent: false");
      }
      return null;
    case "MCP-007":
      if (/(["']?(?:autoApprove|alwaysAllow|allowedTools)["']?\s*:\s*)\[\s*["']\*["']\s*\]/.test(line)) {
        return line.replace(/(["']?(?:autoApprove|alwaysAllow|allowedTools)["']?\s*:\s*)\[\s*["']\*["']\s*\]/, "$1[]");
      }
      return null;
    default:
      return null;
  }
}

/**
 * Generates a read-only Unified Diff patch (`git apply` compatible) for high-certainty
 * deterministic remediation rules (EL-001, EL-002, EL-003, MCP-007) without mutating disk files.
 */
export function generateAutofixDiff(result: ScanResult): { patch: string; fixCount: number } {
  const byFile = new Map<string, Finding[]>();
  for (const f of result.findings) {
    for (const place of [f, ...(f.alsoAt ?? [])]) {
      const arr = byFile.get(place.file) ?? [];
      arr.push({ ...f, file: place.file, line: place.line });
      byFile.set(place.file, arr);
    }
  }

  const diffChunks: string[] = [];
  let fixCount = 0;

  for (const [relFile, findings] of byFile.entries()) {
    const absPath = path.resolve(result.targetDir, relFile);
    if (!fs.existsSync(absPath)) continue;
    const origLines = fs.readFileSync(absPath, "utf8").split(/\r?\n/);
    const edits = new Map<number, string>();

    for (const f of findings) {
      const idx = f.line - 1;
      if (idx < 0 || idx >= origLines.length) continue;
      const baseLine = edits.get(idx) ?? origLines[idx];
      const fixed = suggestLineFix(f.ruleId, baseLine);
      if (fixed !== null && fixed !== baseLine) {
        edits.set(idx, fixed);
      }
    }

    if (edits.size === 0) continue;

    diffChunks.push(`--- a/${relFile}`);
    diffChunks.push(`+++ b/${relFile}`);
    const sortedIndices = [...edits.keys()].sort((a, b) => a - b);
    for (const idx of sortedIndices) {
      fixCount++;
      const lineNo = idx + 1;
      diffChunks.push(`@@ -${lineNo},1 +${lineNo},1 @@`);
      diffChunks.push(`-${origLines[idx]}`);
      diffChunks.push(`+${edits.get(idx)!}`);
    }
  }

  return {
    patch: diffChunks.join("\n") + (diffChunks.length > 0 ? "\n" : ""),
    fixCount
  };
}
