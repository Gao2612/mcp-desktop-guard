import { describeCopies } from "./formatCopies.js";
import { ALL_RULES } from "./rules/index.js";
import { ScanResult, Severity } from "./types.js";

function severityToSarifLevel(severity: Severity): "error" | "warning" | "note" {
  switch (severity) {
    case "critical":
    case "high":
      return "error";
    case "medium":
      return "warning";
    case "low":
      return "note";
  }
}

function describeIgnoreFile(result: ScanResult): string | undefined {
  const status = result.ignoreFile;
  if (!status) return undefined;
  const entries = `${status.ignoreRules} rule entry(ies), ${status.ignoreFiles} file pattern(s)`;
  return status.applied
    ? `.mcp-guard-ignore.json applied (${entries}); suppressed findings are not in this score`
    : `.mcp-guard-ignore.json found in target but NOT applied (${entries}); pass --use-ignore-file if you trust it`;
}

/** Why a result carries no grade, or undefined when it is graded. */
export function describeUngraded(result: ScanResult): string | undefined {
  if (result.summary.grade !== "N/A") return undefined;
  const reasons: string[] = [];
  if (result.summary.totalFilesScanned === 0) reasons.push("no files were scanned");
  const builds = result.skippedFiles.filter((f) => f.reason === "build-output").map((f) => f.file);
  if (builds.length > 0) reasons.push(`build output was not read and its source is not here: ${listSome(builds)} (scan that directory itself to check it)`);
  const skipped = result.skippedFiles.filter((f) => f.sourceCode && f.reason !== "build-output").map((f) => `${f.file} (${f.reason})`);
  if (skipped.length > 0) reasons.push(`source files were skipped: ${listSome(skipped)}`);
  const unread = result.unreadLanguages.map((l) => `${l.language} (${l.files} file${l.files === 1 ? "" : "s"}, e.g. ${l.example})`);
  if (unread.length > 0) reasons.push(`no rule covers source code in ${listSome(unread)}`);
  if (builds.length + skipped.length + unread.length === 0) return reasons.join("; ");
  const pattern = unread.length > 0 ? `, such as --exclude "*${result.unreadLanguages[0].extensions[0]}"` : "";
  return `${reasons.join("; ")}; use --exclude for files you have reviewed another way${pattern}`;
}

function listSome(items: string[], max = 5): string {
  return items.slice(0, max).join(", ") + (items.length > max ? ` and ${items.length - max} more` : "");
}

function formatScore(result: ScanResult): string {
  const { securityScore, grade } = result.summary;
  return securityScore === null ? "Not graded" : `${securityScore}/100 (Grade ${grade})`;
}

function coverageNotes(result: ScanResult): string[] {
  const notes: string[] = [];
  const ungraded = describeUngraded(result);
  if (ungraded) notes.push(`Not graded: ${ungraded}`);
  const data = result.skippedFiles.filter((f) => !f.sourceCode).map((f) => `${f.file} (${f.reason})`);
  if (data.length > 0) notes.push(`Skipped data files: ${listSome(data)}`);
  if (result.skippedBuildDirs.length > 0) {
    notes.push(`Skipped build output: ${listSome(result.skippedBuildDirs)}; scan a directory directly to include it`);
  }
  return notes;
}

export function formatConsole(result: ScanResult): string {
  const lines: string[] = [];
  lines.push(`mcp-desktop-guard v${result.toolVersion}`);
  lines.push(`Target: ${result.targetDir}`);
  lines.push(
    `Scanned ${result.summary.totalFilesScanned} file(s) | Score: ${formatScore(result)} | Findings: ${result.summary.totalFindings} ` +
      `(critical: ${result.summary.bySeverity.critical}, high: ${result.summary.bySeverity.high}, ` +
      `medium: ${result.summary.bySeverity.medium}, low: ${result.summary.bySeverity.low})`
  );
  const ignoreNote = describeIgnoreFile(result);
  if (ignoreNote) lines.push(`Ignore file: ${ignoreNote}`);
  lines.push(...coverageNotes(result));
  lines.push("");

  if (result.findings.length === 0) {
    lines.push(result.summary.grade === "N/A" ? "No findings in the files that were read." : "No findings detected.");
    return lines.join("\n");
  }

  for (const f of result.findings) {
    const stds = f.standards.length > 0 ? ` | ${f.standards.join(", ")}` : "";
    const conf = f.confidence ? ` | confidence: ${f.confidence}` : "";
    lines.push(`[${f.severity.toUpperCase()}] ${f.ruleId} (${f.cwe}${stds}${conf}) - ${f.title}`);
    lines.push(`  Location: ${f.file}:${f.line}:${f.column}`);
    if (f.taintPath && f.taintPath.length > 0) {
      lines.push(`  Taint:    ${f.taintPath.join(" -> ")}`);
    }
    if (f.llmTriage) {
      lines.push(
        `  LLM:      ${f.llmTriage.verdict} (${f.llmTriage.confidence}, ${f.llmTriage.provider}/${f.llmTriage.model}) - ${f.llmTriage.rationale}`
      );
    }
    lines.push(`  Code:     ${f.snippet}`);
    lines.push(`  Detail:   ${f.message}${describeCopies(f)}`);
    lines.push(`  Fix:      ${f.remediation}`);
    lines.push("");
  }

  return lines.join("\n");
}

export function formatMarkdown(result: ScanResult): string {
  const lines: string[] = [];
  lines.push(`# Security Audit Report — mcp-desktop-guard v${result.toolVersion}`);
  lines.push("");
  lines.push(`- **Target**: \`${result.targetDir}\``);
  lines.push(`- **Timestamp**: ${result.timestamp}`);
  lines.push(`- **Files Scanned**: ${result.summary.totalFilesScanned}`);
  lines.push(`- **Security Score**: **${formatScore(result)}**`);
  lines.push(`- **Total Findings**: ${result.summary.totalFindings}`);
  const ignoreNote = describeIgnoreFile(result);
  if (ignoreNote) lines.push(`- **Ignore File**: ${ignoreNote}`);
  lines.push(...coverageNotes(result).map((note) => `- **Coverage**: ${note}`));
  lines.push("");
  lines.push("## Summary");
  lines.push("");
  lines.push("| Severity | Count |");
  lines.push("| :--- | ---: |");
  lines.push(`| Critical | ${result.summary.bySeverity.critical} |`);
  lines.push(`| High | ${result.summary.bySeverity.high} |`);
  lines.push(`| Medium | ${result.summary.bySeverity.medium} |`);
  lines.push(`| Low | ${result.summary.bySeverity.low} |`);
  lines.push("");

  if (result.findings.length === 0) {
    lines.push(
      result.summary.grade === "N/A"
        ? "No static security findings in the files that were read."
        : "No static security findings detected."
    );
    return lines.join("\n");
  }

  lines.push("## Findings");
  lines.push("");
  lines.push("| Severity | Rule | Standards | Location | Summary |");
  lines.push("| :--- | :--- | :--- | :--- | :--- |");
  for (const f of result.findings) {
    const safeTitle = f.title.replace(/\|/g, "\\|");
    const stds = [f.cwe, ...f.standards].join(", ");
    lines.push(`| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | ${stds} | \`${f.file}:${f.line}\` | ${safeTitle} |`);
  }
  lines.push("");

  lines.push("## Remediation Details");
  lines.push("");
  for (const f of result.findings) {
    lines.push(`### ${f.ruleId} — ${f.title} (\`${f.file}:${f.line}\`)`);
    lines.push(
      `- **Severity**: ${f.severity.toUpperCase()} | **Category**: ${f.category} | **Standards**: ${[f.cwe, ...f.standards].join(", ")}`
    );
    lines.push(`- **Finding**: ${f.message}${describeCopies(f)}`);
    lines.push(`- **Snippet**: \`${f.snippet.replace(/`/g, "\\`")}\``);
    if (f.llmTriage) {
      lines.push(
        `- **LLM Triage**: \`${f.llmTriage.verdict}\` (${f.llmTriage.confidence}, \`${f.llmTriage.provider}/${f.llmTriage.model}\`) — ${f.llmTriage.rationale}`
      );
    }
    lines.push(`- **Remediation**: ${f.remediation}`);
    lines.push("");
  }

  return lines.join("\n");
}

export function formatJson(result: ScanResult): string {
  return JSON.stringify(result, null, 2);
}

export function formatSarif(result: ScanResult): string {
  const sarifRules = ALL_RULES.map((r) => ({
    id: r.id,
    name: r.title,
    shortDescription: { text: r.title },
    fullDescription: { text: r.description },
    help: { text: r.remediation },
    properties: {
      category: r.category,
      cwe: r.cwe,
      severity: r.severity,
      tags: ["security", r.category, r.cwe, ...r.standards]
    }
  }));

  const seenRuleIds = new Set(sarifRules.map((r) => r.id));
  for (const f of result.findings) {
    if (seenRuleIds.has(f.ruleId)) continue;
    seenRuleIds.add(f.ruleId);
    sarifRules.push({
      id: f.ruleId,
      name: f.title,
      shortDescription: { text: f.title },
      fullDescription: { text: f.message },
      help: { text: f.remediation },
      properties: {
        category: f.category,
        cwe: f.cwe,
        severity: f.severity,
        tags: ["security", f.category, f.cwe, ...f.standards]
      }
    });
  }

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        properties: {
          filesScanned: result.summary.totalFilesScanned,
          grade: result.summary.grade,
          skippedFiles: result.skippedFiles,
          unreadLanguages: result.unreadLanguages,
          skippedBuildDirs: result.skippedBuildDirs,
          ignoreFile: result.ignoreFile
        },
        tool: {
          driver: {
            name: "mcp-desktop-guard",
            version: result.toolVersion,
            informationUri: "https://github.com/Gao2612/mcp-desktop-guard",
            rules: sarifRules
          }
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: severityToSarifLevel(f.severity),
          message: { text: `${f.message}${describeCopies(f)} Remediation: ${f.remediation}` },
          properties: f.llmTriage ? { llmTriage: f.llmTriage } : undefined,
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: {
                  startLine: f.line,
                  startColumn: f.column
                }
              }
            }
          ],
          relatedLocations: f.alsoAt?.map(({ file, line }) => ({ physicalLocation: { artifactLocation: { uri: file }, region: { startLine: line } } }))
        }))
      }
    ]
  };
  return JSON.stringify(sarif, null, 2);
}
