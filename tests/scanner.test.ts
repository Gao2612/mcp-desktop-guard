import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";
import { formatMarkdown, formatSarif } from "../src/reporters.js";
import { ALL_RULES } from "../src/rules/index.js";

const REPO_ROOT = path.resolve(process.cwd());
const VULNERABLE_DIR = path.join(REPO_ROOT, "fixtures", "vulnerable");
const SAFE_DIR = path.join(REPO_ROOT, "fixtures", "safe");

test("all 12 built-in rules fire on vulnerable fixtures", () => {
  const result = scanDirectory({ targetDir: VULNERABLE_DIR });
  const firedRuleIds = new Set(result.findings.map((f) => f.ruleId));

  for (const rule of ALL_RULES) {
    assert.ok(
      firedRuleIds.has(rule.id),
      `Expected rule ${rule.id} to trigger on vulnerable fixtures, fired: ${[...firedRuleIds].join(", ")}`
    );
  }
  assert.ok(result.summary.totalFilesScanned >= 3);
  assert.ok(result.summary.bySeverity.critical > 0);
  assert.ok(result.summary.bySeverity.high > 0);
});

test("hardened safe fixtures produce zero false positives", () => {
  const result = scanDirectory({ targetDir: SAFE_DIR });
  assert.equal(
    result.findings.length,
    0,
    `Expected 0 findings on safe fixtures, got: ${JSON.stringify(result.findings, null, 2)}`
  );
});

test("SARIF 2.1.0 reporter produces valid structure", () => {
  const result = scanDirectory({ targetDir: VULNERABLE_DIR });
  const sarifText = formatSarif(result);
  const sarif = JSON.parse(sarifText);

  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "mcp-desktop-guard");
  assert.equal(sarif.runs[0].tool.driver.rules.length, ALL_RULES.length);
  assert.equal(sarif.runs[0].results.length, result.findings.length);
});

test("Markdown reporter includes summary table and remediation details", () => {
  const result = scanDirectory({ targetDir: VULNERABLE_DIR });
  const md = formatMarkdown(result);
  assert.match(md, /# Security Audit Report/);
  assert.match(md, /EL-001/);
  assert.match(md, /MCP-001/);
  assert.match(md, /XL-001/);
});
