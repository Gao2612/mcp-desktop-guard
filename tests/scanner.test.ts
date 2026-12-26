import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { scanDirectory, TOOL_VERSION } from "../src/scanner.js";
import { formatMarkdown, formatSarif } from "../src/reporters.js";
import { ALL_RULES } from "../src/rules/index.js";

const REPO_ROOT = path.resolve(process.cwd());
const VULNERABLE_DIR = path.join(REPO_ROOT, "fixtures", "vulnerable");
const SAFE_DIR = path.join(REPO_ROOT, "fixtures", "safe");

test("all 30 built-in rules fire on vulnerable fixtures", () => {
  const result = scanDirectory({ targetDir: VULNERABLE_DIR });
  const firedRuleIds = new Set(result.findings.map((f) => f.ruleId));

  assert.equal(ALL_RULES.length, 30);
  for (const rule of ALL_RULES) {
    assert.ok(
      firedRuleIds.has(rule.id),
      `Expected rule ${rule.id} to trigger on vulnerable fixtures, fired: ${[...firedRuleIds].join(", ")}`
    );
  }
  const taintFinding = result.findings.find((f) => f.ruleId === "TAINT-001" || f.ruleId === "TAINT-002");
  assert.ok(taintFinding?.taintPath && taintFinding.taintPath.length >= 2);
  assert.equal(taintFinding?.confidence, "high");
  assert.ok((result.summary.securityScore ?? 100) < 50);
  assert.equal(result.summary.grade, "F");
  assert.ok(result.summary.totalFilesScanned >= 8);
  assert.ok(result.summary.byCategory.electron > 0);
  assert.ok(result.summary.byCategory.mcp > 0);
  assert.ok(result.summary.byCategory["cross-layer"] > 0);
  assert.ok(result.summary.byCategory.config > 0);
  assert.ok(result.summary.byCategory["agent-supply-chain"] > 0);
});

test("hardened safe fixtures produce zero false positives", () => {
  const result = scanDirectory({ targetDir: SAFE_DIR });
  assert.equal(
    result.findings.length,
    0,
    `Expected 0 findings on safe fixtures, got: ${JSON.stringify(result.findings, null, 2)}`
  );
});

test("SARIF 2.1.0 reporter includes OWASP & Electron standards tags", () => {
  const result = scanDirectory({ targetDir: VULNERABLE_DIR });
  const sarif = JSON.parse(formatSarif(result));

  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "mcp-desktop-guard");
  assert.equal(sarif.runs[0].tool.driver.version, TOOL_VERSION);
  assert.equal(sarif.runs[0].tool.driver.rules.length, ALL_RULES.length);
  assert.equal(sarif.runs[0].results.length, result.findings.length);
  assert.ok(sarif.runs[0].tool.driver.rules[0].properties.tags.includes("Electron-Checklist-2"));
});

test("Markdown reporter includes standards column and all categories", () => {
  const result = scanDirectory({ targetDir: VULNERABLE_DIR });
  const md = formatMarkdown(result);
  assert.ok(md.includes(`# Security Audit Report — mcp-desktop-guard v${TOOL_VERSION}`));
  assert.match(md, /Security Score/);
  assert.match(md, /TAINT-001/);
  assert.match(md, /TAINT-002/);
  assert.match(md, /EL-006/);
  assert.match(md, /CFG-004/);
  assert.match(md, /AG-001/);
  assert.match(md, /AG-002/);
  assert.match(md, /AG-003/);
  assert.match(md, /OWASP-ASI01/);
  assert.match(md, /MCP-006/);
  assert.match(md, /CFG-001/);
  assert.match(md, /CFG-002/);
  assert.match(md, /CFG-003/);
});
