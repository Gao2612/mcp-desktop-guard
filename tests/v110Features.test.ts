import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { filterBaselineFindings } from "../src/baseline.js";
import { formatSarif } from "../src/reporters.js";
import { scanDirectory } from "../src/scanner.js";

test("filterBaselineFindings accepts SARIF 2.1.0 baselines and surfaces only newly introduced findings", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-guard-sarif-base-"));
  try {
    const file = path.join(tmp, "server.ts");
    fs.writeFileSync(file, `const a = eval(inputA);\n`, "utf8");
    const initial = scanDirectory({ targetDir: tmp, ruleIds: ["MCP-005"] });
    assert.equal(initial.findings.length, 1);

    const sarifPath = path.join(tmp, "prev.sarif");
    fs.writeFileSync(sarifPath, formatSarif(initial), "utf8");

    const unchanged = filterBaselineFindings(scanDirectory({ targetDir: tmp, ruleIds: ["MCP-005"] }), sarifPath);
    assert.equal(unchanged.suppressedCount, 1);
    assert.equal(unchanged.result.findings.length, 0);

    fs.appendFileSync(file, `const b = new Function(inputB);\n`, "utf8");
    const regressed = filterBaselineFindings(scanDirectory({ targetDir: tmp, ruleIds: ["MCP-005"] }), sarifPath);
    assert.equal(regressed.suppressedCount, 1);
    assert.equal(regressed.result.findings.length, 1);
    assert.match(regressed.result.findings[0].snippet, /new Function/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
