import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { filterBaselineFindings } from "../src/baseline.js";
import { loadCustomRules } from "../src/customRules.js";
import { scanDirectory } from "../src/scanner.js";

test("v1.0.0 false-positive regressions: TS exec signature, regex literal eval, and parseAllowedExternalUrl wrapper", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-guard-fp100-"));
  try {
    fs.writeFileSync(
      path.join(tmp, "safe-patterns.ts"),
      `import { shell } from "electron";
export interface SshTransport {
  exec(command: string, options?: { timeoutMs?: number }): Promise<string>;
}
const rules = [
  { pattern: /(?<![.\\w$])eval\\s*\\(/, message: "Avoid eval()" }
];
export async function openSafe(raw: string) {
  const allowed = parseAllowedExternalUrl(raw);
  if (allowed) await shell.openExternal(allowed);
}
export const dispatch = { execute: exec(def).execute };
`,
      "utf8"
    );
    const res = scanDirectory({ targetDir: tmp, ruleIds: ["MCP-001", "MCP-005", "EL-004"] });
    assert.equal(res.findings.length, 0, `Expected 0 FP findings, got: ${JSON.stringify(res.findings)}`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("MCP-008, TAURI-001, and TAURI-002 detect remote MCP exposure and unsafe Tauri capabilities", () => {
  const res = scanDirectory({
    targetDir: path.resolve(process.cwd(), "fixtures", "vulnerable"),
    ruleIds: ["MCP-008", "TAURI-001", "TAURI-002"]
  });
  const ids = new Set(res.findings.map((f) => f.ruleId));
  assert.ok(ids.has("MCP-008"));
  assert.ok(ids.has("TAURI-001"));
  assert.ok(ids.has("TAURI-002"));
});

test("filterBaselineFindings suppresses pre-existing findings and reports only newly introduced issues", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-guard-baseline-"));
  try {
    const targetFile = path.join(tmp, "app.ts");
    fs.writeFileSync(targetFile, `const x = eval(userInput);\n`, "utf8");
    const first = scanDirectory({ targetDir: tmp, ruleIds: ["MCP-005"] });
    assert.equal(first.findings.length, 1);

    const baselinePath = path.join(tmp, "baseline.json");
    fs.writeFileSync(baselinePath, JSON.stringify(first, null, 2), "utf8");

    // Same file: 0 new findings
    const unchanged = filterBaselineFindings(scanDirectory({ targetDir: tmp, ruleIds: ["MCP-005"] }), baselinePath);
    assert.equal(unchanged.suppressedCount, 1);
    assert.equal(unchanged.result.findings.length, 0);
    assert.equal(unchanged.result.summary.securityScore, 100);

    // Introduce a new finding
    fs.appendFileSync(targetFile, `const fn = new Function(otherInput);\n`, "utf8");
    const updated = filterBaselineFindings(scanDirectory({ targetDir: tmp, ruleIds: ["MCP-005"] }), baselinePath);
    assert.equal(updated.suppressedCount, 1);
    assert.equal(updated.result.findings.length, 1);
    assert.match(updated.result.findings[0].snippet, /new Function/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("loadCustomRules loads an external JSON rule pack and executes it during scanDirectory", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-guard-custom-"));
  try {
    const rulesFile = path.join(tmp, "custom-rules.json");
    fs.writeFileSync(
      rulesFile,
      JSON.stringify({
        rules: [
          {
            id: "CORP-001",
            title: "Disallowed Internal Staging Endpoint",
            severity: "high",
            cwe: "CWE-200",
            languages: ["typescript"],
            pattern: "staging\\.internal\\.corp",
            allowPureLiteralLines: true
          }
        ]
      }),
      "utf8"
    );
    fs.writeFileSync(path.join(tmp, "client.ts"), `const url = "https://staging.internal.corp/api";\n`, "utf8");

    const customRules = loadCustomRules(rulesFile);
    const res = scanDirectory({ targetDir: tmp, customRules, ruleIds: ["CORP-001"] });
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].ruleId, "CORP-001");
    assert.equal(res.findings[0].severity, "high");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
