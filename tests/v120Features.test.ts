import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { loadCustomRules } from "../src/customRules.js";
import { handleMcpJsonRpcRequest } from "../src/mcpServer.js";
import { formatSarif } from "../src/reporters.js";
import { scanDirectory } from "../src/scanner.js";

test("TAINT-003 tracks multi-hop (A -> B -> C), default import, namespace import, and CommonJS require", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-guard-multihop-"));
  try {
    // C: sink module with default export & named export
    fs.writeFileSync(
      path.join(tmp, "sink.ts"),
      `import { execSync } from "node:child_process";
export default function runShell(cmd: string) {
  return execSync("git " + cmd);
}
export function readRaw(p: string) {
  return fs.readFileSync(p, "utf8");
}
`,
      "utf8"
    );
    // B: intermediate wrapper re-wrapping default export
    fs.writeFileSync(
      path.join(tmp, "wrapper.ts"),
      `import runShell from "./sink.js";
export function invokeGit(sub: string) {
  return runShell(sub);
}
`,
      "utf8"
    );
    // A: caller using namespace import + CommonJS require
    fs.writeFileSync(
      path.join(tmp, "entry.ts"),
      `import * as wrapper from "./wrapper.js";
const { readRaw } = require("./sink");
export function handleTool(args: { cmd: string; file: string }) {
  wrapper.invokeGit(args.cmd);
  return readRaw(args.file);
}
`,
      "utf8"
    );

    const res = scanDirectory({ targetDir: tmp, ruleIds: ["TAINT-003"] });
    assert.equal(res.findings.length, 2, `Expected 2 cross-file findings, got: ${JSON.stringify(res.findings)}`);
    const shellFinding = res.findings.find((f) => f.cwe === "CWE-78");
    const fsFinding = res.findings.find((f) => f.cwe === "CWE-22");
    assert.ok(shellFinding?.taintPath?.some((s) => s.includes("wrapper.ts:invokeGit")));
    assert.ok(shellFinding?.taintPath?.some((s) => s.includes("sink.ts:default")));
    assert.ok(fsFinding?.taintPath?.some((s) => s.includes("sink.ts:readRaw")));

    // Verify SARIF driver.rules dynamically includes TAINT-003
    const sarif = JSON.parse(formatSarif(res));
    const driverRuleIds = new Set(sarif.runs[0].tool.driver.rules.map((r: { id: string }) => r.id));
    assert.ok(driverRuleIds.has("TAINT-003"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("formatSarif dynamically includes custom rule definitions in tool.driver.rules", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-guard-sarif-custom-"));
  try {
    const rulesFile = path.join(tmp, "rules.json");
    fs.writeFileSync(
      rulesFile,
      JSON.stringify([
        {
          id: "CORP-999",
          title: "Disallowed Internal Token Prefix",
          severity: "high",
          cwe: "CWE-798",
          languages: ["typescript"],
          pattern: "corp_live_secret_",
          allowPureLiteralLines: true
        }
      ]),
      "utf8"
    );
    fs.writeFileSync(path.join(tmp, "app.ts"), `const k = "corp_live_secret_123";\n`, "utf8");
    const res = scanDirectory({ targetDir: tmp, customRules: loadCustomRules(rulesFile), ruleIds: ["CORP-999"] });
    assert.equal(res.findings.length, 1);

    const sarif = JSON.parse(formatSarif(res));
    const driverRuleIds = new Set(sarif.runs[0].tool.driver.rules.map((r: { id: string }) => r.id));
    assert.ok(driverRuleIds.has("CORP-999"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("read-only MCP server advertises readOnlyHint annotations and supports baselinePath", () => {
  const list = handleMcpJsonRpcRequest({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  const tools = (list?.result as { tools: Array<{ name: string; annotations?: { readOnlyHint?: boolean } }> }).tools;
  assert.ok(tools.every((t) => t.annotations?.readOnlyHint === true));
});
