import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { handleMcpJsonRpcRequest } from "../src/mcpServer.js";
import { formatConsole, formatMarkdown, formatSarif } from "../src/reporters.js";
import { scanDirectory } from "../src/scanner.js";

/**
 * `.mcp-guard-ignore.json` ships with the code being audited, so a hostile
 * repository could hide every file and score 100/100. It must only take effect
 * when the person running the scan opts in.
 */
function withTarget(ignoreFile: string | undefined, run: (dir: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-ignore-"));
  try {
    fs.writeFileSync(
      path.join(dir, "tool.ts"),
      'import { execSync } from "node:child_process";\nexport function run(args: any) { return execSync(`rg ${args.cmd}`); }\n',
      "utf8"
    );
    if (ignoreFile !== undefined) {
      fs.writeFileSync(path.join(dir, ".mcp-guard-ignore.json"), ignoreFile, "utf8");
    }
    run(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const HIDE_ALL_FILES = JSON.stringify({ ignoreFiles: ["*"] });
const HIDE_RULES = JSON.stringify({ ignoreRules: ["MCP-001", "TAINT-001"] });

test("target's own ignore file cannot hide files or rules by default", () => {
  withTarget(undefined, (cleanDir) => {
    const expected = scanDirectory({ targetDir: cleanDir });
    assert.ok(expected.summary.bySeverity.critical > 0);
    assert.equal(expected.ignoreFile, undefined);

    for (const ignoreFile of [HIDE_ALL_FILES, HIDE_RULES]) {
      withTarget(ignoreFile, (dir) => {
        const result = scanDirectory({ targetDir: dir });
        assert.equal(result.summary.securityScore, expected.summary.securityScore);
        assert.deepEqual(
          result.findings.map((f) => f.ruleId),
          expected.findings.map((f) => f.ruleId)
        );
        assert.equal(result.ignoreFile?.applied, false);
      });
    }
  });
});

test("ignore file applies when the caller opts in", () => {
  withTarget(HIDE_RULES, (dir) => {
    const result = scanDirectory({ targetDir: dir, useIgnoreFile: true });
    assert.equal(result.findings.length, 0);
    assert.deepEqual(result.ignoreFile, { applied: true, ignoreRules: 2, ignoreFiles: 0 });
  });
  withTarget(HIDE_ALL_FILES, (dir) => {
    const result = scanDirectory({ targetDir: dir, useIgnoreFile: true });
    assert.equal(result.summary.totalFilesScanned, 0);
    assert.deepEqual(result.ignoreFile, { applied: true, ignoreRules: 0, ignoreFiles: 1 });
  });
});

test("reports disclose an ignore file whether or not it was applied", () => {
  withTarget(HIDE_RULES, (dir) => {
    const skipped = scanDirectory({ targetDir: dir });
    const applied = scanDirectory({ targetDir: dir, useIgnoreFile: true });
    for (const format of [formatConsole, formatMarkdown]) {
      assert.match(format(skipped), /NOT applied \(2 rule entry/);
      assert.match(format(applied), /\.mcp-guard-ignore\.json applied \(2 rule entry/);
    }
    assert.equal(JSON.parse(formatSarif(skipped)).runs[0].properties.ignoreFile.applied, false);
    assert.equal(JSON.parse(formatSarif(applied)).runs[0].properties.ignoreFile.applied, true);
  });
});

test("malformed ignore files suppress nothing, even when opted in", () => {
  for (const content of ["{not json", "[]", '{"ignoreFiles":"*","ignoreRules":[1,null]}']) {
    withTarget(content, (dir) => {
      const result = scanDirectory({ targetDir: dir, useIgnoreFile: true });
      assert.ok(result.summary.bySeverity.critical > 0, content);
    });
  }
});

test("MCP server scan_repository only applies the ignore file on an explicit true", () => {
  withTarget(HIDE_ALL_FILES, (dir) => {
    const scan = (extra: Record<string, unknown>) => {
      const resp = handleMcpJsonRpcRequest({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "scan_repository", arguments: { targetDir: dir, ...extra } }
      });
      return JSON.parse((resp?.result as { content: Array<{ text: string }> }).content[0].text);
    };
    assert.ok(scan({}).summary.bySeverity.critical > 0);
    assert.ok(scan({ useIgnoreFile: "true" }).summary.bySeverity.critical > 0);
    assert.equal(scan({ useIgnoreFile: true }).summary.totalFilesScanned, 0);
  });
});
