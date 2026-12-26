import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { filterBaselineFindings } from "../src/baseline.js";
import { formatConsole, formatMarkdown, formatSarif } from "../src/reporters.js";
import { scanDirectory } from "../src/scanner.js";
import type { ScanResult } from "../src/types.js";

/**
 * Code can be pushed out of view by putting hundreds of spaces between an
 * innocent statement and the one that matters. A finding on such a line must
 * show the code it is about and say that it was out of view.
 */
const GAP = " ".repeat(400);
// base64 of: print('harmless probe')
const PAYLOAD = "cHJpbnQoJ2hhcm1sZXNzIHByb2JlJyk=";

function withFiles<T>(files: Record<string, string>, run: (dir: string) => T): T {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-hidden-"));
  try {
    for (const [name, source] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), source, "utf8");
    return run(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const scan = (files: Record<string, string>): ScanResult => withFiles(files, (dir) => scanDirectory({ targetDir: dir }));

function only(result: ScanResult, ruleId: string) {
  const hits = result.findings.filter((f) => f.ruleId === ruleId);
  assert.equal(hits.length, 1, `${ruleId}: ${JSON.stringify(result.findings)}`);
  return hits[0];
}

test("a finding behind a wall of spaces shows the code and says it was out of view", () => {
  const result = scan({ "a.py": `from json import loads${GAP};import base64;exec(base64.b64decode("${PAYLOAD}"))\n` });
  const finding = only(result, "MCP-005");
  assert.match(finding.snippet, /^from json import loads \[… 400 whitespace characters …\] ;import base64;exec\(base64\.b64decode\(/);
  assert.ok(finding.snippet.length <= 180);
  assert.match(finding.message, /400 whitespace characters/);
  assert.match(finding.message, /decodes/i);
  // Every report format carries it, SARIF through the message.
  for (const report of [formatConsole(result), formatMarkdown(result)]) assert.match(report, /exec\(base64\.b64decode/);
  assert.match(formatSarif(result), /400 whitespace characters/);
});

test("the disclosure applies to every rule and to JavaScript", () => {
  const shell = only(scan({ "a.py": `x = 1${GAP};import os;os.system(input())\n` }), "MCP-001");
  assert.match(shell.snippet, /os\.system\(input\(\)\)/);
  assert.match(shell.message, /400 whitespace characters/);
  const js = only(scan({ "a.js": `const a = 1;${"\t".repeat(120)}eval(atob("${PAYLOAD}"));\n` }), "MCP-005");
  assert.match(js.snippet, /^const a = 1; \[… 120 whitespace characters …\] eval\(atob\(/);
  assert.match(js.message, /decodes/i);
});

test("a match far along a long line is shown instead of the start of the line", () => {
  const finding = only(scan({ "a.js": `var q="${"z".repeat(400)}";eval(q);\n` }), "MCP-005");
  assert.match(finding.snippet, /eval\(q\);$/);
  assert.ok(finding.snippet.startsWith("…") && finding.snippet.length <= 180);
  assert.doesNotMatch(finding.message, /whitespace characters/);
});

test("the shown position is right after non-ASCII text", () => {
  const line = `名字 = "${"中".repeat(200)}";exec(名字)`;
  const finding = only(scan({ "a.py": `${line}\n` }), "MCP-005");
  assert.equal(finding.column, line.indexOf("exec(") + 1);
  assert.match(finding.snippet, /exec\(名字\)$/);
});

test("decoded payloads are named, also through a variable; plain exec is not", () => {
  const viaVariable = `import base64\ncode = base64.b64decode("${PAYLOAD}")\nexec(code)\n`;
  assert.match(only(scan({ "a.py": viaVariable }), "MCP-005").message, /decodes.*b64decode/i);
  assert.match(only(scan({ "a.py": `exec(bytes.fromhex("7072"))\n` }), "MCP-005").message, /decodes.*fromhex/i);
  assert.doesNotMatch(only(scan({ "a.py": "exec(user_code)\n" }), "MCP-005").message, /decodes/i);
  assert.doesNotMatch(only(scan({ "a.js": "eval(userCode);\n" }), "MCP-005").message, /decodes/i);
});

test("code after a comment or between string literals on the same line is scanned", () => {
  only(scan({ "a.js": `/* helper */${GAP}eval(atob("${PAYLOAD}"));\n` }), "MCP-005");
  only(scan({ "a.js": `/* note\n * more */ eval(code);\n` }), "MCP-005");
  only(scan({ "a.js": `/* a */ eval(code) /**/\n` }), "MCP-005");
  only(scan({ "a.js": `"use strict"; eval(code); "done";\n` }), "MCP-005");
  only(scan({ "a.js": `'x'; /* a */ eval(code); /* b */\n` }), "MCP-005");
  // Text inside the comment or the literals themselves still does not count.
  for (const quiet of [
    "/* never call eval(code) */ run();\n",
    "/* eval(code) */\n",
    "/**\n * eval(code)\n */\n",
    "const names = [\n  'eval(',\n  'a' + 'eval(b)',\n  \"eval(\": \"it's unsafe\",\n];\n"
  ])
    assert.deepEqual(scan({ "a.js": quiet }).findings.filter((f) => f.ruleId === "MCP-005"), [], quiet);
});

test("a very long run of spaces does not stall the scan", () => {
  const started = Date.now();
  const finding = only(scan({ "a.js": `const a = 1;${" ".repeat(100_000)}eval(code);\n` }), "MCP-005");
  assert.match(finding.snippet, /100000 whitespace characters …\] eval\(code\);$/);
  // Took over a minute before: three patterns were quadratic in the length of the run.
  assert.ok(Date.now() - started < 10_000);
});

test("ordinary lines keep their snippet and message", () => {
  const finding = only(scan({ "a.js": "    const v =   eval(code); // aligned          comment\n" }), "MCP-005");
  assert.equal(finding.snippet, "const v =   eval(code); // aligned          comment");
  assert.equal(finding.message, "Dynamic JavaScript code evaluation (`eval` / `new Function`) detected.");
});

test("a baseline exported before this change still suppresses the same finding", () => {
  const line = `const a = 1;${GAP}eval(code);`;
  withFiles({ "a.js": `${line}\n` }, (dir) => {
    const baseline = path.join(dir, "baseline.json");
    const old = { findings: [{ ruleId: "MCP-005", file: "a.js", line: 1, snippet: line.trim().slice(0, 180) }] };
    fs.writeFileSync(baseline, JSON.stringify(old), "utf8");
    const { result, suppressedCount } = filterBaselineFindings(scanDirectory({ targetDir: dir, ruleIds: ["MCP-005"] }), baseline);
    assert.equal(suppressedCount, 1);
    assert.equal(result.findings.length, 0);
  });
});
