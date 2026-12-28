import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { filterBaselineFindings } from "../src/baseline.js";
import { formatConsole, formatJson, formatMarkdown, formatSarif } from "../src/reporters.js";
import { scanDirectory } from "../src/scanner.js";
import type { ScanResult } from "../src/types.js";

const BODY = `function runTemplate(text, values) {
  const names = Object.keys(values);
  return eval(text);
}
function describeTemplate(text) {
  return "template of " + text.length;
}
`;
const ESM = `${BODY}export { runTemplate, describeTemplate };\n`;
const CJS = `"use strict";\nObject.defineProperty(exports, "__esModule", { value: true });\n${BODY}exports.runTemplate = runTemplate;\nexports.describeTemplate = describeTemplate;\n`;

function inProject<T>(files: Record<string, string>, use: (dir: string) => T): T {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-formats-"));
  try {
    for (const [name, source] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), source, "utf8");
    }
    return use(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
const scan = (targetDir: string): ScanResult => scanDirectory({ targetDir, ruleIds: ["MCP-005"] });
const places = (files: Record<string, string>) =>
  inProject(files, (dir) => scan(dir).findings.map(({ file, line, alsoAt }) => [`${file}:${line}`, ...(alsoAt ?? []).map((place) => `${place.file}:${place.line}`)]));

test("the same code in two module formats is one finding that lists both places", () => {
  for (const [first, second] of [
    ["pkg/cjs/run.js", "pkg/esm/run.js"],
    ["pkg/run.cjs", "pkg/run.js"],
    ["pkg/run.cjs", "pkg/run.mjs"],
    ["pkg/esm/run.js", "pkg/run.js"],
    ["pkg/lib/commonjs/run.js", "pkg/lib/module/run.mjs"],
    ["pkg/run.esm.js", "pkg/run.umd.js"]
  ]) {
    const line = (file: string) => (/esm|es\/|mjs/.test(file) ? 3 : 5);
    const files = { [first]: line(first) === 3 ? ESM : CJS, [second]: line(second) === 3 ? ESM : CJS };
    const [only, ...others] = places(files);
    assert.deepEqual([...only].sort(), [`${first}:${line(first)}`, `${second}:${line(second)}`].sort(), `${first} ${second}`);
    assert.equal(others.length, 0);
  }
  inProject({ "pkg/cjs/run.js": CJS, "pkg/esm/run.js": ESM }, (dir) => {
    const result = scan(dir);
    assert.equal(result.summary.bySeverity.critical, 1);
    assert.equal(result.summary.securityScore, 80);
    for (const format of [formatConsole, formatMarkdown, formatJson, formatSarif]) {
      const report = format(result);
      assert.ok(report.includes("pkg/cjs/run.js") && report.includes("pkg/esm/run.js"), format.name);
    }
  });
});

test("what is only alike stays a finding of its own", () => {
  const other = `import x from "./x.js";\nconst settings = readSettings("a.json");\nexport function start(text) {\n  prepareEverything(settings);\n  return eval(text);\n}\n`;
  const pairs: Record<string, string>[] = [
    // Different files, folders, code or number of times.
    { "pkg/esm/run.js": ESM, "pkg/cjs/start.js": CJS },
    { "one/run.js": ESM, "two/run.js": ESM },
    { "pkg/esm/run.js": ESM, "pkg/cjs/run.js": other },
    { "pkg/esm/run.js": ESM, "pkg/cjs/run.js": CJS.replace("eval(text)", "eval(names[0])") },
    { "pkg/run.ts": ESM, "pkg/run.js": ESM }
  ];
  for (const files of pairs) assert.equal(places(files).length, 2, Object.keys(files).join(" "));
  // What one file has twice and the other once is two problems, not one and not three.
  const twice = ESM.replace("  return eval(text);\n", "  return eval(text);\n  return eval(text);\n");
  assert.deepEqual(places({ "pkg/cjs/run.js": twice, "pkg/esm/run.js": ESM }), [["pkg/cjs/run.js:3", "pkg/esm/run.js:3"], ["pkg/cjs/run.js:4"]]);
});

test("a baseline knows both places, and a copy that is new is reported", () => {
  const files = { "pkg/cjs/run.js": CJS, "pkg/esm/run.js": ESM };
  const reports = inProject(files, (dir) => [formatJson, formatSarif].map((format) => format(scan(dir))));
  const before = inProject({ "pkg/cjs/run.js": CJS }, (dir) => formatJson(scan(dir)));
  inProject(files, (dir) => {
    const baseline = path.join(dir, "baseline.report");
    for (const report of reports) {
      fs.writeFileSync(baseline, report);
      assert.deepEqual(filterBaselineFindings(scan(dir), baseline).result.findings, []);
    }
    fs.writeFileSync(baseline, before);
    const { findings } = filterBaselineFindings(scan(dir), baseline).result;
    assert.deepEqual(findings.map(({ file, alsoAt }) => [file, alsoAt]), [["pkg/esm/run.js", undefined]]);
  });
});
