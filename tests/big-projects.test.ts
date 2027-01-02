import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";
import type { ScanResult } from "../src/types.js";

/** A big project must get through in the time and the memory people have, with the same findings as a small one. */

function withTarget(files: Record<string, string>, run: (dir: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-big-"));
  try {
    for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), content);
    run(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
const found = (result: ScanResult) => result.findings.map((f) => `${f.ruleId}:${f.file}:${f.line}`);
const times = (count: number, line: (i: number) => string) => Array.from({ length: count }, (_, i) => line(i)).join("\n");

test("a bundle whose functions all call their parameter `e` is read in seconds", () => {
  const filler = times(6000, (i) => `function f${i}(e,t){e=e||t;t=t||e;return e.run(t)}`);
  // The last two hand a shell function, and a harmless one, to a parameter of the same name.
  const last = [
    'const cp=require("child_process");',
    "function go(e,t){e=e||cp.exec;e(`ls ${t}`)}",
    "function say(e,t){e=e||console.log;e(`ls ${t}`)}"
  ].join("\n");
  withTarget({ "bundle.js": `${filler}\n${last}\n` }, (dir) => {
    const started = Date.now();
    assert.deepEqual(found(scanDirectory({ targetDir: dir })), ["MCP-001:bundle.js:6002"]);
    // Most of a minute while each function looked at the assignments of all others; about a second now.
    assert.ok(Date.now() - started < 15_000, `took ${Date.now() - started} ms`);
  });
});

test("what a parameter is given stays with its own function", () => {
  const code = [
    'const cp = require("child_process");',
    "function outer(run, name) {",
    "  run = run ?? cp.exec;",
    "  function inner(run) { run(`ls ${name}`); }",
    "  return inner;",
    "}",
    "function nested(run, name) {",
    "  const later = () => { run ||= cp.exec; };",
    "  later();",
    "  run(`ls ${name}`);",
    "}"
  ].join("\n");
  withTarget({ "tool.js": code }, (dir) => assert.deepEqual(found(scanDirectory({ targetDir: dir })), ["MCP-001:tool.js:10"]));
});
