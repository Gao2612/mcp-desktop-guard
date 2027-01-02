import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanDirectory } from "../src/scanner.js";
import type { ScanResult } from "../src/types.js";

/** A big project must get through in the time and the memory people have, with the same findings as a small one. */
const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "src", "cli.js");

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

test("a long chain of calls does not stall the scan", () => {
  const files = {
    "bind.js": `const cp = require("child_process");\nconst run = cp.exec${".bind(x)".repeat(40)};\nexport const go = (name) => run(\`ls \${name}\`);\n`,
    "say.js": `const say = console.log${".bind(x)".repeat(40)};\nexport const go = (name) => say(\`ls \${name}\`);\n`,
    "chain.js": `export const build = (n) => n${".a(n)".repeat(4000)};\n`
  };
  withTarget(files, (dir) => {
    const started = Date.now();
    assert.deepEqual(found(scanDirectory({ targetDir: dir })), ["MCP-001:bind.js:3"]);
    // Every `bind` doubled the work, so that 40 of them never ended.
    assert.ok(Date.now() - started < 15_000, `took ${Date.now() - started} ms`);
  });
});

test("`bind` that is a method of the file's own is that method", () => {
  const code = [
    'const { exec } = require("child_process");',
    'const { promisify } = require("util");',
    "class Tool {",
    "  bind = promisify;",
    "  run(name) { return this.bind(exec)(`ls ${name}`); }",
    "}"
  ].join("\n");
  withTarget({ "tool.js": code }, (dir) => assert.deepEqual(found(scanDirectory({ targetDir: dir })), ["MCP-001:tool.js:5"]));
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

test("a big project is scanned with little memory, and calls across its files are still followed", () => {
  const files: Record<string, string> = {
    "run.js": 'import { exec } from "node:child_process";\nexport function run(line) {\n  exec(line);\n}\n',
    "middle.js": 'import { run } from "./run.js";\nexport const again = (line) => run(line);\n',
    "entry.js": 'import { again } from "./middle.js";\nexport function handle(args) {\n  again(args.line);\n}\n',
    "fixed.js": 'import { again } from "./middle.js";\nexport function handle(args) {\n  again("ls");\n  return args;\n}\n'
  };
  for (let i = 0; i < 200; i++) {
    const part = (n: number) => `export function part${n}(a, b) { return next({ first: a + ${n}, second: [b, a], third: a ? b : a }); }`;
    files[`part${i}.js`] = `import { next } from "./part${i + 1}.js";\n${times(400, part)}\n`;
  }
  withTarget(files, (dir) => {
    // The trees of all files take about 500 MB together.
    const scan = spawnSync(process.execPath, ["--max-old-space-size=350", CLI, dir, "--format", "json"], { encoding: "utf8", maxBuffer: 1 << 26 });
    assert.ok(scan.stdout.startsWith("{"), scan.stderr.slice(0, 500));
    const crossFile = found(JSON.parse(scan.stdout) as ScanResult).filter((finding) => finding.startsWith("TAINT-003"));
    assert.deepEqual(crossFile, ["TAINT-003:entry.js:3"]);
  });
});
