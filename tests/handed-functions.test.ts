import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

function isReported(source: string): boolean {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-handed-"));
  try {
    fs.writeFileSync(path.join(dir, "tool.ts"), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-001"] }).findings.length > 0;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const USE = 'import { exec } from "node:child_process";\nimport * as cp from "node:child_process";\nimport { promisify } from "node:util";\n';

test("MCP-001 follows exec into a function that is handed it", () => {
  for (const source of [
    'function show(run, r) { return run("git show " + r); }\nexport const a = (r) => show(exec, r);',
    'function show(run, r) { return run("git show " + r); }\nexport const a = (r) => show(promisify(exec), r);',
    'const show = (run, r) => run("git show " + r);\nexport const a = (r) => show(exec, r);',
    'function make(run) { return { show: (r) => run("git show " + r) }; }\nexport const git = make(promisify(exec));',
    'function make(lib) { return (r) => lib.exec("git show " + r); }\nexport const show = make(cp);',
    '(function (lib) { exports.show = (r) => lib.exec("git show " + r); })(cp);',
    '(function (lib) { exports.show = (r) => lib.exec("git show " + r); }).call(null, cp);',
    'function a(run, r) { return run("git show " + r); }\nfunction b(go, r) { return a(go, r); }\nexport const show = (r) => b(exec, r);',
    'function show(run, r) { return run("git show " + r); }\nexport const a = (r) => show(go, r);\nconst go = exec;'
  ])
    assert.ok(isReported(USE + source), source);
});

test("MCP-001 follows exec as a default, a fallback or an option", () => {
  for (const source of [
    'export function show(r, run = promisify(exec)) { return run("git show " + r); }',
    'export function make(run) { run = run || exec; return (r) => run("git show " + r); }',
    'export function make({ run = exec } = {}) { return (r) => run("git show " + r); }',
    'function make({ run }) { return (r) => run("git show " + r); }\nexport const show = make({ run: exec });',
    'function make({ exec: go }) { return (r) => go("git show " + r); }\nexport const show = make({ exec });',
    'function make(opts) { return (r) => opts.run("git show " + r); }\nexport const show = make({ run: exec });',
    'const deps = { run: exec };\nfunction make(opts) { return (r) => opts.run("git show " + r); }\nexport const show = make(deps);',
    'const deps = { git: { run: exec } };\nfunction make(opts) { return (r) => opts.git.run("git show " + r); }\nexport const show = make(deps);'
  ])
    assert.ok(isReported(USE + source), source);
});

test("MCP-001 follows exec through a constructor or a method", () => {
  for (const source of [
    'class Git { constructor(run) { this.run = run; } show(r) { return this.run("git show " + r); } }\nexport const git = new Git(promisify(exec));',
    'export class Git { constructor(run = exec) { this.run = run; } show(r) { return this.run("git show " + r); } }',
    'export class Git { constructor(private run = exec) {} show(r: string) { return this.run("git show " + r); } }',
    'class Shell { constructor(run) { this.run = run; } show(r) { return this.run("git show " + r); } }\nexport class Git extends Shell { constructor() { super(exec); } }',
    'export class Git { start(run, r) { return run("git show " + r); } show(r) { return this.start(exec, r); } }'
  ])
    assert.ok(isReported(USE + source), source);
});

test("MCP-001 stays silent about functions that are handed something else", () => {
  for (const source of [
    'function find(run, s) { return run("select " + s); }\nexport const a = (s) => find(db.query, s);',
    'function find(exec, s) { return exec("select " + s); }\nexport const a = (s) => find(db.query, s);',
    'export function find(exec, s) { return exec("select " + s); }',
    'class Database { constructor(exec) { this.exec = exec; } find(s) { return this.exec("select " + s); } }\nexport const db = new Database(connect());',
    'function show(run, r) { return run("git", ["show", r]); }\nexport const a = (r) => show(cp.execFile, r);',
    'function list(run) { return run("git remote -v"); }\nexport const a = () => list(exec);',
    'function find(run, query, s) { return query("select " + s); }\nexport const a = (s) => find(exec, db.query, s);',
    'function make({ run, query }) { return (s) => query("select " + s); }\nexport const find = make({ run: exec, query: db.query });',
    'function a() { function go(run, s) { return run("select " + s); } return go(db.query, name); }\nfunction b() { function go(run) { return run("ls"); } return go(exec); }',
    'function find(run, s) { return run("select " + s); }\nexport function a(exec, s) { return find(exec, s); }',
    'function find(run, s) { return run("select " + s); }\nexport function a(s) { const exec = db.query; return find(exec, s); }',
    'function find(run, all, s) { for (const run of all) run("select " + s); }\nexport const a = (s) => find(exec, db.all, s);',
    'function a(run, s) { return b(run, s); }\nfunction b(run, s) { return a(run, s) || run("select " + s); }'
  ])
    assert.ok(!isReported(USE + source), source);
});
