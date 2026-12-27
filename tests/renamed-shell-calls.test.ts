import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

function isReported(source: string): boolean {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-renamed-"));
  try {
    fs.writeFileSync(path.join(dir, "tool.mjs"), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-001"] }).findings.length > 0;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const EXEC = 'import { exec } from "node:child_process";\n';
const USE = "export const show = (remote) => run(`git remote show ${remote}`);\n";

test("MCP-001 follows promisify under any name", () => {
  for (const setup of [
    `import { promisify as pe } from "node:util";\n${EXEC}const run = pe(exec);\n`,
    'const { promisify: pe } = require("util");\nconst { exec: start } = require("child_process");\nconst run = pe(start);\n',
    `import * as tools from "util";\n${EXEC}const run = tools.promisify(exec);\n`,
    `import tools from "util";\n${EXEC}const wrap = tools.promisify;\nconst run = wrap(exec);\n`,
    `import pify from "pify";\n${EXEC}const run = pify(exec);\n`,
    'const Bluebird = require("bluebird");\nconst run = Bluebird.promisifyAll(require("child_process")).execAsync;\n'
  ])
    assert.ok(isReported(setup + USE), setup);
  assert.ok(isReported(`import { promisify as pe } from "util";\n${EXEC}export const show = (r) => pe(exec)("git remote show " + r);\n`));
});

test("MCP-001 follows exec through objects, classes, choices and bundler helpers", () => {
  for (const source of [
    `${EXEC}const sh = { run: exec };\nexport const show = (r) => sh.run("git show " + r);\n`,
    `${EXEC}const sh = {};\nsh.run = exec;\nexport const show = (r) => sh.run("git show " + r);\n`,
    `${EXEC}class Git {\n  run = exec;\n  show(r) { return this.run("git show " + r); }\n}\n`,
    `${EXEC}class Git {\n  constructor() { this.run = exec; }\n  show(r) { return this.run("git show " + r); }\n}\n`,
    'import { exec, execSync } from "child_process";\nconst run = process.env.SYNC ? execSync : exec;\nexport const show = (r) => run("git show " + r);\n',
    'import * as cp from "child_process";\nconst all = { ...cp };\nexport const show = (r) => all.exec("git show " + r);\n',
    'import { createRequire } from "node:module";\nconst load = createRequire(import.meta.url);\nconst { exec } = load("child_process");\nexport const show = (r) => exec("git show " + r);\n',
    'var import_cp = __toESM(require("child_process"));\nvar import_util = require("util");\nvar run = (0, import_util.promisify)(import_cp.exec);\nexport const show = (r) => run("git show " + r);\n',
    'var import_node_child_process = __toESM(require("node:child_process"), 1);\nexport const show = (r) => import_node_child_process.exec("git show " + r);\n',
    `${EXEC}export const show = (r) => exec.call(null, "git show " + r);\n`,
    `${EXEC}export const show = (r) => Reflect.apply(exec, null, ["git show " + r]);\n`
  ])
    assert.ok(isReported(source), source);
});

test("MCP-001 stays silent when the renamed function starts no shell, or the command is fixed", () => {
  for (const source of [
    `import { promisify as pe } from "util";\n${EXEC}const run = pe(exec);\nexport const list = () => run("git remote -v");\n`,
    'import { promisify as pe } from "util";\nimport { execFile } from "child_process";\nconst run = pe(execFile);\nexport const show = (r) => run("git", ["remote", "show", r]);\n',
    'import { promisify as pe } from "util";\nimport { readFile } from "fs";\nconst run = pe(readFile);\nexport const show = (r) => run("notes " + r);\n',
    'import { database } from "./database.js";\nconst query = { run: database.exec };\nexport const show = (r) => query.run("select " + r);\n',
    'const words = { run: (text) => /a+/.exec(text) };\nexport const show = (r) => words.run("git " + r);\n',
    `${EXEC}const sh = { run: exec };\nexport const show = (sh, r) => sh.run("git show " + r);\n`,
    `${EXEC}export const list = () => exec.call(null, "git remote -v");\n`
  ])
    assert.ok(!isReported(source), source);
});
