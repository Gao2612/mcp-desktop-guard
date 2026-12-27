import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/** Shell commands are found by what a call resolves to, not by how it is spelled. */
function lines(source: string, ruleId = "MCP-001", file = "a.ts"): number[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-shell-"));
  try {
    fs.writeFileSync(path.join(dir, file), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: [ruleId] }).findings.map((f) => f.line);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("MCP-001 finds shell commands under any import style or alias", () => {
  for (const source of [
    'const cp = require("child_process"); module.exports = (input) => cp.exec("git status " + input);',
    'const cp = require("node:child_process"); module.exports = (input) => cp.execSync("git status " + input);',
    'import * as cp from "node:child_process"; export const f = (input: string) => cp.exec("ls " + input);',
    'import cp from "child_process"; export const f = (input: string) => cp.execSync(`ls ${input}`);',
    'import cp = require("child_process"); export const f = (input: string) => cp.exec("ls " + input);',
    'import { exec as run } from "child_process"; export const f = (input: string) => run("ls " + input);',
    'const { exec: run } = require("child_process"); const f = (input) => run("ls " + input);',
    'const f = (input) => require("child_process").exec("ls " + input);',
    'const run = require("child_process").exec; const f = (input) => run("ls " + input);',
    'let cp; cp = require("child_process"); const f = (input) => cp.exec("ls " + input);',
    'const f = async (input) => (await import("child_process")).exec("ls " + input);',
    'const f = async (input) => { const { exec } = await import("node:child_process"); exec("ls " + input); };',
    'import { promisify } from "util"; import { exec } from "child_process"; const run = promisify(exec); const f = (x) => run("ls " + x);',
    'import util from "util"; import cp from "child_process"; const run = util.promisify(cp.exec); const f = (x) => run(`ls ${x}`);',
    'import cp from "child_process"; const f = (x) => cp["exec"]("ls " + x);',
    'import cp from "child_process"; const f = (x) => (0, cp.exec)("ls " + x);',
    'import cp from "child_process"; const f = (x) => cp.exec("ls ".concat(x));',
    'import cp from "child_process"; const f = (x) => cp.exec(["ls", x].join(" "));',
    'import { spawn } from "child_process"; const f = (x) => spawn("ls " + x, { shell: true });',
    'import { spawn } from "child_process"; const f = (x) => spawn("git", ["log", x], { shell: true });',
    'import { execFile } from "child_process"; const f = (x) => execFile("git", ["log", x], { shell: "/bin/bash" });',
    'import { spawn } from "child_process"; const f = (x) => spawn("bash", ["-c", x]);',
    'import { spawn } from "child_process"; const f = (x) => spawn("/bin/sh", ["-lc", "ls " + x]);',
    'import { execFile } from "child_process"; const f = (x) => execFile("powershell.exe", ["-NoProfile", "-Command", x]);',
    'import { spawn } from "child_process"; const f = (x) => spawn(process.platform === "win32" ? "cmd" : "sh", ["-c", x]);',
    'import shell from "shelljs"; const f = (x) => shell.exec("ls " + x);',
    'child_process.exec("ls " + input);',
    'exec("ls " + input);'
  ])
    assert.deepEqual(lines(source), [1], source);
});

test("MCP-001 ignores fixed commands, other things named exec, and text that only looks like a call", () => {
  for (const source of [
    'import cp from "child_process"; cp.exec("git status"); cp.execSync("ls " + "-la"); cp.exec(`node ${1}`);',
    'import cp from "child_process"; cp.exec(process.platform === "win32" ? "dir" : "ls");',
    'import { spawn } from "child_process"; const f = (x) => spawn("git", ["log", x]);',
    'import { spawn } from "child_process"; const f = (x) => spawn("bash", [x]); spawn("bash", ["-c", "ls -la"]);',
    'import { spawn } from "child_process"; const f = (x) => spawn("git", ["-c", x], { shell: false });',
    "const m = /a(b)/.exec(input); const re = new RegExp(x); re.exec(input);",
    "const RULE = { pattern: /\\bexec\\(command + /, name: 'x' };",
    "const callee = names.some((n) => /^exec(?:Sync)?$/.test(n.text) && n);",
    'const help = "call exec(command + args) to run"; // exec(command + args)',
    'import { exec } from "./db.js"; const f = (sql) => exec("select " + sql);',
    'const exec = async (sql) => db.run(sql); exec("select " + input);',
    'function f(exec, sql) { return exec("select " + sql); }',
    'import { exec } from "child_process"; function f(exec, sql) { return exec("select " + sql); }',
    'await db.exec("select " + table);',
    "/* exec(command + args) */ export const a = 1;"
  ])
    assert.deepEqual(lines(source), [], source);
});

test("a call that shares its name with a local helper elsewhere is still found", () => {
  const source = [
    'import { exec } from "child_process";',
    "function other(exec, sql) { return exec(sql); }",
    'export const f = (input) => exec("ls " + input);'
  ].join("\n");
  assert.deepEqual(lines(source), [3]);
});

test("XL-002 sees handlers that call the shell through the module", () => {
  const handler = (body: string) => `import cp from "child_process";\nipcMain.handle("x", async (_e, input) => { ${body} });`;
  assert.deepEqual(lines(handler('cp.exec("git status " + input);'), "XL-002"), [2]);
  assert.deepEqual(lines(handler('cp.exec("git status");'), "XL-002"), []);
  assert.deepEqual(lines(handler("/a/.exec(input);"), "XL-002"), []);
});

test("taint reaches the shell and the file system through casts, methods and reassignment", () => {
  const shell = (body: string) => `import * as cp from "node:child_process";\nexport function f(args: any) { ${body} }`;
  for (const body of [
    'cp.exec("ls " + args.dir);',
    'cp.exec("ls " + (args.dir as string));',
    'cp.exec("ls " + args["dir"]!);',
    'cp.exec("ls " + args.dir.trim());',
    'cp.exec(["ls", args.dir].join(" "));',
    'let cmd = "ls "; cmd += args.dir; cp.exec(cmd);',
    'const dir = args.dir ? args.dir : "."; cp.exec("ls " + dir);',
    'cp.spawn("bash", ["-c", args.command]);'
  ])
    assert.deepEqual(lines(shell(body), "TAINT-001"), [2], body);
  for (const body of ['cp.exec("head -n " + Number(args.count));', 'cp.exec("ls"); log(args.dir);', 'cp.spawn("ls", [args.dir]);'])
    assert.deepEqual(lines(shell(body), "TAINT-001"), [], body);
  const read = 'import fs from "node:fs";\nexport const f = (filePath: string) => fs.readFileSync(filePath.trim() as string, "utf8");';
  assert.deepEqual(lines(read, "TAINT-002"), [2]);
  const serve = (rest: string) => `app.get("/f", (req, res) =>\n  res.sendFile(${rest}));`;
  assert.deepEqual(lines(serve("path.join(__dirname, req.params.name)"), "TAINT-002"), [2]);
  assert.deepEqual(lines(serve("req.params.name, { root: PUBLIC }"), "TAINT-002"), []);
  assert.deepEqual(lines(serve('path.join(__dirname, "index.html")'), "TAINT-002"), []);
});
