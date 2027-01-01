import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";

const manifest = JSON.parse(fs.readFileSync("package.json", "utf8")) as { name: string; dependencies: Record<string, string>; bundleDependencies: string[]; files: string[]; scripts: Record<string, string> };
const made: string[] = [];
after(() => made.forEach((dir) => fs.rmSync(dir, { recursive: true, force: true })));

function temp(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-install-"));
  made.push(dir);
  return dir;
}

function write(dir: string, name: string, text: string): void {
  fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
  fs.writeFileSync(path.join(dir, name), text, "utf8");
}

/** A clone as npm makes it for `npm install -g`, with stand-ins for npm and the compiler that write down how they were started. */
function clone(hasCompiler = false) {
  const dir = fs.realpathSync(temp());
  write(dir, "scripts/prepare.mjs", fs.readFileSync("scripts/prepare.mjs", "utf8"));
  write(dir, "src/index.ts", "");
  write(dir, "dist/cli.js", "");
  const note = `const fs = require("fs"); fs.appendFileSync(${JSON.stringify(path.join(dir, "ran"))}, JSON.stringify([NAME, process.argv.slice(2), process.cwd(), Object.keys(process.env).filter((n) => /^npm_config_(global|omit)$/.test(n))]) + "\\n");`;
  write(dir, "npm.cjs", note.replace("NAME", `"npm"`));
  if (hasCompiler) write(dir, "node_modules/typescript/bin/tsc", note.replace("NAME", `"tsc"`));
  const prefix = path.join(dir, "prefix");
  const place = path.join(prefix, process.platform === "win32" ? "" : "lib", "node_modules", manifest.name);
  fs.mkdirSync(path.dirname(place), { recursive: true });
  const prepare = (isGlobal: boolean) => {
    const { npm_config_global: _, npm_config_omit: __, ...env } = process.env;
    const { status } = spawnSync(process.execPath, [path.join(dir, "scripts/prepare.mjs")], { env: { ...env, ...(isGlobal ? { npm_config_global: "true", npm_config_omit: "dev" } : {}), npm_config_global_prefix: prefix, npm_execpath: path.join(dir, "npm.cjs") } });
    const ran = fs.existsSync(path.join(dir, "ran")) ? fs.readFileSync(path.join(dir, "ran"), "utf8").trim().split("\n").map((line) => JSON.parse(line) as [string, string[], string, string[]]) : [];
    return { status, ran };
  };
  return { dir, place, prepare };
}

test("what the package needs to run comes with it", () => {
  // With -g, npm moves away what it has installed beside the package before that is built.
  assert.deepEqual([...manifest.bundleDependencies].sort(), Object.keys(manifest.dependencies).sort());
});

test("the script that npm builds the package with is part of the package", () => {
  assert.equal(manifest.scripts.prepare, "node scripts/prepare.mjs");
  assert.ok(manifest.files.includes("scripts/prepare.mjs"));
});

test("npm install -g from GitHub gets the build what it needs, and the package its place", () => {
  const { dir, place, prepare } = clone();
  fs.symlinkSync(dir, place, "junction");
  const { status, ran } = prepare(true);
  assert.equal(status, 0);
  assert.deepEqual(ran, [["npm", ["ci", "--include=dev", "--no-audit", "--no-fund"], dir, []]]);
  assert.deepEqual([fs.lstatSync(place).isSymbolicLink(), fs.readdirSync(place)], [false, []]);
  assert.ok(fs.existsSync(path.join(dir, "src/index.ts")));
});

test("what else stands in that place is left alone", () => {
  const other = temp();
  write(other, "mine.txt", "mine");
  const linked = clone();
  fs.symlinkSync(other, linked.place, "junction");
  linked.prepare(true);
  assert.equal(fs.realpathSync(linked.place), fs.realpathSync(other));
  const installed = clone();
  write(installed.place, "package.json", "{}");
  installed.prepare(true);
  assert.deepEqual(fs.readdirSync(installed.place), ["package.json"]);
});

test("any other install only builds, and an installed package does nothing", () => {
  for (const isGlobal of [false, true]) {
    const { dir, place, prepare } = clone(true);
    fs.symlinkSync(dir, place, "junction");
    const { status, ran } = prepare(isGlobal);
    assert.deepEqual([status, ran.map(([name, args]) => [name, args])], [0, [["tsc", ["-p", "tsconfig.json"]]]]);
    assert.ok(fs.lstatSync(place).isSymbolicLink());
    if (process.platform !== "win32") assert.equal(fs.statSync(path.join(dir, "dist/cli.js")).mode & 0o111, 0o111);
  }
  // Without a compiler it fails, and says so.
  assert.notEqual(clone().prepare(false).status, 0);
  const { dir, prepare } = clone();
  fs.rmSync(path.join(dir, "src"), { recursive: true });
  assert.deepEqual(prepare(true), { status: 0, ran: [] });
});
