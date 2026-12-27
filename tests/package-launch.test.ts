import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/** Packages that CFG-002 reports for one server command. */
function unpinned(command: string, ...args: string[]): string[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-launch-"));
  try {
    fs.writeFileSync(path.join(dir, "mcp.json"), JSON.stringify({ mcpServers: { demo: { command, args } } }), "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["CFG-002"] }).findings.map((f) => / runs "\S+ (.*?)" without/.exec(f.message)?.[1] ?? f.message);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("CFG-002 checks every package that a command installs", () => {
  assert.deepEqual(unpinned("uvx", "--with", "extra", "tool==1.0.0"), ["extra"]);
  assert.deepEqual(unpinned("uvx", "--with=one,two==2.0.0", "tool"), ["one", "tool"]);
  assert.deepEqual(unpinned("uvx", "--from", "tool==1.0.0", "--with", "extra", "run-tool"), ["extra"]);
  assert.deepEqual(unpinned("npx", "-y", "-p", "a@1.2.3", "-p", "b", "a-bin"), ["b"]);
  assert.deepEqual(unpinned("npx", "--package=a", "--package", "b@1.2.3", "a-bin"), ["a"]);
  assert.deepEqual(unpinned("bunx", "-p", "a", "a-bin"), ["a"]);
  assert.deepEqual(unpinned("npx", "-p", "a", "-c", "a-bin --serve"), ["a"]);
  assert.deepEqual(unpinned("pnpm", "--package=a", "dlx", "a-bin"), ["a"]);
});

test("CFG-002 does not take the value of an option for a package, or a switch for an option", () => {
  assert.deepEqual(unpinned("uvx", "-p", "3.12", "tool==1.0.0"), []);
  assert.deepEqual(unpinned("uvx", "--python", "3.12", "tool"), ["tool"]);
  assert.deepEqual(unpinned("uvx", "--index-url", "https://pypi.example.test/simple", "tool==1.0.0"), []);
  assert.deepEqual(unpinned("npx", "--prefix", "/", "-y", "@scope/cli@1.2.3", "hook"), []);
  assert.deepEqual(unpinned("npx", "--yes", "tool"), ["tool"]);
  assert.deepEqual(unpinned("npx", "--quiet", "tool", "--with", "x"), ["tool"]);
  // `--with` and `--from` mean nothing to npx, so the word after them is still looked at.
  assert.deepEqual(unpinned("npx", "--from", "tool"), ["tool"]);
  assert.deepEqual(unpinned("npx", "--", "tool"), ["tool"]);
  assert.deepEqual(unpinned("npx", "--prefix"), []);
});

test("CFG-002 knows a pinned commit, a local folder and a project script", () => {
  const commit = "0123456789abcdef0123456789abcdef01234567";
  assert.deepEqual(unpinned("uvx", "--from", `git+https://git.example.test/tool@${commit}`, "tool"), []);
  assert.deepEqual(unpinned("uvx", "--from", "git+https://git.example.test/tool@main", "tool"), ["git+https://git.example.test/tool@main"]);
  assert.deepEqual(unpinned("uvx", "--from", ".", "tool"), []);
  assert.deepEqual(unpinned("npx", "./server"), []);
  assert.deepEqual(unpinned("pnpm", "--dir", "/srv/app", "start"), []);
  assert.deepEqual(unpinned("pnpm", "dlx", "tool"), ["tool"]);
  assert.deepEqual(unpinned("npx", "tool@latest"), ["tool@latest"]);
});
