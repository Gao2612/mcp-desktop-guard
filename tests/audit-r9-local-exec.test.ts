import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * False-positive regression from the 2026-12-25 audit round 9 (read-only
 * static audit of public MCP servers): a locally defined `exec` helper
 * (const exec = async ({ signal }) => ...) with no child_process import
 * is not shell execution, while an imported child_process exec with a
 * dynamic command must still fire.
 */
test("MCP-001 ignores locally defined exec helper; fires on child_process exec", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-r9-"));
  try {
    fs.writeFileSync(
      path.join(dir, "local.ts"),
      [
        "export async function run(ctx: any) {",
        "  const exec = async ({ signal }: any) => fetch(ctx.url, { signal });",
        "  return await exec({ signal: ctx.signal });",
        "}"
      ].join("\n"),
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "shell.ts"),
      [
        'import { exec } from "node:child_process";',
        "export function run(cmd: string) {",
        "  return exec(cmd);",
        "}"
      ].join("\n"),
      "utf8"
    );
    const result = scanDirectory({ targetDir: dir, ruleIds: ["MCP-001"] });
    assert.deepEqual(
      result.findings.map((f) => `${f.ruleId}:${f.file}:${f.line}`),
      ["MCP-001:shell.ts:3"]
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
