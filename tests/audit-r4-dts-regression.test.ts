import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * False-positive regression from the 2026-12-23 audit round against a
 * Cloudflare Workers MCP monorepo (read-only static audit): every app
 * ships a generated worker-configuration.d.ts whose URLPattern
 * interface declares `exec(input?: ...): URLPatternResult | null;`,
 * which MCP-001 reported as critical shell execution (18 hits).
 * Declaration files hold type signatures only, so they are not scanned;
 * real .ts shell execution must still fire.
 */
test("declaration files (.d.ts/.d.mts/.d.cts) are not scanned; real exec still fires", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-dts-"));
  try {
    fs.writeFileSync(
      path.join(dir, "worker-configuration.d.ts"),
      [
        "interface URLPattern {",
        "  exec(input?: string, baseURL?: string): unknown | null;",
        "}",
        "declare const exec: (cmd: string) => void;"
      ].join("\n"),
      "utf8"
    );
    fs.writeFileSync(path.join(dir, "types.d.mts"), "export declare function exec(cmd: string): void;\n", "utf8");
    fs.writeFileSync(path.join(dir, "types.d.cts"), "export declare function exec(cmd: string): void;\n", "utf8");
    fs.writeFileSync(
      path.join(dir, "tool.ts"),
      ['import { exec } from "node:child_process";', "export const run = (cmd: string) => exec(`git status ${cmd}`);"].join("\n"),
      "utf8"
    );
    const result = scanDirectory({ targetDir: dir, ruleIds: ["MCP-001"] });
    assert.deepEqual(
      result.findings.map((f) => `${f.ruleId}:${f.file}:${f.line}`),
      ["MCP-001:tool.ts:2"]
    );
    assert.equal(result.summary.totalFilesScanned, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
