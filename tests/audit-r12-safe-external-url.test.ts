import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * False-positive regression from the 2026-12-27 audit round 12 (read-only
 * static audit of public MCP/agent repos): an Electron main process that
 * gates shell.openExternal() behind an isSafeExternalUrl() protocol
 * allowlist helper was still flagged by EL-004/EL-006 because that helper
 * name was not in the recognized validator list, while a bare dynamic
 * openExternal() must still fire.
 */
test("EL-004/EL-006 ignore isSafeExternalUrl-gated openExternal; fire on bare dynamic call", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-r12-"));
  try {
    fs.writeFileSync(
      path.join(dir, "main.ts"),
      [
        "function isSafeExternalUrl(url: string): boolean {",
        "  const parsed = new URL(url);",
        '  return parsed.protocol === "https:" || parsed.protocol === "http:";',
        "}",
        "export function wire(window: any) {",
        '  window.webContents.setWindowOpenHandler(({ url }: any) => {',
        "    if (isSafeExternalUrl(url)) {",
        "      void shell.openExternal(url);",
        "    }",
        '    return { action: "deny" };',
        "  });",
        "}",
        "export function bare(url: string) {",
        "  void shell.openExternal(url);",
        "}"
      ].join("\n"),
      "utf8"
    );
    const result = scanDirectory({ targetDir: dir, ruleIds: ["EL-004", "EL-006"] });
    assert.deepEqual(
      result.findings.map((f) => `${f.ruleId}:${f.file}:${f.line}`),
      ["EL-004:main.ts:14"]
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
