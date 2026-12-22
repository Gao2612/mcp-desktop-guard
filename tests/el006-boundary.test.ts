import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * Per-rule boundary tests for EL-006 (unvalidated shell.openExternal inside
 * setWindowOpenHandler). The handler is often factored out into a named
 * function and registered by reference — `setWindowOpenHandler(handler)` —
 * so EL-006 must resolve intra-file callback definitions, not only inline
 * arrow functions, or the common factored form slips through.
 */
function scanEl006(source: string): number[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-el006-"));
  try {
    fs.writeFileSync(path.join(dir, "main.ts"), source, "utf8");
    const result = scanDirectory({ targetDir: dir, ruleIds: ["EL-006"] });
    return result.findings.map((f) => f.line).sort((a, b) => a - b);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("EL-006 fires on inline, named, hoisted, and aliased unvalidated handlers", () => {
  const lines = scanEl006(
    [
      'import { shell } from "electron";', // 1
      "declare const win: any;", // 2
      "win.webContents.setWindowOpenHandler(({ url }: any) => { shell.openExternal(url); return { action: \"deny\" }; });", // 3 inline
      "const namedHandler = ({ url }: any) => { shell.openExternal(url); return { action: \"deny\" }; };", // 4
      "win.webContents.setWindowOpenHandler(namedHandler);", // 5 named const arrow
      "const aliasHandler = namedHandler;", // 6
      "win.webContents.setWindowOpenHandler(aliasHandler);", // 7 alias of named
      "win.webContents.setWindowOpenHandler(hoistedHandler);", // 8 hoisted declaration below
      "function hoistedHandler({ url }: any) { shell.openExternal(url); return { action: \"deny\" }; }" // 9
    ].join("\n")
  );
  assert.deepEqual(lines, [3, 5, 7, 8]);
});

test("EL-006 stays silent on guarded, non-opening, and unresolved handlers", () => {
  const lines = scanEl006(
    [
      'import { shell } from "electron";', // 1
      "declare const win: any;", // 2
      "declare const importedHandler: any;", // 3 unresolved in this file
      "const guardedHandler = ({ url }: any) => {", // 4
      "  if (new URL(url).protocol === \"https:\") shell.openExternal(url);", // 5
      "  return { action: \"deny\" };", // 6
      "};", // 7
      "win.webContents.setWindowOpenHandler(guardedHandler);", // 8 guarded named
      "win.webContents.setWindowOpenHandler(({ url }: any) => {", // 9
      "  if (url.startsWith(\"https://\")) shell.openExternal(url);", // 10
      "  return { action: \"deny\" };", // 11
      "});", // 12 guarded inline
      "const denyOnly = () => ({ action: \"deny\" });", // 13
      "win.webContents.setWindowOpenHandler(denyOnly);", // 14 never opens external
      "win.webContents.setWindowOpenHandler(importedHandler);" // 15 cannot resolve, no guess
    ].join("\n")
  );
  assert.deepEqual(lines, []);
});
