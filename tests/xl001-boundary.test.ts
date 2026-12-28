import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * Per-rule boundary tests for XL-001 (raw ipcRenderer / Node module exposed
 * through contextBridge). The require() spelling hands the renderer the
 * same raw module as the imported identifier, so it must fire too —
 * including as the whole exposed value, not only inside an object literal,
 * and including the fs/promises subpath.
 */
function scanXl001(source: string): number[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-xl001-"));
  try {
    fs.writeFileSync(path.join(dir, "preload.ts"), source, "utf8");
    const result = scanDirectory({ targetDir: dir, ruleIds: ["XL-001"] });
    return result.findings.map((f) => f.line).sort((a, b) => a - b);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("XL-001 fires on raw modules exposed via require(), not only identifiers", () => {
  const lines = scanXl001(
    [
      'import { contextBridge, ipcRenderer } from "electron";', // 1
      "declare const require: any;", // 2
      'contextBridge.exposeInMainWorld("ipc", ipcRenderer);', // 3 identifier (existing)
      'contextBridge.exposeInMainWorld("fs", require("fs"));', // 4 direct require
      'contextBridge.exposeInMainWorld("cp", require("node:child_process"));', // 5 node: prefix
      'contextBridge.exposeInMainWorld("fsp", require("fs/promises"));', // 6 subpath, direct
      'contextBridge.exposeInMainWorld("api", { fsp: require("node:fs/promises") });' // 7 subpath, property
    ].join("\n")
  );
  assert.deepEqual(lines, [3, 4, 5, 6, 7]);
});

test("XL-001 stays silent on wrappers and non-privileged modules", () => {
  const lines = scanXl001(
    [
      'import { contextBridge, ipcRenderer } from "electron";', // 1
      "declare const require: any;", // 2
      'contextBridge.exposeInMainWorld("api", { ping: () => ipcRenderer.invoke("ping") });', // 3 task-specific wrapper
      'contextBridge.exposeInMainWorld("path", require("path"));', // 4 not a privileged module
      'contextBridge.exposeInMainWorld("util", { join: require("node:path").join });' // 5 single helper
    ].join("\n")
  );
  assert.deepEqual(lines, []);
});
