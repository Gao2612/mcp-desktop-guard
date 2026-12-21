import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * Per-rule boundary tests for EL-003 (mixed content / TLS bypass).
 * EL-001/EL-002 resolve intra-file boolean constants; EL-003 must too,
 * otherwise `allowRunningInsecureContent: SOME_CONST` slips through.
 */
function scanEl003(source: string): number[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-el003-"));
  try {
    fs.writeFileSync(path.join(dir, "app.ts"), source, "utf8");
    const result = scanDirectory({ targetDir: dir, ruleIds: ["EL-003"] });
    return result.findings.map((f) => f.line).sort((a, b) => a - b);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("EL-003 fires on literal, constant, negated-constant, and quoted-key true", () => {
  const lines = scanEl003(
    [
      "const ALLOW_INSECURE = true;",
      "const BLOCK_INSECURE = false;",
      "export const a = { webPreferences: { allowRunningInsecureContent: true } };",
      "export const b = { webPreferences: { allowRunningInsecureContent: ALLOW_INSECURE } };",
      "export const c = { webPreferences: { allowRunningInsecureContent: !BLOCK_INSECURE } };",
      'export const d = { webPreferences: { "allowRunningInsecureContent": ALLOW_INSECURE } };'
    ].join("\n")
  );
  assert.deepEqual(lines, [3, 4, 5, 6]);
});

test("EL-003 stays silent on false, negated-true, and unresolved values", () => {
  const lines = scanEl003(
    [
      "const ALLOW_INSECURE = true;",
      "const BLOCK_INSECURE = false;",
      "declare const fromEnv: boolean;",
      "export const a = { webPreferences: { allowRunningInsecureContent: false } };",
      "export const b = { webPreferences: { allowRunningInsecureContent: BLOCK_INSECURE } };",
      "export const c = { webPreferences: { allowRunningInsecureContent: !ALLOW_INSECURE } };",
      "export const d = { webPreferences: { allowRunningInsecureContent: fromEnv } };"
    ].join("\n")
  );
  assert.deepEqual(lines, []);
});
