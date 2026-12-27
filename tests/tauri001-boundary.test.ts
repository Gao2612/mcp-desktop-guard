import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * Per-rule boundary tests for TAURI-001 `dangerousRemoteDomainIpcAccess`.
 * An empty array grants no remote domain anything, so it must stay silent
 * (like an empty shell `allow` list). Tauri also reads `tauri.conf.json5`,
 * where keys may be unquoted or single-quoted; that file must be scanned
 * and its grants reported, not silently skipped.
 */
function scanTauri001(files: Record<string, string>): number[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-tauri001-"));
  try {
    for (const [name, source] of Object.entries(files)) {
      const full = path.join(dir, name);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, source, "utf8");
    }
    const result = scanDirectory({ targetDir: dir, ruleIds: ["TAURI-001"] });
    return result.findings.map((f) => f.line).sort((a, b) => a - b);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const grant = '{ domain: "untrusted.example.com", windows: ["main"], enableTauriAPI: true }';

test("TAURI-001 fires on a non-empty dangerousRemoteDomainIpcAccess grant", () => {
  const json = JSON.stringify(
    {
      app: {
        security: {
          dangerousRemoteDomainIpcAccess: [
            { domain: "untrusted.example.com", windows: ["main"], enableTauriAPI: true }
          ]
        }
      }
    },
    null,
    2
  );
  assert.equal(scanTauri001({ "tauri.conf.json": json }).length, 1);
});

test("TAURI-001 scans tauri.conf.json5, including unquoted and single-quoted keys", () => {
  const unquoted = `{\n  app: { security: { dangerousRemoteDomainIpcAccess: [${grant}] } }\n}\n`;
  assert.deepEqual(scanTauri001({ "tauri.conf.json5": unquoted }), [2]);
  const singleQuoted = `{\n  'dangerousRemoteDomainIpcAccess': [${grant}]\n}\n`;
  assert.deepEqual(scanTauri001({ "tauri.conf.json5": singleQuoted }), [2]);
});

test("TAURI-001 stays silent on an empty dangerousRemoteDomainIpcAccess array", () => {
  assert.deepEqual(
    scanTauri001({ "tauri.conf.json": '{ "app": { "security": { "dangerousRemoteDomainIpcAccess": [] } } }' }),
    []
  );
  assert.deepEqual(
    scanTauri001({
      "tauri.conf.json": '{\n  "dangerousRemoteDomainIpcAccess": [\n  ]\n}\n',
      "tauri.conf.json5": "{\n  dangerousRemoteDomainIpcAccess: []\n}\n"
    }),
    []
  );
});

test("TAURI-001 stays silent outside Tauri config files", () => {
  const json = JSON.stringify({ dangerousRemoteDomainIpcAccess: [{ domain: "untrusted.example.com" }] });
  assert.deepEqual(scanTauri001({ "other.json": json }), []);
});
