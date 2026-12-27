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
function scanTauri001(files: Record<string, string>, ruleId = "TAURI-001"): number[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-tauri001-"));
  try {
    for (const [name, source] of Object.entries(files)) {
      const full = path.join(dir, name);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, source, "utf8");
    }
    const result = scanDirectory({ targetDir: dir, ruleIds: [ruleId] });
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

test("TAURI-001 is not misled by comments in tauri.conf.json5", () => {
  const conf = (body: string) => ({ "tauri.conf.json5": `{\n${body}\n}\n` });
  assert.deepEqual(scanTauri001(conf("  dangerousRemoteDomainIpcAccess: [ /* none */ ]")), []);
  assert.deepEqual(scanTauri001(conf("  dangerousRemoteDomainIpcAccess: [\n    // none yet\n  ]")), []);
  assert.deepEqual(scanTauri001(conf(`  // dangerousRemoteDomainIpcAccess: [${grant}]`)), []);
  assert.deepEqual(scanTauri001(conf(`  /* dangerousRemoteDomainIpcAccess */\n  dangerousRemoteDomainIpcAccess /* old */ : [${grant}]`)), [3]);
  assert.deepEqual(scanTauri001(conf(`  url: "https://example.com", dangerousRemoteDomainIpcAccess: [${grant}]`)), [2]);
});

test("TAURI-001 reads shell grants written the JSON5 way", () => {
  const shell = (body: string) => scanTauri001({ "capabilities/main.json5": `{\n  permissions: [\n    ${body}\n  ],\n}\n` });
  assert.deepEqual(shell("'shell:allow-execute',"), [3]);
  assert.deepEqual(shell("{ identifier: 'shell:allow-execute', allow: [{ name: 'sh', cmd: 'sh', args: true }] }"), [3]);
  assert.deepEqual(shell("{ identifier: 'shell:allow-execute', allow: [ /* nothing */ ], }"), []);
  assert.deepEqual(shell("// 'shell:allow-execute',"), []);
  assert.deepEqual(scanTauri001({ "tauri.conf.json5": "{\n  tauri: { allowlist: { shell: {\n    scope: true,\n  } } }\n}\n" }), [3]);
});

test("TAURI-002 reads filesystem scopes written the JSON5 way", () => {
  const scope = (body: string) => scanTauri001({ "tauri.conf.json5": `{\n  fs: {\n    ${body}\n  }\n}\n` }, "TAURI-002");
  assert.deepEqual(scope("scope: ['$HOME/**'],"), [3]);
  assert.deepEqual(scope("scope: ['$APPDATA/**'], // never '**'"), []);
  assert.deepEqual(scope("// scope: ['**'],"), []);
});
