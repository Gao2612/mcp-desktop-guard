import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * Per-rule boundary tests for CFG-003 (unsafe Electron launch flags).
 * The rule description has long listed `--inspect-brk`, but the flag
 * pattern never matched the Node inspector flags, so a production
 * script opening an inspector endpoint scanned clean. Flag names must
 * also match whole: `--inspector` or `--no-sandboxed` are different
 * flags and must stay silent.
 */
function scanCfg003(scripts: Record<string, string>, fileName = "package.json"): string[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-cfg003-"));
  try {
    fs.writeFileSync(
      path.join(dir, fileName),
      JSON.stringify({ name: "demo", scripts }, null, 2),
      "utf8"
    );
    return scanDirectory({ targetDir: dir, ruleIds: ["CFG-003"] }).findings.map(
      (f) => f.message
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("CFG-003 fires on Node inspector flags, bare and with an endpoint", () => {
  const messages = scanCfg003({
    inspect: "electron . --inspect",
    inspectPort: "electron . --inspect=9229",
    inspectBrk: "electron . --inspect-brk",
    inspectBrkHost: "electron . --inspect-brk=127.0.0.1:9229"
  });
  assert.equal(messages.length, 4);
  assert.ok(messages.some((m) => m.includes('"--inspect"')));
  assert.ok(messages.some((m) => m.includes('"--inspect=9229"')));
  assert.ok(messages.some((m) => m.includes('"--inspect-brk"')));
  assert.ok(messages.some((m) => m.includes('"--inspect-brk=127.0.0.1:9229"')));
});

test("CFG-003 still fires on the previously covered flags", () => {
  const messages = scanCfg003({
    start: "electron . --no-sandbox",
    debug: "electron . --remote-debugging-port=9222",
    insecure: "electron . --disable-web-security --ignore-certificate-errors"
  });
  assert.equal(messages.length, 3);
});

test("CFG-003 stays silent on lookalike flag names and safe scripts", () => {
  const messages = scanCfg003({
    start: "electron .",
    inspector: "electron . --inspector",
    sandboxed: "electron . --no-sandboxed",
    brkish: "electron . --inspect-brkish",
    ports: "electron . --remote-debugging-ports"
  });
  assert.deepEqual(messages, []);
});

test("CFG-003 only reads package.json scripts", () => {
  assert.deepEqual(scanCfg003({ start: "electron . --inspect-brk" }, "other.json"), []);
});
