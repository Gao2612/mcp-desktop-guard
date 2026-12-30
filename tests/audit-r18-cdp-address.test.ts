import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * Audit-feedback from the 2026-12-30 round-18 read-only audit (desanitized
 * pattern only): a browser-automation tool spawned Chrome with the DevTools
 * Protocol bound to every interface while the tool itself only dialed the
 * loopback debugging URL. CFG-003 already flagged --remote-debugging-port
 * in package.json scripts, but a script carrying only
 * --remote-debugging-address=0.0.0.0 (or ::) slipped through. The CDP
 * endpoint has no authentication, so an all-interfaces bind must fire;
 * loopback binds must stay silent.
 */
function reported(script: string): string[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-r18-"));
  try {
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "demo", scripts: { run: script } }, null, 2),
      "utf8"
    );
    return scanDirectory({ targetDir: dir, ruleIds: ["CFG-003"] }).findings.map(
      (f) => f.message
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("CFG-003 flags a DevTools endpoint bound to every interface", () => {
  for (const script of [
    "chrome --remote-debugging-address=0.0.0.0 about:blank",
    "chromium --remote-debugging-address=:: --headless",
    "google-chrome --remote-debugging-address 0.0.0.0 about:blank"
  ]) {
    const messages = reported(script);
    assert.equal(messages.length, 1, script);
    assert.match(messages[0], /debugger to other machines/, script);
  }
});

test("CFG-003 leaves loopback DevTools binds alone", () => {
  for (const script of [
    "chrome --remote-debugging-address=127.0.0.1 about:blank",
    "chrome --remote-debugging-address=::1 about:blank",
    "chrome --remote-debugging-addresses=0.0.0.0 about:blank"
  ])
    assert.deepEqual(reported(script), [], script);
});
