import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

function reported(script: string, fileName = "package.json"): string[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-inspect-"));
  try {
    fs.writeFileSync(path.join(dir, fileName), JSON.stringify({ name: "demo", scripts: { run: script } }, null, 2), "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["CFG-003"] }).findings.map((f) => f.message);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("CFG-003 reports a debugger flag that starts Electron", () => {
  for (const [script, flag] of [
    ["electron . --inspect", "--inspect"],
    ["electron --inspect-brk=9229 .", "--inspect-brk=9229"],
    ["npm run build && cross-env NODE_ENV=production npx electron@30 . --inspect=127.0.0.1:9229", "--inspect=127.0.0.1:9229"],
    ["electron-forge start -- --inspect=9229", "--inspect=9229"],
    ['concurrently "vite" "electron . --inspect"', "--inspect"]
  ]) {
    const messages = reported(script);
    assert.equal(messages.length, 1, script);
    assert.ok(messages[0].includes(`Electron/Chromium flag "${flag}"`), messages[0]);
  }
});

test("CFG-003 reports a debugger that any program opens to other machines", () => {
  for (const script of [
    "node --inspect=0.0.0.0:9229 server.js",
    "node --inspect-brk=0.0.0.0 server.js",
    "NODE_OPTIONS='--inspect=0.0.0.0:9229' next start",
    "node --inspect=[::]:9229 server.js",
    "electron . --inspect=0.0.0.0:9229",
    "mocha --inspect && node --inspect=192.168.1.4:9229 server.js"
  ]) {
    const messages = reported(script);
    assert.equal(messages.length, 1, script);
    assert.match(messages[0], /debugger to other machines/, script);
  }
});

test("CFG-003 leaves alone how Node programs are debugged on one machine", () => {
  for (const script of [
    "mocha --inspect-brk",
    "vitest --inspect-brk --no-file-parallelism",
    "node --inspect server.js",
    "node --inspect=9229 server.js",
    "node --inspect-brk=localhost:9229 node_modules/.bin/jest --runInBand",
    "npm run test-spec -- --inspect-brk",
    "electron-mocha --inspect",
    "electron-builder && node --inspect server.js",
    "electron .",
    "electron . --inspector",
    "eslint --inspect-config"
  ])
    assert.deepEqual(reported(script), [], script);
  assert.deepEqual(reported("electron . --inspect", "other.json"), []);
});

test("CFG-003 matches the names of the other flags whole", () => {
  for (const script of ["electron . --no-sandbox", "electron . --remote-debugging-port=9222", "electron . --disable-web-security"])
    assert.equal(reported(script).length, 1, script);
  for (const script of ["electron . --no-sandboxed", "electron . --remote-debugging-ports"]) assert.deepEqual(reported(script), [], script);
});
