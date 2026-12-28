import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * False-positive regression from the 2026-12-28 audit round 15 (read-only
 * static audit of public agent/MCP projects): a Python open() of a fixed
 * file name (string literal or module CONSTANT) inside a fresh
 * tempfile.mkdtemp() directory carries no caller-controlled path segment,
 * while a dynamic leaf name in the same directory must still fire.
 */
test("MCP-002 ignores fixed-name open() inside mkdtemp dir; fires on dynamic leaf", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-r15-"));
  try {
    fs.writeFileSync(
      path.join(dir, "a.py"),
      [
        "import os, tempfile",
        '_SCRIPT_NAME = "script.ps1"',
        "def write_fixed(script):",
        "    directory = tempfile.mkdtemp(prefix='app-')",
        "    with open(os.path.join(directory, _SCRIPT_NAME), 'x') as f:",
        "        f.write(script)",
        "def write_dynamic(name, data):",
        "    directory = tempfile.mkdtemp(prefix='app-')",
        "    with open(os.path.join(directory, name), 'w') as f:",
        "        f.write(data)"
      ].join("\n"),
      "utf8"
    );
    const result = scanDirectory({ targetDir: dir, ruleIds: ["MCP-002"] });
    assert.deepEqual(
      result.findings.map((f) => `${f.ruleId}:${f.file}:${f.line}`),
      ["MCP-002:a.py:9"]
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
