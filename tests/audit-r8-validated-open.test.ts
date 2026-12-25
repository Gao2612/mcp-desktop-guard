import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * False-positive regression from the 2026-12-25 audit round 8 (read-only
 * static audit of public MCP servers): a Python open() whose path argument
 * is wrapped inline in an explicit validator call
 * (open(str(validate_file_path(p)), "rb", opener=...)) carries its root
 * boundary check inside the wrapper, while a bare dynamic open() must
 * still fire.
 */
test("MCP-002 ignores validator-wrapped Python open(); fires on bare dynamic open()", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-r8-"));
  try {
    fs.writeFileSync(
      path.join(dir, "a.py"),
      [
        "def read_validated(file_path):",
        '    return open(str(validate_file_path(file_path)), "rb", opener=_open_validated)',
        "",
        "def read_bare():",
        '    return open(get_user_path(), "rb")'
      ].join("\n"),
      "utf8"
    );
    const result = scanDirectory({ targetDir: dir, ruleIds: ["MCP-002"] });
    assert.deepEqual(
      result.findings.map((f) => `${f.ruleId}:${f.file}:${f.line}`),
      ["MCP-002:a.py:5"]
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
