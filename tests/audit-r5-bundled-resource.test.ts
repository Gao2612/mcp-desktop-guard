import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * False-positive regression from the 2026-12-23 audit round 5 (read-only
 * static audit of public MCP servers): opening a package-bundled resource
 * via a *_bundled_*_path() helper or Path(__file__) is not a tool-controlled
 * path, while bare dynamic open() must still fire.
 */
test("MCP-002 ignores package-bundled resource opens; fires on dynamic paths", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-r5-"));
  try {
    fs.writeFileSync(
      path.join(dir, "a.py"),
      [
        "def load():",
        "    with open(_bundled_rules_path(), 'r') as f:",
        "        return f.read()",
        "    with open(Path(__file__).parent / 'data.txt') as f:",
        "        return f.read()",
        "    with open(os.path.join(base_dir, name)) as f:",
        "        return f.read()",
        "    with open(get_user_path()) as f:",
        "        return f.read()"
      ].join("\n"),
      "utf8"
    );
    const result = scanDirectory({ targetDir: dir, ruleIds: ["MCP-002"] });
    const hits = result.findings.map((f) => `${f.ruleId}:${f.file}:${f.line}`).sort();
    assert.deepEqual(hits, ["MCP-002:a.py:6", "MCP-002:a.py:8"]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
