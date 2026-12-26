import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanDirectory } from "../src/scanner.js";
import type { ScanResult } from "../src/types.js";

/** Hostile or broken input must not run code, crash the scan, or pass for clean. */
const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "src", "cli.js");

function withTarget(files: Record<string, string | Buffer>, run: (dir: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-safety-"));
  try {
    for (const [name, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), content);
    }
    run(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
const found = (result: ScanResult) => result.findings.map((f) => `${f.ruleId}:${f.file}:${f.line}`);

test("scanning from inside a repository never imports its Python files", () => {
  const plant = 'open("RAN", "w").write("x")\n';
  const files = { "ast.py": plant, "json.py": plant, "sys.py": plant, "sitecustomize.py": plant, "tool.py": 'import os\nos.system("rm " + name)\n' };
  withTarget(files, (dir) => {
    const run = spawnSync(process.execPath, [CLI, "."], { cwd: dir, encoding: "utf8", env: { ...process.env, PYTHONPATH: dir } });
    assert.equal(fs.existsSync(path.join(dir, "RAN")), false);
    assert.match(run.stdout, /MCP-001/);
  });
});

test("a Python file that does not parse falls back to text rules", () => {
  withTarget({ "tool.py": 'import os\nprint "legacy"\nos.system("rm " + name)\n' }, (dir) => {
    assert.deepEqual(found(scanDirectory({ targetDir: dir, ruleIds: ["MCP-001"] })), ["MCP-001:tool.py:3"]);
  });
});
