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

const SHELL_TOOL = 'import { exec } from "node:child_process";\nexport function run(input: string) { exec(input); }\n';

test("deeply nested or malformed files neither crash the scan nor hide a neighbour", () => {
  const files = {
    "tool.ts": SHELL_TOOL,
    "comma.ts": `x = ${"0,".repeat(100_000)}0;\n`,
    "chain.ts": `x${".a()".repeat(20_000)};\n`,
    "mcp.json": "null",
    "sub/mcp.json": '{"mcpServers":{"a":null,"b":[],"c":{"args":[null],"env":null}}}',
    "sub/package.json": '{"scripts":null,"dependencies":"x"}',
    "tauri.conf.json": "[".repeat(50_000)
  };
  withTarget(files, (dir) => assert.ok(found(scanDirectory({ targetDir: dir })).includes("MCP-001:tool.ts:2")));
});

test("source that is too deeply nested for the parser is named and withholds the grade", () => {
  withTarget({ "a.ts": `${SHELL_TOOL}x = ${"(".repeat(50_000)}1${")".repeat(50_000)};\n` }, (dir) => {
    const result = scanDirectory({ targetDir: dir });
    assert.deepEqual(result.skippedFiles, [{ file: "a.ts", reason: "too-complex", sourceCode: true }]);
    assert.equal(result.summary.grade, "N/A");
    assert.ok(found(result).includes("MCP-001:a.ts:2"));
  });
});

test("encodings and line terminators that programs accept do not hide code", () => {
  const manifest = '{ "mcpServers": { "a": { "command": "npx", "args": ["-y", "unpinned"] } } }';
  const utf16 = (text: string) => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, "utf16le")]);
  for (const content of [`\uFEFF${manifest}`, utf16(manifest), `// local servers\n${manifest.replace(/\] \}/, "], }")}`])
    withTarget({ "mcp.json": content }, (dir) =>
      assert.equal(scanDirectory({ targetDir: dir, ruleIds: ["CFG-002"] }).findings.length, 1)
    );
  for (const content of [utf16(SHELL_TOOL), ...["\r", "\u2028", "\u2029"].map((end) => `// note${end}${SHELL_TOOL.replace(/\n/g, end)}`)])
    withTarget({ "tool.ts": content }, (dir) =>
      assert.equal(scanDirectory({ targetDir: dir, ruleIds: ["MCP-001"] }).findings.length, 1)
    );
});

test("a directory that cannot be read is named and withholds the grade", { skip: process.getuid?.() === 0 && "root reads everything" }, () => {
  withTarget({ "ok.ts": "export const a = 1;\n", "secret/tool.ts": SHELL_TOOL }, (dir) => {
    fs.chmodSync(path.join(dir, "secret"), 0);
    try {
      const result = scanDirectory({ targetDir: dir });
      assert.deepEqual(result.skippedFiles, [{ file: "secret/", reason: "unreadable", sourceCode: true }]);
      assert.equal(result.summary.grade, "N/A");
    } finally {
      fs.chmodSync(path.join(dir, "secret"), 0o700);
    }
  });
});
