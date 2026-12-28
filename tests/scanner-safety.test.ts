import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseJsTsAst } from "../src/ast.js";
import { runCrossFileTaintAnalysis } from "../src/crossFileTaint.js";
import { formatConsole } from "../src/reporters.js";
import { ALL_RULES } from "../src/rules/index.js";
import { scanDirectory } from "../src/scanner.js";
import type { AuditRule, FileContext, ScanResult } from "../src/types.js";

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
    "wide/package.json": JSON.stringify({ main: "dist/a.js", exports: Object.fromEntries(Array.from({ length: 150_000 }, (_, i) => [i, "0"])) }),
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

test("functions that call themselves with a part of what they were given are followed to an end", () => {
  const files = {
    "schema.ts": "function strip({ items }) {\n  items('x');\n  strip(items);\n}\nexport function start(input) {\n  strip(input);\n}\n",
    "mutual.ts": 'function left({ x }) {\n  right({ y: x });\n  x("ls");\n}\nfunction right({ y }) {\n  left(y);\n  left({ x: y.z });\n}\nexport const start = left;\n',
    "stored.mjs": 'import fs from "node:fs";\nimport { spawn } from "node:child_process";\nfunction save({ file, data }) {\n  fs.writeFileSync(file, data);\n  spawn(file);\n  save(file);\n  save({ file: data.file, data: data.data });\n}\n',
    "walk.py": "import os\ndef left(x):\n    os.system(x)\n    return right(x + '1')\ndef right(y):\n    return left(y.z)\n",
    "tool.ts": SHELL_TOOL
  };
  withTarget(files, (dir) => {
    const result = scanDirectory({ targetDir: dir });
    assert.deepEqual(result.skippedFiles, []);
    assert.ok(found(result).includes("MCP-001:tool.ts:2"));
  });
});

test("a rule that fails on one file leaves the other results standing and withholds the grade", () => {
  const broken = (error: Error): AuditRule => ({
    ...ALL_RULES[0],
    id: "TEST-001",
    languages: ["typescript"],
    evaluate: (ctx) => {
      if (ctx.relativePath === "bad.ts") throw error;
      return [];
    }
  });
  for (const [error, reason] of [[new TypeError("boom"), "rule-failed"], [new RangeError("deep"), "too-complex"]] as const)
    withTarget({ "bad.ts": SHELL_TOOL, "tool.ts": SHELL_TOOL }, (dir) => {
      const result = scanDirectory({ targetDir: dir, customRules: [broken(error)] });
      assert.deepEqual(result.skippedFiles, [{ file: "bad.ts", reason, sourceCode: true }]);
      assert.equal(result.summary.grade, "N/A");
      for (const place of ["MCP-001:bad.ts:2", "MCP-001:tool.ts:2"]) assert.ok(found(result).includes(place), place);
      assert.ok(formatConsole(result).includes(`bad.ts (${reason})`));
    });
});

test("a file that fails while calls are followed between files is named, and the others are still followed", () => {
  const files = {
    "bad.ts": 'import { run } from "./run.js";\nexport const go = (input: string) => run(input);\n',
    "run.ts": SHELL_TOOL,
    "tool.ts": 'import { run } from "./run.js";\nexport function handle(input: string) { run(input); }\n'
  };
  const contexts = Object.entries(files).map(([name, content]): FileContext => {
    const ast = parseJsTsAst(`/x/${name}`, content);
    if (name === "bad.ts") Object.defineProperty(ast, "statements", { get: () => { throw new RangeError("deep"); } });
    return { filePath: `/x/${name}`, relativePath: name, language: "typescript", content, lines: content.split("\n"), ast };
  });
  const failed: string[] = [];
  const findings = runCrossFileTaintAnalysis(contexts, (file) => void (failed.includes(file) || failed.push(file)));
  assert.deepEqual(failed, ["bad.ts"]);
  assert.ok(findings.some(({ file }) => file === "tool.ts"));
});

test("a Python file that parses but cannot be followed to the end withholds the grade", () => {
  const chain = Array.from({ length: 6000 }, (_, i) => `c${i + 1} = c${i} + c${i}`).join("\n");
  withTarget({ "a.py": `import subprocess\nc0 = input()\n${chain}\nsubprocess.run(c6000, shell=True)\n` }, (dir) => {
    const result = scanDirectory({ targetDir: dir });
    assert.deepEqual(result.skippedFiles, [{ file: "a.py", reason: "too-complex", sourceCode: true }]);
    assert.ok(result.findings.some(({ ruleId }) => ruleId === "MCP-001"));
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

test("symbolic links to code outside the scan are named and withhold the grade", { skip: process.platform === "win32" }, () => {
  withTarget({ "outside/tool.ts": SHELL_TOOL, "outside/notes.txt": "hi", "repo/ok.ts": "export const a = 1;\n", "repo/dist/x.js": SHELL_TOOL }, (dir) => {
    const repo = path.join(dir, "repo");
    const scan = () => scanDirectory({ targetDir: repo });
    fs.symlinkSync(path.join(dir, "outside", "notes.txt"), path.join(repo, "notes.txt"));
    fs.symlinkSync("ok.ts", path.join(repo, "same.ts"));
    fs.symlinkSync("missing.ts", path.join(repo, "dangling.ts"));
    fs.symlinkSync(".", path.join(repo, "loop"));
    assert.deepEqual(scan().skippedFiles, []);
    assert.equal(scan().summary.securityScore, 100);

    for (const [name, target] of [["tool.ts", "../outside/tool.ts"], ["lib", "../outside"], ["built.js", "dist/x.js"]]) {
      fs.symlinkSync(target, path.join(repo, name));
      const result = scan();
      assert.deepEqual(result.skippedFiles, [{ file: name, reason: "symlink", sourceCode: true }]);
      assert.equal(result.summary.grade, "N/A");
      assert.equal(result.summary.totalFilesScanned, 1);
      fs.unlinkSync(path.join(repo, name));
    }
    assert.deepEqual(scanDirectory({ targetDir: repo, exclude: ["lib"] }).skippedFiles, []);

    fs.writeFileSync(path.join(repo, "tool.txt"), SHELL_TOOL);
    fs.symlinkSync("tool.txt", path.join(repo, "tool.ts"));
    assert.ok(found(scan()).includes("MCP-001:tool.ts:2"));
  });
});

test("a long hostile line does not stall the scan", () => {
  const units = ["console.log(apiKey,", "before using this tool ", "<!--", ".listen(", "getenv(", "const {", "exec(a+"];
  const files = Object.fromEntries(
    units.flatMap((unit, i) => [["ts"], ["md"], ["py"]].map(([ext]) => [`${ext}${i}/CLAUDE.${ext}`, unit.repeat(300_000 / unit.length)]))
  );
  withTarget({ ...files, "tool.ts": SHELL_TOOL }, (dir) => {
    const started = Date.now();
    assert.ok(found(scanDirectory({ targetDir: dir })).includes("MCP-001:tool.ts:2"));
    // Minutes before the patterns were bounded; a few seconds now, with room for slow machines.
    assert.ok(Date.now() - started < 40_000, `took ${Date.now() - started} ms`);
  });
});
