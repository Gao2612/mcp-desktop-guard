import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { filterBaselineFindings } from "../src/baseline.js";
import { formatConsole, formatJson, formatMarkdown, formatSarif } from "../src/reporters.js";
import { scanDirectory } from "../src/scanner.js";

/**
 * A scan that did not read the code must not hand out a clean score. Before
 * this suite, a target with nothing scannable, and a target whose only source
 * file was padded past the 2 MiB limit, both reported 100/100 (Grade A).
 */
const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "src", "cli.js");
const VULNERABLE =
  'import { execSync } from "node:child_process";\nexport function run(args: any) { return execSync(`rg ${args.cmd}`); }\n';
const PADDING = `//${"x".repeat(2 * 1024 * 1024)}\n`;

function withTarget(files: Record<string, string>, run: (dir: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-coverage-"));
  try {
    for (const [name, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), content, "utf8");
    }
    run(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const runCli = (...args: string[]) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });

test("a target with nothing scannable is not graded and fails the gate", () => {
  const targets: Array<Record<string, string>> = [{ "notes.txt": "hi" }, { "dist/server.js": VULNERABLE }];
  for (const files of targets) {
    withTarget(files, (dir) => {
      const { summary } = scanDirectory({ targetDir: dir });
      assert.equal(summary.totalFilesScanned, 0);
      assert.equal(summary.securityScore, null);
      assert.equal(summary.grade, "N/A");

      const gated = runCli(dir, "--fail-on", "high");
      assert.equal(gated.status, 1);
      assert.match(gated.stderr, /no files were scanned/);
      assert.equal(runCli(dir).status, 0);
    });
  }
});

test("an oversized source file is counted as skipped and withholds the grade", () => {
  withTarget({ "tool.ts": VULNERABLE + PADDING, "ok.ts": "export const a = 1;\n" }, (dir) => {
    const result = scanDirectory({ targetDir: dir });
    assert.equal(result.summary.totalFilesScanned, 1);
    assert.equal(result.summary.securityScore, null);
    assert.equal(result.summary.grade, "N/A");
    assert.deepEqual(result.skippedFiles, [{ file: "tool.ts", reason: "too-large", sourceCode: true }]);

    const gated = runCli(dir, "--fail-on", "high");
    assert.equal(gated.status, 1);
    assert.match(gated.stderr, /tool\.ts/);

    // An explicit exclude is the caller's decision, so the rest is graded.
    const excluded = scanDirectory({ targetDir: dir, exclude: ["tool.ts"] });
    assert.equal(excluded.summary.securityScore, 100);
    assert.deepEqual(excluded.skippedFiles, []);
  });
});

test("an oversized data file is disclosed without withholding the grade", () => {
  withTarget({ "data.json": JSON.stringify("x".repeat(2 * 1024 * 1024)), "ok.ts": "export const a = 1;\n" }, (dir) => {
    const result = scanDirectory({ targetDir: dir });
    assert.equal(result.summary.securityScore, 100);
    assert.deepEqual(result.skippedFiles, [{ file: "data.json", reason: "too-large", sourceCode: false }]);
    assert.equal(runCli(dir, "--fail-on", "high").status, 0);
  });
});

test("skipped build output is disclosed in every report format", () => {
  withTarget({ "packages/a/dist/server.js": VULNERABLE, "ok.ts": "export const a = 1;\n" }, (dir) => {
    const result = scanDirectory({ targetDir: dir });
    assert.equal(result.summary.securityScore, 100);
    assert.deepEqual(result.skippedBuildDirs, ["packages/a/dist"]);
    for (const format of [formatConsole, formatMarkdown, formatJson, formatSarif]) {
      assert.match(format(result), /packages\/a\/dist/);
    }
    // The hint in the report works: the directory can be scanned directly.
    assert.ok(scanDirectory({ targetDir: path.join(dir, "packages/a/dist") }).summary.bySeverity.critical > 0);
  });
});

test("ungraded results stay ungraded through a baseline filter and in reports", () => {
  withTarget({ "notes.txt": "hi" }, (dir) => {
    const result = scanDirectory({ targetDir: dir });
    const baseline = path.join(dir, "baseline.txt");
    fs.writeFileSync(baseline, JSON.stringify({ findings: [] }), "utf8");
    assert.equal(filterBaselineFindings(result, baseline).result.summary.grade, "N/A");
    for (const format of [formatConsole, formatMarkdown]) {
      assert.match(format(result), /Not graded/);
      assert.doesNotMatch(format(result), /100\/100|No (static security )?findings detected/);
    }
  });
});

const RUST = 'fn main() { let a = std::env::args().nth(1).unwrap(); std::process::Command::new("sh").arg("-c").arg(a).status().unwrap(); }\n';

test("source code in a language no rule covers is named and withholds the grade", () => {
  withTarget({ "a.py": "print(1)\n", "core/main.rs": RUST, "core/lib.rs": "", "ios/App.swift": "" }, (dir) => {
    const result = scanDirectory({ targetDir: dir });
    assert.equal(result.summary.totalFilesScanned, 1);
    assert.equal(result.summary.securityScore, null);
    assert.equal(result.summary.grade, "N/A");
    assert.deepEqual(
      result.unreadLanguages.map((l) => [l.language, l.files, l.extensions]),
      [["Rust", 2, [".rs"]], ["Swift", 1, [".swift"]]]
    );
    for (const format of [formatConsole, formatMarkdown]) {
      assert.match(format(result), /Not graded.*Rust \(2 files.*Swift \(1 file,.*--exclude "\*\.rs"/);
      assert.doesNotMatch(format(result), /100\/100/);
    }
    assert.deepEqual(JSON.parse(formatJson(result)).unreadLanguages, result.unreadLanguages);
    assert.deepEqual(JSON.parse(formatSarif(result)).runs[0].properties.unreadLanguages, result.unreadLanguages);

    const gated = runCli(dir, "--fail-on", "high");
    assert.equal(gated.status, 1);
    assert.match(gated.stderr, /not graded.*Rust/);

    // The way out that the report names: the caller has checked these files elsewhere.
    const accepted = scanDirectory({ targetDir: dir, exclude: ["*.rs", "ios"] });
    assert.deepEqual(accepted.unreadLanguages, []);
    assert.equal(accepted.summary.securityScore, 100);
    assert.equal(runCli(dir, "--fail-on", "high", "--exclude", "*.rs", "--exclude", "ios").status, 0);
  });
});

test("an unread language is named for a single file, and findings elsewhere are still listed", () => {
  withTarget({ "main.rs": RUST, "tool.ts": VULNERABLE }, (dir) => {
    const mixed = scanDirectory({ targetDir: dir });
    assert.ok(mixed.summary.bySeverity.critical > 0);
    assert.equal(mixed.summary.securityScore, null);
    const single = scanDirectory({ targetDir: path.join(dir, "main.rs") });
    assert.equal(single.unreadLanguages[0].example, "main.rs");
    assert.match(formatConsole(single), /no files were scanned; no rule covers source code in Rust/);
  });
});

test("data, docs, declarations and dependency directories are not unread source code", () => {
  const files = {
    "ok.ts": "export const a = 1;\n",
    "logo.svg": "<svg/>",
    "notes.txt": "hi",
    "Cargo.toml": "",
    "style.css": "",
    "types.d.ts": "export declare const a: number;\n",
    "node_modules/x/binding.cc": "",
    "build/out.rs": ""
  };
  withTarget(files, (dir) => {
    const result = scanDirectory({ targetDir: dir });
    assert.deepEqual(result.unreadLanguages, []);
    assert.equal(result.summary.securityScore, 100);
  });
});
