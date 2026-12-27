import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const CLI = path.resolve(process.cwd(), "dist", "cli.js");
const ACTION = path.resolve(process.cwd(), "scripts", "run-action.sh");

function inProject<T>(files: Record<string, string>, run: (dir: string) => T): T {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-cli-"));
  try {
    for (const [name, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), content, "utf8");
    }
    return run(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("an option without its value is an error, not ignored", () => {
  for (const option of ["--output", "--exclude", "--baseline", "--rules", "--fix-diff-out", "--lockfile", "--llm-model"])
    for (const rest of [[], ["--exclude-tests"]]) {
      const run = spawnSync(process.execPath, [CLI, "fixtures/safe", option, ...rest], { encoding: "utf8" });
      assert.equal(run.status, 2, `${option} ${rest}`);
      assert.match(run.stderr, new RegExp(`Missing value after ${option}`));
    }
});

test("the action passes its inputs on as text", { skip: process.platform === "win32" }, () => {
  const EVAL = "eval(x);\n";
  inProject({ "a.js": EVAL, "my lib/b.js": EVAL, "other/c.js": EVAL, "third/d.js": EVAL }, (dir) => {
    const run = (exclude: string) => {
      const report = path.join(dir, "report.json");
      const { status, stderr } = spawnSync("bash", [ACTION], {
        cwd: dir,
        encoding: "utf8",
        env: {
          PATH: process.env.PATH,
          INPUT_TARGET: ".",
          INPUT_FORMAT: "json",
          INPUT_OUTPUT: report,
          INPUT_FAIL_ON: "critical",
          INPUT_EXCLUDE: exclude,
          INPUT_EXCLUDE_TESTS: "true"
        }
      });
      assert.equal(status, 1, stderr);
      const { findings } = JSON.parse(fs.readFileSync(report, "utf8")) as { findings: Array<{ file: string }> };
      fs.rmSync(report);
      return findings.map((finding) => finding.file).sort();
    };
    assert.deepEqual(run(""), ["a.js", "my lib/b.js", "other/c.js", "third/d.js"]);
    assert.deepEqual(run("my lib"), ["a.js", "other/c.js", "third/d.js"]);
    assert.deepEqual(run("my lib\n  other\n"), ["a.js", "third/d.js"]);
    assert.deepEqual(run("other --exclude third"), ["a.js", "my lib/b.js"]);
    assert.deepEqual(run('$(touch made)"; touch made; "'), ["a.js", "my lib/b.js", "other/c.js", "third/d.js"]);
    assert.equal(fs.existsSync(path.join(dir, "made")), false);
  });
});
