import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { inspectPythonFiles } from "../src/pythonAst.js";
import { scanDirectory } from "../src/scanner.js";

/** One Python process reads many files. What one of them does to it must not change what is found in the others. */
function scan(files: Record<string, string>) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-batch-"));
  try {
    for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), content);
    const result = scanDirectory({ targetDir: dir, ruleIds: ["MCP-001", "MCP-005", "AG-005"] });
    return {
      findings: result.findings.map((found) => `${found.file}:${found.line}:${found.column} ${found.ruleId} ${found.severity}`).sort(),
      skipped: result.skippedFiles.map(({ file, reason }) => `${file} ${reason}`).sort()
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const SHELL = "import os\ndef run(command):\n    os.system(command)\n";
const starts: string[] = [];

/** Puts a python3 in front of the real one that notes each start and the longest argument it was given. */
function watchPython(): () => void {
  const real = execFileSync("sh", ["-c", "command -v python3"], { encoding: "utf8" }).trim();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-python-"));
  const log = path.join(dir, "log");
  fs.writeFileSync(log, "");
  fs.writeFileSync(path.join(dir, "python3"), `#!/bin/sh\nlong=0\nfor arg; do [ \${#arg} -gt $long ] && long=\${#arg}; done\necho $long >> '${log}'\nexec '${real}' "$@"\n`, { mode: 0o755 });
  const before = process.env.PATH;
  process.env.PATH = `${dir}:${before}`;
  return () => {
    process.env.PATH = before;
    starts.push(...fs.readFileSync(log, "utf8").split("\n").filter(Boolean));
    fs.rmSync(dir, { recursive: true, force: true });
  };
}

test("many Python files are read by one process, whose program does not travel on the command line", { skip: process.platform === "win32" }, () => {
  const done = watchPython();
  const files = Object.fromEntries(Array.from({ length: 60 }, (_, i) => [`tool${i}.py`, `# ${i}\n${SHELL}`]));
  const { findings, skipped } = scan(files);
  done();
  assert.equal(findings.length, 60);
  assert.deepEqual(skipped, []);
  // One start finds out which Python there is.
  assert.equal(starts.length, 2);
  // Windows takes 32,767 characters for the whole command line.
  assert.ok(starts.every((length) => Number(length) < 8000), starts.join());
});

test("a file that Python cannot parse, follow or finish leaves the others as they are", () => {
  const chain = Array.from({ length: 6000 }, (_, i) => `c${i + 1} = c${i} + c${i}`).join("\n");
  const files = {
    "a.py": SHELL,
    "b-python2.py": 'import os\nprint "hi"\nos.system(command)\n',
    "c.py": `# c\n${SHELL}`,
    "d-deep.py": `import subprocess\nc0 = input()\n${chain}\nsubprocess.run(c6000, shell=True)\n`,
    "e.py": `# \u2603\n${SHELL}`,
    "g.py": `import base64\nexec(base64.b64decode(BLOB))\n`,
    "h-nested.py": `x = ${"(".repeat(5000)}1${")".repeat(5000)}\n${SHELL}`,
    "i-nul.py": `x = "\0"\n${SHELL}`,
    "j.py": `# j\n${SHELL}`
  };
  const together = scan(files);
  const apart = Object.entries(files).map(([name, content]) => scan({ [name]: content }));
  assert.deepEqual(together.findings, apart.flatMap(({ findings }) => findings).sort());
  assert.deepEqual(together.skipped, apart.flatMap(({ skipped }) => skipped).sort());
  assert.deepEqual(together.skipped.slice(0, 1), ["d-deep.py too-complex"]);
});

test("a file that takes too long is given up, and reading goes on with the next one", () => {
  // Takes seconds even on a fast machine; the limit here is far below that, and far above what the others need on a slow one.
  const long = `${"x = f(1, (2, 3))\n".repeat(100_000)}${SHELL}`;
  const results = inspectPythonFiles([SHELL, long, `# c\n${SHELL}`, long, SHELL], 0.5);
  assert.deepEqual(results?.map((result) => (Array.isArray(result) ? result.length : result)), [1, "not-followed", 1, "not-followed", 1]);
});

test("names from one file mean nothing in the next", () => {
  // In a file of its own, "run" is not known to be os.system, and "yaml" is not known to be a safe one.
  const { findings } = scan({
    "a.py": "from os import system as run\nCOMMAND = 'ls'\nsafe = True\n",
    "b.py": "def go(command):\n    run(command)\n",
    "c.py": "import os\ndef go():\n    os.system(COMMAND)\n"
  });
  assert.deepEqual(findings, ["c.py:3:5 MCP-001 critical"]);
});

test("files with the same text are each reported", () => {
  assert.equal(scan({ "a.py": SHELL, "b.py": SHELL }).findings.length, 2);
});
