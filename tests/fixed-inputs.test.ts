import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/** Things written out in the source, where no caller has a say, are not findings. */
function hits(ruleId: string, file: string, source: string): number {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-fixed-"));
  try {
    fs.writeFileSync(path.join(dir, file), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: [ruleId] }).findings.length;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("MCP-005 ignores constant code that calls nothing, and a package running its own version file", () => {
  for (const [file, source] of [
    ["a.js", 'const root = new Function("return this")();'],
    ["a.js", "try { new Function(''); eval('1'); eval('async () => {}'); } catch {}"],
    [
      "setup.py",
      'import os\nhere = os.path.abspath(os.path.dirname(__file__))\nabout = {}\nwith open(os.path.join(here, "pkg", "__version__.py")) as f:\n    exec(f.read(), about)\n'
    ],
    ["setup.py", 'ns = {}\nexec(open("pkg/version.py").read(), ns)\n'],
    [
      "setup.py",
      'from pathlib import Path\nns = {}\nexec(compile((Path(__file__).parent / "pkg" / "version.py").read_text(), "version.py", "exec"), ns)\n'
    ]
  ])
    assert.equal(hits("MCP-005", file, source), 0, source);
});

test("MCP-005 still finds code that does something, varies or is not Python source of the package", () => {
  for (const [file, source] of [
    ["a.js", 'new Function("return process.exit()")();'],
    ["a.js", "eval(\"require('child_process')\");"],
    ["a.js", 'eval("x = 1");'],
    ["a.js", 'new Function("s", "return import(s)")(name);'],
    ["a.js", 'new Function("return this", body);'],
    ["a.js", 'eval("1"); eval(input);'],
    ["setup.py", 'exec(open("payload.txt").read())\n'],
    ["setup.py", 'exec(open("/tmp/x.py").read())\n'],
    ["setup.py", 'exec(open("../other/x.py").read())\n'],
    ["setup.py", "def run(name):\n    exec(open(name).read())\nrun('a.py')\n"],
    ["setup.py", "import sys\nexec(open(sys.argv[1]).read())\n"],
    ["setup.py", 'p = "a.py"\ndef pick(x):\n    global p\n    p = x\nexec(open(p).read())\n'],
    ["setup.py", 'exec(open("a.py").read() + extra)\n']
  ])
    assert.equal(hits("MCP-005", file, source), 1, source);
});

test("MCP-002 ignores paths that are fixed in the source", () => {
  for (const [file, source] of [
    ["a.js", 'const rc = fs.readFileSync(path.join(os.homedir(), ".npmrc"), "utf8");'],
    ["a.js", 'const DIR = path.join(__dirname, "data"); fs.readFileSync(path.join(DIR, "a.json"));'],
    ["a.js", 'fs.writeFileSync(path.resolve("dist/out.js"), code);'],
    ["a.mjs", 'const here = path.dirname(fileURLToPath(import.meta.url)); fs.readFileSync(path.join(here, "a.json"));'],
    ["a.js", 'const p = path.join(process.cwd(), "a.log"); fs.createWriteStream(p);'],
    ["a.py", 'import os\nhere = os.path.dirname(os.path.abspath(__file__))\nopen(os.path.join(here, "README.md")).read()\n'],
    ["a.py", 'import os\nopen(os.path.expanduser("~/.config/app.toml"))\n']
  ])
    assert.equal(hits("MCP-002", file, source), 0, source);
});

test("MCP-002 still finds paths any part of which can vary", () => {
  for (const [file, source] of [
    ["a.js", "const f = (name) => fs.readFileSync(path.join(__dirname, name));"],
    ["a.js", 'let dir = "data"; dir = process.argv[2]; fs.readFileSync(path.join(dir, "a.json"));'],
    ["a.js", 'const dir = args.dir; fs.readFileSync(path.join(dir, "a.json"));'],
    ["a.js", 'fs.readFileSync(path.join(process.env.DATA, "a.json"));'],
    ["a.js", 'const f = (dir = "data") => fs.readFileSync(path.join(dir, "a.json"));'],
    ["a.js", 'const f = (name) => { fs.readFileSync(path.join(__dirname, "a")); fs.readFileSync(path.join(__dirname, name)); };'],
    ["a.js", "const f = (name) => { const p = path.join(ROOT, name); fs.createReadStream(p); };"],
    ["a.py", 'import os\ndef read(name):\n    return open(os.path.join("/data", name)).read()\nread("a.txt")\n'],
    ["a.py", 'import os\nopen(os.path.join(os.environ["DATA"], "a.txt"))\n'],
    ["a.py", 'import os\nfor name in os.listdir("."):\n    open(os.path.join("data", name))\n']
  ])
    assert.equal(hits("MCP-002", file, source), 1, source);
});
