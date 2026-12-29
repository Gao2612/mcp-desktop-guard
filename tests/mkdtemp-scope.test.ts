import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * A fixed name in a folder that `mkdtemp` has just made is not a path a caller
 * can steer. That holds for the variable the folder was put in, not for every
 * variable of that name in the file.
 */
function reports(body: string): boolean {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-private-"));
  try {
    fs.writeFileSync(path.join(dir, "a.py"), `import os, tempfile\nfrom tempfile import mkdtemp\nNAME = "script.sh"\n${body}\n`, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-002"] }).findings.length > 0;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const SAFE_ELSEWHERE = "def other():\n    d = tempfile.mkdtemp()\n    return open(os.path.join(d, NAME))\n";

const STEERED = [
  `${SAFE_ELSEWHERE}def tool(d):\n    return open(os.path.join(d, "config.json")).read()`,
  `${SAFE_ELSEWHERE}async def tool(*, d):\n    return open(os.path.join(d, NAME)).read()`,
  `def tool(request):\n    d = tempfile.mkdtemp()\n    d = request["folder"]\n    return open(os.path.join(d, NAME)).read()`,
  `def tool(d=None):\n    d = d or tempfile.mkdtemp()\n    return open(os.path.join(d, NAME)).read()`,
  `def tool(request):\n    d = tempfile.mkdtemp()\n    for d in request["folders"]:\n        open(os.path.join(d, NAME))`,
  `def tool(request):\n    d, e = request["pair"]\n    open(os.path.join(d, NAME))\ndef other():\n    d = tempfile.mkdtemp()`,
  `def tool(name):\n    d = tempfile.mkdtemp()\n    return open(os.path.join(d, name)).read()`,
  `def tool(request):\n    NAME = request["name"]\n    d = tempfile.mkdtemp()\n    return open(os.path.join(d, NAME)).read()`,
  // The comment names a folder that the code does not use.
  `def tool(d):\n    # d = tempfile.mkdtemp()\n    return open(os.path.join(d, NAME)).read()`
];

const PRIVATE = [
  `def tool(text):\n    d = tempfile.mkdtemp(prefix="app-")\n    open(os.path.join(d, NAME), "x").write(text)`,
  `def tool(text):\n    d = mkdtemp()\n    open(os.path.join(d, "a.txt"), "x").write(text)`,
  `def tool(text):\n    open(os.path.join(tempfile.mkdtemp(), "a.txt"), "x").write(text)`,
  `def tool(text):\n    d = None\n    d = tempfile.mkdtemp()\n    open(os.path.join(d, "a.txt"), "x").write(text)`,
  `d = tempfile.mkdtemp()\ndef tool(text):\n    open(os.path.join(d, "sub", "a.txt"), "x").write(text)`,
  `def tool(text):\n    d = tempfile.mkdtemp()\n    def write():\n        open(os.path.join(d, NAME), "x").write(text)\n    write()`,
  // Over more than one line.
  `def tool(text):\n    d = tempfile.mkdtemp()\n    open(\n        os.path.join(d, NAME),\n        "x",\n    ).write(text)`,
  // The same name in another function is a parameter; this one is not.
  `def first(d):\n    return d\ndef tool(text):\n    d = tempfile.mkdtemp()\n    open(os.path.join(d, NAME), "x").write(text)`
];

test("MCP-002 reports a folder that only shares its name with a private one", () => {
  for (const body of STEERED) assert.equal(reports(body), true, body);
});

test("MCP-002 stays silent on fixed names in a folder made by mkdtemp", () => {
  for (const body of PRIVATE) assert.equal(reports(body), false, body);
});
