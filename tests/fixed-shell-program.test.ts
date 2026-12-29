import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

function isReported(source: string): boolean {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-program-"));
  try {
    fs.writeFileSync(path.join(dir, "a.py"), `import os, subprocess, sys\n${source}\n`, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-001"] }).findings.length > 0;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const PS = '["powershell.exe", "-NoProfile", "-Command", SCRIPT]';

/** The program is written out in the source; what varies reaches it as data. */
const FIXED = [
  `SCRIPT = r"""\n$path = $env:APP_PATH\n$item = Get-Item -LiteralPath $path -Force\n"""\ndef protect(path):\n    subprocess.run(${PS}, check=True, env={**os.environ, "APP_PATH": str(path)})`,
  `_SCRIPT = "set -e; " + "ls -l; id"\ndef show():\n    subprocess.run(["bash", "-c", _SCRIPT])`,
  'SCRIPT = \'cp -- "$FROM" "$TO"\'\ndef copy(a, b):\n    subprocess.run(["sh", "-c", SCRIPT], env={"FROM": a, "TO": b})',
  'def show():\n    script = "ls -l"\n    subprocess.run(["bash", "-c", script])',
  'SCRIPT = "ls -l" if os.name == "posix" else "dir"\ndef show():\n    subprocess.run(["bash", "-c", SCRIPT])',
  // It runs what it makes itself, not what it is handed.
  'SCRIPT = \'eval "$(ssh-agent -s)"; ssh-add "$KEY"\'\ndef add(key):\n    subprocess.run(["bash", "-c", SCRIPT], env={**os.environ, "KEY": key})',
  'def show():\n    subprocess.run(["bash", "-c", "eval \\"$STEP\\""], env={"STEP": "ls"})'
];

const VARIES = [
  // Text from outside becomes part of the program.
  `SCRIPT = "Get-Item -LiteralPath "\ndef show(path):\n    subprocess.run(["powershell.exe", "-Command", SCRIPT + path])`,
  `SCRIPT = "Get-Item {}"\ndef show(path):\n    subprocess.run(["powershell.exe", "-Command", SCRIPT.format(path)])`,
  'SCRIPT = "ls "\ndef show(path):\n    subprocess.run(["bash", "-c", f"{SCRIPT}{path}"])',
  'def show(path):\n    script = "ls " + path\n    subprocess.run(["bash", "-c", script])',
  'SCRIPT = "ls " + sys.argv[1]\ndef show():\n    subprocess.run(["bash", "-c", SCRIPT])',
  'SCRIPT = "ls"\ndef choose(text):\n    global SCRIPT\n    SCRIPT = text\ndef show():\n    subprocess.run(["bash", "-c", SCRIPT])',
  'SCRIPT = "ls"\nSCRIPT += sys.argv[1]\ndef show():\n    subprocess.run(["bash", "-c", SCRIPT])',
  'def show(SCRIPT="ls"):\n    subprocess.run(["bash", "-c", SCRIPT])',
  'from .scripts import SCRIPT\ndef show():\n    subprocess.run(["bash", "-c", SCRIPT])',
  // The program is fixed, but it runs what it is handed.
  `SCRIPT = "Invoke-Expression $env:STEP"\ndef run(step):\n    subprocess.run(${PS}, env={**os.environ, "STEP": step})`,
  `SCRIPT = "$step = $env:STEP\\n& ([scriptblock]::Create($step))"\ndef run(step):\n    subprocess.run(${PS}, env={"STEP": step})`,
  'SCRIPT = \'eval "$STEP"\'\ndef run(step):\n    subprocess.run(["bash", "-c", SCRIPT], env={"STEP": step})',
  'SCRIPT = "cd /srv && $STEP --all"\ndef run(step):\n    subprocess.run(["sh", "-c", SCRIPT], env={"STEP": step})',
  'def run(step):\n    subprocess.run(["sh", "-c", "sh -c \\"$STEP\\""], env={"STEP": step})',
  // cmd puts the text in place before it reads the line.
  'SCRIPT = "dir %FOLDER%"\ndef show(folder):\n    subprocess.run(["cmd", "/c", SCRIPT], env={**os.environ, "FOLDER": folder})'
];

test("MCP-001 stays silent on a shell program that the source writes out", () => {
  for (const source of FIXED) assert.equal(isReported(source), false, source);
});

test("MCP-001 reports a shell program that takes in text or runs what it is handed", () => {
  for (const source of VARIES) assert.equal(isReported(source), true, source);
});
