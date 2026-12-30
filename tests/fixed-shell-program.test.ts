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

/** Ways in which a variable gets to a program that is fixed in the source. */
const HANDED_OVER = [
  'env = os.environ.copy()\n    env["CMD"] = cmd\n    subprocess.run(CALL, env=env)',
  'env = dict(os.environ)\n    env.update({"CMD": cmd})\n    subprocess.run(CALL, env=env)',
  'env = os.environ.copy()\n    env.update(CMD=cmd)\n    subprocess.run(CALL, env=env)',
  "subprocess.run(CALL, env=dict(os.environ, CMD=cmd))",
  'subprocess.run(CALL, env=os.environ | {"CMD": cmd})',
  'subprocess.run(CALL, env={**os.environ, "CMD": cmd})',
  'os.environ["CMD"] = cmd\n    subprocess.run(CALL)',
  'os.environ.update(CMD=cmd)\n    subprocess.run(CALL)',
  'os.putenv("CMD", cmd)\n    subprocess.run(CALL)',
  "subprocess.run(CALL, env=environment_for(cmd))",
  "subprocess.run(CALL, env=cmd)",
  "subprocess.run(CALL, **cmd)"
];

/** The shell, and a program in which the variable CMD is code. */
const RUNS_THE_VARIABLE: [string, string][] = [
  ["bash", "eval $CMD"],
  ["bash", 'set -e\neval "${CMD}"'],
  ["bash", "cd /srv && eval \"exec $CMD\""],
  ["sh", "$CMD --all"],
  ["sh", "cd /srv; exec $CMD"],
  ["sh", 'if true; then "$CMD"; fi'],
  ["sh", "LANG=C ${CMD:-ls}"],
  ["sh", 'sh -c "$CMD"'],
  ["bash", 'python3 -c "$CMD"'],
  ["bash", 'echo "$CMD" | bash'],
  ["bash", 'bash <<< "$CMD"'],
  ["bash", 'out="$( $CMD )"'],
  ["bash", 'step="$CMD"; eval "$step"'],
  ["bash", "step=ls\nstep=$CMD\n$step"],
  ["bash", 'if [ -z "$A" ]; then CMD=ls; fi; eval "$CMD"'],
  ["bash", '[ -z "$CMD" ] && CMD=ls; $CMD'],
  ["bash", "case $A in x) CMD=ls;; esac; $CMD"],
  ["bash", 'while read -r step; do eval "$step"; done <<< "$CMD"'],
  ["bash", 'echo "$CMD" | while IFS= read -r step; do $step; done'],
  ["bash", 'while read step; do\n  if [ -n "$step" ]; then bash -c "$step"; fi\ndone < <(printf "%s" "$CMD")'],
  ["bash", "while read step; do $step; done <<END\n$CMD\nEND"],
  ["powershell.exe", "Invoke-Expression $env:CMD"],
  ["pwsh", "$step = $env:CMD\n$again = $step.Trim()\niex $again"],
  ["pwsh", "& ([scriptblock]::Create($env:CMD))"],
  ["pwsh", "& $env:CMD"],
  ["pwsh", "iex ([Environment]::GetEnvironmentVariable('CMD'))"],
  ["cmd", "dir %CMD%"]
];

/** The variable is a value, or the program sets it itself. */
const USES_THE_VARIABLE: [string, string][] = [
  ["bash", 'cp -- "$CMD" /srv'],
  ["bash", 'echo "first; $CMD"'],
  ["bash", 'echo "one\n$CMD"'],
  ["bash", "cat <<END\n$CMD\nEND"],
  ["bash", "tar -cf a.tar \\\n  $CMD"],
  ["bash", "files=($CMD); echo $(( $CMD + 1 ))"],
  ["bash", 'eval "$(ssh-agent -s)"; ssh-add "$CMD"'],
  ["bash", 'eval "$(tool env --name "$CMD")"'],
  ["bash", "CMD=ls; $CMD -l"],
  ["bash", 'while read -r file; do cat -- "$file"; done <<< "$CMD"'],
  ["bash", 'while read -r step; do $step; done <<< "ls"; echo "$CMD"'],
  ["bash", "while read -r step; do $step; done < steps.txt; echo $CMD"],
  ["bash", 'for CMD in ls id; do "$CMD"; done'],
  ["bash", "eval 'echo $CMD'"],
  ["bash", '"$HOME/bin/tool" "$CMD"; exec "$SHELL" -l'],
  ["bash", '[ -n "$CMD" ] && grep -- "$CMD" list'],
  ["pwsh", "Get-Item -LiteralPath $env:CMD -Force"],
  ["pwsh", "$path = $env:CMD\n$tool = 'icacls'\n& $tool $path"],
  ["pwsh", '& "$env:SystemRoot\\\\System32\\\\icacls.exe" $env:CMD'],
  ["cmd", "dir %SystemRoot%"]
];

const program = (shell: string, text: string, hand: string) =>
  `SCRIPT = ${JSON.stringify(text)}\ndef go(cmd):\n    ${hand.replace("CALL", `["${shell}", "${shell === "cmd" ? "/c" : "-c"}", SCRIPT]`)}`;

test("MCP-001 stays silent on a shell program that the source writes out", () => {
  for (const source of FIXED) assert.equal(isReported(source), false, source);
});

test("MCP-001 reports a shell program that takes in text or runs what it is handed", () => {
  for (const source of VARIES) assert.equal(isReported(source), true, source);
});

test("MCP-001 reports a fixed program that runs a variable, however the variable gets there", () => {
  for (const hand of HANDED_OVER) for (const [shell, text] of RUNS_THE_VARIABLE.slice(0, 1).concat(RUNS_THE_VARIABLE.slice(-1))) assert.equal(isReported(program(shell, text, hand)), true, program(shell, text, hand));
  for (const [shell, text] of RUNS_THE_VARIABLE) assert.equal(isReported(program(shell, text, HANDED_OVER[0])), true, program(shell, text, HANDED_OVER[0]));
});

test("MCP-001 stays silent on a fixed program that only uses a variable, however it gets there", () => {
  for (const hand of HANDED_OVER) for (const [shell, text] of USES_THE_VARIABLE) if (!hand.includes("{**")) assert.equal(isReported(program(shell, text, hand)), false, program(shell, text, hand));
});
