import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/** AG-007 is about a target that can change while a person decides. A value that nothing else can reach cannot. */
function isReported(file: string, source: string): boolean {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-stale-"));
  try {
    fs.writeFileSync(path.join(dir, file), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["AG-007"] }).findings.length > 0;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const inTs = (body: string, parameters = "command: string, args: string[]") => `export async function run(${parameters}) {\n${body}\n}\n`;
const inPy = (body: string, parameters = "command") => `import subprocess, os\nasync def run(${parameters}):\n${body.replace(/^/gm, "    ")}\n`;

test("AG-007 stays silent when what was approved is the very value that is used", () => {
  for (const source of [
    inTs("  if (await requestApproval(command)) return exec(command);"),
    inTs("  const ok = await askForApproval(command, args);\n  if (!ok) return;\n  spawn(command, args);"),
    inTs("  if (await requestApproval(command)) return exec(command, { cwd });", "command, cwd"),
    inTs("  if (!(await requestApproval(file, text))) return;\n  await writeFile(file, text);", "file: string, text: string"),
    inTs("  if (await requestApproval(target)) await rm(target);", "target: string"),
    inTs("  if (await requestApproval(command)) return runCommand(command);"),
    inTs("  const line = `git push ${args.join(' ')}`;\n  if (await requestApproval(line)) return executeCommand(line);"),
    // The person sees a copy that nobody else holds, or one that cannot be changed.
    inTs("  const plan = Object.freeze({ ...draft });\n  if (await requestApproval(plan)) return exec(plan.command);", "draft: Plan"),
    inTs("  const plan = structuredClone(draft);\n  if (await requestApproval(plan)) return exec(plan.command);", "draft: Plan"),
    inTs("  const plan = { command, cwd };\n  if (await requestApproval(plan)) return exec(plan.command);", "command: string, cwd: string")
  ])
    assert.equal(isReported("a.ts", source), false, source);
  for (const source of [
    inPy("if await request_approval(command):\n    subprocess.run(command, shell=True)"),
    inPy("ok = await request_approval(command)\nif ok:\n    os.system(command)"),
    inPy("if await request_approval(path):\n    os.remove(path)", "path"),
    inPy("plan = copy.deepcopy(draft)\nif await request_approval(plan):\n    subprocess.run(plan.command)", "draft")
  ])
    assert.equal(isReported("a.py", source), false, source);
});

test("AG-007 does not take words in a question, or a regular expression, for the target", () => {
  for (const source of [
    inTs('  if (await requestApproval("Remove the old file?")) await unlink(file.path);', "file: Entry"),
    inTs("  if (await requestApproval(`Run the plan for ${user}?`)) exec(plan.command);", "plan: Plan, user: string"),
    inTs("  if (await requestApproval(plan)) return /^git /.exec(plan.command);", "plan: Plan"),
    inTs("  if (await requestApproval(plan)) return NAME_PATTERN.exec(plan.command);", "plan: Plan")
  ])
    assert.equal(isReported("a.ts", source), false, source);
});

test("AG-007 still reports a target that others can change meanwhile", () => {
  for (const source of [
    inTs("  if (await requestApproval(plan)) return exec(plan.command);", "plan: Plan"),
    inTs("  const plan = pending.get(id);\n  if (await requestApproval(plan)) return exec(plan.command);", "id: string"),
    inTs("  if (await requestApproval(action)) return executeAction(action);", "action: Action"),
    inTs("  const ok = await requestApproval(`Run ${plan.command}?`);\n  if (ok) child_process.exec(plan.command);", "plan: Plan"),
    // The name is fixed; what the file holds is not.
    inTs("  if (await requestApproval(scriptPath)) return execFile(scriptPath);", "scriptPath: string"),
    inTs('  if (await requestApproval(script)) return spawn("bash", [script]);', "script: string"),
    // The variable gets another value after the question.
    inTs("  let line = first;\n  const ok = await requestApproval(line);\n  line = queue.shift();\n  if (ok) exec(line);", "first: string")
  ])
    assert.equal(isReported("a.ts", source), true, source);
  for (const source of [
    inPy("if await request_approval(plan):\n    subprocess.run(plan.command, shell=True)", "plan"),
    inPy("if await request_approval(script_path):\n    subprocess.run([\"bash\", script_path])", "script_path")
  ])
    assert.equal(isReported("a.py", source), true, source);
});

test("AG-007 reads a long hostile line in time", () => {
  assert.equal(isReported("a.ts", "requestApproval(".repeat(60_000)), false);
});
