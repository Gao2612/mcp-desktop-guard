import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * Per-rule boundary tests for AG-007 (approved action runs without
 * re-checking its target). Human approval takes time; the target the human
 * saw can change while they decide, so acting straight after the wait can
 * run something nobody approved. Re-reading or comparing the target after
 * the wait is the safe shape.
 */
function scanAg007(file: string, source: string): number[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-ag007-"));
  try {
    fs.writeFileSync(path.join(dir, file), source, "utf8");
    const result = scanDirectory({ targetDir: dir, ruleIds: ["AG-007"] });
    return result.findings.map((f) => f.line).sort((a, b) => a - b);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("AG-007 fires when approval is followed straight by the act", () => {
  const lines = scanAg007(
    "server.ts",
    [
      "declare const requestApproval: any; declare const exec: any; declare const writeFile: any;", // 1
      "export async function run(plan: any) {", // 2
      "  if (await requestApproval(plan)) return exec(plan.command);", // 3 approved, then straight to exec
      '  return "waiting";', // 4
      "}", // 5
      "export async function save(doc: any) {", // 6
      "  const ok = await requestApproval(doc);", // 7
      '  if (!ok) return "waiting";', // 8
      "  await writeFile(doc.path, doc.body);", // 9 no re-read of doc in between
      '  return "saved";', // 10
      "}" // 11
    ].join("\n")
  );
  assert.deepEqual(lines, [3, 9]);
});

test("AG-007 stays silent when the target is re-checked after the wait", () => {
  const lines = scanAg007(
    "server.ts",
    [
      "declare const requestApproval: any; declare const exec: any; declare const readFile: any; declare const hashOf: any; declare const confirm: any;", // 1
      "export async function run(plan: any) {", // 2
      "  const approvedHash = hashOf(plan.command);", // 3
      '  if (!(await requestApproval(plan))) return "waiting";', // 4
      '  const current = await readFile(plan.path, "utf8");', // 5 re-read after the wait
      '  if (hashOf(current) !== approvedHash) return "changed";', // 6 and compare
      "  return exec(current);", // 7
      "}", // 8
      "export async function ask(plan: any) {", // 9
      '  if (confirm("Run it?")) return exec(plan.command);', // 10 plain UI confirm, not an approval wait
      '  return "waiting";', // 11
      "}", // 12
      "export async function other(plan: any, fixed: string) {", // 13
      "  if (await requestApproval(plan)) return exec(fixed);", // 14 act on a different target
      '  return "waiting";', // 15
      "}", // 16
      "export async function versioned(plan: any) {", // 17
      "  const ok = await requestApproval(plan);", // 18
      '  if (!ok || plan.version !== plan.approvedVersion) return "changed";', // 19 version compared after the wait
      "  return exec(plan.command);", // 20
      "}" // 21
    ].join("\n")
  );
  assert.deepEqual(lines, []);
});

test("AG-007 covers Python approval waits", () => {
  const lines = scanAg007(
    "server.py",
    [
      "import subprocess", // 1
      "async def run(plan):", // 2
      "    if await request_approval(plan):", // 3
      "        subprocess.run(plan.command, shell=True)", // 4 approved, then straight to the act
      '    return "waiting"', // 5
      "async def save(doc):", // 6
      "    ok = await request_approval(doc)", // 7
      "    if not ok:", // 8
      '        return "waiting"', // 9
      "    current = read_current(doc)", // 10 re-read after the wait
      "    subprocess.run(current.command, shell=True)", // 11
      '    return "saved"' // 12
    ].join("\n")
  );
  assert.deepEqual(lines, [4]);
});
