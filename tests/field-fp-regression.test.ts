import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";
import type { Finding, ScanOptions } from "../src/types.js";

/**
 * False positives seen while scanning popular open-source desktop AI apps.
 * Every case is paired with near-identical code that must keep firing.
 */
function scan(files: Record<string, string>, ruleId: string, options: Partial<ScanOptions> = {}): Finding[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-field-"));
  try {
    for (const [name, source] of Object.entries(files)) {
      const full = path.join(dir, name);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, source, "utf8");
    }
    return scanDirectory({ targetDir: dir, ruleIds: [ruleId], ...options }).findings;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
const lines = (findings: Finding[]) => findings.map((f) => f.line);

test("MCP-001 ignores methods, signatures and functions that are merely named exec", () => {
  const source = [
    "export interface Provider {",
    "  exec(params: { code: string }): Promise<string>",
    "}",
    "export class Local implements Provider {",
    "  async exec(params: {",
    "    code: string",
    "  }): Promise<string> { return run(params) }",
    "}",
    "export const remote = { exec(params, extra) { return call(params) } }",
    "export function execSync(command: string, cwd: string) { return call(command) }"
  ].join("\n");
  assert.deepEqual(scan({ "a.ts": source }, "MCP-001"), []);
});

test("MCP-001 still fires on calls next to, inside, or shaped like an exec declaration", () => {
  const head = "import { exec, execSync } from 'node:child_process';\n";
  for (const call of [
    "exec(command, done);",
    "class A { exec(command: string) { return exec(command + ' --json', done); } }",
    "class A { exec(command: string) { return execSync(command); } }",
    "const o = { exec(command) { cp.execSync(command); } };",
    "exec(params: { code });",
    "exec(params, { shell: true }) {"
  ])
    assert.deepEqual(lines(scan({ "a.ts": head + call }, "MCP-001")), [2], call);
});
