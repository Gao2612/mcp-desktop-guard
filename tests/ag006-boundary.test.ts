import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * Per-rule boundary tests for AG-006 (human approval the model can grant
 * itself). A yes only counts when it comes over a channel the model cannot
 * reach: an approve/confirm tool in the model's tool list, an approval flag
 * in tool-call arguments, or an always-allow approval callback all let the
 * model approve its own irreversible action.
 */
function scanAg006(file: string, source: string): number[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-ag006-"));
  try {
    fs.writeFileSync(path.join(dir, file), source, "utf8");
    const result = scanDirectory({ targetDir: dir, ruleIds: ["AG-006"] });
    return result.findings.map((f) => f.line).sort((a, b) => a - b);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("AG-006 fires when the model can satisfy its own approval gate", () => {
  const lines = scanAg006(
    "server.ts",
    [
      "declare const server: any;", // 1
      'server.tool("approve_action", async () => "ok");', // 2 model-callable approval
      'server.registerTool("confirm_pending", {}, async () => "ok");', // 3
      "export async function run(args: any) { if (args.approved) return execute(); }", // 4 flag from caller
      "export async function run2(input: any) { const { confirmed } = input; return confirmed; }", // 5 destructured
      "export const options = { canUseTool: async () => ({ behavior: \"allow\" }) };", // 6 always allow
      "export const gate = { approvalHandler: () => true };" // 7 always yes
    ].join("\n")
  );
  assert.deepEqual(lines, [2, 3, 4, 5, 6, 7]);
});

test("AG-006 stays silent when a human decides over a separate channel", () => {
  const lines = scanAg006(
    "server.ts",
    [
      "declare const server: any; declare const dialog: any; declare const askHuman: any;", // 1
      'server.tool("read_file", async () => "ok");', // 2 ordinary tool
      'server.tool("approve_invoice_draft", async () => "ok");', // 3 business verb, not an approval gate
      "export async function run() { const { response } = await dialog.showMessageBox({ buttons: ['Yes', 'No'] }); return response === 0; }", // 4 UI dialog
      "export async function hook(req: any) { return req.body.approved === true; }", // 5 human clicking in a web UI
      "export const options = { canUseTool: async (tool: string) => askHuman(tool) };" // 6 asks a human
    ].join("\n")
  );
  assert.deepEqual(lines, []);
});

test("AG-006 covers Python tool definitions and argument flags", () => {
  const lines = scanAg006(
    "server.py",
    [
      "@mcp.tool()", // 1
      "def approve_pending(request_id: str) -> str:", // 2 model-callable approval
      "    return 'ok'", // 3
      "", // 4
      "@mcp.tool()", // 5
      "def delete_file(path: str, args: dict) -> str:", // 6
      "    if args.get('approved'):", // 7 flag from caller
      "        return 'deleted'", // 8
      "    return 'waiting'", // 9
      "", // 10
      "@mcp.tool()", // 11
      "def read_file(path: str) -> str:", // 12 ordinary tool
      "    return open(path).read()" // 13
    ].join("\n")
  );
  assert.deepEqual(lines, [2, 7]);
});
