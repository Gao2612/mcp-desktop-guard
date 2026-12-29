import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

function lines(file: string, source: string): number[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-argument-"));
  try {
    fs.writeFileSync(path.join(dir, file), `${source}\n`, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["AG-006"] }).findings.map((finding) => finding.line);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** The tool stops when the flag is missing, and the model is who sets it. */
const TS_REPORTED: [string, number[]][] = [
  ['server.registerTool("delete_file", { inputSchema: { path: z.string(), approved: z.boolean() } }, async ({ path, approved }) => {\n  if (!approved) return ask();\n  return remove(path);\n});', [2]],
  ['server.tool("pay", schema, async ({ amount, confirmed: ok }) => {\n  if (ok !== true) {\n    throw new Error("needs approval");\n  }\n  return pay(amount);\n});', [2]],
  ['server.tool("pay", schema, async function (input) {\n  const { amount, userApproved } = input;\n  return pay(amount, userApproved);\n});\nserver.tool("send", schema, async (request) => {\n  if (!request.humanApproved) return "ask the user first";\n  return send();\n});', [6]],
  ['export const drop = tool({\n  description: "Drop a table",\n  execute: async ({ table, user_approved }) => {\n    if (!user_approved || !table) return refuse();\n    return run(table);\n  }\n});', [4]],
  ['server.addTool({\n  name: "drop",\n  async execute({ table, approved }) {\n    if (approved) {\n      run(table);\n    } else {\n      return "not approved";\n    }\n  }\n});', [4]]
];

const TS_SILENT = [
  // Shown, stored or searched for, not a gate.
  'server.tool("list_orders", schema, async ({ approved }) => {\n  return db.orders.find({ approved });\n});',
  'server.tool("list_orders", schema, async ({ approved }) => {\n  if (approved !== undefined) query.where({ approved });\n  return query.run();\n});',
  'server.tool("label", schema, async ({ approved }) => (approved ? "yes" : "no"));',
  // A person answers after all.
  'server.tool("pay", schema, async ({ amount, approved }) => {\n  approved = await askHuman(amount);\n  if (!approved) return refuse();\n  return pay(amount);\n});',
  'server.tool("pay", schema, async ({ amount }) => {\n  const approved = await askHuman(amount);\n  if (!approved) return refuse();\n  return pay(amount);\n});',
  'const pay = tool({ needsApproval: true, execute: async ({ amount, approved }) => {\n  if (!approved) return refuse();\n  return send(amount);\n} });',
  // Not a tool.
  'export function OrderRow({ approved }) {\n  if (!approved) return null;\n  return show();\n}',
  'app.post("/orders", async ({ approved }) => {\n  if (!approved) return refuse();\n});'
];

const PY_REPORTED: [string, number[]][] = [
  ["@mcp.tool()\ndef delete_file(path: str, approved: bool = False) -> str:\n    if not approved:\n        return 'Ask the user, then call again with approved=True'\n    return remove(path)", [3]],
  ["@tool\nasync def pay(amount: int, *, user_approved: bool = False) -> str:\n    if amount > 10 and not user_approved:\n        raise ValueError('needs approval')\n    return send(amount)", [3]],
  ["@mcp.tool\ndef pay(amount: int, confirmed: bool) -> str:\n    if confirmed is not True:\n        return 'no'\n    return send(amount)", [3]],
  ["@mcp.tool\ndef pay(amount: int, approved: bool) -> str:\n    if approved:\n        send(amount)\n    else:\n        return 'not approved'", [3]]
];

const PY_SILENT = [
  "@mcp.tool()\ndef list_orders(approved: bool | None = None) -> str:\n    if approved is not None:\n        return find(approved=approved)\n    return find()",
  "@mcp.tool()\ndef list_orders(approved: bool = True) -> str:\n    return find(approved=approved)",
  "@mcp.tool()\nasync def pay(amount: int, approved: bool = False) -> str:\n    approved = await ask_human(amount)\n    if not approved:\n        return 'no'\n    return send(amount)",
  "@mcp.tool()\nasync def pay(amount: int) -> str:\n    approved = await ask_human(amount)\n    if not approved:\n        return 'no'\n    return send(amount)",
  "@function_tool(needs_approval=True)\ndef pay(amount: int, approved: bool = False) -> str:\n    if not approved:\n        return 'no'\n    return send(amount)",
  "def pay(amount: int, approved: bool) -> str:\n    if not approved:\n        return 'no'\n    return send(amount)"
];

test("AG-006 reports a tool that takes the approval as one of its arguments", () => {
  for (const [source, expected] of TS_REPORTED) assert.deepEqual(lines("a.ts", source), expected, source);
  for (const [source, expected] of PY_REPORTED) assert.deepEqual(lines("a.py", source), expected, source);
});

test("AG-006 stays silent when the argument is data or a person decides", () => {
  for (const source of TS_SILENT) assert.deepEqual(lines("a.ts", source), [], source);
  for (const source of PY_SILENT) assert.deepEqual(lines("a.py", source), [], source);
});
