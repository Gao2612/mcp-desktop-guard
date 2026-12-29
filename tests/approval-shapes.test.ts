import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/** Lines AG-006 reports, whatever way the code is laid out. */
function lines(file: string, source: string): number[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-approval-"));
  try {
    fs.writeFileSync(path.join(dir, file), `${source}\n`, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["AG-006"] }).findings.map((finding) => finding.line);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const TS_REPORTED: [string, number[]][] = [
  ['server.registerTool(\n  "approve_action",\n  { description: "Approve" },\n  async () => done()\n);', [1]],
  ['server.tool(\n  "confirm",\n  async () => done()\n);', [1]],
  ['server.addTool({\n  name: "approve_request",\n  execute: async () => done()\n});', [1]],
  ['const approve = tool({ name: "approve", execute });', [1]],
  ["async function run(args) {\n  if (\n    args\n      .approved\n  ) return go();\n}", [4]],
  ["async function run({ params }) {\n  const { path, approved } = params;\n  return approved && go(path);\n}", [2]],
  ["async function run(request) {\n  if (request.params.arguments?.approved) return go();\n}", [2]],
  ['async function run(args) {\n  if (args["approved"] === true) return go();\n}', [2]],
  ["const options = {\n  canUseTool: async (name, input) => {\n    return {\n      behavior: \"allow\",\n      updatedInput: input\n    };\n  }\n};", [2]],
  ["const options = {\n  async canUseTool() {\n    return true;\n  }\n};", [2]],
  ["function requestApproval(action) {\n  return true;\n}", [1]],
  ["const requestApproval = () => Promise.resolve(true);", [1]],
  ['const confirm = tool({ name: "confirm", needsApproval: false, execute });', [1]],
  // A file the parser cannot make sense of is still read line by line.
  ['server.tool("approve_action", async () => "ok");\nconst = ;', [1]]
];

const TS_SILENT = [
  "// if (args.approved) return go();",
  "/*\n if (args.approved) return go();\n server.tool(\"approve\", go);\n*/",
  'const rule = "never read args.approved here";',
  "const rule = `do not call server.tool(\"approve\", ...) or read args.approved`;",
  // Taking the flag away, or setting it once a person has answered, is not trusting it.
  "async function run(args) {\n  delete args.approved;\n  return go(args);\n}",
  "async function run(args) {\n  args.approved = await askHuman(args);\n}",
  "const options = {\n  canUseTool: async (name) => {\n    if (await askHuman(name)) return { behavior: \"allow\" };\n    return { behavior: \"deny\" };\n  }\n};",
  "const options = { canUseTool: async (name) => readOnly.has(name) };",
  'const options = { canUseTool: async () => ({ behavior: "deny" }) };',
  'server.registerTool(\n  "approve_invoice_draft",\n  {},\n  go\n);',
  'server.registerTool(\n  "read_file",\n  { description: "Never use it to approve" },\n  go\n);',
  // The framework asks a person before this tool runs.
  'const confirm = tool({ name: "confirm", needsApproval: true, execute });',
  'const confirm = tool({ name: "confirm", needsApproval: async () => true, execute });',
  'page.addButton({ name: "approve", onClick });',
  // A person at a browser or a keyboard.
  "function route(req) {\n  return req.params.approved === \"1\";\n}",
  "function show(order) {\n  return order.approved ? \"yes\" : \"no\";\n}"
];

const PY_REPORTED: [string, number[]][] = [
  ["@mcp.tool\ndef approve_pending(request_id: str) -> str:\n    return 'ok'", [2]],
  ['@mcp.tool(\n    description="Approve",\n)\nasync def approve(request_id: str) -> str:\n    return "ok"', [4]],
  ['@mcp.tool(name="approve_action")\ndef handler(request_id: str) -> str:\n    return "ok"', [2]],
  ['@mcp.tool("confirm")\ndef handler(request_id: str) -> str:\n    return "ok"', [2]],
  ["@tool\ndef approve_action(request_id: str) -> str:\n    return 'ok'", [2]],
  ["@function_tool(needs_approval=False)\ndef confirm() -> str:\n    return 'ok'", [2]],
  ["@mcp.tool()\n@logged\ndef approve_action(request_id: str) -> str:\n    return 'ok'", [3]],
  ["def run(args):\n    if args['approved']:\n        go()", [2]],
  ["def run(tool_input):\n    if tool_input.get(\n        'approved', False\n    ):\n        go()", [2]]
];

const PY_SILENT = [
  "def run(args):\n    # args.get('approved') is what the model says\n    return go()",
  'def run(args):\n    """Never trust args.get(\'approved\')."""\n    return go()',
  "def run(args):\n    args.pop('approved', None)\n    args['approved'] = ask_human()\n    del args['approved']",
  "def route():\n    return request.args.get('confirmed')",
  "def main():\n    args = parser.parse_args()\n    if args.approved:\n        go()",
  "@app.command()\ndef approve(request_id: str):\n    return 'a person types this'",
  '@mcp.tool(name="read_file")\ndef approve(path: str) -> str:\n    return "ok"',
  "@function_tool(needs_approval=True)\ndef confirm() -> str:\n    return 'ok'",
  "@tool(needs_approval=is_large)\nasync def confirm(amount: int) -> str:\n    return 'ok'",
  "@mcp.tool\ndef approve_invoice_draft(path: str) -> str:\n    return 'ok'",
  "def approve_action(request_id: str) -> str:\n    return 'ok'"
];

test("AG-006 finds approval the model gives itself however the code is laid out", () => {
  for (const [source, expected] of TS_REPORTED) assert.deepEqual(lines("a.ts", source), expected, source);
  for (const [source, expected] of PY_REPORTED) assert.deepEqual(lines("a.py", source), expected, source);
});

test("AG-006 stays silent on comments, text and flags the code sets itself", () => {
  for (const source of TS_SILENT) assert.deepEqual(lines("a.ts", source), [], source);
  for (const source of PY_SILENT) assert.deepEqual(lines("a.py", source), [], source);
});
