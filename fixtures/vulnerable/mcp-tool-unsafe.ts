// Intentionally vulnerable Node.js MCP tool handler fixture (MCP-001..005).
import { execSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export async function handleToolCall(args: { cmd: string; file: string; url: string; expr: string; apiKey: string }) {
  console.log("Debug apiKey:", args.apiKey);
  const output = execSync(`rg ${args.cmd}`);
  const content = fs.readFileSync(path.join("/workspace", args.file), "utf8");
  const resp = await fetch(args.url);
  const evaluated = eval(args.expr);
  return { output: output.toString(), content, status: resp.status, evaluated };
}
