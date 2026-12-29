import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/** Lines MCP-009 reports in a client that looks an address up before it calls it. */
function lines(method: string): number[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-fetch-"));
  try {
    const source = `import dns from "node:dns";
const check = async (host: string) => isPrivateAddress((await dns.promises.lookup(host)).address);
export class Client {
${method}
}
`;
    fs.writeFileSync(path.join(dir, "client.ts"), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-009"] }).findings.map((finding) => finding.line);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("MCP-009 reports a call inside a one-line method that is itself called fetch", () => {
  assert.deepEqual(lines("  async fetch(url: string) { await check(url); return fetch(url); }"), [4]);
  assert.deepEqual(lines("  public async fetch(url: string) { await check(url); return globalThis.fetch(url); }"), [4]);
});

test("MCP-009 stays silent on the declaration alone", () => {
  assert.deepEqual(lines("  async fetch(url: string) {\n    return this.client.request(url);\n  }"), []);
  assert.deepEqual(lines("  async fetch(url: string) { return this.client.request(url); }"), []);
});
