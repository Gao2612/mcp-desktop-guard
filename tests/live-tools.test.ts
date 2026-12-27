import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { probeHttpMcpTools, probeStdioMcpTools } from "../src/mcpLivePin.js";

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "src", "cli.js");
const TOOL = { name: "read_note", description: "Reads a note.", inputSchema: { type: "object" } };

type Answer = { result?: unknown; error?: unknown };
type Request = { id?: number; method: string; params?: { cursor?: string } };

/** A server on stdio whose answers to tools/list are looked up by cursor. */
function stdioServer(dir: string, pages: Record<string, Answer>): string {
  const file = path.join(dir, "server.cjs");
  fs.writeFileSync(
    file,
    `const pages = ${JSON.stringify(pages)};
require("node:readline").createInterface({ input: process.stdin }).on("line", (line) => {
  const { id, method, params } = JSON.parse(line);
  if (id === undefined) return;
  const answer = method === "initialize" ? { result: {} } : pages[params.cursor ?? ""];
  console.log(JSON.stringify({ jsonrpc: "2.0", id, ...answer }));
});
`,
    "utf8"
  );
  return file;
}

async function inTempDir(run: (dir: string) => Promise<void> | void): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-live-"));
  try {
    await run(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("a live check that sees no tools fails, says so and writes no lockfile", async () => {
  const answers: Array<[Answer, RegExp]> = [
    [{ result: { tools: [] } }, /No tools were listed/],
    [{ result: {} }, /without a list of tools/],
    [{ error: { code: -32001, message: "not signed in" } }, /refused tools\/list: not signed in/]
  ];
  for (const [answer, reason] of answers)
    await inTempDir((dir) => {
      const lockfile = path.join(dir, "mcp-lock.json");
      const command = `"${process.execPath}" "${stdioServer(dir, { "": answer })}"`;
      const run = spawnSync(process.execPath, [CLI, "--pin-mcp-cmd", command, "--lockfile", lockfile], { encoding: "utf8" });
      assert.equal(run.status, 1);
      assert.match(run.stderr, reason);
      assert.doesNotMatch(run.stdout, /No drift/);
      assert.ok(!fs.existsSync(lockfile));
    });
});

test("a server that stops listing its pinned tools fails the check", async () => {
  await inTempDir((dir) => {
    const lockfile = path.join(dir, "mcp-lock.json");
    const check = (answer: Answer) =>
      spawnSync(process.execPath, [CLI, "--pin-mcp-cmd", `"${process.execPath}" "${stdioServer(dir, { "": answer })}"`, "--lockfile", lockfile], { encoding: "utf8" });
    const pinned = check({ result: { tools: [TOOL] } });
    assert.equal(pinned.status, 0, pinned.stderr);
    const before = fs.readFileSync(lockfile, "utf8");
    assert.equal(check({ result: { tools: [] } }).status, 1);
    assert.equal(fs.readFileSync(lockfile, "utf8"), before);
    assert.equal(check({ result: { tools: [TOOL] } }).status, 0);
  });
});

test("an exported file without tools fails as well", async () => {
  await inTempDir((dir) => {
    const file = path.join(dir, "tools.json");
    fs.writeFileSync(file, '{ "tools": [] }', "utf8");
    const run = spawnSync(process.execPath, [CLI, "--pin-mcp", file, "--lockfile", path.join(dir, "lock.json")], { encoding: "utf8" });
    assert.equal(run.status, 1);
    assert.match(run.stderr, /No tools were listed/);
  });
});

test("tools on later pages are read too", async () => {
  await inTempDir(async (dir) => {
    const file = stdioServer(dir, {
      "": { result: { tools: [TOOL], nextCursor: "2" } },
      "2": { result: { tools: [{ ...TOOL, name: "write_note" }] } }
    });
    const tools = await probeStdioMcpTools([process.execPath, file]);
    assert.deepEqual(tools.map((tool) => tool.name), ["read_note", "write_note"]);
    const endless = stdioServer(dir, { "": { result: { tools: [], nextCursor: "a" } }, a: { result: { tools: [], nextCursor: "a" } } });
    await assert.rejects(probeStdioMcpTools([process.execPath, endless]), /more than 100 pages/);
  });
});

test("an HTTP server that keeps a session and streams its answers is read in full", async () => {
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      const { id, method, params } = JSON.parse(body) as Request;
      if (method === "initialize") {
        res.setHeader("Mcp-Session-Id", "abc");
        return res.end(JSON.stringify({ jsonrpc: "2.0", id, result: {} }));
      }
      if (req.headers["mcp-session-id"] !== "abc") {
        res.statusCode = 400;
        return res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { message: "no session" } }));
      }
      const result = params?.cursor ? { tools: [{ ...TOOL, name: "write_note" }] } : { tools: [TOOL], nextCursor: "2" };
      res.setHeader("Content-Type", "text/event-stream");
      const note = { jsonrpc: "2.0", method: "notifications/message", params: {} };
      res.end(`event: message\ndata: ${JSON.stringify(note)}\n\nevent: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id, result })}\n\n`);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const tools = await probeHttpMcpTools(`http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`);
    assert.deepEqual(tools.map((tool) => tool.name), ["read_note", "write_note"]);
  } finally {
    server.close();
  }
});
