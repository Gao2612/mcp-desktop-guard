import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

function scanFiles(files: Record<string, string>) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-guard-r11-"));
  try {
    for (const [name, content] of Object.entries(files)) {
      fs.writeFileSync(path.join(tmp, name), content, "utf8");
    }
    return scanDirectory({ targetDir: tmp, ruleIds: ["MCP-008"] }).findings;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

test("MCP-008 stays silent for net IPC listen(endpoint) on a socket/pipe path", () => {
  const findings = scanFiles({
    "lifetime.ts":
      'import { createServer } from "net";\nimport { tmpdir } from "os";\nimport { join } from "path";\n' +
      'const endpoint = process.platform === "win32" ? "\\\\\\\\.\\\\pipe\\\\app" : join(tmpdir(), "app.sock");\n' +
      "const server = createServer();\nserver.listen(endpoint);\n"
  });
  assert.equal(findings.length, 0, JSON.stringify(findings, null, 2));
});

test("MCP-008 still flags listen(port) variables and endpoint-named TCP binds without IPC markers", () => {
  const findings = scanFiles({
    "server.ts":
      'import http from "node:http";\nconst port = 8000;\nconst server = http.createServer();\nserver.listen(port);\n',
    "endpoint.ts":
      'import http from "node:http";\nconst endpoint = 8000;\nconst server = http.createServer();\nserver.listen(endpoint);\n'
  });
  assert.equal(findings.length, 2, JSON.stringify(findings, null, 2));
});

const NET = 'import net from "node:net";\n';
const HTTP = 'import http from "node:http";\n';

test("MCP-008 goes by what the name holds: a port behind an IPC-sounding name is still flagged", () => {
  for (const source of [
    `${NET}${HTTP}const endpoint = 8000;\nhttp.createServer().listen(endpoint);\n`,
    `${NET}${HTTP}const socketPort = 8000;\nconst server = http.createServer();\nserver.listen(socketPort);\n`,
    `${NET}${HTTP}export const run = (endpoint) => http.createServer().listen(endpoint);\n`,
    `${NET}${HTTP}const endpoint = Number(process.env.ENDPOINT);\nhttp.createServer().listen(endpoint);\n`,
    `${NET}const endpoint = process.env.ENDPOINT || 8000;\nnet.createServer().listen(endpoint);\n`,
    `${NET}const socketPort = config.socketPort;\nnet.createServer().listen(socketPort);\n`,
    `${NET}let endpoint = "/tmp/app.sock";\nexport const set = (v) => (endpoint = v);\n${HTTP}http.createServer().listen(endpoint);\n`,
    `${NET}import express from "express";\nexport const run = (app, socket) => app.listen(socket);\n`,
    `${HTTP}const log = "see /tmp/app.sock";\nconst endpoint = config.endpoint;\nhttp.createServer().listen(endpoint);\n`,
    `${NET}${HTTP}const pipe = isWin ? "\\\\\\\\.\\\\pipe\\\\app" : 8000;\nhttp.createServer().listen(pipe);\n`
  ])
    assert.equal(scanFiles({ "a.ts": source }).length, 1, source);
});

test("MCP-008 stays silent for socket files and named pipes under any name and on any server", () => {
  for (const source of [
    `${HTTP}const address = "/tmp/app.sock";\nhttp.createServer().listen(address);\n`,
    `${HTTP}import path from "node:path";\nconst where = path.join(dir, "app.sock");\nhttp.createServer().listen(where, () => {});\n`,
    `${HTTP}const pipe = \`\\\\\\\\.\\\\pipe\\\\app-\${process.pid}\`;\nhttp.createServer().listen(pipe);\n`,
    `${HTTP}const target = process.env.APP_SOCKET ?? "/tmp/app.sock";\nhttp.createServer().listen(target);\n`,
    `${NET}export const run = (socketPath) => net.createServer().listen(socketPath);\n`,
    `${NET}class Lifetime {\n  start() {\n    this.server.listen(this.endpoint);\n  }\n}\n`
  ])
    assert.equal(scanFiles({ "a.ts": source }).length, 0, source);
});
