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
