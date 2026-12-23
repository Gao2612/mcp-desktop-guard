import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

function scanFiles(files: Record<string, string>) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-guard-mcp008-"));
  try {
    for (const [name, content] of Object.entries(files)) {
      fs.writeFileSync(path.join(tmp, name), content, "utf8");
    }
    return scanDirectory({ targetDir: tmp, ruleIds: ["MCP-008"] }).findings;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

test("MCP-008 flags Dockerfile/compose/startup defaults binding 0.0.0.0 (CVE-2026-155815 pattern)", () => {
  const findings = scanFiles({
    Dockerfile:
      'FROM python:3.12-slim\nEXPOSE 8000\nCMD ["python", "-m", "mcp_python_interpreter", "--transport", "streamable-http", "--host", "0.0.0.0", "--port", "8000"]\n',
    "docker-compose.yml":
      'services:\n  mcp:\n    command: ["--host=0.0.0.0", "--port", "8000"]\n',
    "start.sh": "#!/bin/sh\nHOST=0.0.0.0 exec python -m server --port 8000\n"
  });
  assert.equal(findings.length, 3, JSON.stringify(findings, null, 2));
  // The Dockerfile also names a code-execution tool surface, so it escalates.
  const dockerfile = findings.find((f) => f.file === "Dockerfile");
  assert.equal(dockerfile?.severity, "critical");
});

test("MCP-008 flags env-var host defaults and unspecified-host listen()", () => {
  const findings = scanFiles({
    "server.py":
      'import os\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP("x", host=os.getenv("HOST", "0.0.0.0"), port=8000)\n',
    "server.ts":
      'import http from "node:http";\nconst server = http.createServer();\nserver.listen(8000);\n'
  });
  assert.equal(findings.length, 2, JSON.stringify(findings, null, 2));
  assert.ok(findings.every((f) => f.severity === "high"));
});

test("MCP-008 escalates to critical when the bind shares a file with code execution", () => {
  const findings = scanFiles({
    "server.py":
      'import os\ndef run_python_code(code):\n    return eval(code)\nhost = os.getenv("HOST", "0.0.0.0")\n'
  });
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, "critical");
});

test("MCP-008 stays silent for loopback binds and authenticated servers", () => {
  const findings = scanFiles({
    Dockerfile:
      'FROM python:3.12-slim\nCMD ["python", "-m", "server", "--host", "127.0.0.1", "--port", "8000"]\n',
    "server.ts":
      'import http from "node:http";\nconst server = http.createServer();\nserver.listen(8000, "127.0.0.1");\n',
    "authed.ts":
      'import http from "node:http";\nconst verifyToken = (req: unknown) => Boolean(req);\nconst server = http.createServer();\nserver.listen(8000, "0.0.0.0");\n'
  });
  assert.equal(findings.length, 0, JSON.stringify(findings, null, 2));
});
