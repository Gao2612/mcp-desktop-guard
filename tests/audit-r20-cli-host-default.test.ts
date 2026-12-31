import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * Audit-feedback from the 2026-12-31 round-20 read-only audit (desanitized
 * pattern only): a Python serve command defaulted its --host CLI option to
 * 0.0.0.0 via typer.Option("0.0.0.0", "--host", ...), so the HTTP server
 * listened on all interfaces out of the box. MCP-008 knew host= / --host
 * argument shapes but not CLI-option defaults, and stayed silent.
 */
function reported(name: string, content: string): number[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-r20-"));
  try {
    fs.writeFileSync(path.join(dir, name), content, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-008"] }).findings.map((f) => f.line);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("MCP-008 flags a typer --host option defaulting to 0.0.0.0", () => {
  const source = `import typer\n\ndef serve(\n    host: str = typer.Option(\n        "0.0.0.0", "--host", "-H", help="Host for HTTP server"\n    ),\n):\n    pass\n`;
  assert.equal(reported("serve.py", source).length, 1);
});

test("MCP-008 flags a click --host option defaulting to 0.0.0.0", () => {
  const source = `import click\n\n@click.option("--host", default="0.0.0.0")\ndef serve(host):\n    pass\n`;
  assert.equal(reported("serve.py", source).length, 1);
});

test("MCP-008 leaves a loopback --host default alone", () => {
  const source = `import typer\n\ndef serve(\n    host: str = typer.Option(\n        "127.0.0.1", "--host", "-H", help="Host for HTTP server"\n    ),\n):\n    pass\n`;
  assert.deepEqual(reported("serve.py", source), []);
});
