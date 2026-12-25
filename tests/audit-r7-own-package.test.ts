import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * False-positive regression from the 2026-12-24 audit round 7 (read-only
 * static audit of public MCP servers): a vendor repo's example mcp.json
 * launching its own unpinned package is not a third-party rug-pull
 * surface, while an unpinned third-party package must still fire.
 */
test("CFG-002 ignores a manifest launching the repo's own package; fires on third-party", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-r7-"));
  try {
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "@acme/mcp-server", version: "1.0.0" }),
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "mcp.json"),
      JSON.stringify({
        mcpServers: {
          own: { command: "npx", args: ["-y", "@acme/mcp-server"] },
          thirdParty: { command: "npx", args: ["-y", "@other/mcp-server"] },
          pinned: { command: "npx", args: ["-y", "@other/pinned@1.2.3"] }
        }
      }),
      "utf8"
    );
    const result = scanDirectory({ targetDir: dir, ruleIds: ["CFG-002"] });
    assert.equal(result.findings.length, 1);
    assert.match(result.findings[0].message, /@other\/mcp-server/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
