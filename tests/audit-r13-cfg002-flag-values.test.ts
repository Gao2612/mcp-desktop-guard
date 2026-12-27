import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * False-positive regression from the 2026-12-27 audit round 13 (read-only
 * static audit of public MCP/agent repos): a manifest launching
 * `npx --prefix / -y @scope/cli@1.2.3 hook` was reported as running the
 * unpinned package `/`, because CFG-002 took the first non-flag argument
 * as the package spec instead of skipping flag values. The pinned package
 * must stay silent, an unpinned one behind the same flags must still fire
 * (naming the package, not the flag value), and `--package`/`--from`
 * specs must be judged on the package they name.
 */
test("CFG-002 skips flag values when finding the package spec", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-r13-"));
  try {
    fs.writeFileSync(
      path.join(dir, "mcp.json"),
      JSON.stringify({
        mcpServers: {
          pinned: {
            command: "npx",
            args: ["--prefix", "/", "-y", "@scope/cli@1.2.3", "hook"]
          },
          unpinned: {
            command: "npx",
            args: ["--prefix", "/", "-y", "@scope/cli", "hook"]
          },
          packageFlag: {
            command: "npx",
            args: ["-y", "--package=@scope/tool@2.0.0", "tool-bin"]
          },
          uvxFrom: {
            command: "uvx",
            args: ["--from", "some-tool==1.4.0", "some-tool"]
          },
          uvxFromUnpinned: {
            command: "uvx",
            args: ["--from", "other-tool", "other-tool"]
          }
        }
      }),
      "utf8"
    );
    const result = scanDirectory({ targetDir: dir, ruleIds: ["CFG-002"] });
    assert.equal(result.findings.length, 2);
    const messages = result.findings.map((f) => f.message).join("\n");
    assert.match(messages, /@scope\/cli"/);
    assert.match(messages, /other-tool/);
    assert.doesNotMatch(messages, /npx \//);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
