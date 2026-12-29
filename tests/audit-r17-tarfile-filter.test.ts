import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * Audit-feedback from the 2026-12-29 round-17 read-only audit (desanitized
 * pattern only): a runtime installer downloaded a tarball from a fixed
 * vendor URL and extracted it with no extraction filter, while zipfile
 * extraction in the same audit was already traversal-safe by construction.
 * No rule covered archive extraction. An entry that leaves the folder is a
 * path problem, so MCP-002 reports it. Tarfile extract/extractall without a
 * filter (or with a fully-trusted one) must fire; filter='data', a filter the file cannot settle, zipfile extraction, and an archive the
 * file did not open itself must not.
 */
test("MCP-002 flags tarfile extraction without a filter only", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-r17-"));
  try {
    fs.writeFileSync(
      path.join(dir, "install.py"),
      [
        "import tarfile",
        "import zipfile",
        "",
        "def install(archive_path, target, member, options, handed_in):",
        "    with tarfile.open(archive_path, 'r:gz') as tar:",
        "        tar.extractall(path=target)",
        "        tar.extract(member, path=target, filter='data')",
        "        tar.extractall(path=target, filter='fully_trusted')",
        "        tar.extractall(path=target, **options)",
        "    with zipfile.ZipFile(archive_path) as zf:",
        "        zf.extractall(path=target)",
        "    handed_in.extractall(path=target)",
        ""
      ].join("\n"),
      "utf8"
    );
    const result = scanDirectory({ targetDir: dir, ruleIds: ["MCP-002"] });
    assert.equal(result.findings.length, 2);
    const lines = result.findings.map((f) => f.line).sort((a, b) => a - b);
    assert.deepEqual(lines, [6, 8]);
    const messages = result.findings.map((f) => f.message).join("\n");
    assert.match(messages, /`extractall\(\)` without a filter/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
