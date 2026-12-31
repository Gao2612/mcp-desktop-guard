import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * Audit-feedback from the 2026-12-30 round-19 read-only audit (desanitized
 * pattern only): a download helper validated the URL with a named validator
 * (validateDownloadUrl) and then, after option handling, fetched the same
 * bare `url` variable ~20 lines later. MCP-003 only looked 8 lines back and
 * did not know that validator name, so the guarded fetch was flagged.
 * A validator call earlier in the function must silence the bare-url shape,
 * while an unvalidated fetch and a tool-argument URL must still fire.
 */
function reported(source: string): string[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-r19-"));
  try {
    fs.writeFileSync(path.join(dir, "download.ts"), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-003"] }).findings.map(
      (f) => f.message
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const filler = Array.from({ length: 15 }, (_, i) => `  const opt${i} = ${i};`).join("\n");

test("MCP-003 leaves a fetch guarded by an earlier named URL validator alone", () => {
  const source = `export async function download(url: string) {
  validateDownloadUrl(url);
${filler}
  return await fetch(url, { redirect: "manual" });
}
`;
  assert.deepEqual(reported(source), []);
});

test("MCP-003 still flags an unvalidated bare-url fetch", () => {
  const source = `export async function download(url: string) {
${filler}
  return await fetch(url, { redirect: "manual" });
}
`;
  assert.equal(reported(source).length, 1);
});

test("MCP-003 still flags a tool-argument URL despite a distant validator", () => {
  const source = `export async function download(args: { url: string }) {
  validateDownloadUrl(args.url);
${filler}
  return await fetch(args.url, { redirect: "manual" });
}
`;
  assert.equal(reported(source).length, 1);
});
