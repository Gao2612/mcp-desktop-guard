import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * MCP-010 boundary: redirect targets aliased through a local variable
 * (or destructured from the query) must not slip past the open-redirect
 * check just because the redirect call itself only names the alias.
 */
function scanMcp010(source: string): number {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-mcp010-"));
  try {
    fs.writeFileSync(path.join(dir, "auth.ts"), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-010"] }).findings.length;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("MCP-010 flags aliased and destructured redirect targets", () => {
  assert.equal(
    scanMcp010("export function done(req: any, res: any) {\n  const target = req.query.next;\n  return res.redirect(target);\n}\n"),
    1
  );
  assert.equal(
    scanMcp010("export function done(req: any, res: any) {\n  const { redirect_uri: uri } = req.query;\n  return res.redirect(uri);\n}\n"),
    1
  );
  assert.equal(
    scanMcp010("export function done(req: any, res: any) {\n  const uri = new URL(req.url).searchParams.get(\"return_url\");\n  return res.redirect(uri);\n}\n"),
    1
  );
});

test("MCP-010 stays silent on constant, config, and allowlisted targets", () => {
  assert.equal(
    scanMcp010("export function done(req: any, res: any) {\n  const target = \"/dashboard\";\n  return res.redirect(target);\n}\n"),
    0
  );
  assert.equal(
    scanMcp010("declare const config: any;\nexport function done(req: any, res: any) {\n  const target = config.homeUrl;\n  return res.redirect(target);\n}\n"),
    0
  );
  assert.equal(
    scanMcp010(
      "const allowedRedirects = new Set([\"https://app.example.com/done\"]);\n" +
        "export function done(req: any, res: any) {\n  const target = req.query.next;\n  return res.redirect(allowedRedirects.has(target) ? target : \"/\");\n}\n"
    ),
    0
  );
});
