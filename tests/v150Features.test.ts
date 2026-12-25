import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { scanDirectory } from "../src/index.js";

test("MCP-010 flags unvalidated OAuth redirect_uri open redirect", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-v150-redir-"));
  try {
    fs.writeFileSync(
      path.join(dir, "auth.ts"),
      `export function done(req: any, res: any) {
  return res.redirect(req.query.redirect_uri);
}
`,
      "utf8"
    );
    const res = scanDirectory({ targetDir: dir, ruleIds: ["MCP-010"] });
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].ruleId, "MCP-010");
    assert.equal(res.findings[0].cwe, "CWE-601");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("MCP-010 flags OAuth code exchange missing CSRF state verification", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-v150-state-"));
  try {
    fs.writeFileSync(
      path.join(dir, "callback.ts"),
      `export async function callback(req: any, res: any) {
  const code = req.query.code;
  await fetch("https://idp.example.com/oauth/token", {
    method: "POST",
    body: new URLSearchParams({ grant_type: "authorization_code", code })
  });
  return res.json({ ok: true });
}
`,
      "utf8"
    );
    const res = scanDirectory({ targetDir: dir, ruleIds: ["MCP-010"] });
    assert.equal(res.findings.length, 1);
    assert.match(res.findings[0].message, /state/i);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("MCP-010 stays silent when redirect allowlist and OAuth state verification are present", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-v150-safe-"));
  try {
    fs.writeFileSync(
      path.join(dir, "safe-callback.ts"),
      `const allowedRedirects = new Set(["https://app.example.com/done"]);
export async function callback(req: any, res: any) {
  if (req.query.state !== req.session.state) return res.status(400).end();
  const code = req.query.code;
  await fetch("https://idp.example.com/oauth/token", {
    method: "POST",
    body: new URLSearchParams({ grant_type: "authorization_code", code })
  });
  const target = allowedRedirects.has(req.query.redirect_uri) ? req.query.redirect_uri : "/";
  return res.redirect(target);
}
`,
      "utf8"
    );
    const res = scanDirectory({ targetDir: dir, ruleIds: ["MCP-010"] });
    assert.equal(res.findings.length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
