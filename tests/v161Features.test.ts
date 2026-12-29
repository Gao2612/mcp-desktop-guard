import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { scanDirectory } from "../src/index.js";

test("MCP-009 flags unstripped isIP(url.hostname) and ignores normalized host and async fetch method declarations", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-v161-mcp009-"));
  try {
    fs.writeFileSync(
      path.join(dir, "bad.ts"),
      `import { isIP } from "node:net";
export function check(raw: string) {
  const url = new URL(raw);
  return isIP(url.hostname) !== 0;
}
`,
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "good.ts"),
      `import { isIP } from "node:net";
export function check(raw: string) {
  const url = new URL(raw);
  const host = url.hostname.replace(/^\\[|\\]$/g, "");
  return isIP(host) !== 0;
}
`,
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "method-decl.ts"),
      `import dns from "node:dns";
function isPrivateAddress(ip: string) { return ip.startsWith("127."); }
export const cap = {
  async fetch(raw: string) {
    const addrs = await dns.promises.lookup(new URL(raw).hostname, { all: true });
    if (addrs.some((a) => isPrivateAddress(a.address))) throw new Error("blocked");
    return await fetch(raw);
  }
};
`,
      "utf8"
    );
    const res = scanDirectory({ targetDir: dir, ruleIds: ["MCP-009"] });
    const badHits = res.findings.filter((f) => f.file === "bad.ts");
    const goodHits = res.findings.filter((f) => f.file === "good.ts");
    const declHits = res.findings.filter((f) => f.file === "method-decl.ts");
    assert.equal(badHits.length, 1);
    assert.match(badHits[0].message, /brackets/i);
    assert.equal(goodHits.length, 0);
    // Should fire once on the actual `await fetch(raw)` call, not on `async fetch(raw)` declaration
    assert.equal(declHits.length, 1);
    assert.equal(declHits[0].line, 7);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("MCP-010 stays silent when OAuth callback compares searchParams.get('state') !== state", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-v161-mcp010-"));
  try {
    fs.writeFileSync(
      path.join(dir, "oauth.ts"),
      `export async function handleCallback(reqUrl: string, state: string) {
  const url = new URL(reqUrl, "http://127.0.0.1");
  if (url.searchParams.get("state") !== state) throw new Error("bad state");
  const code = url.searchParams.get("code");
  return fetch("https://idp.example.com/oauth/token", {
    method: "POST",
    body: JSON.stringify({ grant_type: "authorization_code", code })
  });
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
