import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { scanDirectory } from "../src/index.js";

test("MCP-009 detects naive ::ffff: prefix stripping without full IPv6 group parsing", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-v140-ipv6-"));
  try {
    fs.writeFileSync(
      path.join(dir, "ssrf.ts"),
      `export function isPublicAddress(addr: string): boolean {
  const lower = addr.toLowerCase();
  if (lower.startsWith("::ffff:")) {
    return isPublicAddress(lower.slice(7));
  }
  return lower !== "::1";
}
`,
      "utf8"
    );
    const res = scanDirectory({ targetDir: dir, ruleIds: ["MCP-009"] });
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].ruleId, "MCP-009");
    assert.equal(res.findings[0].cwe, "CWE-918");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("MCP-009 detects unpinned fetch() after dns.lookup() SSRF validation (DNS rebinding TOCTOU)", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-v140-rebind-"));
  try {
    fs.writeFileSync(
      path.join(dir, "proxy.ts"),
      `import { lookup } from "node:dns/promises";
function isPublicAddress(ip: string) { return !ip.startsWith("127."); }
export async function proxyRequest(targetUrl: string) {
  const u = new URL(targetUrl);
  const addrs = await lookup(u.hostname, { all: true });
  if (addrs.some((a) => !isPublicAddress(a.address))) throw new Error("blocked");
  return fetch(u);
}
`,
      "utf8"
    );
    const res = scanDirectory({ targetDir: dir, ruleIds: ["MCP-009"] });
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].ruleId, "MCP-009");
    assert.match(res.findings[0].message, /DNS rebinding/i);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("MCP-009 stays silent when full IPv6 parsing and connect-time lookup pinning are present", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-v140-safe-"));
  try {
    fs.writeFileSync(
      path.join(dir, "safe-proxy.ts"),
      `import { lookup } from "node:dns";
import { Agent } from "undici";
function parseIPv6(addr: string) { return addr.split(":"); }
function isPublicAddress(ip: string) { return parseIPv6(ip).length > 0 && !ip.startsWith("64:ff9b:"); }
export async function safeProxy(targetUrl: string) {
  const dispatcher = new Agent({ connect: { lookup: (host, opts, cb) => lookup(host, opts, cb) } });
  return fetch(targetUrl, { dispatcher } as RequestInit);
}
`,
      "utf8"
    );
    const res = scanDirectory({ targetDir: dir, ruleIds: ["MCP-009"] });
    assert.equal(res.findings.length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
