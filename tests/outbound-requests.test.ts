import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

function hits(source: string, file = "a.ts"): number {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-ssrf-"));
  try {
    fs.writeFileSync(path.join(dir, file), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-003"] }).findings.length;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("MCP-003 finds requests to a caller's address in common HTTP clients", () => {
  for (const source of [
    'import https from "https"; export const f = (userUrl: string) => https.get(userUrl, done);',
    'const http = require("http"); module.exports = (args) => http.request(args.url, done);',
    'import https from "https"; export const f = (args: any) => https.request({ hostname: args.host, path: "/" }, done);',
    'import axios from "axios"; export const f = (input: any) => axios.get(input.site);',
    'import axios from "axios"; export const f = (args: any) => axios({ method: "get", url: args.url });',
    'import axios from "axios"; app.get("/p", (req, res) => axios.post(req.query.to as string, {}));',
    'import got from "got"; app.get("/p", (req, res) => { const { target } = req.body; return got(target); });',
    'import nf from "node-fetch"; export async function f({ url }: { url: string }) { return nf(url); }',
    'app.get("/p", async (req, res) => { const link = String(req.query.link).trim(); return fetch(link); });',
    'app.get("/p", (c) => fetch(c.req.query("u")));',
    'export const f = (args: any) => fetch(`https://${args.host}/api`);',
    'export const f = (args: any) => fetch("http://" + args.host + "/api");',
    'export const f = (args: any) => fetch(new URL(args.url));',
    'export const f = (args: any) => fetch(new URL(args.url).href);',
    'import https from "https"; export const f = (args: any) => { const u = args.url ?? "https://example.test/"; https.get(u); };',
    'import https from "https"; export const f = (imageUrl: string) => { /* TODO: check allowedHosts */ https.get(imageUrl); };',
    'import https from "https"; export const f = (args: any) => { if (new URL(args.url).protocol !== "https:") return; https.get(args.url); };'
  ])
    assert.equal(hits(source), 1, source);
});

test("MCP-003 ignores fixed hosts, configured servers and checked addresses", () => {
  for (const source of [
    'import https from "https"; https.get("https://example.test/a");',
    'import https from "https"; export const f = (id: string) => https.get(`https://example.test/${id}`);',
    'import axios from "axios"; export const f = (args: any) => axios.get("https://example.test/items/" + args.id);',
    'import axios from "axios"; const BASE = "https://example.test"; export const f = (args: any) => axios.get(`${BASE}/items/${args.id}`);',
    'import axios from "axios"; export const f = (args: any) => axios.get("https://example.test/", { params: { q: args.q } });',
    'import axios from "axios"; export const f = (args: any) => axios.get(`/items/${args.id}`);',
    'import axios from "axios"; export const f = (baseUrl: string) => axios.get(`${baseUrl}/health`);',
    'import axios from "axios"; export const f = (serverUrl: string) => axios.get(serverUrl);',
    'import https from "https"; export const f = (args: any) => { if (!allowedHosts.has(new URL(args.url).hostname)) throw new Error(); https.get(args.url); };',
    'import https from "https"; export const f = async (args: any) => { await assertPublicUrl(args.url); https.get(args.url); };',
    'import https from "https"; export const f = (args: any) => { if (new URL(args.url).hostname !== "example.test") return; https.get(args.url); };',
    "export const f = (downloadUrl: string) => fetch(downloadUrl);",
    'const store = new Map(); export const f = (args: any) => store.get(args.url);',
    'export const f = (args: any) => cache.get(args.url);'
  ])
    assert.equal(hits(source), 0, source);
  assert.equal(hits("export const Img = (props) => { const load = (fileUrl) => fetch(fileUrl); };", "a.tsx"), 0);
});
