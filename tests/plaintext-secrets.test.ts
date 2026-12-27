import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

function hits(source: string): number {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-secret-"));
  try {
    fs.writeFileSync(path.join(dir, "mcp.json"), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["CFG-001"] }).findings.length;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
const server = (cfg: object) => JSON.stringify({ mcpServers: { a: cfg } }, null, 2);
const env = (key: string, value: string) => server({ command: "x", env: { [key]: value } });

test("CFG-001 ignores references to a secret, files that hold one, and placeholders", () => {
  for (const [key, value] of [
    ["API_TOKEN", "op://vault/item/token"],
    ["API_TOKEN", "vault://secret/data/app#token"],
    ["API_TOKEN", "arn:aws:secretsmanager:eu-west-1:111122223333:secret:app"],
    ["API_TOKEN", "projects/acme/secrets/token/versions/latest"],
    ["API_TOKEN", "${input:api-token-prompt}"],
    ["API_TOKEN", "$ACME_API_TOKEN"],
    ["API_TOKEN", "%ACME_API_TOKEN%"],
    ["API_TOKEN", "{{ACME_API_TOKEN}}"],
    ["API_TOKEN", "Bearer ${ACME_API_TOKEN}"],
    ["API_TOKEN", "${ACME_API_TOKEN:-changeme}"],
    ["API_KEY_FILE", "/run/secrets/acme"],
    ["PRIVATE_KEY_PATH", "~/.config/acme/key.pem"],
    ["PRIVATE_KEY_PATH", "C:\\keys\\acme.pem"],
    ["TOKEN_URL", "https://login.example.test/oauth/token"],
    ["TOKENIZER_MODEL", "cl100k_base_large"],
    ["API_KEY", "your-api-key-goes-here"],
    ["API_KEY", "xxxxxxxxxxxxxxxxxxxx"],
    ["API_KEY", "sk-xxxxxxxxxxxxxxxx"],
    ["API_KEY", "PASTE_YOUR_KEY_HERE"]
  ])
    assert.equal(hits(env(key, value)), 0, `${key}=${value}`);
});

test("CFG-001 still finds secrets written out, also in defaults, headers and arguments", () => {
  const secret = "q7Zt2LmX9vKc4RbN8sWd";
  for (const [key, value] of [
    ["API_TOKEN", secret],
    ["DB_PASSWORD", "correct horse battery"],
    ["API_TOKEN", `\${ACME_API_TOKEN:-${secret}}`],
    ["API_KEY_FILE", secret],
    ["TOKEN_URL", `https://user:${secret}@example.test/`],
    ["API_TOKEN", `/${secret}`],
    ["API_TOKEN", `$${secret}!`]
  ])
    assert.equal(hits(env(key, value)), 1, `${key}=${value}`);
  for (const cfg of [
    { url: "https://x.test", headers: { Authorization: `Bearer ${secret}` } },
    { url: "https://x.test", headers: { "X-API-Key": secret } },
    { command: "x", args: ["--api-key", secret] },
    { command: "x", args: [`--token=${secret}`] },
    { command: "npx", args: ["mcp-remote@1.0.0", "https://x.test", "--header", `Authorization: Bearer ${secret}`] }
  ])
    assert.equal(hits(server(cfg)), 1, JSON.stringify(cfg));
  for (const cfg of [
    { url: "https://x.test", headers: { Authorization: "Bearer {{ACME_TOKEN}}", Accept: "application/json" } },
    { command: "x", args: ["--max-tokens", "4096", "--public-key", secret, "--api-key", "${ACME_KEY}", "--token-file", "/run/secrets/acme"] },
    { command: "npx", args: ["mcp-remote@1.0.0", "https://x.test", "--header", "Authorization: Bearer ${ACME_TOKEN}"] }
  ])
    assert.equal(hits(server(cfg)), 0, JSON.stringify(cfg));
});
