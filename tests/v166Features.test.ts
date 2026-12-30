import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { scanDirectory } from "../src/index.js";

test("MCP-004 detects hardcoded OpenRouter, Groq, Perplexity, xAI, and fine-grained GitHub tokens", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-v166-keys-"));
  try {
    fs.writeFileSync(
      path.join(dir, "keys.ts"),
      `export const a = "sk-or-v1-9f3c7a2e8b4d601f9a2c4e6b8d0f1a3c5e7b9d2f4a6c8e0b2d4f6a8c";
export const b = "gsk_Qp8Wz4Lm2Vx9Kr5Tn7Hj3Yb6Dc0Nf4Mg8Rs2Pq9Xk5";
export const c = "pplx-Qp8Wz4Lm2Vx9Kr5Tn7Hj3Yb6Dc0Nf4Mg8Rs2";
export const d = "xai-Qp8Wz4Lm2Vx9Kr5Tn7Hj3Yb6Dc0Nf4Mg8Rs2Pq9Xk5";
export const e = "github_pat_11ABCDEFG_Qp8Wz4Lm2Vx9Kr5Tn7Hj3Yb6Dc0Nf4Mg8Rs2Pq9Xk5";
`,
      "utf8"
    );
    const res = scanDirectory({ targetDir: dir, ruleIds: ["MCP-004"] });
    assert.equal(res.findings.length, 5);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
