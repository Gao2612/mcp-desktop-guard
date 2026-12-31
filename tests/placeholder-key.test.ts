import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { isPlaceholderKey } from "../src/placeholderKey.js";
import { scanDirectory } from "../src/scanner.js";

function isReported(source: string): boolean {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-key-"));
  try {
    fs.writeFileSync(path.join(dir, "a.ts"), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-004"] }).findings.length > 0;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** Made up, and put together here so that nothing in the repository looks like a key. */
const RANDOM = ["Zq8vT2mLw9", "Rk4XbN7cJd", "5HsPy3GfUe"].join("");

test("MCP-004 ignores words that end in sk- and placeholders that say so", () => {
  for (const source of [
    'import { Board } from "../task-board/task-board-weekly-summary-panel";',
    'const ID = "task-0123456789abcdef0123456789abcdef";',
    'const file = "disk-usage-report-for-all-volumes.txt";',
    `const key = "${"sk-"}myApiKeyForTestingOnly1234567890";`,
    `const key = "${"sk-"}your-openai-api-key-goes-here";`,
    `const key = "${"sk-"}demo-canary-1234567890ab";`,
    `const key = "${"sk-ant-"}example-xxxxxxxxxxxxxxxxxxxx";`,
    `const key = "${"sk-"}${"x".repeat(40)}";`
  ])
    assert.ok(!isReported(source), source);
});

test("MCP-004 still reports a key whatever stands around it", () => {
  for (const key of [
    `sk-${RANDOM}`,
    `sk-proj-${RANDOM}`,
    `sk-ant-api03-${RANDOM}`,
    `sk-test-key-${RANDOM}`,
    `sk-example-${RANDOM}`,
    `sk-my-api-key-${RANDOM}`,
    `ghp_${RANDOM}`
  ]) {
    assert.ok(!isPlaceholderKey(key), key);
    assert.ok(isReported(`const key = "${key}";`), key);
    assert.ok(isReported(`const keys = ["${"sk-"}your-openai-api-key-goes-here", "${key}"];`), "next to a placeholder");
    assert.ok(isReported(`const header = "Bearer ${key}"; // task-board-weekly-summary-panel`), key);
    assert.ok(isReported(`const url = "https://example.test/?key=${key}";`), key);
  }
  assert.ok(isReported(`const key = "sk-${"abcdefghijklmnop".split("").reverse().join("")}${RANDOM.slice(0, 14)}";`));
});

test("MCP-004 knows placeholders of every kind of key", () => {
  for (const [start, rest] of [
    ["gsk_", "x".repeat(48)],
    ["sk-or-v1-", "0".repeat(64)],
    ["sk-or-v1-", "your-openrouter-api-key-goes-here"],
    ["pplx-", "x".repeat(48)],
    ["xai-", "X".repeat(80)],
    ["github_pat_", "x".repeat(50)],
    ["github_pat_", "YOUR_TOKEN_HERE_REPLACE_THIS_WITH_YOUR_OWN_TOKEN"]
  ])
    assert.ok(!isReported(`const key = "${start}${rest}";`), start + rest);
  // A real one next to such a word.
  for (const key of [`gsk_test${RANDOM}${RANDOM}`, `github_pat_example_${RANDOM}${RANDOM}`, `sk-or-v1-example-${RANDOM}`, `xai-${RANDOM}${RANDOM}`]) assert.ok(isReported(`const key = "${key}";`), key);
});
