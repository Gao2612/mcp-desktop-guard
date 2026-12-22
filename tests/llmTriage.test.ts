import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";
import { triageFindingsWithLlm } from "../src/llmTriage.js";

const VULNERABLE_DIR = path.resolve(process.cwd(), "fixtures", "vulnerable");

test("triageFindingsWithLlm gracefully falls back when no API key is set", async () => {
  const prevAnt = process.env.ANTHROPIC_API_KEY;
  const prevOai = process.env.OPENAI_API_KEY;
  delete process.env.ANTHROPIC_API_KEY;
  delete process.env.OPENAI_API_KEY;

  try {
    const base = scanDirectory({ targetDir: VULNERABLE_DIR, ruleIds: ["EL-001"] });
    const out = await triageFindingsWithLlm(base);
    assert.equal(out.triagedCount, 0);
    assert.ok(out.skippedReason?.includes("No ANTHROPIC_API_KEY"));
    assert.equal(out.result.findings.length, base.findings.length);
  } finally {
    if (prevAnt !== undefined) process.env.ANTHROPIC_API_KEY = prevAnt;
    if (prevOai !== undefined) process.env.OPENAI_API_KEY = prevOai;
  }
});

test("triageFindingsWithLlm supports Anthropic mock responses and filters high-confidence false positives", async () => {
  const base = scanDirectory({ targetDir: VULNERABLE_DIR, ruleIds: ["EL-001", "EL-002"] });
  assert.ok(base.findings.length >= 2);

  let callIndex = 0;
  const mockFetcher = (async () => {
    const isFp = callIndex++ === 0;
    return {
      ok: true,
      status: 200,
      json: async () => ({
        content: [
          {
            type: "text",
            text: JSON.stringify({
              verdict: isFp ? "false_positive" : "true_positive",
              confidence: "high",
              rationale: isFp ? "Test fixture only." : "Confirmed Electron isolation bypass."
            })
          }
        ]
      })
    } as unknown as Response;
  }) as typeof fetch;

  const out = await triageFindingsWithLlm(base, {
    provider: "anthropic",
    apiKey: "test-key-mock-only",
    filterFalsePositives: true,
    fetcher: mockFetcher
  });

  assert.equal(out.triagedCount, base.findings.length);
  assert.equal(out.filteredCount, 1);
  assert.equal(out.result.findings.length, base.findings.length - 1);
  assert.equal(out.result.findings[0].llmTriage?.verdict, "true_positive");
});

test("triageFindingsWithLlm supports OpenAI-compatible mock responses", async () => {
  const base = scanDirectory({ targetDir: VULNERABLE_DIR, ruleIds: ["EL-006"] });
  assert.ok(base.findings.length >= 1);

  const mockFetcher = (async () =>
    ({
      ok: true,
      status: 200,
      json: async () => ({
        choices: [
          {
            message: {
              content: JSON.stringify({
                verdict: "true_positive",
                confidence: "high",
                rationale: "setWindowOpenHandler forwards unvalidated URL to shell.openExternal."
              })
            }
          }
        ]
      })
    }) as unknown as Response) as typeof fetch;

  const out = await triageFindingsWithLlm(base, {
    provider: "openai",
    apiKey: "test-openai-mock",
    fetcher: mockFetcher
  });

  assert.equal(out.triagedCount, base.findings.length);
  assert.equal(out.result.findings[0].llmTriage?.provider, "openai");
  assert.equal(out.result.findings[0].llmTriage?.verdict, "true_positive");
});
