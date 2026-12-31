import fs from "node:fs";
import path from "node:path";
import { maskSecrets } from "./maskSecrets.js";
import { secretsInManifest } from "./plaintextSecrets.js";
import { recalculateSummary } from "./scanner.js";
import { Confidence, Finding, LlmProvider, LlmTriageResult, LlmVerdict, ScanResult, SEVERITY_RANK } from "./types.js";

export interface LlmTriageOptions {
  provider?: LlmProvider;
  model?: string;
  apiKey?: string;
  baseUrl?: string;
  filterFalsePositives?: boolean;
  maxFindings?: number;
  fetcher?: typeof fetch;
}

interface ParsedTriageJson {
  verdict?: string;
  confidence?: string;
  rationale?: string;
}

const DEFAULT_MODELS: Record<LlmProvider, string> = {
  anthropic: "claude-sonnet-4-20250514",
  openai: "gpt-4o-mini"
};

function resolveProviderAndKey(options: LlmTriageOptions): { provider: LlmProvider; apiKey: string } | null {
  if (options.provider === "anthropic") {
    const key = options.apiKey ?? process.env.ANTHROPIC_API_KEY;
    return key ? { provider: "anthropic", apiKey: key } : null;
  }
  if (options.provider === "openai") {
    const key = options.apiKey ?? process.env.OPENAI_API_KEY;
    return key ? { provider: "openai", apiKey: key } : null;
  }
  if (options.apiKey) {
    return { provider: "anthropic", apiKey: options.apiKey };
  }
  if (process.env.ANTHROPIC_API_KEY) {
    return { provider: "anthropic", apiKey: process.env.ANTHROPIC_API_KEY };
  }
  if (process.env.OPENAI_API_KEY) {
    return { provider: "openai", apiKey: process.env.OPENAI_API_KEY };
  }
  return null;
}

function readCodeContext(targetDir: string, finding: Finding): string {
  const fullPath = path.resolve(targetDir, finding.file);
  try {
    const lines = fs.readFileSync(fullPath, "utf8").split(/\r?\n/);
    const start = Math.max(0, finding.line - 13);
    const end = Math.min(lines.length, finding.line + 12);
    const shown = lines
      .slice(start, end)
      .map((l, idx) => `${start + idx + 1}: ${l}`)
      .join("\n");
    return maskSecrets(shown, undefined, /\.json[c5]?$/i.test(finding.file) ? secretsInManifest(lines.join("\n")) : []);
  } catch {
    return `${finding.line}: ${finding.snippet}`;
  }
}

function buildTriagePrompt(finding: Finding, codeContext: string): string {
  const taintInfo = finding.taintPath?.length ? `\nTaint Path: ${finding.taintPath.join(" -> ")}` : "";
  return [
    "You are a defensive security code reviewer triaging a static analysis finding.",
    "Determine whether this finding is a true_positive, false_positive, or needs_review.",
    'Respond with ONLY a JSON object: {"verdict":"true_positive|false_positive|needs_review","confidence":"high|medium|low","rationale":"1 concise sentence"}',
    "",
    `Rule: ${finding.ruleId} (${finding.cwe}) - ${finding.title}`,
    `Severity: ${finding.severity}`,
    `File: ${finding.file}:${finding.line}`,
    `Static Detail: ${finding.message}${taintInfo}`,
    "",
    "Surrounding Code Context:",
    codeContext
  ].join("\n");
}

function normalizeVerdict(raw?: string): LlmVerdict {
  if (raw === "true_positive" || raw === "false_positive" || raw === "needs_review") return raw;
  return "needs_review";
}

function normalizeConfidence(raw?: string): Confidence {
  if (raw === "high" || raw === "medium" || raw === "low") return raw;
  return "medium";
}

function parseLlmJson(text: string): ParsedTriageJson {
  const cleaned = text.trim();
  const jsonMatch = /\{[\s\S]*\}/.exec(cleaned);
  if (!jsonMatch) return {};
  try {
    return JSON.parse(jsonMatch[0]) as ParsedTriageJson;
  } catch {
    return {};
  }
}

async function queryLlm(
  provider: LlmProvider,
  model: string,
  apiKey: string,
  prompt: string,
  baseUrl: string | undefined,
  fetcher: typeof fetch
): Promise<LlmTriageResult> {
  if (provider === "anthropic") {
    const endpoint = `${(baseUrl ?? "https://api.anthropic.com").replace(/\/+$/, "")}/v1/messages`;
    const resp = await fetcher(endpoint, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": apiKey,
        "anthropic-version": "2023-06-01"
      },
      body: JSON.stringify({
        model,
        max_tokens: 256,
        temperature: 0,
        messages: [{ role: "user", content: prompt }]
      })
    });
    if (!resp.ok) {
      throw new Error(`Anthropic API returned HTTP ${resp.status}`);
    }
    const data = (await resp.json()) as { content?: Array<{ type?: string; text?: string }> };
    const text = data.content?.find((c) => c.type === "text")?.text ?? "";
    const parsed = parseLlmJson(text);
    return {
      provider,
      model,
      verdict: normalizeVerdict(parsed.verdict),
      confidence: normalizeConfidence(parsed.confidence),
      rationale: parsed.rationale?.trim() || "Reviewed via Anthropic semantic triage."
    };
  }

  const endpoint = `${(baseUrl ?? process.env.OPENAI_BASE_URL ?? "https://api.openai.com/v1").replace(/\/+$/, "")}/chat/completions`;
  const resp = await fetcher(endpoint, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${apiKey}`
    },
    body: JSON.stringify({
      model,
      temperature: 0,
      max_tokens: 256,
      messages: [
        { role: "system", content: "You are a concise defensive security code reviewer returning JSON only." },
        { role: "user", content: prompt }
      ]
    })
  });
  if (!resp.ok) {
    throw new Error(`OpenAI-compatible API returned HTTP ${resp.status}`);
  }
  const data = (await resp.json()) as { choices?: Array<{ message?: { content?: string } }> };
  const text = data.choices?.[0]?.message?.content ?? "";
  const parsed = parseLlmJson(text);
  return {
    provider,
    model,
    verdict: normalizeVerdict(parsed.verdict),
    confidence: normalizeConfidence(parsed.confidence),
    rationale: parsed.rationale?.trim() || "Reviewed via OpenAI-compatible semantic triage."
  };
}

/**
 * Optional second-stage semantic triage for High/Critical static findings.
 * Strictly opt-in: never makes outbound network calls unless invoked with `--llm-triage`
 * and an explicit provider API key.
 */
export async function triageFindingsWithLlm(
  result: ScanResult,
  options: LlmTriageOptions = {}
): Promise<{ result: ScanResult; triagedCount: number; filteredCount: number; skippedReason?: string }> {
  const creds = resolveProviderAndKey(options);
  if (!creds) {
    return {
      result,
      triagedCount: 0,
      filteredCount: 0,
      skippedReason: "No ANTHROPIC_API_KEY or OPENAI_API_KEY configured; returning static-only results."
    };
  }

  const model = options.model ?? DEFAULT_MODELS[creds.provider];
  const fetcher = options.fetcher ?? globalThis.fetch;
  const maxFindings = options.maxFindings ?? 20;

  let triagedCount = 0;
  const updatedFindings: Finding[] = [];

  for (const finding of result.findings) {
    if (SEVERITY_RANK[finding.severity] >= SEVERITY_RANK.high && triagedCount < maxFindings) {
      const codeContext = readCodeContext(result.targetDir, finding);
      const prompt = buildTriagePrompt(finding, codeContext);
      try {
        const llmTriage = await queryLlm(creds.provider, model, creds.apiKey, prompt, options.baseUrl, fetcher);
        updatedFindings.push({ ...finding, llmTriage });
        triagedCount++;
      } catch (err) {
        updatedFindings.push({
          ...finding,
          llmTriage: {
            provider: creds.provider,
            model,
            verdict: "needs_review",
            confidence: "low",
            rationale: `LLM triage failed (${err instanceof Error ? err.message : String(err)}); kept static finding.`
          }
        });
      }
    } else {
      updatedFindings.push(finding);
    }
  }

  let finalFindings = updatedFindings;
  let filteredCount = 0;
  if (options.filterFalsePositives) {
    finalFindings = updatedFindings.filter((f) => {
      const drop = f.llmTriage?.verdict === "false_positive" && f.llmTriage.confidence === "high";
      if (drop) filteredCount++;
      return !drop;
    });
  }

  return {
    result: {
      ...result,
      summary: recalculateSummary(result.summary.totalFilesScanned, finalFindings, result.summary.grade !== "N/A"),
      findings: finalFindings
    },
    triagedCount,
    filteredCount
  };
}
