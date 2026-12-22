#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { triageFindingsWithLlm } from "./llmTriage.js";
import { ALL_RULES } from "./rules/index.js";
import { formatConsole, formatJson, formatMarkdown, formatSarif } from "./reporters.js";
import { scanDirectory, TOOL_VERSION } from "./scanner.js";
import { LlmProvider, Severity, SEVERITY_RANK } from "./types.js";

type OutputFormat = "console" | "markdown" | "json" | "sarif";

function printHelp(): void {
  console.log(`mcp-desktop-guard v${TOOL_VERSION}
Defensive static + optional LLM dual-engine security auditor for Electron AI clients & MCP servers.

Usage:
  mcp-desktop-guard <target-dir> [options]

Options:
  --format <console|markdown|json|sarif>  Output format (default: console)
  --output <file>                         Write report to file instead of stdout
  --exclude <path>                        Exclude relative path or directory name (repeatable)
  --exclude-tests                         Exclude common test/fixture/script directories
  --min-severity <low|medium|high|critical>
                                          Only report findings at or above severity
  --fail-on <low|medium|high|critical>    Exit with code 1 if any finding meets/exceeds severity
  --llm-triage                            Enable optional LLM semantic triage on High/Critical findings
                                          (uses ANTHROPIC_API_KEY or OPENAI_API_KEY)
  --llm-provider <anthropic|openai>       Explicitly choose LLM triage provider
  --llm-model <model-id>                  Override default LLM triage model
  --llm-filter-fp                         Drop high-confidence LLM false_positive findings and rescore
  --list-rules                            Print all built-in rules and exit
  -h, --help                              Show this help message
  -v, --version                           Show version
`);
}

function isSeverity(value: string): value is Severity {
  return value === "low" || value === "medium" || value === "high" || value === "critical";
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
    printHelp();
    process.exit(0);
  }
  if (args.includes("-v") || args.includes("--version")) {
    console.log(TOOL_VERSION);
    process.exit(0);
  }
  if (args.includes("--list-rules")) {
    for (const r of ALL_RULES) {
      console.log(`${r.id} [${r.severity.toUpperCase()}] (${r.cwe}, ${r.category}) - ${r.title}`);
    }
    process.exit(0);
  }

  let targetDir = ".";
  let format: OutputFormat = "console";
  let outputPath: string | undefined;
  let minSeverity: Severity | undefined;
  let failOn: Severity | undefined;
  let llmTriage = false;
  let llmProvider: LlmProvider | undefined;
  let llmModel: string | undefined;
  let llmFilterFp = false;
  const exclude: string[] = [];

  let positionalSet = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--format") {
      const val = args[++i];
      if (val !== "console" && val !== "markdown" && val !== "json" && val !== "sarif") {
        console.error(`Invalid --format: ${val}`);
        process.exit(2);
      }
      format = val;
    } else if (arg === "--output") {
      outputPath = args[++i];
    } else if (arg === "--exclude") {
      const val = args[++i];
      if (val) exclude.push(val);
    } else if (arg === "--exclude-tests") {
      exclude.push(
        "test",
        "tests",
        "__tests__",
        "spec",
        "fixtures",
        "__fixtures__",
        "playground",
        "scripts",
        "examples",
        "example",
        "e2e",
        "test_*",
        "*.test.*",
        "*.examples.*",
        "*.spec.*"
      );
    } else if (arg === "--min-severity") {
      const val = args[++i];
      if (!val || !isSeverity(val)) {
        console.error(`Invalid --min-severity: ${val}`);
        process.exit(2);
      }
      minSeverity = val;
    } else if (arg === "--fail-on") {
      const val = args[++i];
      if (!val || !isSeverity(val)) {
        console.error(`Invalid --fail-on: ${val}`);
        process.exit(2);
      }
      failOn = val;
    } else if (arg === "--llm-triage") {
      llmTriage = true;
    } else if (arg === "--llm-provider") {
      const val = args[++i];
      if (val !== "anthropic" && val !== "openai") {
        console.error(`Invalid --llm-provider: ${val}`);
        process.exit(2);
      }
      llmProvider = val;
    } else if (arg === "--llm-model") {
      llmModel = args[++i];
    } else if (arg === "--llm-filter-fp") {
      llmFilterFp = true;
    } else if (!arg.startsWith("-") && !positionalSet) {
      targetDir = arg;
      positionalSet = true;
    } else {
      console.error(`Unknown argument: ${arg}`);
      process.exit(2);
    }
  }

  let result = scanDirectory({
    targetDir,
    exclude,
    minSeverity
  });

  if (llmTriage) {
    const triaged = await triageFindingsWithLlm(result, {
      provider: llmProvider,
      model: llmModel,
      filterFalsePositives: llmFilterFp
    });
    result = triaged.result;
    if (triaged.skippedReason) {
      console.error(`[llm-triage] ${triaged.skippedReason}`);
    } else {
      console.error(
        `[llm-triage] Triaged ${triaged.triagedCount} high/critical finding(s)` +
          (triaged.filteredCount > 0 ? `, filtered ${triaged.filteredCount} high-confidence false positive(s).` : ".")
      );
    }
  }

  let rendered: string;
  switch (format) {
    case "markdown":
      rendered = formatMarkdown(result);
      break;
    case "json":
      rendered = formatJson(result);
      break;
    case "sarif":
      rendered = formatSarif(result);
      break;
    default:
      rendered = formatConsole(result);
  }

  if (outputPath) {
    const resolvedOut = path.resolve(outputPath);
    fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
    fs.writeFileSync(resolvedOut, rendered, "utf8");
    console.error(`Report written to ${resolvedOut}`);
  } else {
    console.log(rendered);
  }

  if (failOn) {
    const threshold = SEVERITY_RANK[failOn];
    const breached = result.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold);
    if (breached) {
      process.exit(1);
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
