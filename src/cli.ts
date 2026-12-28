#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { generateAutofixDiff } from "./autofix.js";
import { filterBaselineFindings } from "./baseline.js";
import { loadCustomRules } from "./customRules.js";
import { triageFindingsWithLlm } from "./llmTriage.js";
import { verifyOrPinLiveMcpCommand, verifyOrPinLiveMcpUrl } from "./mcpLivePin.js";
import { McpPinReport, verifyOrPinMcpTools } from "./mcpPin.js";
import { startReadOnlyMcpServer } from "./mcpServer.js";
import { ALL_RULES } from "./rules/index.js";
import { describeUngraded, formatConsole, formatJson, formatMarkdown, formatSarif } from "./reporters.js";
import { scanDirectory, TOOL_VERSION } from "./scanner.js";
import { LlmProvider, Severity, SEVERITY_RANK } from "./types.js";

type OutputFormat = "console" | "markdown" | "json" | "sarif";

function printHelp(): void {
  console.log(`mcp-desktop-guard v${TOOL_VERSION}
Defensive static + cross-file taint + optional LLM dual-engine security auditor for Electron AI clients & MCP servers.

Usage:
  mcp-desktop-guard <target-dir> [options]
  mcp-desktop-guard --pin-mcp <tools.json> [--lockfile <mcp-lock.json>]
  mcp-desktop-guard --pin-mcp-cmd "<stdio-command>" [--lockfile <mcp-lock.json>]
  mcp-desktop-guard --pin-mcp-url "<http-url>" [--lockfile <mcp-lock.json>]
  mcp-desktop-guard --mcp-server

Options:
  --format <console|markdown|json|sarif>  Output format (default: console)
  --output <file>                         Write report to file instead of stdout
  --exclude <path>                        Exclude relative path or directory name (repeatable)
  --exclude-tests                         Exclude common test/fixture/script directories
  --use-ignore-file                       Apply the target's own .mcp-guard-ignore.json (trusted targets only)
  --min-severity <low|medium|high|critical>
                                          Only report findings at or above severity
  --fail-on <low|medium|high|critical>    Exit with code 1 if any finding meets/exceeds severity,
                                          or if source code was left unscanned
  --llm-triage                            Enable optional LLM semantic triage on High/Critical findings
  --llm-provider <anthropic|openai>       Explicitly choose LLM triage provider
  --llm-model <model-id>                  Override default LLM triage model
  --llm-filter-fp                         Drop high-confidence LLM false_positive findings and rescore
  --fix-diff                              Print deterministic Unified Diff remediation patch (read-only)
  --fix-diff-out <file.patch>             Write Unified Diff patch to file
  --baseline <prev-report.json>           Only report newly introduced findings vs a previous JSON report
  --rules <custom-rules.json>             Load an external JSON custom rule pack
  --pin-mcp <tools.json>                  Verify or pin MCP tools/list SHA-256 hashes (anti-rug-pull)
  --pin-mcp-cmd "<command>"               Probe a live stdio MCP server for tools/list and verify/pin hashes
  --pin-mcp-url "<http-url>"              Probe a live Streamable HTTP MCP endpoint and verify/pin hashes
  --lockfile <mcp-lock.json>              Lockfile path for --pin-mcp* (default: mcp-lock.json)
  --mcp-server                            Start read-only stdio MCP server mode for coding agents
  --list-rules                            Print all built-in rules and exit
  -h, --help                              Show this help message
  -v, --version                           Show version
`);
}

function isSeverity(value: string): value is Severity {
  return value === "low" || value === "medium" || value === "high" || value === "critical";
}

/** The value of an option. A missing one is an error: ignoring it would quietly scan something else. */
function valueOf(option: string, value: string | undefined): string {
  if (value === undefined || value === "" || /^--?[a-z]/i.test(value)) {
    console.error(`Missing value after ${option}`);
    process.exit(2);
  }
  return value;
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
    console.log("TAINT-003 [CRITICAL] (CWE-78, mcp) - Cross-File Taint Flow Across Imported Modules (AST Call Graph)");
    process.exit(0);
  }

  if (args.includes("--mcp-server")) {
    startReadOnlyMcpServer();
    return;
  }

  const printPinReport = async (check: () => McpPinReport | Promise<McpPinReport>) => {
    let report: McpPinReport;
    try {
      report = await check();
    } catch (error) {
      console.error(`Nothing was checked: ${error instanceof Error ? error.message : String(error)}`);
      process.exit(1);
    }
    console.log(`mcp-desktop-guard v${TOOL_VERSION} — MCP Tool Hash Pinning (${report.mode})`);
    console.log(`Tools inspected: ${report.totalTools} | Lockfile: ${report.lockfilePath}`);
    if (report.alerts.length === 0) {
      console.log("No drift, shadow tools, or tool poisoning detected.");
    } else {
      for (const a of report.alerts) {
        console.log(`[${a.severity.toUpperCase()}] ${a.kind} (${a.toolName}) - ${a.detail}`);
      }
    }
    process.exit(report.passed ? 0 : 1);
  };

  const lockIdx = args.indexOf("--lockfile");
  const lockfile = lockIdx >= 0 ? valueOf("--lockfile", args[lockIdx + 1]) : "mcp-lock.json";

  const pinIdx = args.indexOf("--pin-mcp");
  if (pinIdx >= 0) {
    const toolsFile = args[pinIdx + 1];
    if (!toolsFile) {
      console.error("Missing path after --pin-mcp");
      process.exit(2);
    }
    await printPinReport(() => verifyOrPinMcpTools(toolsFile, lockfile));
  }

  const pinCmdIdx = args.indexOf("--pin-mcp-cmd");
  if (pinCmdIdx >= 0) {
    const cmd = args[pinCmdIdx + 1];
    if (!cmd) {
      console.error("Missing command after --pin-mcp-cmd");
      process.exit(2);
    }
    await printPinReport(() => verifyOrPinLiveMcpCommand(cmd, lockfile));
  }

  const pinUrlIdx = args.indexOf("--pin-mcp-url");
  if (pinUrlIdx >= 0) {
    const url = args[pinUrlIdx + 1];
    if (!url) {
      console.error("Missing URL after --pin-mcp-url");
      process.exit(2);
    }
    await printPinReport(() => verifyOrPinLiveMcpUrl(url, lockfile));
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
  let fixDiff = false;
  let fixDiffOut: string | undefined;
  let baselinePath: string | undefined;
  let customRulesPath: string | undefined;
  let useIgnoreFile = false;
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
      outputPath = valueOf(arg, args[++i]);
    } else if (arg === "--exclude") {
      exclude.push(valueOf(arg, args[++i]));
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
        "evals",
        "examples",
        "example",
        "e2e",
        "*-tests",
        "*-tester",
        "test_*.py",
        "*_test.py",
        "*.test.*",
        "*.spec.*",
        "*_test.go"
      );
    } else if (arg === "--use-ignore-file") {
      useIgnoreFile = true;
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
      llmModel = valueOf(arg, args[++i]);
    } else if (arg === "--llm-filter-fp") {
      llmFilterFp = true;
    } else if (arg === "--fix-diff") {
      fixDiff = true;
    } else if (arg === "--fix-diff-out") {
      fixDiff = true;
      fixDiffOut = valueOf(arg, args[++i]);
    } else if (arg === "--baseline") {
      baselinePath = valueOf(arg, args[++i]);
    } else if (arg === "--rules") {
      customRulesPath = valueOf(arg, args[++i]);
    } else if (!arg.startsWith("-") && !positionalSet) {
      targetDir = arg;
      positionalSet = true;
    } else {
      console.error(`Unknown argument: ${arg}`);
      process.exit(2);
    }
  }

  const customRules = customRulesPath ? loadCustomRules(customRulesPath) : undefined;
  let result = scanDirectory({
    targetDir,
    exclude,
    minSeverity,
    customRules,
    useIgnoreFile
  });

  if (baselinePath) {
    const filtered = filterBaselineFindings(result, baselinePath);
    result = filtered.result;
    console.error(`[baseline] Suppressed ${filtered.suppressedCount} pre-existing finding(s); ${result.findings.length} new finding(s) remain.`);
  }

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

  if (fixDiff) {
    const { patch, fixCount } = generateAutofixDiff(result);
    if (fixDiffOut) {
      const resolvedPatch = path.resolve(fixDiffOut);
      fs.mkdirSync(path.dirname(resolvedPatch), { recursive: true });
      fs.writeFileSync(resolvedPatch, patch, "utf8");
      console.error(`[autofix] Generated ${fixCount} deterministic fix(es) in ${resolvedPatch}`);
    } else {
      console.log(patch || "# No deterministic autofix patches available for current findings.");
    }
    return;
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
    const ungraded = describeUngraded(result);
    if (ungraded) {
      console.error(`[fail-on] Failing because the result is not graded: ${ungraded}`);
      process.exit(1);
    }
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
