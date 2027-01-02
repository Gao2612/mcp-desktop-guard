import fs from "node:fs";
import path from "node:path";
import { parseJsTsAst } from "./ast.js";
import { followModules, ModuleSummary, summarizeModule } from "./crossFileTaint.js";
import { discloseHiddenCode, maskFinding } from "./hiddenCode.js";
import { mergeFormatCopies } from "./formatCopies.js";
import { secretsInManifest } from "./plaintextSecrets.js";
import { inspectPythonFiles, type PythonAstResult } from "./pythonAst.js";
import { readSource, readStart, splitLines } from "./readSource.js";
import { ALL_RULES } from "./rules/index.js";
import {
  FileContext,
  Finding,
  RuleCategory,
  ScanOptions,
  ScanResult,
  ScanSummary,
  SecurityGrade,
  Severity,
  SEVERITY_RANK,
  SkippedFile,
  SupportedLanguage
} from "./types.js";
import { findUnreadBuilds } from "./unreadBuild.js";
import { UnreadLanguageCounter } from "./unreadLanguages.js";

export const TOOL_VERSION = "1.6.11";

interface IgnoreConfig {
  ignoreRules: string[];
  ignoreFiles: string[];
}

/** Returns undefined when the target has no ignore file; a malformed one suppresses nothing. */
function loadIgnoreConfig(targetDir: string): IgnoreConfig | undefined {
  const ignorePath = path.join(targetDir, ".mcp-guard-ignore.json");
  if (!fs.existsSync(ignorePath)) return undefined;
  try {
    const parsed = JSON.parse(fs.readFileSync(ignorePath, "utf8")) as Partial<Record<keyof IgnoreConfig, unknown>> | null;
    const strings = (value: unknown): string[] =>
      Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
    return {
      ignoreRules: strings(parsed?.ignoreRules),
      ignoreFiles: strings(parsed?.ignoreFiles)
    };
  } catch {
    return { ignoreRules: [], ignoreFiles: [] };
  }
}

const DEFAULT_EXCLUDES = new Set([
  "node_modules",
  ".git",
  "dist",
  "dist-test",
  "build",
  "out",
  ".next",
  ".venv",
  "venv",
  "__pycache__",
  "coverage",
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml"
]);

/** Default excludes that can hold shipped code, so reports name them instead of hiding them. */
const BUILD_OUTPUT_DIRS = new Set(["dist", "build", "out", ".next"]);

const MAX_FILE_BYTES = 2 * 1024 * 1024;

const SOURCE_LANGUAGES = new Set<SupportedLanguage>(["javascript", "typescript", "python", "go", "shell"]);

const EXTENSION_MAP: Record<string, SupportedLanguage> = {
  ".js": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",
  ".jsx": "javascript",
  ".ts": "typescript",
  ".mts": "typescript",
  ".cts": "typescript",
  ".tsx": "typescript",
  ".vue": "html",
  ".html": "html",
  ".htm": "html",
  ".py": "python",
  ".go": "go",
  ".json": "json",
  ".json5": "json",
  ".md": "markdown",
  ".mdc": "markdown",
  ".yml": "yaml",
  ".yaml": "yaml",
  ".sh": "shell",
  ".bash": "shell",
  ".zsh": "shell",
  ".ksh": "shell"
};

function detectLanguage(filePath: string): SupportedLanguage | null {
  const base = path.basename(filePath).toLowerCase();
  // TypeScript declaration files contain type signatures only, never
  // executable code. Generated ones (e.g. wrangler's
  // worker-configuration.d.ts) declare interface methods such as
  // URLPattern.exec(...) that line rules misread as shell execution.
  if (/\.d\.(?:ts|mts|cts)$/.test(base)) return null;
  if (base === ".cursorrules") return "markdown";
  // Container/startup defaults are where exposed MCP binds are often set
  // (e.g. a Dockerfile CMD passing --host 0.0.0.0), so scan them too.
  if (base === "dockerfile" || base.startsWith("dockerfile.") || base.endsWith(".dockerfile")) {
    return "dockerfile";
  }
  const ext = path.extname(filePath).toLowerCase();
  return EXTENSION_MAP[ext] ?? null;
}

/** Language by name, or by the `#!` line of a script that has no extension, such as a Git hook or `bin/run`. */
function languageOf(filePath: string): SupportedLanguage | null {
  const language = detectLanguage(filePath);
  if (language !== null || path.extname(filePath) !== "") return language;
  const words = /^#!([^\r\n]*)/.exec(readStart(filePath))?.[1].trim().split(/\s+/) ?? [];
  const [program = "", ...rest] = words.map((word) => word.split("/").pop() ?? "");
  const interpreter = program === "env" ? (rest.find((word) => !word.startsWith("-") && !word.includes("=")) ?? "") : program;
  if (/^(?:ba|z|da|k)?sh$/.test(interpreter)) return "shell";
  if (/^python[\d.]*$/.test(interpreter)) return "python";
  return /^(?:node|bun|deno)$/.test(interpreter) ? "javascript" : null;
}

function isExcludedByCaller(relativePosixPath: string, entryName: string, extraExcludes: string[]): boolean {
  for (const pattern of extraExcludes) {
    const normalized = pattern.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
    if (!normalized) continue;
    if (
      relativePosixPath === normalized ||
      relativePosixPath.startsWith(`${normalized}/`) ||
      entryName === normalized
    ) {
      return true;
    }
    // Simple `*` wildcard patterns match against the entry name only,
    // e.g. `*.test.*`, `test_*.py` (used by --exclude-tests).
    if (normalized.includes("*")) {
      const regex = new RegExp(
        "^" +
          normalized
            .split("*")
            .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
            .join(".*") +
          "$"
      );
      if (regex.test(entryName)) return true;
    }
  }
  return false;
}

function isExcludedByDefault(entryName: string): boolean {
  // Vendored minified bundles (e.g. public/workers/pdf.worker.min.mjs) are
  // third-party build output; line rules only produce noise inside them.
  return DEFAULT_EXCLUDES.has(entryName) || /\.min\.(?:js|mjs|cjs)$/i.test(entryName);
}

/**
 * What a symbolic link means for coverage. Links are not followed out of the
 * target; one that leads to a directory or source file the scan does not visit
 * is reported as unread. A link that gives a file inside the target a source
 * extension its own name lacks is scanned under the link's name.
 */
function inspectLink(rootDir: string, linkPath: string): "covered" | "scan" | "unread" {
  let real: string;
  let isDirectory: boolean;
  try {
    real = fs.realpathSync(linkPath);
    isDirectory = fs.statSync(real).isDirectory();
  } catch {
    return "covered"; // Dangling: there is nothing to read.
  }
  const language = languageOf(linkPath);
  if (!isDirectory && language === null && languageOf(real) === null) return "covered";
  const relative = path.relative(fs.realpathSync(rootDir), real);
  const segments = relative.split(path.sep);
  if (segments[0] === ".." || path.isAbsolute(relative) || segments.some(isExcludedByDefault)) return "unread";
  return !isDirectory && language !== null && languageOf(real) === null ? "scan" : "covered";
}

function collectFiles(
  rootDir: string,
  currentDir: string,
  extraExcludes: string[],
  acc: string[],
  skippedBuildDirs: string[],
  unread: UnreadLanguageCounter,
  skippedFiles: SkippedFile[]
): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    const directory = path.relative(rootDir, currentDir).replace(/\\/g, "/");
    skippedFiles.push({ file: `${directory || "."}/`, reason: "unreadable", sourceCode: true });
    return;
  }
  for (const entry of entries) {
    const fullPath = path.join(currentDir, entry.name);
    const relativePosix = path.relative(rootDir, fullPath).replace(/\\/g, "/");
    if (isExcludedByCaller(relativePosix, entry.name, extraExcludes)) continue;
    if (isExcludedByDefault(entry.name)) {
      if (entry.isDirectory() && BUILD_OUTPUT_DIRS.has(entry.name)) skippedBuildDirs.push(relativePosix);
      continue;
    }

    if (entry.isDirectory()) {
      collectFiles(rootDir, fullPath, extraExcludes, acc, skippedBuildDirs, unread, skippedFiles);
    } else if (entry.isFile()) {
      if (languageOf(fullPath) !== null) {
        acc.push(fullPath);
      } else {
        unread.add(fullPath, relativePosix);
      }
    } else if (entry.isSymbolicLink()) {
      const link = inspectLink(rootDir, fullPath);
      if (link === "scan") acc.push(fullPath);
      else if (link === "unread") skippedFiles.push({ file: relativePosix, reason: "symlink", sourceCode: true });
    }
  }
}

/**
 * Summarizes findings. With `graded: false` the counts are still reported but
 * no score is given, because part of the source code was never read.
 */
export function recalculateSummary(totalFilesScanned: number, findings: Finding[], graded = true): ScanSummary {
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0
  };
  const byCategory: Record<RuleCategory, number> = {
    electron: 0,
    mcp: 0,
    "cross-layer": 0,
    config: 0,
    "agent-supply-chain": 0
  };

  for (const finding of findings) {
    bySeverity[finding.severity]++;
    byCategory[finding.category]++;
  }

  const penalty =
    bySeverity.critical * 20 +
    bySeverity.high * 10 +
    bySeverity.medium * 4 +
    bySeverity.low * 1;
  const securityScore = Math.max(0, 100 - penalty);
  const grade: SecurityGrade =
    securityScore >= 90
      ? "A"
      : securityScore >= 75
        ? "B"
        : securityScore >= 60
          ? "C"
          : securityScore >= 40
            ? "D"
            : "F";

  return {
    totalFilesScanned,
    totalFindings: findings.length,
    securityScore: graded ? securityScore : null,
    grade: graded ? grade : "N/A",
    bySeverity,
    byCategory
  };
}

/** How many Python files, and how much of them, one Python process gets to read. */
const PYTHON_BATCH_FILES = 200;
const PYTHON_BATCH_CHARS = 8 * 1024 * 1024;

/**
 * Reads the Python files of a scan ahead, many at a time, because starting Python takes longer than
 * reading most files. Results are kept by content, so a file that changes meanwhile is read again.
 */
class PythonFiles {
  private results = new Map<string, PythonAstResult>();
  private next = 0;

  constructor(private readonly files: readonly string[]) {}

  hitsFor(content: string): PythonAstResult | undefined {
    if (!this.results.has(content)) {
      const batch = new Set([content]);
      for (let size = content.length; this.next < this.files.length && batch.size < PYTHON_BATCH_FILES && size < PYTHON_BATCH_CHARS; this.next++) {
        try {
          if (fs.statSync(this.files[this.next]).size > MAX_FILE_BYTES) continue;
          const ahead = readSource(this.files[this.next]);
          batch.add(ahead);
          size += ahead.length;
        } catch {
          // The scan itself comes to this file later and says so.
        }
      }
      const contents = [...batch];
      const results = inspectPythonFiles(contents);
      this.results = new Map(results?.map((result, i) => [contents[i], result]));
    }
    return this.results.get(content);
  }
}

export function scanDirectory(options: ScanOptions): ScanResult {
  const targetDir = path.resolve(options.targetDir);
  if (!fs.existsSync(targetDir)) {
    throw new Error(`Target path does not exist: ${targetDir}`);
  }

  const stat = fs.statSync(targetDir);
  const foundIgnoreCfg = stat.isDirectory() ? loadIgnoreConfig(targetDir) : undefined;
  const ignoreCfg = options.useIgnoreFile ? foundIgnoreCfg : undefined;
  const extraExcludes = [...(options.exclude ?? []), ...(ignoreCfg?.ignoreFiles ?? [])];
  const files: string[] = [];
  const skippedFiles: SkippedFile[] = [];
  const skippedBuildDirs: string[] = [];
  const unread = new UnreadLanguageCounter();
  if (stat.isFile()) {
    if (languageOf(targetDir) !== null) {
      files.push(targetDir);
    } else {
      unread.add(targetDir, path.basename(targetDir));
    }
  } else {
    collectFiles(targetDir, targetDir, extraExcludes, files, skippedBuildDirs, unread, skippedFiles);
  }

  const ignoredRuleSet = new Set(ignoreCfg?.ignoreRules ?? []);
  const combinedRules = [...ALL_RULES, ...(options.customRules ?? [])];
  const activeRules = (options.ruleIds && options.ruleIds.length > 0
    ? combinedRules.filter((r) => options.ruleIds!.includes(r.id))
    : combinedRules
  ).filter((r) => !ignoredRuleSet.has(r.id));

  const minRank = options.minSeverity ? SEVERITY_RANK[options.minSeverity] : 0;
  const findings: Finding[] = [];
  const fileContexts: FileContext[] = [];
  const modules: ModuleSummary[] = [];
  const allowTaint003 =
    !ignoredRuleSet.has("TAINT-003") &&
    (!options.ruleIds || options.ruleIds.length === 0 || options.ruleIds.includes("TAINT-003"));
  /** Files that some rule could not get through. They withhold the grade; what the other rules found stays. */
  const failures = new Map<string, SkippedFile["reason"]>();
  const failed = (file: string, error?: unknown): void => {
    if (!failures.has(file)) failures.set(file, error === undefined || error instanceof RangeError ? "too-complex" : "rule-failed");
  };

  const pythonFiles = new PythonFiles(files.filter((file) => languageOf(file) === "python"));
  for (const filePath of files) {
    const language = languageOf(filePath);
    if (!language) continue;

    const relativePath = stat.isFile()
      ? path.basename(filePath)
      : path.relative(targetDir, filePath).replace(/\\/g, "/");

    const skip = (reason: SkippedFile["reason"]) =>
      skippedFiles.push({ file: relativePath, reason, sourceCode: SOURCE_LANGUAGES.has(language) });
    let content: string;
    try {
      if (fs.statSync(filePath).size > MAX_FILE_BYTES) {
        skip("too-large");
        continue;
      }
      content = readSource(filePath);
    } catch {
      skip("unreadable");
      continue;
    }

    // One file or rule that fails must not take the results of all others with it.
    let ctx: FileContext;
    try {
      const isScript = language === "javascript" || language === "typescript";
      const ast = isScript ? parseJsTsAst(filePath, content) : undefined;
      if (isScript && !ast) failed(relativePath);
      const pythonResult = language === "python" ? pythonFiles.hitsFor(content) : undefined;
      if (pythonResult === "not-followed") failed(relativePath);
      const pythonAstHits = Array.isArray(pythonResult) ? pythonResult : undefined;
      ctx = { filePath, relativePath, language, content, lines: splitLines(content, language), ast, pythonAstHits };
    } catch (error) {
      failed(relativePath, error);
      continue;
    }
    fileContexts.push(ctx);
    let secrets: string[] | undefined;
    const shown = (finding: Finding, line: string | undefined) =>
      maskFinding(discloseHiddenCode(finding, line), line, language === "json" ? (secrets ??= secretsInManifest(ctx.content)) : []);

    for (const rule of activeRules) {
      if (!rule.languages.includes(language)) continue;
      if (SEVERITY_RANK[rule.severity] < minRank) continue;
      try {
        for (const finding of rule.evaluate(ctx))
          if (SEVERITY_RANK[finding.severity] >= minRank) findings.push(shown(finding, ctx.lines[finding.line - 1]));
      } catch (error) {
        failed(relativePath, error);
      }
    }
    if (ctx.ast && allowTaint003) modules.push(summarizeModule(ctx));
    // The trees of all files of a big project do not fit in memory together.
    ctx.ast = undefined;
  }

  if (stat.isDirectory()) {
    const isSource = (language: SupportedLanguage | null) => language !== null && SOURCE_LANGUAGES.has(language);
    const isExcluded = (relative: string) =>
      relative.split("/").some((name, i, names) => isExcludedByCaller(names.slice(0, i + 1).join("/"), name, extraExcludes));
    try {
      const builds = findUnreadBuilds({ rootDir: targetDir, files: fileContexts, skippedDirs: skippedBuildDirs, isSource, languageOf, isPassedOver: isExcludedByDefault, isExcluded });
      for (const build of builds) skippedFiles.push(build);
    } catch (error) {
      failed(".", error);
    }
  }

  // Project-wide cross-file taint pass (TAINT-003)
  if (allowTaint003) {
    const linesByFile = new Map(fileContexts.map((ctx) => [ctx.relativePath, ctx.lines]));
    for (const finding of followModules(modules, failed))
      if (SEVERITY_RANK[finding.severity] >= minRank) findings.push(maskFinding(discloseHiddenCode(finding, linesByFile.get(finding.file)?.[finding.line - 1]), linesByFile.get(finding.file)?.[finding.line - 1], []));
  }
  for (const [file, reason] of failures) skippedFiles.push({ file, reason, sourceCode: true });

  findings.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    return a.line - b.line;
  });

  const counted = mergeFormatCopies(findings, fileContexts);
  const unreadLanguages = unread.list();
  return {
    toolVersion: TOOL_VERSION,
    targetDir,
    timestamp: new Date().toISOString(),
    ...(foundIgnoreCfg && {
      ignoreFile: {
        applied: ignoreCfg !== undefined,
        ignoreRules: foundIgnoreCfg.ignoreRules.length,
        ignoreFiles: foundIgnoreCfg.ignoreFiles.length
      }
    }),
    skippedFiles,
    unreadLanguages,
    skippedBuildDirs,
    summary: recalculateSummary(
      fileContexts.length,
      counted,
      fileContexts.length > 0 && unreadLanguages.length === 0 && !skippedFiles.some((f) => f.sourceCode)
    ),
    findings: counted
  };
}
