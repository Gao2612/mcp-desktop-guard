import type ts from "typescript";
import type { PythonAstHit } from "./pythonAst.js";

export type Severity = "critical" | "high" | "medium" | "low";

export type Confidence = "high" | "medium" | "low";

/** "N/A" when source code was left unread, so there is nothing honest to grade. */
export type SecurityGrade = "A" | "B" | "C" | "D" | "F" | "N/A";

export type RuleCategory = "electron" | "mcp" | "cross-layer" | "config" | "agent-supply-chain";

export type SupportedLanguage =
  | "javascript"
  | "typescript"
  | "python"
  | "go"
  | "html"
  | "json"
  | "markdown"
  | "dockerfile"
  | "yaml"
  | "shell";

export type LlmProvider = "anthropic" | "openai";

export type LlmVerdict = "true_positive" | "false_positive" | "needs_review";

export interface LlmTriageResult {
  provider: LlmProvider;
  model: string;
  verdict: LlmVerdict;
  confidence: Confidence;
  rationale: string;
}

export interface Finding {
  ruleId: string;
  title: string;
  category: RuleCategory;
  severity: Severity;
  confidence?: Confidence;
  taintPath?: string[];
  llmTriage?: LlmTriageResult;
  cwe: string;
  standards: string[];
  file: string;
  line: number;
  column: number;
  snippet: string;
  message: string;
  remediation: string;
  /** Where the same code is once more, in a build for another module format. */
  alsoAt?: { file: string; line: number }[];
}

export interface FileContext {
  filePath: string;
  relativePath: string;
  language: SupportedLanguage;
  content: string;
  lines: string[];
  ast?: ts.SourceFile;
  pythonAstHits?: PythonAstHit[];
}

export interface AuditRule {
  id: string;
  title: string;
  category: RuleCategory;
  severity: Severity;
  cwe: string;
  standards: string[];
  languages: SupportedLanguage[];
  description: string;
  remediation: string;
  evaluate: (ctx: FileContext) => Finding[];
}

export interface ScanOptions {
  targetDir: string;
  exclude?: string[];
  ruleIds?: string[];
  minSeverity?: Severity;
  customRules?: AuditRule[];
  /**
   * Apply the target's own `.mcp-guard-ignore.json`. Off by default: the file
   * ships with the code being audited, so an untrusted target must not be able
   * to switch rules off or hide files from the scan.
   */
  useIgnoreFile?: boolean;
}

/** Present on a result whenever the target ships a `.mcp-guard-ignore.json`. */
export interface IgnoreFileStatus {
  applied: boolean;
  ignoreRules: number;
  ignoreFiles: number;
}

export interface ScanSummary {
  totalFilesScanned: number;
  totalFindings: number;
  /** null exactly when `grade` is "N/A". */
  securityScore: number | null;
  grade: SecurityGrade;
  bySeverity: Record<Severity, number>;
  byCategory: Record<RuleCategory, number>;
}

/** A file in a supported language, or a directory, that was found but not (fully) read. */
export interface SkippedFile {
  file: string;
  /**
   * `symlink`: points at code outside the target or in an excluded directory.
   * `too-complex`: nested too deeply for some rules; the others did run.
   * `rule-failed`: a rule stopped with an error on it; the others did run.
   * `build-output`: a program in a build directory whose source is not in the target.
   */
  reason: "symlink" | "too-large" | "unreadable" | "too-complex" | "rule-failed" | "build-output";
  /** Source code (as opposed to data or docs) withholds the grade when skipped. */
  sourceCode: boolean;
}

/** Source files in a language no rule covers, so none of them was read. */
export interface UnreadLanguage {
  language: string;
  files: number;
  extensions: string[];
  /** One of the files, relative to the target. */
  example: string;
}

export interface ScanResult {
  toolVersion: string;
  targetDir: string;
  timestamp: string;
  ignoreFile?: IgnoreFileStatus;
  skippedFiles: SkippedFile[];
  /** Any entry withholds the grade: the target holds code that no rule looked at. */
  unreadLanguages: UnreadLanguage[];
  /** Build-output directories left out by default, relative to the target. */
  skippedBuildDirs: string[];
  summary: ScanSummary;
  findings: Finding[];
}

export const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
};
