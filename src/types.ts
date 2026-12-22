import type ts from "typescript";
import type { PythonAstHit } from "./pythonAst.js";

export type Severity = "critical" | "high" | "medium" | "low";

export type Confidence = "high" | "medium" | "low";

export type SecurityGrade = "A" | "B" | "C" | "D" | "F";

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
}

export interface ScanSummary {
  totalFilesScanned: number;
  totalFindings: number;
  securityScore: number;
  grade: SecurityGrade;
  bySeverity: Record<Severity, number>;
  byCategory: Record<RuleCategory, number>;
}

export interface ScanResult {
  toolVersion: string;
  targetDir: string;
  timestamp: string;
  summary: ScanSummary;
  findings: Finding[];
}

export const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
};
