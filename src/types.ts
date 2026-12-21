export type Severity = "critical" | "high" | "medium" | "low";

export type RuleCategory = "electron" | "mcp" | "cross-layer";

export type SupportedLanguage = "javascript" | "typescript" | "python" | "html";

export interface Finding {
  ruleId: string;
  title: string;
  category: RuleCategory;
  severity: Severity;
  cwe: string;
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
}

export interface AuditRule {
  id: string;
  title: string;
  category: RuleCategory;
  severity: Severity;
  cwe: string;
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
}

export interface ScanSummary {
  totalFilesScanned: number;
  totalFindings: number;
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
