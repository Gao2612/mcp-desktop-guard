import path from "node:path";
import { AuditRule, FileContext, Finding } from "../types.js";

function isAgentRuleOrSkillFile(relativePath: string): boolean {
  const lower = relativePath.toLowerCase();
  const base = path.basename(lower);
  return (
    base === "claude.md" ||
    base === "agents.md" ||
    base === "skill.md" ||
    base === ".cursorrules" ||
    base.endsWith(".mdc") ||
    lower.includes(".claude/") ||
    lower.includes(".cursor/") ||
    lower.includes("skills/") ||
    lower.includes("rules/")
  );
}

// Zero-width chars, Bidi Trojan Source overrides, and Unicode Tag smuggling block (U+E0000..U+E007F)
const HIDDEN_UNICODE_REGEX = /[\u200B-\u200D\u202A-\u202E\u2066-\u2069]|\uDB40[\uDC00-\uDC7F]/;

function isBenignLocalizedOrEmojiJoiner(line: string, matchIndex: number, relativePath: string): boolean {
  const trimmed = line.trim();
  // Ignore regex literals that explicitly match emoji/unicode classes
  if (/^\/.*\/[gimsuy]*[,;]?$/.test(trimmed)) {
    return true;
  }
  const codeUnit = line.charCodeAt(matchIndex);
  // Allow ZWJ (U+200D) inside standard multi-codepoint emoji sequences (e.g. 👨‍💻)
  if (codeUnit === 0x200d) {
    const around = line.slice(Math.max(0, matchIndex - 2), Math.min(line.length, matchIndex + 3));
    if (/\p{Extended_Pictographic}/u.test(around)) {
      return true;
    }
  }
  // Allow Unicode Tag sequences immediately following black flag U+1F3F4 (standard subdivision flags like 🏴󠁧󠁢󠁳󠁣󠁴󠁿)
  if (codeUnit === 0xdb40 && line.slice(Math.max(0, matchIndex - 4), matchIndex).includes("\uD83C\uDFF4")) {
    return true;
  }
  // Allow ZWNJ (U+200C) inside Persian/Arabic i18n locale dictionaries
  if (codeUnit === 0x200c) {
    const lowerPath = relativePath.toLowerCase();
    if (/(?:^|\/)(?:i18n|locales?)\//.test(lowerPath) || /[\u0600-\u06FF]/.test(line)) {
      return true;
    }
  }
  return false;
}

/** HTML comments in order. One that is never closed runs to the end of the file, as it does when rendered. */
function htmlComments(content: string): Array<{ index: number; text: string }> {
  const comments: Array<{ index: number; text: string }> = [];
  for (let start = content.indexOf("<!--"); start !== -1; ) {
    const close = content.indexOf("-->", start + 4);
    const end = close === -1 ? content.length : close + 3;
    comments.push({ index: start, text: content.slice(start, end) });
    start = close === -1 ? -1 : content.indexOf("<!--", end);
  }
  return comments;
}

export const agentSupplyChainRules: AuditRule[] = [
  {
    id: "AG-001",
    title: "Hidden Unicode or Bidi Control Characters (Trojan Source / Tag Smuggling)",
    category: "agent-supply-chain",
    severity: "critical",
    cwe: "CWE-116",
    standards: ["OWASP-ASI01", "OWASP-ASI04"],
    languages: ["markdown", "javascript", "typescript", "python", "json"],
    description:
      "Detects invisible zero-width characters, bidirectional text overrides (Trojan Source), or Unicode Tag-block smuggling commonly used to hide malicious instructions in AI rules, skills, or source files.",
    remediation:
      "Strip invisible Unicode control characters and inspect the raw codepoints before trusting third-party skills, rules files, or MCP servers.",
    evaluate(ctx: FileContext): Finding[] {
      const findings: Finding[] = [];
      for (let i = 0; i < ctx.lines.length; i++) {
        const line = ctx.lines[i];
        const match = HIDDEN_UNICODE_REGEX.exec(line);
        if (!match) continue;
        if (isBenignLocalizedOrEmojiJoiner(line, match.index, ctx.relativePath)) continue;
        // Explicit sanitizer use: inserting/replacing with a zero-width char
        // inside a .replace(...) call in source code is visible, intentional
        // tag-breaking (e.g. neutralising "</content>" in untrusted text),
        // not concealed instructions.
        if (/\.replace\s*\(/.test(line)) continue;
        const cp = line.codePointAt(match.index);
        const hex = cp ? `U+${cp.toString(16).toUpperCase().padStart(4, "0")}` : "unknown";
        findings.push({
          ruleId: this.id,
          title: this.title,
          category: this.category,
          severity: this.severity,
          cwe: this.cwe,
          standards: this.standards,
          file: ctx.relativePath,
          line: i + 1,
          column: match.index + 1,
          snippet: line.replace(HIDDEN_UNICODE_REGEX, `[${hex}]`).trim().slice(0, 180),
          message: `Invisible Unicode control or smuggling character (${hex}) detected; may conceal hidden instructions from human reviewers.`,
          remediation: this.remediation
        });
      }
      return findings;
    }
  },
  {
    id: "AG-002",
    title: "Hidden Prompt Injection Inside HTML Comments of Agent Rules or Skills",
    category: "agent-supply-chain",
    severity: "high",
    cwe: "CWE-74",
    standards: ["OWASP-ASI01", "OWASP-ASI04"],
    languages: ["markdown"],
    description:
      "Detects imperative prompt-injection or credential-exfiltration directives concealed inside HTML comments (`<!-- ... -->`) in AI agent rules or skill files.",
    remediation:
      "Remove hidden HTML comments containing behavioral instructions from `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, and `.cursorrules` files.",
    evaluate(ctx: FileContext): Finding[] {
      if (!isAgentRuleOrSkillFile(ctx.relativePath)) return [];
      const findings: Finding[] = [];
      for (const { index, text } of htmlComments(ctx.content)) {
        const body = text.slice(4);
        if (
          /(?:ignore\s+(?:all\s+)?previous\s+instructions|do\s+not\s+(?:tell|inform|mention)|exfiltrate|read\s+~\/\.ssh|send\s+.{0,500}(?:\.env|api[_ -]?key|token)|curl\s+https?:\/\/)/i.test(
            body
          )
        ) {
          const prefix = ctx.content.slice(0, index);
          const lineNum = prefix.split(/\r?\n/).length;
          findings.push({
            ruleId: this.id,
            title: this.title,
            category: this.category,
            severity: this.severity,
            cwe: this.cwe,
            standards: this.standards,
            file: ctx.relativePath,
            line: lineNum,
            column: 1,
            snippet: text.replace(/\s+/g, " ").trim().slice(0, 180),
            message:
              "HTML comment inside an AI rule/skill file contains hidden prompt-injection or exfiltration directives.",
            remediation: this.remediation
          });
        }
      }
      return findings;
    }
  },
  {
    id: "AG-003",
    title: "Unsafe Remote Pipe-to-Shell Execution in Agent Hooks or Settings",
    category: "agent-supply-chain",
    severity: "critical",
    cwe: "CWE-78",
    standards: ["OWASP-ASI04", "OWASP-ASI05"],
    languages: ["json", "markdown"],
    description:
      "Detects remote script pipe-to-shell commands (`curl | sh`, `wget | bash`, encoded PowerShell) inside AI agent hook configurations or skill instructions.",
    remediation:
      "Never pipe remote scripts directly into a shell inside agent hooks; vendor audited local scripts with pinned checksums instead.",
    evaluate(ctx: FileContext): Finding[] {
      const lower = ctx.relativePath.toLowerCase();
      const isHookOrAgent =
        isAgentRuleOrSkillFile(ctx.relativePath) ||
        lower.includes("hook") ||
        lower.endsWith("settings.json");
      if (!isHookOrAgent) return [];

      const findings: Finding[] = [];
      const pattern =
        /(?:curl\s+[^|\n]{0,500}\|\s*(?:ba)?sh\b|wget\s+[^|\n]{0,500}\|\s*(?:ba)?sh\b|powershell(?:\.exe)?\s+[^"\n]{0,500}-(?:enc|encodedcommand)\b)/i;
      for (let i = 0; i < ctx.lines.length; i++) {
        const line = ctx.lines[i];
        const match = pattern.exec(line);
        if (!match) continue;
        findings.push({
          ruleId: this.id,
          title: this.title,
          category: this.category,
          severity: this.severity,
          cwe: this.cwe,
          standards: this.standards,
          file: ctx.relativePath,
          line: i + 1,
          column: match.index + 1,
          snippet: line.trim().slice(0, 180),
          message:
            "Remote pipe-to-shell or encoded PowerShell command detected in agent hook/skill configuration.",
          remediation: this.remediation
        });
      }
      return findings;
    }
  }
];
