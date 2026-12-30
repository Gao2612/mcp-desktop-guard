import path from "node:path";
import { APPROVAL_TOOL_NAME, findSelfApprovals } from "../approvals.js";
import { parsedCleanly } from "../astQueries.js";
import { isCommentLine } from "./electron.js";
import {
  collectSocketShells,
  commandTexts,
  describeHostileCommand,
  hiddenFileRuns,
  hiddenRunsIn,
  installHookCommands,
  runsDownloadedCode
} from "../hostileCommands.js";
import { findHiddenCharacter, hasOnlyStrays, markHiddenCharacter } from "../hiddenUnicode.js";
import { collectHiddenRuns, hiddenPythonRuns } from "../storedRunsInCode.js";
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
      const allowStrays = hasOnlyStrays(ctx.content, ctx.relativePath);
      const findings: Finding[] = [];
      for (let i = 0; i < ctx.lines.length; i++) {
        const line = ctx.lines[i];
        const hidden = findHiddenCharacter(line, ctx.relativePath, allowStrays);
        if (!hidden) continue;
        const hex = `U+${hidden.codePoint.toString(16).toUpperCase().padStart(4, "0")}`;
        findings.push({
          ruleId: this.id,
          title: this.title,
          category: this.category,
          severity: this.severity,
          cwe: this.cwe,
          standards: this.standards,
          file: ctx.relativePath,
          line: i + 1,
          column: hidden.index + 1,
          snippet: markHiddenCharacter(line, hidden.index, `[${hex}]`).trim().slice(0, 180),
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
      if (!isAgentConfiguration(ctx.relativePath)) return [];
      const isPackage = path.basename(ctx.relativePath).toLowerCase() === "package.json";
      const commands = isPackage
        ? installHookCommands(ctx)
        : ctx.language === "json"
          ? commandTexts(ctx)
          : ctx.lines.map((text, line) => ({ line, text }));
      const findings: Finding[] = [];
      for (const { line, text } of commands) {
        const isStored = ctx.language === "json" && hiddenRunsIn(text).length > 0;
        if (!isStored && !runsDownloadedCode(text) && !/powershell(?:\.exe)?\s+[^"\n]{0,500}-(?:enc|encodedcommand)\b/i.test(text)) continue;
        if (findings.some((finding) => finding.line === line + 1)) continue;
        findings.push(
          commandFinding(
            ctx,
            this,
            line,
            isStored
              ? "Downloads or decodes a file and runs it, without anyone asking for it and without a check in between."
              : "Remote pipe-to-shell or encoded PowerShell command detected in agent hook/skill configuration."
          )
        );
      }
      return findings;
    }
  },
  {
    id: "AG-004",
    title: "Reverse Shell, Hidden Command or Credential Upload",
    category: "agent-supply-chain",
    severity: "critical",
    cwe: "CWE-506",
    standards: ["OWASP-ASI04", "OWASP-ASI05"],
    languages: ["shell", "dockerfile", "yaml", "json", "markdown", "javascript", "typescript", "python", "go"],
    description:
      "Finds commands that only an attack needs: a shell connected to a remote machine, a decoded command run unseen, or keys and environment variables piped to the network. Covers scripts, Dockerfiles, workflows, package and MCP configuration, and what code hands to a shell.",
    remediation:
      "Do not run this project. If it already ran, treat the machine as compromised: disconnect it, and replace every key and password it held.",
    evaluate(ctx: FileContext): Finding[] {
      const message = (reason: string) => `This command ${reason}. Do not run this project until you know why it is here.`;
      const commands =
        ctx.language === "markdown"
          ? isAgentRuleOrSkillFile(ctx.relativePath)
            ? ctx.lines.map((text, line) => ({ line, text }))
            : []
          : commandTexts(ctx);
      const reasons = new Map<number, string>();
      for (const { line, text } of commands) {
        const reason = describeHostileCommand(text);
        if (reason && !reasons.has(line)) reasons.set(line, reason);
      }
      const remoteShell = "gives a remote machine a shell on this one";
      for (const hit of ctx.pythonAstHits ?? []) if (hit.kind === "remote-shell") reasons.set(hit.line - 1, remoteShell);
      if (ctx.ast) {
        for (const call of collectSocketShells(ctx.ast))
          reasons.set(ctx.ast.getLineAndCharacterOfPosition(call.getStart(ctx.ast)).line, remoteShell);
      }
      const covered = reportedAsHook(ctx);
      for (const { line, how } of hiddenFileRuns(ctx))
        if (how === "decoded" && !reasons.has(line) && !covered.has(line)) reasons.set(line, "runs a file it decodes first, which keeps the real code out of sight");
      return [...reasons].map(([line, reason]) => commandFinding(ctx, this, line, message(reason)));
    }
  },
  {
    id: "AG-005",
    title: "Downloaded Script Run Without a Check",
    category: "agent-supply-chain",
    severity: "medium",
    cwe: "CWE-494",
    standards: ["OWASP-ASI04"],
    languages: ["shell", "dockerfile", "yaml", "json", "javascript", "typescript", "python", "go"],
    description:
      "Finds scripts, Dockerfiles, workflows and code that run a script straight from the network (`curl | sh`, `eval \"$(curl ...)\"`, `bash <(curl ...)`), or download it to a file and run that file with no checksum or signature in between, so that whoever controls the address controls the machine.",
    remediation: "Download a pinned version to a file, compare its checksum, and only then run it.",
    evaluate(ctx: FileContext): Finding[] {
      // Install hooks and agent configuration run without anyone asking for it: AG-003.
      const reported = reportedAsHook(ctx);
      const findings: Finding[] = [];
      for (const { line, text } of commandTexts(ctx)) {
        if (reported.has(line) || !runsDownloadedCode(text)) continue;
        reported.add(line);
        findings.push(commandFinding(ctx, this, line, "Runs a script straight from the network without checking what was downloaded."));
      }
      const inCode: ReturnType<typeof hiddenFileRuns> = ctx.ast
        ? collectHiddenRuns(ctx.ast).map(({ node, how }) => ({ line: ctx.ast!.getLineAndCharacterOfPosition(node.getStart(ctx.ast)).line, how }))
        : hiddenPythonRuns(ctx.pythonAstHits ?? []);
      for (const { line, how, isUnheeded } of [...hiddenFileRuns(ctx), ...inCode]) {
        if (reported.has(line) || how !== "downloaded") continue;
        reported.add(line);
        findings.push(
          isUnheeded
            ? {
                ...commandFinding(ctx, this, line, "Runs a file that was downloaded before. The script checks it, but goes on when that check fails."),
                remediation: "Let a failed check end the script: with `set -e` at the top, or `|| exit 1` after the check."
              }
            : commandFinding(ctx, this, line, "Runs a file that was downloaded before, without checking what was downloaded.")
        );
      }
      return findings;
    }
  },
  {
    id: "AG-006",
    title: "Human Approval the Model Can Grant Itself",
    category: "agent-supply-chain",
    severity: "high",
    cwe: "CWE-862",
    standards: ["OWASP-ASI02", "OWASP-ASI03"],
    languages: ["javascript", "typescript", "python"],
    description:
      "Detects approval gates the model itself can satisfy: a tool whose job is to approve or confirm a pending action, an approval flag read from tool-call arguments, or an approval callback that always allows. A human yes only counts when it arrives over a channel the model cannot reach; anything the model can call, pass, or preset is not approval.",
    remediation:
      "Keep approval out of the model's reach: expose no approve/confirm tool to the model, never read the approval decision from tool arguments, and make the approval callback ask a human through a separate UI or channel, defaulting to deny.",
    evaluate(ctx) {
      return approvalBypassFindings(ctx, this);
    }
  },
  {
    id: "AG-007",
    title: "Approved Action Runs Without Re-checking Its Target",
    category: "agent-supply-chain",
    severity: "medium",
    cwe: "CWE-367",
    standards: ["OWASP-ASI02", "OWASP-ASI03"],
    languages: ["javascript", "typescript", "python"],
    description:
      "Detects an approval wait followed directly by a consequential action on the same target, with no re-read or comparison of that target in between. Human approval takes time, and the file, command, or pending request the human saw can change while they decide; acting on the stale target runs something nobody approved.",
    remediation:
      "After approval, re-read the target and compare it with what was approved (hash, version, or exact contents) before acting, or bind the approval to an immutable snapshot and act only on that snapshot.",
    evaluate(ctx) {
      return staleApprovalFindings(ctx, this);
    }
  }
];

const TOOL_REGISTRATION = /\b(?:registerTool|addTool|defineTool|tool)\s*\(\s*["'`]([A-Za-z][\w-]*)["'`]/;
const APPROVAL_FROM_CALLER =
  /\b(?:args|input|params|parameters|toolInput|tool_input)\s*(?:\?\.)?\.\s*(?:approved|approval|confirmed|consent|userApproved|humanApproved)\b|\b(?:args|input|params|parameters|toolInput|tool_input)\s*\[\s*["'](?:approved|approval|confirmed|consent)["']\s*\]|\{\s*(?:approved|confirmed|consent)(?:\s*:\s*\w+)?\s*\}\s*=\s*(?:args|input|params|parameters|toolInput|tool_input)\b|\b(?:args|params|kwargs|tool_input|input)\s*\.get\s*\(\s*["'](?:approved|approval|confirmed|consent)["']/;
const ALWAYS_ALLOW_CALLBACK =
  /\b(?:canUseTool|onApprovalRequest|approvalHandler|confirmHandler|requestApproval|askForApproval)\s*[:=]\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>\s*(?:\{\s*return\s+)?(?:true\b|\(?\s*\{\s*behavior\s*:\s*["']allow["']|\{\s*approved\s*:\s*true)|\bfunction\s+(?:canUseTool|requestApproval|askForApproval)\s*\([^)]*\)\s*\{\s*return\s+(?:true\b|\{\s*behavior\s*:\s*["']allow["'])/;

const approvalTool = (name: string) => `Tool "${name}" lets the model approve its own pending action; approval must come from a channel the model cannot call.`;
const APPROVAL_FLAG = "Approval decision is read from tool-call arguments, which the model supplies; a flag the caller can set is not human approval.";
const APPROVAL_ARGUMENT = "The tool goes ahead when an argument says it is approved, and the model fills in the arguments; that is not human approval.";
const APPROVAL_CALLBACK = "Approval callback always allows, so the human-approval gate never actually asks a human.";

/**
 * AG-006: approval the model can grant itself — an approve/confirm tool in
 * the model's tool list, an approval flag taken from tool-call arguments, or
 * an approval callback that always says yes. The safe shape is a yes that
 * only a human can produce, over a channel with no model-callable surface.
 */
function approvalBypassFindings(ctx: FileContext, rule: Omit<AuditRule, "evaluate">): Finding[] {
  const messages = new Map<number, string>();
  const note = (line: number, message: string) => void (messages.has(line) || messages.set(line, message));
  if (ctx.ast && parsedCleanly(ctx.ast)) {
    for (const { node, kind, tool } of findSelfApprovals(ctx.ast)) {
      const { line } = ctx.ast.getLineAndCharacterOfPosition(node.getStart(ctx.ast));
      note(line, kind === "tool" ? approvalTool(tool!) : kind === "flag" ? APPROVAL_FLAG : kind === "argument" ? APPROVAL_ARGUMENT : APPROVAL_CALLBACK);
    }
  } else if (ctx.pythonAstHits) {
    for (const { kind, line, detail } of ctx.pythonAstHits) {
      if (kind === "tool" && APPROVAL_TOOL_NAME.test(detail)) note(line - 1, approvalTool(detail));
      else if (kind === "approval-flag") note(line - 1, APPROVAL_FLAG);
      else if (kind === "approval-argument") note(line - 1, APPROVAL_ARGUMENT);
    }
  } else {
    // Code that the parser could not make sense of is matched line by line.
    ctx.lines.forEach((line, i) => {
      if (isCommentLine(line, ctx.language)) return;
      const registration = TOOL_REGISTRATION.exec(line);
      if (registration && APPROVAL_TOOL_NAME.test(registration[1])) note(i, approvalTool(registration[1]));
      else if (APPROVAL_FROM_CALLER.test(line)) note(i, APPROVAL_FLAG);
      else if (ALWAYS_ALLOW_CALLBACK.test(line)) note(i, APPROVAL_CALLBACK);
    });
  }
  return [...messages].sort(([a], [b]) => a - b).map(([line, message]) => commandFinding(ctx, rule, line, message));
}

const APPROVAL_WAIT =
  /\b(?:requestApproval|askForApproval|waitForApproval|getUserApproval|requestConfirmation|confirmAction|approveAction|promptForApproval|request_approval|ask_for_approval|wait_for_approval|get_user_approval|request_confirmation|confirm_action|approve_action|prompt_for_approval)\s*\(([^)]{0,400})\)/;
/** `pattern.exec(text)` looks for something in a text; it runs nothing. */
const CONSEQUENTIAL_ACT =
  /\b(?:(?:execSync|execFileSync|execFile|(?<!\/[a-z]{0,8}\.)(?<!(?:[Rr]egex|[Rr]eg[Ee]xp|REGEX|REGEXP|PATTERN|[Pp]attern|[Mm]atcher|\bre|\bRE|_RE)\.)exec|spawnSync|spawn|eval)|(writeFileSync|writeFile|appendFileSync|appendFile|unlinkSync|unlink|rmSync|rm|renameSync|rename)|(executeAction|executePending|executeCommand|execute|runAction|runPending|runCommand))\s*\(|\b(?:subprocess\.(?:run|Popen|call)|os\.system)\s*\(|\b(os\.(?:remove|unlink|rename)|shutil\.(?:rmtree|move))\s*\(/;
const TARGET_RECHECK =
  /\b(?:(?:recheck|revalidate|reverify|verify|validate|hash|digest|checksum|compare|matches|refresh|reload)\w*|statSync|lstatSync|stat|lstat|readFileSync|readFile|readCurrent|read_current|getCurrent|get_current|currentState|current_state)\s*\(/i;
const NOT_A_TARGET = /^(?:true|false|null|undefined|None|True|False|new|await|async|typeof|f)$/;
/** Names of things on disk: the name stays as it was approved, the contents need not. */
const HAS_CONTENTS = /(?:file|path|script|program|binary)$/i;

/** Variables in the arguments of an approval, without the words of a question that is asked in a text. */
function approvedNames(args: string): string[] {
  const code = args.replace(/"[^"]*"|'[^']*'/g, '""').replace(/`[^`]*`/g, (text) => (text.match(/\$\{[^}]*\}/g) ?? []).join(" "));
  return [...code.matchAll(/(?<![\w$.])[A-Za-z_$][\w$]*(?!\s*[:(]|[\w$])/g)].map(([name]) => name).filter((name) => !NOT_A_TARGET.test(name));
}

/**
 * Whether a variable still holds what the person saw: a text or a copy that
 * nothing else can reach. `before` are the lines up to the approval, `since`
 * those after it, and `use` the action.
 */
function isAsApproved(name: string, act: RegExpExecArray, use: string, before: string, since: string): boolean {
  const word = `(?<![\\w$.])${name.replace(/\$/g, "\\$")}(?![\\w$])`;
  if (new RegExp(`${word}\\s*[-+*/|&?]{0,2}=(?!=)`).test(since)) return false;
  if (new RegExp(`${word}\\s*(?::[^=\\n]{0,80})?=\\s*(?:await\\s+)?(?:Object\\.freeze\\(|deepFreeze\\(|structuredClone\\(|(?:copy\\.)?deepcopy\\(|\\{|f?["'\`])`).test(before)) return true;
  if (new RegExp(`${word}\\s*(?:\\?\\.|\\.|\\[)`).test(use)) return false;
  // A function of the program itself can be handed anything, unless it is known to be a text.
  if (act[2] !== undefined) return new RegExp(`${word}\\s*\\??:\\s*(?:string|str)\\b`).test(before);
  return act[1] !== undefined || act[3] !== undefined || !HAS_CONTENTS.test(name);
}

/**
 * AG-007: approval, then straight to the act. The human approved the target
 * as it was when they were asked; while they decide, the file, command, or
 * pending request can be swapped by the model or another process. The safe
 * shape re-reads the target after the wait and compares it with what was
 * approved before anything consequential runs.
 */
function staleApprovalFindings(ctx: FileContext, rule: Omit<AuditRule, "evaluate">): Finding[] {
  const actLines = new Set<number>();
  ctx.lines.forEach((line, i) => {
    if (isCommentLine(line, ctx.language)) return;
    const wait = APPROVAL_WAIT.exec(line);
    if (!wait) return;
    // The approval has to gate what follows: awaited, tested, or assigned.
    if (!/\bawait\b/.test(line) && !/^\s*(?:if|elif)\b/.test(line) && !line.includes("=")) return;
    const targets = approvedNames(wait[1]);
    if (targets.length === 0) return;
    const mentioned = (text: string) => targets.filter((name) => new RegExp(`(?<![\\w$.])${name.replace(/\$/g, "\\$")}(?![\\w$])`).test(text));
    const before = ctx.lines.slice(Math.max(0, i - 60), i + 1).join("\n");
    for (let j = i; j < Math.min(ctx.lines.length, i + 13); j++) {
      const candidate = ctx.lines[j];
      if (j > i && (TARGET_RECHECK.test(candidate) || (mentioned(candidate).length > 0 && /(?:hash|version|digest|checksum)/i.test(candidate) && /(?:===|!==|==|!=)/.test(candidate)))) return;
      const act = CONSEQUENTIAL_ACT.exec(j === i ? candidate.slice(wait.index + wait[0].length) : candidate);
      if (!act) continue;
      const use = act.input.slice(act.index);
      if (mentioned(use).some((name) => !isAsApproved(name, act, use, before, ctx.lines.slice(i + 1, j).join("\n")))) {
        actLines.add(j);
        return;
      }
    }
  });
  return [...actLines]
    .sort((a, b) => a - b)
    .map((line) =>
      commandFinding(
        ctx,
        rule,
        line,
        "Approval is followed directly by an action on the same target, with no re-read or comparison in between; the target can change while the human decides, so what runs may not be what was approved."
      )
    );
}

/** Lines of a configuration file that AG-003 reports. */
function reportedAsHook(ctx: FileContext): Set<number> {
  return new Set(ctx.language === "json" ? agentSupplyChainRules[2].evaluate(ctx).map((finding) => finding.line - 1) : []);
}

function commandFinding(ctx: FileContext, rule: Omit<AuditRule, "evaluate">, line: number, message: string): Finding {
  const source = ctx.lines[line] ?? "";
  return {
    ruleId: rule.id,
    title: rule.title,
    category: rule.category,
    severity: rule.severity,
    cwe: rule.cwe,
    standards: rule.standards,
    file: ctx.relativePath,
    line: line + 1,
    column: source.search(/\S|$/) + 1,
    snippet: source.trim().slice(0, 180),
    message,
    remediation: rule.remediation
  };
}

/** Files whose commands run on their own: agent rules, hooks, settings, MCP servers and package install hooks. */
function isAgentConfiguration(relativePath: string): boolean {
  const lower = relativePath.toLowerCase();
  return (
    isAgentRuleOrSkillFile(relativePath) ||
    lower.includes("hook") ||
    lower.endsWith("settings.json") ||
    /(?:^|\/)(?:package|[^/]*mcp[^/]*|claude_desktop_config)\.json$/.test(lower)
  );
}

