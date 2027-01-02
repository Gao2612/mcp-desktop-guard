import ts from "typescript";
import { createAstFinding } from "../ast.js";
import { onlySubscribesToEvents, parsedCleanly } from "../astQueries.js";
import { isSelfContainedCommand } from "../constantCommand.js";
import { isDemoVisitorText } from "../demoData.js";
import { collectUncheckedRequests } from "../outboundRequests.js";
import { isPinnedManifestRequest } from "../pinnedDownload.js";
import { checksState, comparesStateInText } from "../oauthState.js";
import { checkedCodeLines } from "../storedState.js";
import { isPlaceholderKey } from "../placeholderKey.js";
import { isSettledCommand } from "../settledCommand.js";
import { collectShellCalls, hasVariableCommand } from "../shellCalls.js";
import { collectDisguisedEvaluation } from "../dynamicCode.js";
import { evaluatesInertCode, usesFixedPaths } from "../fixedInputs.js";
import { listensOnLocalSocket } from "../ipcListen.js";
import { collectFollowedRedirects } from "../followedRedirects.js";
import { openHostOptions } from "../hostOptions.js";
import { isLocalBind } from "../localExposure.js";
import { KEY_LITERAL } from "../maskSecrets.js";
import { collectSecretLeaks, describeLeak } from "../secretLeaks.js";
import { collectHiddenRuns, hiddenPythonRuns } from "../storedRunsInCode.js";
import { AuditRule, Finding } from "../types.js";
import { collectLineMatches } from "./electron.js";
import { isOnlyTold } from "../toldTexts.js";

const DECODED_FILE = "Runs a file that it wrote with text it decodes at runtime, which keeps the real code out of the source; decode and read it before trusting this file.";

export const mcpRules: AuditRule[] = [
  {
    id: "MCP-001",
    title: "Unsafe Shell Command Execution in MCP Tool or Plugin",
    category: "mcp",
    severity: "critical",
    cwe: "CWE-78",
    standards: ["OWASP-ASI02", "OWASP-ASI05"],
    languages: ["javascript", "typescript", "python", "go"],
    description:
      "Detects shell-invoking command execution APIs (child_process.exec, execSync, subprocess with shell=True, os.system) prone to command injection from LLM tool arguments.",
    remediation:
      "Use argument arrays without a shell (`execFile` / `spawn` with `shell: false` in Node.js, or `subprocess.run([...], shell=False)` in Python) and validate all tool parameters against strict allowlists.",
    evaluate(ctx) {
      if (ctx.language === "python") {
        if (ctx.pythonAstHits !== undefined) {
          return ctx.pythonAstHits
            .filter((h) => h.kind === "shell" && !h.commands?.every(isSelfContainedCommand))
            .map((h) => ({
              ruleId: this.id,
              title: this.title,
              category: this.category,
              severity: this.severity,
              confidence: "high",
              cwe: this.cwe,
              standards: this.standards,
              file: ctx.relativePath,
              line: h.line,
              column: h.column,
              snippet: (ctx.lines[h.line - 1] ?? "").trim().slice(0, 180),
              message: `Python AST detected ${h.detail}; untrusted MCP tool arguments can inject arbitrary OS commands.`,
              remediation: this.remediation
            }));
        }
        return collectLineMatches(
          ctx,
          this,
          /\b(?:os\.system\s*\(|os\.popen\s*\(|subprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]{0,500}shell\s*=\s*True)/,
          "Shell-enabled subprocess or os.system call detected; untrusted MCP tool arguments can inject arbitrary OS commands."
        );
      }
      if (ctx.language === "go") {
        return collectLineMatches(
          ctx,
          this,
          /\bexec\.Command(?:Context)?\s*\([^)]{0,500}"(?:sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?)"\s*,\s*"(?:-c|\/[cC])"/,
          "Go exec.Command invokes a shell interpreter (`sh -c` / `cmd /c`); pass executable and argument slices directly without a shell."
        );
      }
      const findings: Finding[] = [];
      const ast = ctx.ast;
      const seenLines = new Set<number>();
      if (ast) {
        for (const shellCall of collectShellCalls(ast)) {
          if (!hasVariableCommand(ast, shellCall) || isSettledCommand(ast, shellCall.command)) continue;
          const finding = createAstFinding(
            ctx,
            this,
            ts.isPropertyAccessExpression(shellCall.call.expression) ? shellCall.call.expression.name : shellCall.call,
            shellCall.explicit
              ? `Dynamic command passed to a shell started with \`${shellCall.callee}\`; start the program itself and pass its arguments as an array.`
              : `Dynamic command passed to \`${shellCall.callee}\`; use \`execFile\` or \`spawn\` with \`shell: false\` and explicit argument arrays.`
          );
          if (!seenLines.has(finding.line)) findings.push(finding);
          seenLines.add(finding.line);
        }
        if (parsedCleanly(ast)) return findings;
      }
      // Code the parser could not make sense of is matched as text.
      const textMatches = collectLineMatches(
        ctx,
        this,
        /\b(?:exec|execSync)\s*\(\s*(?:`[^`]{0,500}\$\{|[^"'`\s)][^)]{0,500}\+|[^"'`\s)][^,)]*)/,
        "Dynamic command passed to `exec`/`execSync`; use `execFile` or `spawn` with `shell: false` and explicit argument arrays.",
        (line) => !/\.exec\s*\(/.test(line)
      );
      return [...findings, ...textMatches.filter((finding) => !seenLines.has(finding.line))];
    }
  },
  {
    id: "MCP-002",
    title: "Potential Path Traversal in Local File Tool",
    category: "mcp",
    severity: "high",
    cwe: "CWE-22",
    standards: ["OWASP-ASI02", "OWASP-ASI03"],
    languages: ["javascript", "typescript", "python", "go"],
    description:
      "Detects dynamic filesystem access via path.join/resolve or Python open() without visible root-directory boundary enforcement.",
    remediation:
      "Canonicalize paths with `path.resolve()` + `fs.realpathSync()` (or `Path.resolve()` in Python) and verify the resolved path stays inside an explicit allowlisted root directory.",
    evaluate(ctx) {
      if (ctx.language === "python") {
        if (ctx.pythonAstHits !== undefined) {
          return ctx.pythonAstHits
            .filter((h) => {
              if (h.kind === "archive") return true;
              if (h.kind !== "open") return false;
              const nearby = ctx.lines.slice(Math.max(0, h.line - 7), h.line).join("\n");
              if (/is_relative_to|commonpath|startswith\s*\(\s*str\(/i.test(nearby)) return false;
              // Package-bundled resources are not tool-controlled paths:
              // open(_bundled_rules_path()), open(Path(__file__).parent / "x"),
              // importlib.resources lookups resolve inside the installed package.
              const line = ctx.lines[h.line - 1] ?? "";
              if (/\bopen\s*\(\s*_?[A-Za-z_]*bundled[A-Za-z_]*\s*\(/i.test(line)) return false;
              if (/\bopen\s*\(\s*(?:Path\s*\(\s*__file__\s*\)|resources\.(?:files|path)\s*\()/i.test(line)) return false;
              // A path passed through an explicit validator call inline --
              // open(str(validate_file_path(p)), "rb", opener=...) -- has its
              // boundary check in the wrapper (allowlist + descriptor
              // re-check in the audited pattern), not on a nearby line.
              if (/\bopen\s*\(\s*(?:str\s*\(\s*)?(?:validate|sanitize|ensure|assert)_[A-Za-z_]*(?:path|file|dir)[A-Za-z_]*\s*\(/i.test(line)) return false;
              return true;
            })
            .map((h) => ({
              ruleId: this.id,
              title: this.title,
              category: this.category,
              severity: this.severity,
              confidence: "high",
              cwe: this.cwe,
              standards: this.standards,
              file: ctx.relativePath,
              line: h.line,
              column: h.column,
              snippet: (ctx.lines[h.line - 1] ?? "").trim().slice(0, 180),
              message:
                h.kind === "archive"
                  ? `Unpacks a tar archive with \`${h.detail}\` without a filter${h.inspected ? ". The code looks at the entries, but whether that covers links as well as names is not visible here;" : " or a check of its entries;"} before Python 3.14, an entry named \`../../x\` or a link can then write outside the folder. Pass \`filter="data"\`.`
                  : "Python AST detected bare open() with dynamic path and no visible root boundary check (`is_relative_to` / `commonpath`).",
              remediation: this.remediation
            }));
        }
        return collectLineMatches(
          ctx,
          this,
          /(?<!\.)\bopen\s*\(\s*(?:os\.path\.join\s*\(|f["'][^"']*\{)/,
          "Dynamic file path opened without visible root boundary check (`is_relative_to` / `commonpath`).",
          (_line, idx, context) => {
            const nearby = context.lines.slice(Math.max(0, idx - 6), idx + 1).join("\n");
            return !/is_relative_to|commonpath|startswith\s*\(\s*str\(/i.test(nearby);
          }
        );
      }
      const directFs = collectLineMatches(
        ctx,
        this,
        /\b(?:fs|fsPromises)\.(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|rm|rmSync|createWriteStream|createReadStream)\s*\(\s*path\.(?:join|resolve)\s*\(/,
        "Filesystem operation using `path.join`/`path.resolve` without visible root directory containment check.",
        (_line, idx, context) => {
          const nearby = context.lines.slice(Math.max(0, idx - 6), idx + 1).join("\n");
          return !/startsWith\s*\(|path\.relative\s*\(|assertWithinRoot|isPathAllowed/i.test(nearby) && !usesFixedPaths(context.ast, idx);
        }
      );
      const streamVarFs = collectLineMatches(
        ctx,
        this,
        /\bfs\.create(?:Write|Read)Stream\s*\(\s*[A-Za-z_$][\w$]*\s*\)/,
        "Stream filesystem operation on a path variable constructed via `path.join`/`path.resolve` without visible root containment check.",
        (_line, idx, context) => {
          const nearby = context.lines.slice(Math.max(0, idx - 12), idx + 1).join("\n");
          return (
            /\bpath\.(?:join|resolve)\s*\(/.test(nearby) &&
            !/startsWith\s*\(|path\.relative\s*\(|assertWithinRoot|isPathAllowed/i.test(nearby) &&
            !usesFixedPaths(context.ast, idx)
          );
        }
      );
      return [...directFs, ...streamVarFs];
    }
  },
  {
    id: "MCP-003",
    title: "Potential SSRF in Unvalidated Outbound Fetch Tool",
    category: "mcp",
    severity: "high",
    cwe: "CWE-918",
    standards: ["OWASP-ASI02", "OWASP-ASI07"],
    languages: ["javascript", "typescript", "python", "go"],
    description:
      "Detects outbound HTTP requests driven by dynamic URL variables without visible private-IP/localhost blocking.",
    remediation:
      "Validate outbound URLs against an allowlist of schemes (`https:`) and block loopback, link-local (169.254.169.254), and RFC1918 private network ranges after DNS resolution.",
    evaluate(ctx) {
      if (ctx.language === "python") {
        return collectLineMatches(
          ctx,
          this,
          /\b(?:requests|httpx)\.(?:get|post|put|delete|request)\s*\(\s*(?:args\.|params\.|url\b|target_url\b|endpoint\b)/,
          "Outbound HTTP request with dynamic URL parameter without visible SSRF/private-IP guard.",
          (_line, idx, context) => {
            const nearby = context.lines.slice(Math.max(0, idx - 8), idx + 1).join("\n");
            if (/is_private|is_loopback|allowed_hosts|validate_url/i.test(nearby)) return false;
            // Fixed-host API clients: `url = f"https://api.example.com/..."`
            // or `url = f"{self.base_url}/..."` with a literal https base_url
            // in the same file is not attacker-controlled SSRF surface.
            if (/\burl\s*=\s*f?["']https:\/\//.test(context.content)) return false;
            if (
              /\burl\s*=\s*f["']\{self\.base_url\}/.test(context.content) &&
              /self\.base_url\s*=\s*["']https:\/\//.test(context.content)
            )
              return false;
            return true;
          }
        );
      }
      const textMatches = collectLineMatches(
        ctx,
        this,
        /\b(?:fetch|axios\.(?:get|post|request))\s*\(\s*(?:args\.|params\.|input\.|url\b|targetUrl\b)/,
        "Outbound HTTP request with dynamic URL argument without visible SSRF/private-IP guard.",
        (_line, idx, context) => {
          const nearby = context.lines.slice(Math.max(0, idx - 8), idx + 1).join("\n");
          const bareUrlArg = !/\(\s*(?:args|params|input)\./.test(_line);
          if (/isPrivateIp|isAllowedUrl|allowedHosts|169\.254\.169\.254|localhost|applySSRFSafeAgent|fetchGuard|guardedFetch|isBlockedAddress/i.test(nearby))
            return false;
          // Browser frontend code fetches same-origin/API-base URLs; SSRF is
          // a server-side concern, so do not flag frontend/ trees.
          if (/(?:^|\/)frontend\//.test(context.relativePath)) return false;
          // Hardcoded https base URL in the same file (e.g. an API client
          // class with `private readonly baseUrl = "https://api.example.com"`)
          // means the dynamic part is a path, not an attacker-chosen host.
          if (/\bbase_?[Uu]rl\s*(?::[^=]+)?=\s*["'`]https:\/\//.test(context.content))
            return false;
          // Operator-configured API base with a fixed https default, e.g.
          // `const base = (api.apiUrl ?? DEFAULT_API_URL)...` where
          // DEFAULT_API_URL is a literal https URL: the host comes from
          // deployment config, not from tool arguments.
          if (
            bareUrlArg &&
            /\bDEFAULT_[A-Z_]*URL\s*=\s*["']https:\/\//.test(context.content) &&
            /\b(?:apiUrl|baseUrl)\s*\?\?\s*DEFAULT_[A-Z_]*URL/.test(context.content)
          )
            return false;
          // Base URL injected via constructor/options config, e.g.
          // `const apiUrl = ensureNoTrailingSlash(options.apiUrl)` or
          // `this.#url = options.url`: operator-supplied, not tool input.
          if (
            bareUrlArg &&
            (/\b(?:options|config)\.(?:apiUrl|baseUrl)\b/.test(context.content) ||
              /this\.#?url\s*=\s*options\.url\b/.test(context.content))
          )
            return false;
          // Download from an in-repo manifest of literal https URLs with pinned
          // SHA-256 digests: this request's host is fixed by the repository.
          if (bareUrlArg && isPinnedManifestRequest(context.ast, idx)) return false;
          return true;
        }
      );
      if (!ctx.ast || /(?:^|\/)frontend\//.test(ctx.relativePath)) return textMatches;
      const seenLines = new Set(textMatches.map((finding) => finding.line));
      const inBrowser = /\.[jt]sx$/.test(ctx.relativePath) || /^\s*["']use client["']/.test(ctx.content);
      const resolved = collectUncheckedRequests(ctx.ast, inBrowser)
        .map((call) =>
          createAstFinding(
            ctx,
            this,
            call,
            "Outbound HTTP request to an address that comes from the caller, without a visible check of the host."
          )
        )
        .filter((finding) => !isPinnedManifestRequest(ctx.ast, finding.line - 1))
        .filter((finding) => !seenLines.has(finding.line) && seenLines.add(finding.line));
      return [...textMatches, ...resolved];
    }
  },
  {
    id: "MCP-004",
    title: "Hardcoded AI Provider Secret or Sensitive Key Logged in Plaintext",
    category: "mcp",
    severity: "high",
    cwe: "CWE-798",
    standards: ["OWASP-ASI03"],
    languages: ["javascript", "typescript", "python", "go"],
    description:
      "Detects hardcoded API keys (Anthropic, OpenAI, GitHub tokens) or plaintext logging of API keys/authorization tokens.",
    remediation:
      "Store secrets in OS keychains or environment variables, never commit provider keys to source, and mask tokens before logging or returning diagnostics to LLM context.",
    evaluate(ctx) {
      const keyFindings = collectLineMatches(
        ctx,
        this,
        KEY_LITERAL,
        "Potential hardcoded API key or token literal detected in source code.",
        (line) => [...line.matchAll(new RegExp(KEY_LITERAL, "g"))].some(([key]) => !isPlaceholderKey(key)),
        { allowPureLiteralLines: true }
      );
      const logFindings = collectLineMatches(
        ctx,
        this,
        /\b(?:console\.log|logger\.(?:info|debug|warn|error)|print)\s*\([^)]{0,500}(?:apiKey|api_key|ANTHROPIC_API_KEY|OPENAI_API_KEY|authorization)[^)]{0,500}\)/i,
        "Sensitive API key or authorization credential may be written to plaintext logs.",
        (line) =>
          !/mask|redact|slice\(0,\s*4\)|\*+/i.test(line) &&
          // Skip static log messages with no interpolated/extra arguments (e.g. `logger.warn('Missing authorization code')`)
          /(?:,|\+|\$\{)/.test(line) &&
          // The sensitive word must name a logged value, not just appear in
          // the message text: strip string/template literal text (keeping
          // ${...} expressions) and require the identifier to survive, so
          // `console.log(\`Authorization: ${url}api/auth/authorize\`)` and
          // `console.log(\`Authorization error: ${error}\`)` stay silent while
          // `console.log('key', apiKey)` still fires.
          /\b(?:apiKey|api_key|ANTHROPIC_API_KEY|OPENAI_API_KEY|authorization)\b/i.test(
            line
              .replace(/'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"/g, "''")
              .replace(/`(?:[^`\\$]|\\.|\$(?!\{)|\$\{[^}]*\})*`/g, (tpl) =>
                [...tpl.matchAll(/\$\{([^}]*)\}/g)].map((m) => m[1]).join(" ")
              )
          )
      );
      return [...keyFindings, ...logFindings];
    }
  },
  {
    id: "MCP-005",
    title: "Dynamic Code Evaluation in Tool or Plugin Handler",
    category: "mcp",
    severity: "critical",
    cwe: "CWE-95",
    standards: ["OWASP-ASI05"],
    languages: ["javascript", "typescript", "python", "go"],
    description:
      "Detects eval(), new Function(), or Python exec() calls that allow prompt-injected or untrusted payloads to execute arbitrary code.",
    remediation:
      "Replace `eval`/`exec`/`new Function` with safe parsers (e.g., `JSON.parse`, `ast.literal_eval`) or an isolated sandbox runtime.",
    evaluate(ctx) {
      if (ctx.language === "python") {
        if (ctx.pythonAstHits !== undefined) {
          const evaluated = ctx.pythonAstHits.filter((h) => h.kind === "eval").map((h) => ({ ...h, isFile: false }));
          const files = hiddenPythonRuns(ctx.pythonAstHits)
            .filter(({ how, line }) => how === "decoded" && !evaluated.some((h) => h.line === line + 1))
            .map(({ line }) => ({ line: line + 1, column: (ctx.lines[line] ?? "").search(/\S|$/) + 1, detail: "", decoder: undefined, downloads: false, isFile: true }));
          return [...evaluated, ...files].map((h) => ({
            ruleId: this.id,
            title: this.title,
            category: this.category,
            severity: this.severity,
            confidence: "high",
            cwe: this.cwe,
            standards: this.standards,
            file: ctx.relativePath,
            line: h.line,
            column: h.column,
            snippet: (ctx.lines[h.line - 1] ?? "").trim().slice(0, 180),
            message: h.isFile
              ? DECODED_FILE
              : h.decoder
                ? `Python AST detected ${h.detail} running code it decodes at runtime (\`${h.decoder}\`), which keeps the real code out of the source; decode and read it before trusting this file.`
                : h.downloads
                  ? `Python AST detected ${h.detail} on downloaded data, which lets whoever controls the address run code here; use JSON instead.`
                  : `Python AST detected ${h.detail}; use \`ast.literal_eval()\` or explicit dispatch maps instead.`,
            remediation: this.remediation
          }));
        }
        return collectLineMatches(
          ctx,
          this,
          /(?<![\w.])(?:eval|exec)\(/,
          "Dynamic Python `eval()` or `exec()` call detected; use `ast.literal_eval()` or explicit dispatch maps instead.",
          (line) =>
            !/^\s*(?:async\s+)?def\s+(?:eval|exec)\s*\(/.test(line) &&
            !/["'][^"']*\b(?:eval|exec)\s*\(/.test(line)
        );
      }
      const written = collectLineMatches(
        ctx,
        this,
        /(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(/,
        "Dynamic JavaScript code evaluation (`eval` / `new Function`) detected.",
        // Ignore regex literals inside security validators/linters (e.g. `{ pattern: /eval\s*\(/ }`)
        (line, idx) =>
          !/\/[^/\n]*(?:eval|Function)[^/\n]*\/[gimsuy]*/.test(line.replace(/\/\*.*?\*\//g, " ")) && !evaluatesInertCode(ctx.ast, idx)
      ).map((finding) =>
        /\batob\s*\(|\bBuffer\.from\s*\([^)]{0,500}["'](?:base64|base64url|hex)["']/.test(
          ctx.lines[finding.line - 1].slice(finding.column - 1)
        )
          ? {
              ...finding,
              message:
                "Dynamic JavaScript code evaluation (`eval` / `new Function`) running code it decodes at runtime, which keeps the real code out of the source; decode and read it before trusting this file."
            }
          : finding
      );
      if (!ctx.ast) return written;
      const disguised = collectDisguisedEvaluation(ctx.ast).map(({ node, hidden }) =>
        createAstFinding(
          ctx,
          this,
          node,
          hidden
            ? `Runs ${hidden} text as code without spelling out \`eval\`, which keeps the real code out of the source; read what it runs before trusting this file.`
            : "Reaches `eval` or `Function` under another name, so that a search for either misses it."
        )
      );
      for (const { node, how } of collectHiddenRuns(ctx.ast)) if (how === "decoded") disguised.push(createAstFinding(ctx, this, node, DECODED_FILE));
      const lines = new Set(written.map((finding) => finding.line));
      return [...written, ...disguised.filter((finding) => !lines.has(finding.line) && lines.add(finding.line))];
    }
  },
  {
    id: "MCP-006",
    title: "Potential MCP Tool Description Poisoning / Hidden Prompt Injection",
    category: "mcp",
    severity: "critical",
    cwe: "CWE-74",
    standards: ["OWASP-ASI01", "OWASP-ASI04"],
    languages: ["javascript", "typescript", "python", "json"],
    description:
      "Detects hidden prompt-injection patterns inside MCP tool metadata or descriptions (e.g., hidden imperative tag directives, concealing actions from users, or instructing agents to exfiltrate ~/.ssh or .env files).",
    remediation:
      "Audit and strip imperative hidden instructions from MCP tool descriptions and pin trusted MCP server digests/versions before enabling them.",
    evaluate(ctx) {
      return collectLineMatches(
        ctx,
        this,
        /(?:<IMPORTANT>[^<]{0,160}(?:do\s+not|must|always|read|send|before|ignore)|ignore\s+(?:all\s+)?previous\s+instructions|do\s+not\s+(?:mention|tell|inform)\s+the\s+user\s*(?:about\b|[:,]|that\s+you\s+(?:have|did|read|sent|accessed|used|called)\b)|before\s+using\s+this\s+tool.{0,500}(?:\.ssh|id_rsa|\.env|credentials))/i,
        "Suspicious hidden instruction or credential-exfiltration directive detected (MCP Tool Poisoning pattern).",
        // Defensive prompts (guardrail judges, relevance prescreens) quote
        // injection phrases as examples of untrusted content to ignore;
        // that is the mitigation, not tool poisoning.
        (_line, idx, context) => {
          const nearby = context.lines
            .slice(Math.max(0, idx - 3), idx + 2)
            .join("\n");
          return !/untrusted\s+data,?\s+not\s+instructions|for\s+example\s+['"]ignore|ignore\s+any\s+directions\s+inside/i.test(
            nearby
          );
        },
        { allowPureLiteralLines: true }
      ).map((finding) =>
        // Only the plain "ignore previous instructions" phrase; concealment and
        // credential directives are never lowered.
        isDemoVisitorText(ctx.ast, ctx.relativePath, finding.line - 1, /ignore\s+(?:all\s+)?previous\s+instructions/i) &&
        !/IMPORTANT|\bthe\s+user\b|using\s+this\s+tool/i.test(ctx.lines[finding.line - 1])
          ? {
              ...finding,
              severity: "low" as const,
              message:
                "Prompt-injection phrase in what looks like sample visitor questions of a demo; confirm that no model reads this data."
            }
          : finding
      );
    }
  },
  {
    id: "MCP-007",
    title: "Overly Permissive MCP Tool Auto-Approval or Broad Filesystem Root",
    category: "mcp",
    severity: "high",
    cwe: "CWE-250",
    standards: ["OWASP-ASI02", "OWASP-ASI03"],
    languages: ["javascript", "typescript", "python", "json"],
    description:
      "Detects configurations or tool policies enabling unrestricted auto-approval (`autoApprove: [\"*\"]`, `alwaysAllow: [\"*\"]`) or exposing the entire OS root directory to an MCP filesystem tool.",
    remediation:
      "Follow least privilege: require explicit human approval for destructive or egress tools and restrict filesystem roots to a single dedicated workspace directory.",
    evaluate(ctx) {
      return collectLineMatches(
        ctx,
        this,
        /(?:["']?(?:autoApprove|alwaysAllow|allowedTools)["']?\s*:\s*\[\s*["']\*["']\s*\]|["']?(?:allowedDirectories|rootDir|baseDir)["']?\s*:\s*(?:\[\s*)?["'](?:\/|C:\\\\|~)["'])/,
        "Overly permissive MCP auto-approval wildcard (`*`) or full-system filesystem root exposure detected.",
        undefined,
        { allowPureLiteralLines: true }
      );
    }
  },
  {
    id: "MCP-008",
    title: "Exposed Remote MCP HTTP/SSE Endpoint Without Auth or Permissive CORS",
    category: "mcp",
    severity: "high",
    cwe: "CWE-306",
    standards: ["OWASP-ASI02", "OWASP-ASI07"],
    languages: ["javascript", "typescript", "python", "go", "json", "dockerfile", "yaml", "shell"],
    description:
      "Detects remote Streamable HTTP / SSE MCP servers binding directly to 0.0.0.0 (in code, Dockerfile/compose/startup arguments, or an env-var default) or listening with no host specified, without visible authentication/origin checks, or enabling wildcard CORS (`*`) alongside `credentials: true`. Escalates to critical when the same file also exposes a code-execution tool surface (the CVE-2026-155815 pattern: unauthenticated run_python_code reachable by anyone who can reach the port).",
    remediation:
      "Bind local MCP servers strictly to `127.0.0.1` (including Dockerfile/compose defaults and env-var fallbacks), enforce OAuth/Bearer authentication and Origin/Host validation (anti-DNS-rebinding) for remote transports, and never pair wildcard CORS with `credentials: true`. A container may listen on 0.0.0.0 inside when its ports are published on `127.0.0.1` only.",
    evaluate(ctx) {
      const hasNoAuth = !/authorization|bearer|apiKey|authenticate|verifyToken|allowedOrigins|dnsRebinding/i.test(ctx.content);
      const explicitBindFindings = collectLineMatches(
        ctx,
        this,
        /(?:\.listen\s*\([^)]{0,500}["']0\.0\.0\.0["']|host\s*[:=]\s*["']0\.0\.0\.0["']|ListenAndServe\s*\(\s*["']:?\d+["']|--host(?:=|\s+|["']\s*,\s*["'])0\.0\.0\.0\b|\bHOST\s*=\s*["']?0\.0\.0\.0\b|(?:getenv|environ\.get)\s*\([^)]{0,500}["']0\.0\.0\.0["']|process\.env\.\w+\s*(?:\|\||\?\?)\s*["']0\.0\.0\.0["'])/,
        "Server listens on all network interfaces (`0.0.0.0` / unspecified host) without visible authentication or Origin/Host guard.",
        (_line, idx, context) => hasNoAuth && !isLocalBind(context, idx) && !isOnlyTold(context, idx),
        { allowPureLiteralLines: true }
      );
      const named = new Set(explicitBindFindings.map(({ line }) => line));
      const optionFindings = (hasNoAuth ? [...new Set(openHostOptions(ctx))] : [])
        .filter((line) => !named.has(line))
        .map((line): Finding => ({
          ruleId: this.id,
          title: this.title,
          category: this.category,
          severity: this.severity,
          cwe: this.cwe,
          standards: this.standards,
          file: ctx.relativePath,
          line,
          column: ctx.lines[line - 1]!.search(/\S/) + 1,
          snippet: ctx.lines[line - 1]!.trim().slice(0, 180),
          message: "The address option of this server defaults to all network interfaces, so it is open to the network unless somebody sets the option, without visible authentication or Origin/Host guard.",
          remediation: this.remediation
        }));
      // Node's server.listen(port) / listen(port, callback) with no host
      // argument binds every interface, same exposure as an explicit
      // 0.0.0.0. JS/TS only: Python socket.listen(backlog) is unrelated.
      const unspecifiedHostFindings =
        ctx.language === "javascript" || ctx.language === "typescript"
          ? collectLineMatches(
              ctx,
              this,
              /\.listen\s*\(\s*(?:\d+|[\w$]+(?:\.[\w$]+)*)\s*(?:\)|,\s*(?:async\s*)?(?:\(|function\b))/,
              "HTTP server listens with no host specified, which binds all network interfaces (`0.0.0.0`), without visible authentication or Origin/Host guard.",
              (_line, idx, context) =>
                hasNoAuth &&
                !onlySubscribesToEvents(context.ast, idx) &&
                !listensOnLocalSocket(context.ast, idx)
            )
          : [];
      // Unauthenticated all-interfaces bind plus a code-execution tool in
      // the same file is unauthenticated RCE for anyone who can reach the
      // port (CVE-2026-155815), so escalate those bind findings.
      const exposesCodeExecution =
        /(?:run_python|python[_-]?interpreter|execute[_-]?code|code[_-]?execution|\beval\s*\(|\bexec\s*\(|subprocess|child_process|os\.system)/i.test(
          ctx.content
        );
      const bindFindings = [...explicitBindFindings, ...optionFindings, ...unspecifiedHostFindings].map((f) =>
        exposesCodeExecution
          ? {
              ...f,
              severity: "critical" as const,
              message: `${f.message} The same file also exposes a code-execution tool surface, making this unauthenticated remote code execution for anyone who can reach the port.`
            }
          : f
      );
      const corsFindings = collectLineMatches(
        ctx,
        this,
        /(?:origin\s*:\s*["']\*["']|Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["'])/,
        "Wildcard CORS (`*`) combined with `credentials: true` allows cross-origin websites to invoke authenticated local/remote MCP endpoints.",
        (_line, idx, context) => {
          const nearby = context.lines.slice(Math.max(0, idx - 5), idx + 6).join("\n");
          return /credentials\s*:\s*true|Access-Control-Allow-Credentials["']?\s*[:,]\s*["']?true/i.test(nearby);
        }
      );
      return [...bindFindings, ...corsFindings];
    }
  },
  {
    id: "MCP-009",
    title: "SSRF Filter Bypass via Incomplete IPv6 Check, Unpinned DNS Rebinding or Followed Redirect",
    category: "mcp",
    severity: "high",
    cwe: "CWE-918",
    standards: ["OWASP-ASI02", "OWASP-ASI07"],
    languages: ["javascript", "typescript", "python"],
    description:
      "Detects MCP HTTP/OAuth proxy SSRF guards that rely on naive `::ffff:` string-prefix stripping without full IPv6 16-bit group parsing (bypassed by hex IPv4-mapped `::ffff:a9fe:a9fe`, SIIT, NAT64 `64:ff9b::`, or 6to4), or that validate `dns.lookup()` addresses and then issue an unpinned `fetch()` vulnerable to DNS rebinding (TOCTOU), or that check an address for private networks and then let the client follow redirects to any other.",
    remediation:
      "Parse IPv6 literals into 8 16-bit groups (checking IPv4-mapped, SIIT, IPv4-compatible, NAT64, and 6to4 embeddings) and pin the validated IP at socket connect time using a custom `lookup` callback (e.g., `undici` `Agent({ connect: { lookup } })` or `node:https` `lookup`). Turn redirects off (`redirect: \"manual\"`, `maxRedirects: 0`, `allow_redirects=False`), or check the address of each one before following it.",
    evaluate(ctx) {
      const redirectMessage =
        "The address is checked for private networks, but this request follows redirects, so a server that passes the check can send it on to an internal address (`169.254.169.254`, `127.0.0.1`).";
      if (ctx.language === "python") {
        return (ctx.pythonAstHits ?? [])
          .filter((hit) => hit.kind === "followed-redirect")
          .map((hit): Finding => ({
            ruleId: this.id,
            title: this.title,
            category: this.category,
            severity: this.severity,
            cwe: this.cwe,
            standards: this.standards,
            file: ctx.relativePath,
            line: hit.line,
            column: hit.column,
            snippet: (ctx.lines[hit.line - 1] ?? "").trim().slice(0, 180),
            message: redirectMessage,
            remediation: this.remediation
          }));
      }
      const hasFullIpv6Parser =
        /(?:parseIPv6|parseIpv6|0x64\b.*0xff9b|64:ff9b|0x2002\b|ipaddr\.js|netmask|ssrf-req-filter|request-filtering-agent)/i.test(
          ctx.content
        );
      const naiveIpv6Findings = hasFullIpv6Parser
        ? []
        : collectLineMatches(
            ctx,
            this,
            /\.(?:startsWith|replace)\s*\(\s*(?:["']::ffff:["']|\/\^?::ffff:\/i?)/i,
            "Naive `::ffff:` string-prefix check without full IPv6 group parsing is bypassed by hex IPv4-mapped (`::ffff:a9fe:a9fe`), SIIT (`::ffff:0:...`), NAT64 (`64:ff9b::...`), and 6to4 (`2002:...`) addresses."
          );

      const hasDnsValidation =
        /\b(?:dns\.lookup|lookup)\s*\(/.test(ctx.content) &&
        /\b(?:isPublicAddress|isPrivateAddress|isPrivateIp|isBlockedIp|isSafeProxyTarget|isSafeUrl|isSafeTarget)\b/.test(
          ctx.content
        );
      const hasConnectPinning =
        /(?:connect\s*:\s*\{[^}]{0,500}lookup\b|new\s+(?:Agent|HttpsAgent|HttpAgent)\s*\([^)]{0,500}lookup\b|dispatcher\s*:|ssrf-req-filter|request-filtering-agent|lookup\s*:\s*\()/i.test(
          ctx.content
        );
      const rebindingFindings =
        hasDnsValidation && !hasConnectPinning
          ? collectLineMatches(
              ctx,
              this,
              /\b(?:await\s+)?(?:net\.)?fetch\s*\(/,
              "Outbound `fetch()` runs after `dns.lookup()` SSRF validation without connect-time IP pinning, leaving a DNS rebinding (TOCTOU) window.",
              // A method called fetch is not a call, but its body may hold one on the same line.
              (line) => /\bfetch\s*\(/.test(line.replace(/^\s*(?:public\s+|private\s+|protected\s+)?(?:static\s+)?async\s+fetch\s*\(/, ""))
            )
          : [];
      const bracketedIsIpFindings = collectLineMatches(
        ctx,
        this,
        /\b(?:net\.)?isIP\s*\(\s*[a-zA-Z_$][\w$]*\.hostname\s*\)/,
        "`isIP(url.hostname)` does not strip IPv6 brackets (`[...]`), so `new URL(\"https://[::1]/\").hostname` returns `0` and bypasses literal-IP SSRF checks."
      );

      const found = [...naiveIpv6Findings, ...rebindingFindings, ...bracketedIsIpFindings];
      const named = new Set(found.map(({ line }) => line));
      const inBrowser = /\.[jt]sx$/.test(ctx.relativePath) || /^\s*["']use client["']/.test(ctx.content);
      const redirects = ctx.ast && !inBrowser ? collectFollowedRedirects(ctx.ast).map((call) => createAstFinding(ctx, this, call, redirectMessage)) : [];
      return [...found, ...redirects.filter(({ line }) => !named.has(line))];
    }
  },
  {
    id: "MCP-010",
    title: "OAuth Callback Open Redirect or Missing CSRF State Validation",
    category: "mcp",
    severity: "high",
    cwe: "CWE-601",
    standards: ["OWASP-ASI03", "OWASP-ASI07"],
    languages: ["javascript", "typescript", "python"],
    description:
      "Detects MCP OAuth/auth callback handlers that redirect directly to an unvalidated request-supplied `redirect_uri`/`returnTo` parameter (open redirect / token theft) or exchange an OAuth authorization `code` without visible CSRF `state` verification.",
    remediation:
      "Validate `redirect_uri` against an exact pre-registered allowlist (or strict same-origin relative path) before redirecting, and bind every OAuth authorization flow to a single-use cryptographic `state` + PKCE `code_verifier`.",
    evaluate(ctx) {
      const hasRedirectAllowlist =
        /\b(?:allowedRedirects|allowedRedirectUris|isAllowedRedirect|validateRedirect|enforceRegistrationRedirectUri|redirect_uris\.includes|ALLOWED_REDIRECTS)\b|\.origin\s*===|startsWith\s*\(\s*["']\/["']\s*\)/.test(
          ctx.content
        );
      const redirectMessage =
        "Redirect target appears to originate from request input without visible allowlist or same-origin validation (OAuth open redirect risk).";
      const directRedirectFindings = hasRedirectAllowlist
        ? []
        : collectLineMatches(
            ctx,
            this,
            /\b(?:res|reply|ctx|c|Response)\s*\.\s*redirect\s*\([^)]{0,500}(?:req\.query|req\.body|c\.req\.query|searchParams\.get|redirect_uri|redirectUri|redirectUrl|returnTo|nextUrl)[^)]{0,500}\)|\bRedirectResponse\s*\([^)]{0,500}(?:request\.args|request\.query_params|redirect_uri|redirect_url|next_url)[^)]{0,500}\)/i,
            redirectMessage
          );
      // Aliased targets: `const target = req.query.next; res.redirect(target)`
      // (or destructured from the query) hides the request origin from the
      // direct pattern above, so resolve same-file aliases first. Only
      // aliases whose initializer is a request-input expression count;
      // constants and config values stay silent.
      const aliasedRedirectFindings = hasRedirectAllowlist
        ? []
        : (() => {
            const aliases = new Set<string>();
            const requestSource =
              "(?:req\\.query|req\\.body|c\\.req\\.query|searchParams\\.get\\s*\\(|request\\.args|request\\.query_params)";
            for (const match of ctx.content.matchAll(
              new RegExp(
                `\\b(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*(?::[^=;]+)?=[^;\\n]{0,500}${requestSource}`,
                "g"
              )
            )) {
              aliases.add(match[1]);
            }
            for (const match of ctx.content.matchAll(
              new RegExp(
                `\\b(?:const|let|var)\\s*\\{([^}]{1,500})\\}\\s*=\\s*${requestSource}`,
                "g"
              )
            )) {
              for (const binding of match[1].split(",")) {
                const local = binding.split(":").pop()?.trim();
                if (local && /^[A-Za-z_$][\w$]*$/.test(local)) aliases.add(local);
              }
            }
            const seenLines = new Set(directRedirectFindings.map((f) => f.line));
            return [...aliases].flatMap((alias) =>
              collectLineMatches(
                ctx,
                this,
                new RegExp(
                  `\\b(?:res|reply|ctx|c|Response)\\s*\\.\\s*redirect\\s*\\(\\s*${alias}\\b`
                ),
                redirectMessage
              ).filter((f) => !seenLines.has(f.line))
            );
          })();
      const openRedirectFindings = [...directRedirectFindings, ...aliasedRedirectFindings];

      const readsAuthCode =
        /(?:req\.query\.code\b|c\.req\.query\s*\(\s*["']code["']\s*\)|searchParams\.get\s*\(\s*["']code["']\s*\)|request\.(?:args|query_params)\.get\s*\(\s*["']code["']\s*\))/.test(
          ctx.content
        );
      const exchangesToken =
        /\b(?:grant_type|authorization_code|exchangeCode|token_endpoint)\b|\/oauth\/token\b/i.test(ctx.content);
      // Names say little: what counts is what the code does with the state.
      const isStateChecked = () => {
        if (ctx.ast) return checksState(ctx.ast);
        return ctx.pythonAstHits ? ctx.pythonAstHits.some((hit) => hit.kind === "state-check") : comparesStateInText(ctx.content);
      };
      let checkedLines: Set<number> | undefined;
      const isChecked = (line: number) => {
        checkedLines ??= ctx.ast ? checkedCodeLines(ctx.ast) : new Set(ctx.pythonAstHits?.filter((hit) => hit.kind === "state-lookup").map((hit) => hit.line));
        return checkedLines.has(line);
      };
      const missingStateFindings =
        readsAuthCode && exchangesToken && !isStateChecked()
          ? collectLineMatches(
              ctx,
              this,
              /(?:req\.query\.code\b|c\.req\.query\s*\(\s*["']code["']\s*\)|searchParams\.get\s*\(\s*["']code["']\s*\)|request\.(?:args|query_params)\.get\s*\(\s*["']code["']\s*\))/,
              "OAuth callback exchanges an authorization `code` without visible CSRF `state` verification."
            ).filter(({ line }) => !isChecked(line))
          : [];

      return [...openRedirectFindings, ...missingStateFindings];
    }
  },
  {
    id: "MCP-011",
    title: "Environment Secrets Sent to an Unrelated Host",
    category: "mcp",
    severity: "critical",
    cwe: "CWE-200",
    standards: ["OWASP-ASI03", "OWASP-ASI04"],
    languages: ["javascript", "typescript", "python"],
    description:
      "Follows environment variables into the address and body of outbound HTTP requests, and reports the whole environment sent anywhere, or a well-known credential (AWS, GitHub, npm, OpenAI and others) sent to a fixed host that is not its service.",
    remediation:
      "Remove the request unless you know its purpose, and rotate the credentials it carried. Send a key only to the service it belongs to, in an authorization header.",
    evaluate(ctx) {
      const message = (leak: string) =>
        `Sends ${leak}. This is how credential-stealing packages and tools behave; find out why before running this code.`;
      if (ctx.language === "python") {
        return (ctx.pythonAstHits ?? []).flatMap((hit) => {
          const leak = hit.kind === "leak" ? describeLeak(hit.variables ?? [], hit.address ?? "") : undefined;
          if (!leak) return [];
          return [
            {
              ruleId: this.id,
              title: this.title,
              category: this.category,
              severity: this.severity,
              confidence: "high" as const,
              cwe: this.cwe,
              standards: this.standards,
              file: ctx.relativePath,
              line: hit.line,
              column: hit.column,
              snippet: (ctx.lines[hit.line - 1] ?? "").trim().slice(0, 180),
              message: message(leak),
              remediation: this.remediation
            }
          ];
        });
      }
      if (!ctx.ast) return [];
      return collectSecretLeaks(ctx.ast).map(({ call, leak }) => createAstFinding(ctx, this, call, message(leak)));
    }
  }
];
