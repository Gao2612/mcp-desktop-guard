import { AuditRule } from "../types.js";
import { collectLineMatches } from "./electron.js";

export const mcpRules: AuditRule[] = [
  {
    id: "MCP-001",
    title: "Unsafe Shell Command Execution in MCP Tool or Plugin",
    category: "mcp",
    severity: "critical",
    cwe: "CWE-78",
    languages: ["javascript", "typescript", "python"],
    description:
      "Detects shell-invoking command execution APIs (child_process.exec, execSync, subprocess with shell=True, os.system) that are prone to command injection from LLM tool arguments.",
    remediation:
      "Use argument arrays without a shell (`execFile` / `spawn` with `shell: false` in Node.js, or `subprocess.run([...], shell=False)` in Python) and validate all tool parameters against strict allowlists.",
    evaluate(ctx) {
      if (ctx.language === "python") {
        return collectLineMatches(
          ctx,
          this,
          /\b(?:os\.system\s*\(|os\.popen\s*\(|subprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True)/,
          "Shell-enabled subprocess or os.system call detected; untrusted MCP tool arguments can inject arbitrary OS commands."
        );
      }
      return collectLineMatches(
        ctx,
        this,
        /\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[^"'`\s)][^)]*\+|[^"'`\s)][^,)]*)/,
        "Dynamic command passed to `exec`/`execSync`; use `execFile` or `spawn` with `shell: false` and explicit argument arrays.",
        (line) => !/\.exec\s*\(/.test(line)
      );
    }
  },
  {
    id: "MCP-002",
    title: "Potential Path Traversal in Local File Tool",
    category: "mcp",
    severity: "high",
    cwe: "CWE-22",
    languages: ["javascript", "typescript", "python"],
    description:
      "Detects dynamic filesystem access via path.join/resolve or Python open() without visible root-directory boundary enforcement.",
    remediation:
      "Canonicalize paths with `path.resolve()` + `fs.realpathSync()` (or `Path.resolve()` in Python) and verify the resolved path stays inside an explicit allowlisted root directory.",
    evaluate(ctx) {
      if (ctx.language === "python") {
        return collectLineMatches(
          ctx,
          this,
          /\bopen\s*\(\s*(?:os\.path\.join\s*\(|f["'][^"']*\{)/,
          "Dynamic file path opened without visible root boundary check (`is_relative_to` / `commonpath`).",
          (_line, idx, context) => {
            const nearby = context.lines.slice(Math.max(0, idx - 6), idx + 1).join("\n");
            return !/is_relative_to|commonpath|startswith\s*\(\s*str\(/i.test(nearby);
          }
        );
      }
      return collectLineMatches(
        ctx,
        this,
        /\b(?:fs|fsPromises)\.(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|rm|rmSync)\s*\(\s*path\.(?:join|resolve)\s*\(/,
        "Filesystem operation using `path.join`/`path.resolve` without visible root directory containment check.",
        (_line, idx, context) => {
          const nearby = context.lines.slice(Math.max(0, idx - 6), idx + 1).join("\n");
          return !/startsWith\s*\(|path\.relative\s*\(|assertWithinRoot|isPathAllowed/i.test(nearby);
        }
      );
    }
  },
  {
    id: "MCP-003",
    title: "Potential SSRF in Unvalidated Outbound Fetch Tool",
    category: "mcp",
    severity: "high",
    cwe: "CWE-918",
    languages: ["javascript", "typescript", "python"],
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
            return !/is_private|is_loopback|allowed_hosts|validate_url/i.test(nearby);
          }
        );
      }
      return collectLineMatches(
        ctx,
        this,
        /\b(?:fetch|axios\.(?:get|post|request))\s*\(\s*(?:args\.|params\.|input\.|url\b|targetUrl\b)/,
        "Outbound HTTP request with dynamic URL argument without visible SSRF/private-IP guard.",
        (_line, idx, context) => {
          const nearby = context.lines.slice(Math.max(0, idx - 8), idx + 1).join("\n");
          return !/isPrivateIp|isAllowedUrl|allowedHosts|169\.254\.169\.254|localhost/i.test(nearby);
        }
      );
    }
  },
  {
    id: "MCP-004",
    title: "Hardcoded AI Provider Secret or Sensitive Key Logged in Plaintext",
    category: "mcp",
    severity: "high",
    cwe: "CWE-798",
    languages: ["javascript", "typescript", "python"],
    description:
      "Detects hardcoded API keys (Anthropic, OpenAI, GitHub tokens) or plaintext logging of API keys/authorization tokens.",
    remediation:
      "Store secrets in OS keychains or environment variables, never commit provider keys to source, and mask tokens before logging or returning diagnostics to LLM context.",
    evaluate(ctx) {
      const keyFindings = collectLineMatches(
        ctx,
        this,
        /(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{24,}|ghp_[A-Za-z0-9]{20,})/,
        "Potential hardcoded API key or token literal detected in source code.",
        undefined,
        { allowPureLiteralLines: true }
      );
      const logFindings = collectLineMatches(
        ctx,
        this,
        /\b(?:console\.log|logger\.(?:info|debug|warn|error)|print)\s*\([^)]*(?:apiKey|api_key|ANTHROPIC_API_KEY|OPENAI_API_KEY|authorization)[^)]*\)/i,
        "Sensitive API key or authorization credential may be written to plaintext logs.",
        (line) => !/mask|redact|slice\(0,\s*4\)|\*+/i.test(line)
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
    languages: ["javascript", "typescript", "python"],
    description:
      "Detects eval(), new Function(), or Python exec() calls that allow prompt-injected or untrusted payloads to execute arbitrary code.",
    remediation:
      "Replace `eval`/`exec`/`new Function` with safe parsers (e.g., `JSON.parse`, `ast.literal_eval`) or an isolated sandbox runtime.",
    evaluate(ctx) {
      if (ctx.language === "python") {
        return collectLineMatches(
          ctx,
          this,
          /\b(?:eval|exec)\s*\(/,
          "Dynamic Python `eval()` or `exec()` call detected; use `ast.literal_eval()` or explicit dispatch maps instead."
        );
      }
      return collectLineMatches(
        ctx,
        this,
        /\b(?:eval\s*\(|new\s+Function\s*\()/,
        "Dynamic JavaScript code evaluation (`eval` / `new Function`) detected."
      );
    }
  }
];
