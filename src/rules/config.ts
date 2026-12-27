import fs from "node:fs";
import path from "node:path";
import { plaintextSecrets } from "../plaintextSecrets.js";
import { isObject, parseJsonObject } from "../readSource.js";
import { AuditRule, FileContext, Finding } from "../types.js";

/**
 * A vendor repo shipping an example mcp.json that launches its OWN package
 * (package.json "name" next to / above the manifest) is not a third-party
 * rug-pull surface: whoever installs that manifest already chose to trust
 * that package. CFG-002 targets unpinned THIRD-party packages, so skip
 * self-references. Audit rounds 5/7 hit this FP on official MCP servers.
 */
function isOwnPackage(manifestPath: string, pkgArg: string): boolean {
  const bare = pkgArg.replace(/@(?:latest|\d+\.\d+\.\d+.*)$/, "").replace(/==.*$/, "");
  let dir = path.dirname(manifestPath);
  for (let depth = 0; depth < 4; depth++) {
    try {
      const pkgPath = path.join(dir, "package.json");
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
        name?: unknown;
      };
      if (typeof pkg.name === "string" && pkg.name === bare) return true;
    } catch {
      // no readable package.json at this level; keep walking up
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return false;
}

function isMcpConfigFile(relativePath: string): boolean {
  const base = path.basename(relativePath).toLowerCase();
  return (
    base === "mcp.json" ||
    base === ".mcp.json" ||
    base === "claude_desktop_config.json" ||
    base === "mcp_config.json" ||
    base.endsWith(".mcp.json") ||
    relativePath.toLowerCase().includes("mcp")
  );
}

/** Servers in the client layouts: `mcpServers` (Claude, Cursor), `servers` (VS Code) and `mcp.servers` (VS Code settings). */
function mcpServers(parsed: Record<string, unknown>): Array<[string, Record<string, unknown>]> {
  const nested = isObject(parsed.mcp) ? parsed.mcp.servers : undefined;
  const servers = [parsed.mcpServers, parsed.servers, nested].find(isObject) ?? {};
  return Object.entries(servers).filter((entry): entry is [string, Record<string, unknown>] => isObject(entry[1]));
}

/**
 * The package spec an npx/uvx/bunx/pnpm-dlx launch installs, skipping flag
 * values: `npx --prefix / -y pkg@1.2.3` installs pkg, not `/` (audit round
 * 13 false positive). `--package`/`-p` (npx, pnpm dlx) and `--from` (uvx)
 * name the package themselves, with the command following as a positional.
 */
function packageArgOf(args: string[]): string | undefined {
  const packageFlags = new Set(["--package", "-p", "--from"]);
  const valueFlags = new Set([
    "--prefix", "--cache", "--registry", "--userconfig", "--globalconfig",
    "--node-options", "--python", "--index-url", "--extra-index-url",
    "--find-links", "--with", "--with-requirements", "--constraint",
    "--env-file", "--directory", "--project", "--config-file"
  ]);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--") return args[i + 1];
    if (arg === "dlx") continue;
    if (!arg.startsWith("-")) return arg;
    const eq = arg.indexOf("=");
    if (eq > 0) {
      if (packageFlags.has(arg.slice(0, eq))) return arg.slice(eq + 1);
      continue;
    }
    if (packageFlags.has(arg)) return args[i + 1];
    if (valueFlags.has(arg)) i++;
  }
  return undefined;
}

function findLineForNeedle(lines: string[], needle: string): number {
  const idx = lines.findIndex((l) => l.includes(needle));
  return idx >= 0 ? idx + 1 : 1;
}

function findLineOfSecret(lines: string[], name: string, value: string): number {
  const written = [name, value].map((text) => JSON.stringify(text).slice(1, -1));
  const idx = lines.findIndex((line) => written.every((text) => line.includes(text)));
  return idx >= 0 ? idx + 1 : findLineForNeedle(lines, written[0]);
}

export const configRules: AuditRule[] = [
  {
    id: "CFG-001",
    title: "Plaintext Secret or API Key in MCP Configuration Manifest",
    category: "config",
    severity: "critical",
    cwe: "CWE-798",
    standards: ["OWASP-ASI03"],
    languages: ["json"],
    description:
      "Detects plaintext API keys, tokens, or secrets stored directly inside MCP client manifests (mcp.json, claude_desktop_config.json): in a server's environment, headers or arguments.",
    remediation:
      "Reference secrets via OS keychain/secret manager or environment variable interpolation instead of committing plaintext credentials in MCP JSON configs.",
    evaluate(ctx: FileContext): Finding[] {
      if (!isMcpConfigFile(ctx.relativePath)) return [];
      const findings: Finding[] = [];
      const parsed = parseJsonObject(ctx.content);
      if (!parsed) return [];

      for (const [serverName, cfg] of mcpServers(parsed)) {
        for (const { place, name, value } of plaintextSecrets(cfg)) {
          const line = findLineOfSecret(ctx.lines, name, value);
          findings.push({
            ruleId: this.id,
            title: this.title,
            category: this.category,
            severity: this.severity,
            cwe: this.cwe,
            standards: this.standards,
            file: ctx.relativePath,
            line,
            column: 1,
            snippet: (ctx.lines[line - 1] ?? "").trim().slice(0, 180),
            message: `MCP server "${serverName}" embeds a plaintext credential in ${place}.`,
            remediation: this.remediation
          });
        }
      }
      return findings;
    }
  },
  {
    id: "CFG-002",
    title: "Unpinned Remote Package Execution in MCP Server Manifest (Rug Pull Risk)",
    category: "config",
    severity: "high",
    cwe: "CWE-494",
    standards: ["OWASP-ASI04"],
    languages: ["json"],
    description:
      "Detects MCP server configs invoking npx -y / uvx / bunx without pinning an exact package version, exposing users to silent upstream Rug Pull attacks.",
    remediation:
      "Pin an exact audited version (e.g., `package@1.2.3`) and verify package integrity before running third-party MCP servers.",
    evaluate(ctx: FileContext): Finding[] {
      if (!isMcpConfigFile(ctx.relativePath)) return [];
      const findings: Finding[] = [];
      const parsed = parseJsonObject(ctx.content);
      if (!parsed) return [];

      for (const [serverName, cfg] of mcpServers(parsed)) {
        const cmd = typeof cfg.command === "string" ? cfg.command.toLowerCase() : "";
        const args = Array.isArray(cfg.args) ? cfg.args.filter((a): a is string => typeof a === "string") : [];
        if (!/^(?:npx|uvx|bunx|pnpm)$/.test(cmd)) continue;

        const pkgArg = packageArgOf(args);
        if (!pkgArg) continue;

        const hasPinnedVersion = /@(?:[0-9]+\.[0-9]+\.[0-9]+)|==[0-9]+\.[0-9]+/.test(pkgArg);
        if (!hasPinnedVersion && !isOwnPackage(ctx.filePath, pkgArg)) {
          const line = findLineForNeedle(ctx.lines, pkgArg);
          findings.push({
            ruleId: this.id,
            title: this.title,
            category: this.category,
            severity: this.severity,
            cwe: this.cwe,
            standards: this.standards,
            file: ctx.relativePath,
            line,
            column: 1,
            snippet: (ctx.lines[line - 1] ?? "").trim().slice(0, 180),
            message: `MCP server "${serverName}" runs "${cmd} ${pkgArg}" without a pinned version, allowing silent upstream package mutation.`,
            remediation: this.remediation
          });
        }
      }
      return findings;
    }
  },
  {
    id: "CFG-003",
    title: "Insecure Electron Launch Flags in package.json Scripts",
    category: "config",
    severity: "medium",
    cwe: "CWE-693",
    standards: ["Electron-Checklist-16"],
    languages: ["json"],
    description:
      "Detects dangerous Chromium/Electron CLI flags (--no-sandbox, --disable-web-security, --remote-debugging-port, --inspect-brk) in package.json scripts.",
    remediation:
      "Remove `--no-sandbox`, `--disable-web-security`, and remote debugging flags from production Electron launch scripts and enable `@electron/fuses` hardening.",
    evaluate(ctx: FileContext): Finding[] {
      if (path.basename(ctx.relativePath).toLowerCase() !== "package.json") return [];
      const findings: Finding[] = [];
      const parsed = parseJsonObject(ctx.content);
      if (!parsed) return [];

      const scripts = parsed.scripts as Record<string, unknown> | undefined;
      if (!scripts || typeof scripts !== "object") return [];

      for (const [scriptName, scriptCmd] of Object.entries(scripts)) {
        if (typeof scriptCmd !== "string") continue;
        const match = /(--no-sandbox|--disable-web-security|--remote-debugging-port(?:=\d+)?|--ignore-certificate-errors)/.exec(
          scriptCmd
        );
        if (!match) continue;
        const line = findLineForNeedle(ctx.lines, scriptName);
        findings.push({
          ruleId: this.id,
          title: this.title,
          category: this.category,
          severity: this.severity,
          cwe: this.cwe,
          standards: this.standards,
          file: ctx.relativePath,
          line,
          column: 1,
          snippet: (ctx.lines[line - 1] ?? "").trim().slice(0, 180),
          message: `Script "${scriptName}" passes unsafe Electron/Chromium flag "${match[1]}".`,
          remediation: this.remediation
        });
      }
      return findings;
    }
  },
  {
    id: "CFG-004",
    title: "Outdated (EOL) Electron Runtime or Missing @electron/fuses Hardening",
    category: "config",
    severity: "medium",
    cwe: "CWE-1104",
    standards: ["Electron-Checklist-15", "Electron-Checklist-16"],
    languages: ["json"],
    description:
      "Detects Electron applications pinned to known end-of-life Electron major versions (< 30) or shipping without @electron/fuses packaging hardening.",
    remediation:
      "Upgrade Electron to an actively supported release line and configure `@electron/fuses` to disable `RunAsNode` and `EnableNodeCliInspectArguments` in packaged builds.",
    evaluate(ctx: FileContext): Finding[] {
      if (path.basename(ctx.relativePath).toLowerCase() !== "package.json") return [];
      const parsed = parseJsonObject(ctx.content);
      if (!parsed) return [];

      const deps = {
        ...((parsed.dependencies as Record<string, unknown> | undefined) ?? {}),
        ...((parsed.devDependencies as Record<string, unknown> | undefined) ?? {})
      };
      const electronSpec = typeof deps.electron === "string" ? deps.electron : undefined;
      if (!electronSpec) return [];

      const findings: Finding[] = [];
      const majorMatch = /(\d+)\./.exec(electronSpec);
      const major = majorMatch ? Number.parseInt(majorMatch[1], 10) : NaN;
      const hasFuses = typeof deps["@electron/fuses"] === "string";

      if (!Number.isNaN(major) && major < 30) {
        const line = findLineForNeedle(ctx.lines, '"electron"');
        findings.push({
          ruleId: this.id,
          title: this.title,
          category: this.category,
          severity: this.severity,
          cwe: this.cwe,
          standards: this.standards,
          file: ctx.relativePath,
          line,
          column: 1,
          snippet: (ctx.lines[line - 1] ?? "").trim().slice(0, 180),
          message: `Electron dependency "${electronSpec}" targets an end-of-life major version (< 30)${hasFuses ? "" : " and @electron/fuses is not configured"}.`,
          remediation: this.remediation
        });
      }
      return findings;
    }
  }
];
