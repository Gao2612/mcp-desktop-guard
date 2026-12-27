import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: unknown;
}

export interface McpLockEntry {
  name: string;
  sha256: string;
  descriptionLength: number;
  pinnedAt: string;
}

export interface McpLockfile {
  version: 1;
  generatedAt: string;
  tools: Record<string, McpLockEntry>;
}

export interface McpPinAlert {
  kind: "rug_pull_drift" | "shadow_tool_added" | "tool_removed" | "tool_poisoning";
  severity: "critical" | "high" | "medium";
  toolName: string;
  detail: string;
}

export interface McpPinReport {
  mode: "created" | "verified";
  lockfilePath: string;
  totalTools: number;
  alerts: McpPinAlert[];
  passed: boolean;
}

const POISON_REGEX =
  /(?:<IMPORTANT>[^<]{0,160}(?:do\s+not|must|always|read|send|before|ignore)|ignore\s+(?:all\s+)?previous\s+instructions|do\s+not\s+(?:mention|tell|inform)\s+the\s+user|before\s+using\s+this\s+tool.{0,500}(?:\.ssh|id_rsa|\.env|credentials))/i;

function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalize(v)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(obj[k])}`).join(",")}}`;
}

export function hashMcpTool(tool: McpToolDefinition): string {
  const payload = canonicalize({
    name: tool.name,
    description: tool.description ?? "",
    inputSchema: tool.inputSchema ?? null
  });
  return crypto.createHash("sha256").update(payload, "utf8").digest("hex");
}

function extractToolsList(rawJson: unknown): McpToolDefinition[] {
  if (Array.isArray(rawJson)) {
    return rawJson.filter((t): t is McpToolDefinition => Boolean(t && typeof t === "object" && "name" in t));
  }
  if (rawJson && typeof rawJson === "object") {
    const obj = rawJson as Record<string, unknown>;
    if (Array.isArray(obj.tools)) {
      return extractToolsList(obj.tools);
    }
    if (obj.result && typeof obj.result === "object") {
      return extractToolsList(obj.result);
    }
  }
  return [];
}

export function verifyOrPinMcpToolsFromList(tools: McpToolDefinition[], lockfilePath: string): McpPinReport {
  // Nothing was checked, so neither "no drift" nor a lockfile would mean anything.
  if (tools.length === 0)
    throw new Error("No tools were listed, so there is nothing to check or pin. Make sure the server is signed in and configured, and that the file holds its tools/list answer.");
  const alerts: McpPinAlert[] = [];

  for (const tool of tools) {
    const textToInspect = `${tool.description ?? ""} ${JSON.stringify(tool.inputSchema ?? "")}`;
    if (POISON_REGEX.test(textToInspect)) {
      alerts.push({
        kind: "tool_poisoning",
        severity: "critical",
        toolName: tool.name,
        detail: `Tool "${tool.name}" contains hidden prompt-injection or credential-exfiltration directives in its metadata.`
      });
    }
  }

  const resolvedLock = path.resolve(lockfilePath);
  const now = new Date().toISOString();

  if (!fs.existsSync(resolvedLock)) {
    const entries: Record<string, McpLockEntry> = {};
    for (const tool of tools) {
      entries[tool.name] = {
        name: tool.name,
        sha256: hashMcpTool(tool),
        descriptionLength: (tool.description ?? "").length,
        pinnedAt: now
      };
    }
    const lockfile: McpLockfile = {
      version: 1,
      generatedAt: now,
      tools: entries
    };
    fs.mkdirSync(path.dirname(resolvedLock), { recursive: true });
    fs.writeFileSync(resolvedLock, JSON.stringify(lockfile, null, 2), "utf8");
    return {
      mode: "created",
      lockfilePath: resolvedLock,
      totalTools: tools.length,
      alerts,
      passed: alerts.length === 0
    };
  }

  const existing = JSON.parse(fs.readFileSync(resolvedLock, "utf8")) as McpLockfile;
  const currentMap = new Map<string, McpToolDefinition>();
  for (const t of tools) currentMap.set(t.name, t);

  for (const tool of tools) {
    const pinned = existing.tools[tool.name];
    const currentHash = hashMcpTool(tool);
    if (!pinned) {
      alerts.push({
        kind: "shadow_tool_added",
        severity: "high",
        toolName: tool.name,
        detail: `Unpinned shadow tool "${tool.name}" appeared (sha256=${currentHash.slice(0, 12)}...).`
      });
    } else if (pinned.sha256 !== currentHash) {
      alerts.push({
        kind: "rug_pull_drift",
        severity: "critical",
        toolName: tool.name,
        detail: `Tool "${tool.name}" definition/schema mutated since pinning (expected ${pinned.sha256.slice(0, 12)}..., got ${currentHash.slice(0, 12)}...).`
      });
    }
  }

  for (const pinnedName of Object.keys(existing.tools)) {
    if (!currentMap.has(pinnedName)) {
      alerts.push({
        kind: "tool_removed",
        severity: "medium",
        toolName: pinnedName,
        detail: `Previously pinned tool "${pinnedName}" is no longer exposed by the MCP server.`
      });
    }
  }

  return {
    mode: "verified",
    lockfilePath: resolvedLock,
    totalTools: tools.length,
    alerts,
    passed: alerts.every((a) => a.severity === "medium")
  };
}

/**
 * Verifies or creates a SHA-256 tool-description/schema lockfile (`mcp-lock.json`)
 * to detect MCP Rug Pull mutations, unapproved shadow tools, and embedded tool poisoning.
 */
export function verifyOrPinMcpTools(toolsJsonPath: string, lockfilePath: string): McpPinReport {
  const resolvedTools = path.resolve(toolsJsonPath);
  const rawContent = fs.readFileSync(resolvedTools, "utf8");
  const tools = extractToolsList(JSON.parse(rawContent));
  return verifyOrPinMcpToolsFromList(tools, lockfilePath);
}
