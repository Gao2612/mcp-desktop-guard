import readline from "node:readline";
import { generateAutofixDiff } from "./autofix.js";
import { filterBaselineFindings } from "./baseline.js";
import { loadCustomRules } from "./customRules.js";
import { verifyOrPinMcpTools } from "./mcpPin.js";
import { scanDirectory, TOOL_VERSION } from "./scanner.js";
import { Severity } from "./types.js";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

const READ_ONLY_TOOLS = [
  {
    name: "scan_repository",
    description:
      "Read-only defensive static + AST + cross-file taint security audit for Electron/Tauri AI desktop clients, MCP servers, and AI agent rules.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
    inputSchema: {
      type: "object",
      properties: {
        targetDir: { type: "string", description: "Local repository directory path to audit." },
        excludeTests: { type: "boolean", description: "Exclude common test/fixture/eval directories (default: true)." },
        minSeverity: {
          type: "string",
          enum: ["low", "medium", "high", "critical"],
          description: "Optional minimum severity filter."
        },
        baselinePath: {
          type: "string",
          description: "Optional JSON or SARIF 2.1.0 baseline report path to return only newly introduced findings."
        },
        customRulesPath: {
          type: "string",
          description: "Optional path to an external JSON custom rule pack."
        },
        useIgnoreFile: {
          type: "boolean",
          description:
            "Apply the target's own .mcp-guard-ignore.json (default: false). Only set this when the user trusts the target repository."
        }
      },
      required: ["targetDir"]
    }
  },
  {
    name: "generate_autofix_diff",
    description:
      "Generates a read-only git-apply Unified Diff remediation patch for deterministic Electron/MCP security rules (EL-001/002/003, MCP-007) without mutating disk files.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
    inputSchema: {
      type: "object",
      properties: {
        targetDir: { type: "string", description: "Local repository directory path to inspect." }
      },
      required: ["targetDir"]
    }
  },
  {
    name: "verify_mcp_lockfile",
    description:
      "Verifies or creates a SHA-256 mcp-lock.json fingerprint from an exported MCP tools/list JSON to detect Rug Pull drift, shadow tools, and tool poisoning.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
    inputSchema: {
      type: "object",
      properties: {
        toolsJsonPath: { type: "string", description: "Path to MCP tools/list JSON file." },
        lockfilePath: { type: "string", description: "Path to mcp-lock.json lockfile." }
      },
      required: ["toolsJsonPath", "lockfilePath"]
    }
  }
];

export function handleMcpJsonRpcRequest(req: JsonRpcRequest): JsonRpcResponse | null {
  const id = req.id ?? null;

  if (req.method === "notifications/initialized") {
    return null;
  }

  if (req.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: {
          name: "mcp-desktop-guard",
          version: TOOL_VERSION
        }
      }
    };
  }

  if (req.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: READ_ONLY_TOOLS }
    };
  }

  if (req.method === "tools/call") {
    const params = req.params ?? {};
    const name = typeof params.name === "string" ? params.name : "";
    const args = (params.arguments ?? {}) as Record<string, unknown>;

    try {
      if (name === "scan_repository") {
        const targetDir = String(args.targetDir ?? ".");
        const excludeTests = args.excludeTests !== false;
        const minSeverity = typeof args.minSeverity === "string" ? (args.minSeverity as Severity) : undefined;
        const baselinePath = typeof args.baselinePath === "string" ? args.baselinePath : undefined;
        const customRulesPath = typeof args.customRulesPath === "string" ? args.customRulesPath : undefined;
        const exclude = excludeTests
          ? [
              "test",
              "tests",
              "__tests__",
              "spec",
              "fixtures",
              "__fixtures__",
              "scripts",
              "evals",
              "examples",
              "example",
              "e2e",
              "*-tests",
              "*-tester",
              "test_*.py",
              "*_test.py",
              "*.test.*",
              "*.spec.*",
              "*_test.go"
            ]
          : [];
        const customRules = customRulesPath ? loadCustomRules(customRulesPath) : undefined;
        let result = scanDirectory({
          targetDir,
          exclude,
          minSeverity,
          customRules,
          useIgnoreFile: args.useIgnoreFile === true
        });
        if (baselinePath) {
          result = filterBaselineFindings(result, baselinePath).result;
        }
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(result, null, 2) }]
          }
        };
      }

      if (name === "generate_autofix_diff") {
        const targetDir = String(args.targetDir ?? ".");
        const scan = scanDirectory({ targetDir });
        const diff = generateAutofixDiff(scan);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(diff, null, 2) }]
          }
        };
      }

      if (name === "verify_mcp_lockfile") {
        const toolsJsonPath = String(args.toolsJsonPath ?? "");
        const lockfilePath = String(args.lockfilePath ?? "mcp-lock.json");
        const report = verifyOrPinMcpTools(toolsJsonPath, lockfilePath);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(report, null, 2) }]
          }
        };
      }

      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Unknown tool: ${name}` }
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32000, message: err instanceof Error ? err.message : String(err) }
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${req.method}` }
  };
}

/**
 * Starts the read-only stdio JSON-RPC 2.0 MCP Server so coding agents can invoke
 * mcp-desktop-guard directly for defensive self-auditing.
 */
export function startReadOnlyMcpServer(): void {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed) as JsonRpcRequest;
      const resp = handleMcpJsonRpcRequest(req);
      if (resp) {
        process.stdout.write(`${JSON.stringify(resp)}\n`);
      }
    } catch (err) {
      const errResp: JsonRpcResponse = {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: err instanceof Error ? err.message : "Parse error" }
      };
      process.stdout.write(`${JSON.stringify(errResp)}\n`);
    }
  });
}
