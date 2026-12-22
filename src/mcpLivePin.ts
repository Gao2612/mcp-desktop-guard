import { spawn } from "node:child_process";
import http from "node:http";
import https from "node:https";
import { McpPinReport, McpToolDefinition, verifyOrPinMcpToolsFromList } from "./mcpPin.js";

function splitCommandArgs(commandLine: string): string[] {
  const args: string[] = [];
  const regex = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(commandLine)) !== null) {
    args.push(match[1] ?? match[2] ?? match[3]);
  }
  return args;
}

/**
 * Connects directly to a local stdio MCP server (shell: false), performs the JSON-RPC 2.0
 * initialize + tools/list handshake, and returns the live exposed tool definitions.
 */
export async function probeStdioMcpTools(
  commandOrArgs: string | string[],
  timeoutMs = 15_000
): Promise<McpToolDefinition[]> {
  const parts = Array.isArray(commandOrArgs) ? commandOrArgs : splitCommandArgs(commandLineOrEmpty(commandOrArgs));
  if (parts.length === 0) {
    throw new Error("Empty MCP server command.");
  }

  return new Promise<McpToolDefinition[]>((resolve, reject) => {
    const child = spawn(parts[0], parts.slice(1), {
      shell: false,
      stdio: ["pipe", "pipe", "pipe"]
    });

    let buffer = "";
    let settled = false;
    let initAck = false;

    const finish = (err?: Error, tools?: McpToolDefinition[]) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        child.kill();
      } catch {
        // ignore cleanup error
      }
      if (err) reject(err);
      else resolve(tools ?? []);
    };

    const timer = setTimeout(() => {
      finish(new Error(`Timed out after ${timeoutMs}ms waiting for MCP tools/list over stdio.`));
    }, timeoutMs);

    child.on("error", (err) => finish(err));
    child.on("exit", (code) => {
      if (!settled) {
        finish(new Error(`MCP stdio server exited prematurely with code ${code ?? "null"}.`));
      }
    });

    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      buffer += chunk;
      let newlineIdx = buffer.indexOf("\n");
      while (newlineIdx !== -1) {
        const line = buffer.slice(0, newlineIdx).trim();
        buffer = buffer.slice(newlineIdx + 1);
        newlineIdx = buffer.indexOf("\n");
        if (!line) continue;

        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(line) as Record<string, unknown>;
        } catch {
          continue;
        }

        if (msg.id === 1 && !initAck) {
          initAck = true;
          const initialized = JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" });
          const listReq = JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
          child.stdin.write(`${initialized}\n${listReq}\n`);
        } else if (msg.id === 2) {
          const result = msg.result as { tools?: McpToolDefinition[] } | undefined;
          const tools = Array.isArray(result?.tools) ? result.tools : [];
          finish(undefined, tools);
          return;
        }
      }
    });

    const initReq = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "mcp-desktop-guard", version: "0.9.0" }
      }
    });
    child.stdin.write(`${initReq}\n`);
  });
}

function commandLineOrEmpty(cmd: string): string {
  return cmd.trim();
}

function postJsonRpc(endpoint: URL, body: unknown, timeoutMs: number): Promise<Record<string, unknown>> {
  const payload = JSON.stringify(body);
  const client = endpoint.protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    const req = client.request(
      endpoint,
      {
        method: "POST",
        timeout: timeoutMs,
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          "Content-Length": Buffer.byteLength(payload)
        }
      },
      (res) => {
        let data = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => (data += chunk));
        res.on("end", () => {
          try {
            // Support both plain JSON and SSE `data: {...}` responses
            const trimmed = data.trim();
            if (trimmed.startsWith("data:")) {
              const jsonLine = trimmed
                .split(/\r?\n/)
                .find((l) => l.startsWith("data:"))
                ?.slice(5)
                .trim();
              resolve(jsonLine ? (JSON.parse(jsonLine) as Record<string, unknown>) : {});
            } else {
              resolve(trimmed ? (JSON.parse(trimmed) as Record<string, unknown>) : {});
            }
          } catch (err) {
            reject(err);
          }
        });
      }
    );
    req.on("timeout", () => {
      req.destroy(new Error(`HTTP MCP probe timed out after ${timeoutMs}ms`));
    });
    req.on("error", reject);
    req.write(payload);
    req.end();
  });
}

/**
 * Probes a Streamable HTTP / JSON-RPC MCP endpoint for its live `tools/list` definitions.
 */
export async function probeHttpMcpTools(endpointUrl: string, timeoutMs = 15_000): Promise<McpToolDefinition[]> {
  const parsed = new URL(endpointUrl);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported MCP URL protocol: ${parsed.protocol}`);
  }

  await postJsonRpc(
    parsed,
    {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "mcp-desktop-guard", version: "0.9.0" }
      }
    },
    timeoutMs
  );

  const listResp = await postJsonRpc(
    parsed,
    { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
    timeoutMs
  );
  const result = listResp.result as { tools?: McpToolDefinition[] } | undefined;
  return Array.isArray(result?.tools) ? result.tools : [];
}

export async function verifyOrPinLiveMcpCommand(
  commandOrArgs: string | string[],
  lockfilePath: string,
  timeoutMs = 15_000
): Promise<McpPinReport> {
  const tools = await probeStdioMcpTools(commandOrArgs, timeoutMs);
  return verifyOrPinMcpToolsFromList(tools, lockfilePath);
}

export async function verifyOrPinLiveMcpUrl(
  endpointUrl: string,
  lockfilePath: string,
  timeoutMs = 15_000
): Promise<McpPinReport> {
  const tools = await probeHttpMcpTools(endpointUrl, timeoutMs);
  return verifyOrPinMcpToolsFromList(tools, lockfilePath);
}
