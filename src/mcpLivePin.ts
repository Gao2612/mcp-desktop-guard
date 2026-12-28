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

/** More pages of tools than any real server has. */
const MAX_PAGES = 100;

const listRequest = (id: number, cursor?: string) => ({ jsonrpc: "2.0", id, method: "tools/list", params: cursor === undefined ? {} : { cursor } });

/** Reads one answer to `tools/list`. A refusal or an answer without a list is not a server without tools. */
function readToolsPage(message: Record<string, unknown>): { tools: McpToolDefinition[]; nextCursor?: string } {
  const error = message.error as { message?: unknown } | null | undefined;
  if (error) throw new Error(`MCP server refused tools/list: ${String(error.message ?? "no reason given").slice(0, 200)}`);
  const result = message.result as { tools?: unknown; nextCursor?: unknown } | null | undefined;
  if (!Array.isArray(result?.tools)) throw new Error("MCP server answered tools/list without a list of tools.");
  const nextCursor = typeof result.nextCursor === "string" && result.nextCursor !== "" ? result.nextCursor : undefined;
  return { tools: result.tools as McpToolDefinition[], nextCursor };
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
    let page = 1;
    const collected: McpToolDefinition[] = [];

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
          child.stdin.write(`${initialized}\n${JSON.stringify(listRequest(page + 1))}\n`);
        } else if (msg.id === page + 1 && initAck) {
          try {
            const { tools, nextCursor } = readToolsPage(msg);
            collected.push(...tools);
            if (nextCursor === undefined) return finish(undefined, collected);
            if (++page > MAX_PAGES) return finish(new Error(`MCP server lists more than ${MAX_PAGES} pages of tools.`));
            child.stdin.write(`${JSON.stringify(listRequest(page + 1, nextCursor))}\n`);
          } catch (error) {
            return finish(error as Error);
          }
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

interface RpcRequest {
  jsonrpc: string;
  id: number;
  method: string;
  params: object;
}

interface RpcAnswer {
  message: Record<string, unknown>;
  /** Given by servers that keep a session; they turn away requests without it. */
  session?: string;
}

/** The answer to a request, from a JSON body or from an event stream that may carry other messages first. */
function readAnswer(body: string, id: number): Record<string, unknown> {
  const text = body.trim();
  if (text === "") return {};
  if (!/^(?:data|event|id|retry)?:/m.test(text) || text.startsWith("{")) return JSON.parse(text) as Record<string, unknown>;
  const messages = text
    .split(/\r?\n\r?\n/)
    .map((event) => event.split(/\r?\n/).filter((line) => line.startsWith("data:")).map((line) => line.slice(5).trim()).join("\n"))
    .filter((data) => data !== "")
    .map((data) => JSON.parse(data) as Record<string, unknown>);
  return messages.find((message) => message.id === id) ?? {};
}

function postJsonRpc(endpoint: URL, body: RpcRequest, timeoutMs: number, session?: string): Promise<RpcAnswer> {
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
          "Content-Length": Buffer.byteLength(payload),
          ...(session !== undefined && { "Mcp-Session-Id": session })
        }
      },
      (res) => {
        let data = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => (data += chunk));
        res.on("end", () => {
          try {
            const given = res.headers["mcp-session-id"];
            resolve({ message: readAnswer(data, body.id), session: typeof given === "string" ? given : session });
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

  const { session } = await postJsonRpc(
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

  const collected: McpToolDefinition[] = [];
  let cursor: string | undefined;
  for (let page = 1; page <= MAX_PAGES; page++) {
    const { message } = await postJsonRpc(parsed, listRequest(page + 1, cursor), timeoutMs, session);
    const { tools, nextCursor } = readToolsPage(message);
    collected.push(...tools);
    if (nextCursor === undefined) return collected;
    cursor = nextCursor;
  }
  throw new Error(`MCP server lists more than ${MAX_PAGES} pages of tools.`);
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
