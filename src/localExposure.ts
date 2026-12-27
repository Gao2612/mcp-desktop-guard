import path from "node:path";
import { FileContext } from "./types.js";

/** `127.0.0.1:`, `[::1]:`, or a variable that falls back to one of them, in front of a published port. */
const LOOPBACK_HOST = /^(?:127(?:\.\d{1,3}){3}|\[?::1\]?|\$\{\w+:?-(?:127(?:\.\d{1,3}){3}|\[?::1\]?)\})$/;
const EVERY_INTERFACE = /\b0\.0\.0\.0\b/g;

/** Development servers for web pages, with the subcommand that starts them. */
const PAGE_SERVERS: Record<string, RegExp> = {
  vite: /^(?!build\b|optimize\b)/,
  storybook: /^dev\b/,
  "start-storybook": /^/,
  astro: /^(?:dev|preview)\b/,
  next: /^dev\b/,
  nuxt: /^dev\b/,
  nuxi: /^dev\b/,
  ng: /^serve\b/,
  webpack: /^serve\b/,
  "webpack-dev-server": /^/,
  "vue-cli-service": /^serve\b/
};
const PAGE_SERVER_CONFIG = /^(?:vite|webpack|astro|nuxt|vue)\.config\.[\w.]*[jt]s$/i;

/**
 * Whether a bind to 0.0.0.0 on a line is one that MCP-008 is not about:
 * inside a container whose ports are published on this machine only, or by a
 * development server for web pages in a file that has nothing to do with MCP.
 * Whatever cannot be read for certain is not. Lines count from zero.
 */
export function isLocalBind(ctx: FileContext, line: number): boolean {
  if (ctx.language === "yaml" && locallyPublishedLines(ctx.lines).has(line)) return true;
  const servesPages = !mentionsMcp(ctx);
  if (servesPages && PAGE_SERVER_CONFIG.test(path.basename(ctx.relativePath))) return true;
  const commands = commandsOn(ctx, line);
  if (commands.length === 0) return false;
  const binding = commands.flatMap(splitCommand).filter((command) => command.match(EVERY_INTERFACE));
  return binding.length > 0 && binding.every((command) => runsContainerLocally(command) || (servesPages && startsPageServer(command)));
}

const mcpFiles = new WeakMap<FileContext, boolean>();

function mentionsMcp(ctx: FileContext): boolean {
  const known = mcpFiles.get(ctx) ?? (/mcp/i.test(ctx.content) || /mcp/i.test(ctx.relativePath));
  mcpFiles.set(ctx, known);
  return known;
}

/** The shell commands a line holds, each written out in full. */
function commandsOn(ctx: FileContext, line: number): string[] {
  const text = ctx.lines[line] ?? "";
  if (ctx.language === "json") {
    if (path.basename(ctx.relativePath).toLowerCase() !== "package.json") return [];
    return [...text.matchAll(/"(?:[^"\\]|\\.)*"\s*:\s*("(?:[^"\\]|\\.)*")/g)].flatMap(([, value]) => {
      try {
        return [String(JSON.parse(value))];
      } catch {
        return [];
      }
    });
  }
  if (ctx.language === "yaml") return [text.replace(/^\s*(?:-\s+)?(?:(?:command|run|script|entrypoint)\s*:\s*)?/, "").replace(/^(["'])(.*)\1\s*$/, "$2")];
  if (ctx.language !== "shell") return [];
  // A backslash at the end of a line continues the command.
  let first = line;
  while (first > 0 && line - first < 50 && /\\\s*$/.test(ctx.lines[first - 1])) first -= 1;
  let last = line;
  while (last + 1 < ctx.lines.length && last - line < 50 && /\\\s*$/.test(ctx.lines[last])) last += 1;
  return [ctx.lines.slice(first, last + 1).join(" ").replace(/\\\s/g, " ")];
}

function splitCommand(command: string): string[] {
  return command.split(/&&|\|\||[;&|]/).map((part) => part.trim());
}

function hasOpenQuote(command: string): boolean {
  return (command.match(/"/g) ?? []).length % 2 === 1 || (command.match(/'/g) ?? []).length % 2 === 1;
}

/** `vite --host 0.0.0.0`, also behind `npx`, `pnpm exec` or environment variables. */
function startsPageServer(command: string): boolean {
  if (hasOpenQuote(command) || /[`]|\$\(/.test(command)) return false;
  const words = command.split(/\s+/);
  const isWrapper = (word: string) => /^(?:[A-Za-z_]\w*=\S*|cross-env|npx|pnpx|bunx|-y|--yes|exec|dlx|pnpm|yarn|npm|bun|--)$/.test(word);
  const at = words.findIndex((word) => !isWrapper(word));
  const program = (words[at] ?? "").replace(/^(?:\.\/)?node_modules\/\.bin\//, "").replace(/@[\w.^~-]+$/, "");
  return Object.hasOwn(PAGE_SERVERS, program) && PAGE_SERVERS[program].test(words.slice(at + 1).join(" "));
}

/** `docker run -p 127.0.0.1:8000:8000 image --host 0.0.0.0`: every published port names this machine. */
function runsContainerLocally(command: string): boolean {
  const run = /^(?:sudo\s+|exec\s+)?(?:docker|podman)\s+(?:container\s+)?run\s+(.*)$/.exec(command);
  if (!run || hasOpenQuote(command) || /[`]|\$\(/.test(command)) return false;
  if (/(?:^|\s)(?:-[a-zA-Z]*P|--publish-all|--net(?:work)?(?:=|\s+)["']?(?:host|container))\b/.test(run[1])) return false;
  const published = [...run[1].matchAll(/(?:^|\s)(?:-[a-zA-Z]*p|--publish)(?:=|\s+|(?=[\d["'$]))(\S+)/g)].map((match) => match[1]);
  return published.length > 0 && published.every((port) => publishesOnLoopback(port.replace(/["']/g, "")));
}

/** `127.0.0.1:8000:8000`, as Docker writes a published port. */
function publishesOnLoopback(port: string): boolean {
  const host = /^(.+):[^:]*:[^:]+$/.exec(port.replace(/\$\{\w+:?-([^}]*)\}/g, (whole, fallback: string) => (/^\d+$/.test(fallback) ? fallback : whole)));
  return host !== null && LOOPBACK_HOST.test(host[1]);
}

interface Entry {
  key: string;
  value: string;
  /** Lines below the key that belong to it. */
  below: string[];
}

const localLines = new WeakMap<string[], Set<number>>();

/** Lines of the compose services that publish their ports on this machine only. */
function locallyPublishedLines(lines: string[]): Set<number> {
  const known = localLines.get(lines);
  if (known) return known;
  const local = new Set<number>();
  localLines.set(lines, local);
  const start = lines.findIndex((text) => /^services\s*:\s*(?:#.*)?$/.test(text));
  // Several documents in one file, or tabs, are left alone.
  if (start < 0 || lines.some((text, i) => (i > 0 && /^(?:---|\.\.\.)/.test(text)) || /^ *\t/.test(text))) return local;
  const first = lines.findIndex((text, i) => i > start && !isBlank(text));
  const depth = first < 0 ? 0 : indentOf(lines[first]);
  for (let from = first; depth > 0 && from < lines.length && (isBlank(lines[from]) || indentOf(lines[from]) > 0); ) {
    let to = from + 1;
    while (to < lines.length && (isBlank(lines[to]) || indentOf(lines[to]) > depth)) to += 1;
    if (isPublishedLocally(lines[from], lines.slice(from + 1, to))) for (let i = from; i < to; i++) local.add(i);
    from = to;
  }
  return local;
}

function isPublishedLocally(name: string, body: string[]): boolean {
  // `name: &anchor` can be used again with other ports.
  if (!/^\s*["']?[\w.-]+["']?\s*:\s*(?:#.*)?$/.test(name)) return false;
  const service = entriesOf(body);
  if (!service || service.some(({ key }) => key === "<<" || key === "extends")) return false;
  const network = service.find(({ key }) => key === "network_mode");
  if (network && !/^["']?(?:bridge|none)["']?$/.test(network.value)) return false;
  // A reverse proxy that reads labels publishes the service by itself.
  if (service.some(({ key, value, below }) => key === "labels" && /traefik|caddy/i.test([value, ...below].join("\n")))) return false;
  const ports = service.filter(({ key }) => key === "ports");
  const published = ports.length === 1 ? portsOf(ports[0]) : undefined;
  return published !== undefined && published.length > 0 && published.every(isLoopbackPort);
}

function isBlank(text: string): boolean {
  return /^\s*(?:#.*)?$/.test(text);
}

function indentOf(text: string): number {
  return text.length - text.trimStart().length;
}

function withoutComment(text: string): string {
  return text.replace(/(^|\s)#.*$/, "").trim();
}

/** The keys of a block mapping; undefined where it is written in a way this does not read. */
function entriesOf(lines: string[]): Entry[] | undefined {
  const written = lines.filter((text) => !isBlank(text));
  if (written.length === 0) return undefined;
  const depth = indentOf(written[0]);
  const entries: Entry[] = [];
  for (const text of written) {
    const at = indentOf(text);
    const isItem = /^\s*-(?:\s|$)/.test(text);
    const key = at === depth && !isItem ? /^\s*["']?([\w.<-]+)["']?\s*:(?:\s+(.*))?$/.exec(text) : null;
    if (key) entries.push({ key: key[1], value: withoutComment(key[2] ?? ""), below: [] });
    else if (entries.length === 0 || at < depth || (at === depth && !isItem)) return undefined;
    else entries[entries.length - 1].below.push(text);
  }
  return entries;
}

/** Each published port: a text such as `127.0.0.1:80:80`, or the fields of the long form. */
function portsOf({ value, below }: Entry): Array<string | Entry[]> | undefined {
  if (value !== "") {
    const list = /^\[([^[\]{}]*)\]$/.exec(value.replace(/\[::1\]/g, "::1"));
    if (!list || below.length > 0) return undefined;
    return list[1].split(",").map((item) => item.trim()).filter((item) => item !== "");
  }
  const ports: Array<string | string[]> = [];
  const depth = below.length > 0 ? indentOf(below[0]) : 0;
  for (const text of below) {
    const item = indentOf(text) === depth ? /^(\s*-\s+)(.*)$/.exec(text) : null;
    if (item) {
      const isField = /^\w+\s*:(?:\s|$)/.test(item[2]);
      ports.push(isField ? [" ".repeat(item[1].length) + item[2]] : withoutComment(item[2]));
    } else {
      const last = ports[ports.length - 1];
      if (!Array.isArray(last)) return undefined;
      last.push(text);
    }
  }
  const read = ports.map((port) => (typeof port === "string" ? port : entriesOf(port)));
  return read.every((port) => port !== undefined) ? read : undefined;
}

function isLoopbackPort(port: string | Entry[]): boolean {
  if (typeof port === "string") return publishesOnLoopback(port.replace(/^(["'])(.*)\1$/, "$2"));
  const host = port.find(({ key }) => key === "host_ip");
  return host !== undefined && LOOPBACK_HOST.test(host.value.replace(/^(["'])(.*)\1$/, "$2"));
}
