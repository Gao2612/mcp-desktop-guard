import ts from "typescript";
import { visitAst } from "./ast.js";
import { constantTexts } from "./constantCommand.js";
import { lookupBinding, resolveCallee, unwrap } from "./moduleCalls.js";
import { toStrictJson } from "./json5.js";
import { isObject, parseJsonObject, splitLines } from "./readSource.js";
import { describeLeak } from "./secretLeaks.js";
import { collectShellCalls } from "./shellCalls.js";
import { Hidden, storedRuns } from "./storedCode.js";
import { FileContext } from "./types.js";

const SHELL = String.raw`(?:sudo\s+(?:-\w+\s+){0,3})?(?:\/usr\/bin\/env\s+)?(?:\/\S{0,40}\/)?(?:ba|z|da|k|a)?sh(?:\.exe)?`;
const NETCAT = String.raw`(?:nc|ncat|netcat|nc\.traditional)`;
const FETCH = String.raw`(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)`;
const END = String.raw`(?=\s*(?:$|[;&|)"'\x60]))`;
/** A shell or interpreter at the end of a pipe that runs what it is sent. `python -c` and `-m json.tool` only read it. */
const RUNS_STDIN = String.raw`(?:${SHELL}(?![\w.-])(?!\s+-\w*c\b)|(?:sudo\s+)?(?:python[\d.]*|node|perl|ruby|php)(?:\s+-)?${END}|iex\b|invoke-expression\b)`;
const PIPES = String.raw`(?:[^\n|]{0,200}\|){0,3}`;
const PRIVATE_FILE = String.raw`(?:\.ssh\/id_\w+(?!\w*\.pub)|\.aws\/credentials|\.netrc|\.npmrc|\.pypirc|\.git-credentials|\.kube\/config|\.docker\/config\.json|\/etc\/shadow|application_default_credentials|\.ssh\/?(?=["'\s|]|$))`;

const NAMES_PRIVATE_FILE = new RegExp(PRIVATE_FILE);

const HOSTILE: Array<[pattern: RegExp, reason: string]> = [
  [
    new RegExp(String.raw`(?:sh|bash|zsh|ksh)\s+-i\b[^\n]{0,80}\/dev\/(?:tcp|udp)\/|\/dev\/(?:tcp|udp)\/[^\n]{0,120}(?:0?<&\d?|0>&1)[^\n]{0,20}(?:$|sh\b|["'])`, "i"),
    "gives a remote machine an interactive shell on this one"
  ],
  [
    new RegExp(String.raw`(?:^|[\s;&|("'\/\x60])${NETCAT}\s[^\n;|&]{0,200}(?:-\w*[ec]|--(?:sh-)?exec)[\s=]+["']?(?:\S{0,40}[\\/])?(?:(?:ba|z|da|k)?sh|cmd|powershell)\b`, "i"),
    "connects a shell to the network"
  ],
  [
    new RegExp(String.raw`(?:ba|z|da|k)?sh\s+-i\b[^\n|]{0,80}\|\s*(?:${NETCAT}|telnet|openssl\s+s_client)\b`, "i"),
    "gives a remote machine an interactive shell on this one"
  ],
  [/\bsocat\b[^\n]{0,300}\b(?:exec|system):["']?[^\s"',]{0,40}(?:sh|cmd|powershell)\b/i, "connects a shell to the network"],
  [
    /\b(?:python[\d.]*|perl|ruby|php|node|lua)\s+-\w*[cer]\w*\s[^\n]{0,600}(?:socket|fsockopen|TCPSocket|net\.connect)[^\n]{0,600}(?:dup2|\bpty\b|\/bin\/(?:ba)?sh|\bsh\s+-i\b)/i,
    "gives a remote machine an interactive shell on this one"
  ],
  [/Net\.Sockets\.TCPClient[^\n]{0,1500}\b(?:iex|invoke-expression)\b/i, "gives a remote machine an interactive shell on this one"],
  [
    new RegExp(String.raw`\bbase64\s[^\n|;]{0,200}?(?:-d|-D|--decode)\b[^\n|;]{0,200}\|${PIPES}\s*${RUNS_STDIN}`),
    "runs code it decodes first, which keeps the real command out of sight"
  ],
  [
    new RegExp(String.raw`\bxxd\s[^\n|;]{0,100}?-\w*r[^\n|;]{0,100}\|${PIPES}\s*${RUNS_STDIN}`),
    "runs code it decodes first, which keeps the real command out of sight"
  ],
  [
    new RegExp(String.raw`\b(?:eval|source|(?:ba|z|da|k)?sh\s+-\w*c)\s+["']?(?:\$\(|\x60)[^\n]{0,500}\bbase64\s+(?:-d|-D|--decode)\b`),
    "runs code it decodes first, which keeps the real command out of sight"
  ],
  [
    /\b(?:python[\d.]*|perl|ruby|php|node)\s+-\w*[cer]\w*\s[^\n]{0,300}\b(?:eval|exec|Function)\s*\([^\n]{0,300}(?:b64decode|base64|atob|fromhex|unhexlify)/i,
    "runs code it decodes first, which keeps the real command out of sight"
  ],
  [
    /\b(?:powershell|pwsh)(?:\.exe)?\s[^\n"]{0,300}-e(?:nc|ncodedcommand|c)?\s+["']?[A-Za-z0-9+/=]{16}/i,
    "runs encoded PowerShell, which keeps the real command out of sight"
  ],
  [
    new RegExp(String.raw`(?:^|[;&|(]|\$\()\s*(?:env|printenv|export\s+-p)\s*\|${PIPES}\s*(?:curl|wget|${NETCAT})\b`),
    "sends every environment variable over the network"
  ],
  [
    new RegExp(String.raw`\b(?:curl|wget)\s[^\n]{0,500}(?:\$\(\s*(?:env|printenv)\s*(?:\||\))|\x60\s*(?:env|printenv)\s*(?:\||\x60))`),
    "sends every environment variable over the network"
  ],
  [
    new RegExp(String.raw`\b(?:curl|wget)\s[^\n]{0,500}(?:-F|--form|-d|--data[\w-]*|-T|--upload-file|--post-file|--body-file)[\s=]*[^\n]{0,200}${PRIVATE_FILE}`),
    "sends a private key or stored password over the network"
  ],
  [
    new RegExp(String.raw`${PRIVATE_FILE}[^\n|;&]{0,80}\|${PIPES}\s*(?:curl|wget|${NETCAT})\b`),
    "sends a private key or stored password over the network"
  ]
];

const RUNS_DOWNLOAD = new RegExp(
  [
    String.raw`\b${FETCH}\s[^\n|;]{1,600}\|${PIPES}\s*${RUNS_STDIN}`,
    String.raw`(?:\b(?:eval|source|(?:ba|z|da|k|a)?sh(?:\s+-\w*c)?|python[\d.]*(?:\s+-c)?)|(?:^|[;&])\s*\.)\s+["']?(?:\$\(|\x60|<\()\s*${FETCH}\b`,
    String.raw`\b(?:iex|invoke-expression)\b[^\n]{0,200}\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b`,
    String.raw`\b(?:python[\d.]*|node|perl|ruby|php)\s+-\w*[cer]\w*\s[^\n]{0,300}\b(?:exec|eval)\s*\([^\n]{0,200}(?:urlopen|requests\.get|fetch)\s*\(`
  ].join("|"),
  "i"
);

export interface CommandText {
  /** Zero-based. */
  line: number;
  text: string;
}

/** Why a command is one that only an attack needs, or undefined. */
export function describeHostileCommand(text: string): string | undefined {
  const namesPrivateFile = NAMES_PRIVATE_FILE.test(text);
  const leak = describeUrlLeak(text);
  if (leak) return `sends ${leak}`;
  return HOSTILE.find(([pattern]) => (namesPrivateFile || !pattern.source.includes(PRIVATE_FILE)) && pattern.test(text))?.[1];
}

/** A well-known credential in the address or data of a `curl` to a host that is not its service. */
function describeUrlLeak(text: string): string | undefined {
  if (!/\b(?:curl|wget)\s/.test(text)) return undefined;
  const address = /\bhttps?:\/\/[^\s"'/?#$]+/i.exec(text)?.[0];
  if (!address) return undefined;
  const sent = text.replace(/(?:-H|--header|-u|--user|--oauth2-bearer)[\s=]*(?:"[^"]*"|'[^']*'|\S+)/g, " ");
  const variables = [...sent.matchAll(/\$\{?([A-Z][A-Z0-9_]+)/g)].map((match) => match[1]);
  return variables.length > 0 ? describeLeak(variables, address) : undefined;
}

/** Whether a command runs code straight from the network, with nothing to compare it against. */
export function runsDownloadedCode(text: string): boolean {
  return RUNS_DOWNLOAD.test(text);
}

/**
 * The commands a file runs: each line of a script, Dockerfile, workflow or
 * JSON file, and in code only what is handed to a shell. Comments and text
 * that is merely printed are left out.
 */
export function commandTexts(ctx: FileContext): CommandText[] {
  switch (ctx.language) {
    case "shell":
    case "dockerfile":
    case "yaml":
      return scriptCommands(ctx.lines);
    case "json":
      return jsonCommands(ctx);
    case "python":
      return (ctx.pythonAstHits ?? [])
        .filter((hit) => hit.kind === "shell")
        .map((hit) => ({ line: hit.line - 1, text: hit.command ?? ctx.lines[hit.line - 1] ?? "" }));
    case "javascript":
    case "typescript":
      return ctx.ast ? shellCallTexts(ctx.ast) : [];
    case "go":
      return ctx.lines.flatMap((text, line) => (/\bexec\.Command(?:Context)?\(/.test(text) ? [{ line, text }] : []));
    default:
      return [];
  }
}

function scriptCommands(lines: string[]): CommandText[] {
  return joinedLines(lines).map(({ line, text }) => ({
    line,
    text: /^\s*(?:-\s+(?:run:\s*)?|RUN\s+)?(?:echo|printf|print|log\w*|info|warn\w*|die|error|usage|fail)\s/.test(text)
      ? text.replace(/"(?:[^"\\]|\\.)*"|'[^']*'/g, '""')
      : text
  }));
}

/** The lines of a script without its comments; a command that goes on over several lines is one. */
function joinedLines(lines: string[]): CommandText[] {
  const commands: CommandText[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = i;
    if (/^\s*#/.test(lines[i])) continue;
    const pieces = [lines[i]];
    // A backslash at the end of a line continues the command.
    while (lines[i].trimEnd().endsWith("\\") && i + 1 < lines.length && pieces.length < 500) pieces.push(lines[++i]);
    commands.push({ line, text: pieces.map((piece, at) => (at < pieces.length - 1 ? `${piece.trimEnd().slice(0, -1)} ` : piece)).join("") });
  }
  return commands;
}

const STORES = /\b(?:curl|wget|iwr|irm|invoke-(?:webrequest|restmethod)|base64|base32|xxd|openssl)\b|^\s*ADD\s/im;

/** Lines that run a file which these commands downloaded or decoded before, unchecked. In code that is storedRunsInCode.ts. */
export function hiddenFileRuns(ctx: FileContext): { line: number; how: Hidden; isUnheeded?: boolean }[] {
  if (!STORES.test(ctx.content)) return [];
  switch (ctx.language) {
    case "shell":
    case "dockerfile":
    case "yaml": {
      const commands = joinedLines(ctx.lines);
      // Docker and hosted runners stop at the first command that fails; a script has to ask for it.
      const stops = ctx.language !== "shell" || /^\s*set\s+(?:-\w+\s+)*(?:-\w*e|-o\s+errexit)|^#!.*\s-\w*e/m.test(ctx.content);
      return storedRuns(commands.map(({ text }) => text), stops).map(({ at, ...run }) => ({ line: commands[at].line, ...run }));
    }
    case "json":
      return ctx.lines.flatMap((source, line) =>
        STORES.test(source) ? [...source.matchAll(/"((?:[^"\\]|\\.)*)"/g)].flatMap(([, text]) => hiddenRunsIn(text.replace(/\\(["\\/])/g, "$1")).map((how) => ({ line, how }))) : []
      );
    default:
      return [];
  }
}

/** The same within one command line. */
export function hiddenRunsIn(text: string): Hidden[] {
  return STORES.test(text) ? storedRuns([text], false).map(({ how }) => how) : [];
}


function jsonCommands(ctx: FileContext): CommandText[] {
  if (/\.json5$/i.test(ctx.relativePath)) return jsonCommands(asStrictJson(ctx));
  const commands = ctx.lines.map((text, line) => ({ line, text: text.replace(/\\(["\\/])/g, "$1") }));
  // An MCP server's program and arguments are separate strings.
  if (!/"command"/.test(ctx.content)) return commands;
  const pending: unknown[] = [parseJsonObject(ctx.content)];
  for (let next = pending.pop(); next !== undefined || pending.length > 0; next = pending.pop()) {
    if (Array.isArray(next)) pending.push(...next);
    if (!isObject(next)) continue;
    if (typeof next.command === "string" && Array.isArray(next.args)) {
      const program = JSON.stringify(next.command);
      const line = ctx.lines.findIndex((text) => text.includes('"command"') && text.includes(program));
      const args = next.args.filter((arg): arg is string => typeof arg === "string");
      const alone = args.some((arg) => runsDownloadedCode(arg) || describeHostileCommand(arg) !== undefined);
      if (!alone) commands.push({ line: Math.max(line, 0), text: [next.command, ...args].join(" ") });
    }
    pending.push(...Object.values(next).filter((value) => value !== undefined && value !== null));
  }
  return commands;
}

/** A JSON5 file without its comments, its keys quoted, and its lines where they were. */
function asStrictJson(ctx: FileContext): FileContext {
  const content = toStrictJson(ctx.content);
  return { ...ctx, relativePath: ctx.relativePath.slice(0, -1), content, lines: splitLines(content, "json") };
}

/** Scripts of a package.json that npm runs by itself when the package is installed or packed. */
export function installHookCommands(ctx: FileContext): CommandText[] {
  const scripts = parseJsonObject(ctx.content)?.scripts;
  if (!isObject(scripts)) return [];
  return Object.entries(scripts).flatMap(([name, text]) => {
    if (typeof text !== "string" || !/^(?:(?:pre|post)?(?:install|prepare|pack|publish)|prepublishOnly)$/.test(name)) return [];
    const line = ctx.lines.findIndex((source) => source.includes(`"${name}"`));
    return [{ line: Math.max(line, 0), text }];
  });
}

function shellCallTexts(ast: ts.SourceFile): CommandText[] {
  return collectShellCalls(ast).map(({ call, command }) => ({
    line: ast.getLineAndCharacterOfPosition(call.getStart(ast)).line,
    text: command.map((part) => constantTexts(ast, part)?.join("\n") ?? part.getText(ast)).join(" ")
  }));
}

const STARTS_SHELL = /^(?:.*[\\/])?(?:(?:ba|z|da|k)?sh|cmd|powershell|pwsh)(?:\.exe)?$/i;

/** `socket.pipe(shell.stdin)`, where the shell is a child process and the file opens network sockets. */
export function collectSocketShells(ast: ts.SourceFile): ts.CallExpression[] {
  if (!/\.stdin\b/.test(ast.text)) return [];
  const pipes: ts.CallExpression[] = [];
  let opensSocket = false;
  visitAst(ast, (node) => {
    if (ts.isNewExpression(node) && /(?:^|\.)Socket$/.test(node.expression.getText(ast))) opensSocket = true;
    if (!ts.isCallExpression(node)) return;
    if (/^(?:net|tls|unresolved\.(?:net|tls))\.(?:connect|createConnection|createServer|Socket)$/.test(resolveCallee(ast, node) ?? "")) opensSocket = true;
    const [target] = node.arguments;
    if (!target || !ts.isPropertyAccessExpression(node.expression) || node.expression.name.text !== "pipe") return;
    const stdin = unwrap(target);
    if (!ts.isPropertyAccessExpression(stdin) || stdin.name.text !== "stdin" || !ts.isIdentifier(stdin.expression)) return;
    const binding = lookupBinding(stdin.expression, stdin.expression.text);
    const started = binding && binding !== "parameter" && binding.initializer ? unwrap(binding.initializer) : undefined;
    if (!started || !ts.isCallExpression(started) || started.arguments.length === 0) return;
    if (!/(?:^|\.)(?:spawn|exec|execFile)$/.test(resolveCallee(ast, started) ?? "")) return;
    if (constantTexts(ast, started.arguments[0])?.some((name) => STARTS_SHELL.test(name))) pipes.push(node);
  });
  return opensSocket ? pipes : [];
}
