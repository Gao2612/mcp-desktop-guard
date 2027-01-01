import ts from "typescript";
import { visitAst } from "./ast.js";
import { unwrap } from "./moduleCalls.js";
import { calledName } from "./oauthState.js";
import { FileContext } from "./types.js";

/**
 * Command-line options that let a server listen on every interface by default,
 * such as `program.option("--host <host>", "address", "0.0.0.0")`.
 * `pythonHosts.ts` is the same for Python.
 */

const HOST_OPTION = /^(?:(?:server|bind|listen|http|sse|mcp)-?)?(?:host(?:name)?|bind|listen|address|addr|ip)$/i;
const OPEN_ADDRESS = /^(?:0\.0\.0\.0|::|\[::\])$/;
/** What a description of an option has beside its default. */
const OPTION_KEYS = /^(?:type|describe|description|short|alias|demandOption|valueHint|char|env)$/;
/** The same in text, for Python that does not parse or where there is no Python to parse it. */
const OPEN_PYTHON = /["']--(?:host|hostname|bind|listen)["'](?:[^"'()\n]|["']-\w["']){0,80}\bdefault\s*=\s*["'](?:0\.0\.0\.0|::)["']|\bOption\(\s*["'](?:0\.0\.0\.0|::)["']\s*,\s*["']--(?:host|hostname|bind|listen)["']/;
const OPEN_GO = /\.String(?:Var)?P?\(\s*(?:&[\w.]+\s*,\s*)?"(?:host|hostname|bind|listen|address|addr|ip|(?:server|bind|listen|http)-(?:host|address|addr))"\s*,\s*(?:"\w?"\s*,\s*)?"(?:0\.0\.0\.0(?::\d+)?|::|\[::\](?::\d+)?)"/;
/** A program that asks the address instead of listening there. */
const ASKS = /(?:https?:\/\/|\b(?:connect|create_connection|createConnection)\()[\s"'+,$%{(]{0,12}[\w.]{0,60}(?:host|address|addr|ip)\b/i;
const SERVES = /\b(?:uvicorn|hypercorn|gunicorn|waitress|listen|serve|serve_forever|createServer|create_server|start_server|HTTPServer|ListenAndServe|FastMCP)\b|\.run\(/;

/** The lines, from one, with a default of `--host` or the like that is every interface. */
export function openHostOptions(ctx: FileContext): number[] {
  const lines = optionLines(ctx);
  if (lines.length === 0 || SERVES.test(ctx.content)) return lines;
  // With only `--ip` or `--address` to go by, nothing says that somebody listens there.
  return ASKS.test(ctx.content) || !/host|bind|listen/i.test(ctx.content) ? [] : lines;
}

function optionLines(ctx: FileContext): number[] {
  if (ctx.pythonAstHits) return ctx.pythonAstHits.filter((hit) => hit.kind === "open-option").map((hit) => hit.line);
  const inText = ctx.language === "python" ? OPEN_PYTHON : ctx.language === "go" ? OPEN_GO : undefined;
  if (inText) return ctx.lines.flatMap((line, index) => (inText.test(line) && !/^\s*(?:#|\/\/)/.test(line) ? [index + 1] : []));
  const { ast } = ctx;
  if (!ast || !/0\.0\.0\.0|["'`](?:::|\[::\])["'`]/.test(ctx.content)) return [];
  const found: ts.Node[] = [];
  visitAst(ast, (node) => {
    if (ts.isCallExpression(node)) found.push(...openInCall(ast, node));
    // parseArgs({ options: { host: { type: "string", default: "0.0.0.0" } } })
    else if (ts.isPropertyAssignment(node) && HOST_OPTION.test(nameOf(node))) {
      const value = unwrap(node.initializer);
      const option = ts.isObjectLiteralExpression(value) ? value : ts.isCallExpression(value) && /^(?:Flags|flags)\.\w+$/.test(value.expression.getText(ast)) ? value.arguments[0] : undefined;
      if (option && ts.isObjectLiteralExpression(option) && option.properties.some((item) => OPTION_KEYS.test(nameOf(item)))) found.push(...openDefault(ast, option));
    }
  });
  return found.map((node) => ast.getLineAndCharacterOfPosition(node.getStart(ast)).line + 1);
}

function openInCall(ast: ts.SourceFile, call: ts.CallExpression): ts.Node[] {
  const name = calledName(call);
  const [first, ...rest] = call.arguments;
  if (!first) return [];
  // new Option("--host <host>", "address").default("0.0.0.0")
  if (name === "default" && ts.isPropertyAccessExpression(call.expression)) {
    const option = madeOption(call.expression.expression);
    if (option !== undefined && isHostFlag(option)) return isOpen(ast, first) ? [first] : [];
    // yargs.default("host", "0.0.0.0")
    return ts.isStringLiteralLike(first) && HOST_OPTION.test(first.text) ? rest.slice(0, 1).filter((value) => isOpen(ast, value)) : [];
  }
  if (!ts.isStringLiteralLike(first) || !/^(?:option|requiredOption|opt)$/.test(name) || !(isHostFlag(first.text) || HOST_OPTION.test(first.text))) return [];
  // The second argument describes the option if it is a text.
  return rest.flatMap((value, index) => (ts.isObjectLiteralExpression(value) ? openDefault(ast, value) : index > 0 && isOpen(ast, value) ? [value] : []));
}

/** The flags of `new Option("--host <host>")`, also with methods called on it. */
function madeOption(expr: ts.Expression): string | undefined {
  const inner = unwrap(expr);
  if (ts.isCallExpression(inner) && ts.isPropertyAccessExpression(inner.expression)) return madeOption(inner.expression.expression);
  const flags = ts.isNewExpression(inner) && /Option$/.test(inner.expression.getText()) ? inner.arguments?.[0] : undefined;
  return flags && ts.isStringLiteralLike(flags) ? flags.text : undefined;
}

const isHostFlag = (flags: string): boolean => HOST_OPTION.test(/--([\w-]+)/.exec(flags)?.[1] ?? "");

function openDefault(ast: ts.SourceFile, option: ts.ObjectLiteralExpression): ts.Node[] {
  return option.properties.flatMap((item) => (ts.isPropertyAssignment(item) && /^default(?:Value)?$/.test(nameOf(item)) && isOpen(ast, item.initializer) ? [item.initializer] : []));
}

const openConstants = new WeakMap<ts.SourceFile, Set<string>>();

function isOpen(ast: ts.SourceFile, value: ts.Expression): boolean {
  const inner = unwrap(value);
  if (ts.isStringLiteralLike(inner)) return OPEN_ADDRESS.test(inner.text);
  if (!ts.isIdentifier(inner)) return false;
  let constants = openConstants.get(ast);
  if (!constants) openConstants.set(ast, (constants = new Set(constantsIn(ast))));
  return constants.has(inner.text);
}

/** The names of `const EVERYWHERE = "0.0.0.0"` and the like at the top of a file. */
function constantsIn(ast: ts.SourceFile): string[] {
  return ast.statements
    .filter(ts.isVariableStatement)
    .filter(({ declarationList }) => (declarationList.flags & ts.NodeFlags.Const) !== 0)
    .flatMap(({ declarationList }) => [...declarationList.declarations])
    .flatMap(({ name, initializer }) => {
      const value = initializer && unwrap(initializer);
      return ts.isIdentifier(name) && value && ts.isStringLiteralLike(value) && OPEN_ADDRESS.test(value.text) ? [name.text] : [];
    });
}

export function nameOf(item: ts.ObjectLiteralElementLike): string {
  return item.name && (ts.isIdentifier(item.name) || ts.isStringLiteralLike(item.name)) ? item.name.text : "";
}
