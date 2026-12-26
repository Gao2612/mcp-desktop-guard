import ts from "typescript";
import { visitAst } from "./ast.js";
import { lineOf, parsedCleanly } from "./astQueries.js";

/**
 * Whether a command written out in full in the source takes nothing from
 * outside. Shell variables, command substitution, a bare interpreter (it reads
 * its program from stdin) and commands that fetch or decode code all still
 * depend on something the source does not show.
 */
export function isSelfContainedCommand(command: string): boolean {
  if (/[$`]|%[^%\s]+%|![^!\s]+!/.test(command)) return false;
  if (/\b(?:curl|wget|iwr|irm|iex|invoke-(?:webrequest|restmethod|expression)|bitsadmin|certutil|mshta|base64|eval)\b/i.test(command))
    return false;
  if (/\s-e(?:c|nc\w*)?\s/i.test(command)) return false;
  const interpreter = /(?:^|[|&;(]\s*)(?:\S*[\\/])?(?:(?:ba|z|da|k|c|fi)?sh|cmd|powershell|pwsh|python[\d.]*|node|perl|ruby|php|osascript)(?:\.exe)?(?:\s+-\w*)*\s*(?:$|[|&;<)])/i;
  return command.trim() !== "" && !interpreter.test(command);
}

/** Options that cannot change which program runs or what it is told to do. */
const NEUTRAL_OPTIONS = new Set(["encoding", "timeout", "maxBuffer", "windowsHide", "killSignal"]);

/** How often each name is bound anywhere in a file, and the initializer of each `const`. */
interface Bindings {
  count: Map<string, number>;
  consts: Map<string, ts.Expression>;
}
const bindingsByFile = new WeakMap<ts.SourceFile, Bindings>();

function collectBindings(ast: ts.SourceFile): Bindings {
  const known = bindingsByFile.get(ast);
  if (known) return known;
  const bindings: Bindings = { count: new Map(), consts: new Map() };
  visitAst(ast, (node) => {
    const name = (node as { name?: ts.Node }).name;
    const binds =
      ts.isVariableDeclaration(node) ||
      ts.isParameter(node) ||
      ts.isBindingElement(node) ||
      ts.isFunctionDeclaration(node) ||
      ts.isFunctionExpression(node) ||
      ts.isClassLike(node) ||
      ts.isImportClause(node) ||
      ts.isImportSpecifier(node) ||
      ts.isNamespaceImport(node);
    if (!binds || !name || !ts.isIdentifier(name)) return;
    bindings.count.set(name.text, (bindings.count.get(name.text) ?? 0) + 1);
    if (ts.isVariableDeclaration(node) && node.initializer && node.parent.flags & ts.NodeFlags.Const)
      bindings.consts.set(name.text, node.initializer);
  });
  bindingsByFile.set(ast, bindings);
  return bindings;
}

/** The text of a string literal, a concatenation of them, or a `const` bound once to either. */
function constantString(ast: ts.SourceFile, expr: ts.Expression, follow = true): string | undefined {
  if (ts.isStringLiteralLike(expr)) return expr.text;
  if (ts.isParenthesizedExpression(expr)) return constantString(ast, expr.expression, follow);
  if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const left = constantString(ast, expr.left, follow);
    const right = left === undefined ? undefined : constantString(ast, expr.right, follow);
    return right === undefined ? undefined : `${left}${right}`;
  }
  if (follow && ts.isIdentifier(expr)) {
    const { count, consts } = collectBindings(ast);
    const initializer = consts.get(expr.text);
    if (initializer && count.get(expr.text) === 1) return constantString(ast, initializer, false);
  }
  return undefined;
}

function isLiteral(expr: ts.Expression): boolean {
  return (
    ts.isStringLiteralLike(expr) ||
    ts.isNumericLiteral(expr) ||
    [ts.SyntaxKind.TrueKeyword, ts.SyntaxKind.FalseKeyword, ts.SyntaxKind.NullKeyword].includes(expr.kind) ||
    (ts.isArrayLiteralExpression(expr) && expr.elements.every(isLiteral))
  );
}

/** Working directory, environment, shell and stdin can all steer a fixed command. */
function areFixedOptions(expr: ts.Expression): boolean {
  return (
    ts.isObjectLiteralExpression(expr) &&
    expr.properties.every((p) => {
      if (!p.name || !(ts.isIdentifier(p.name) || ts.isStringLiteral(p.name))) return false;
      return NEUTRAL_OPTIONS.has(p.name.text) || (ts.isPropertyAssignment(p) && isLiteral(p.initializer));
    })
  );
}

/** Whether an exec/execSync/spawn/spawnSync call runs a command that is fixed in the source. */
export function runsConstantCommand(ast: ts.SourceFile | undefined, call: ts.CallExpression): boolean {
  if (!ast || !parsedCleanly(ast)) return false;
  const [first, ...rest] = call.arguments;
  let command = first && constantString(ast, first);
  if (command === undefined) return false;
  for (const arg of rest) {
    if (ts.isArrayLiteralExpression(arg)) {
      const words = arg.elements.map((element) => constantString(ast, element));
      if (words.includes(undefined)) return false;
      command = [command, ...words].join(" ");
    } else if (!areFixedOptions(arg) && !ts.isArrowFunction(arg) && !ts.isFunctionExpression(arg)) {
      return false;
    }
  }
  return isSelfContainedCommand(command);
}

const EXEC_NAMES = new Set(["exec", "execSync"]);

/** Whether every exec/execSync call on a (0-based) line, of which there is one or more, is constant. */
export function onlyConstantExecOnLine(ast: ts.SourceFile | undefined, line: number): boolean {
  if (!ast || !parsedCleanly(ast)) return false;
  const calls: ts.CallExpression[] = [];
  visitAst(ast, (node) => {
    if (!ts.isCallExpression(node)) return;
    const callee = ts.isPropertyAccessExpression(node.expression) ? node.expression.name : node.expression;
    if (ts.isIdentifier(callee) && EXEC_NAMES.has(callee.text) && lineOf(ast, callee) === line) calls.push(node);
  });
  return calls.length > 0 && calls.every((call) => runsConstantCommand(ast, call));
}
