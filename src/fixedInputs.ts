import ts from "typescript";
import { visitAst } from "./ast.js";
import { constantTexts } from "./constantCommand.js";
import { lookupBinding, resolveCallee, unwrap } from "./moduleCalls.js";

const PATH_FUNCTION = /^(?:unresolved\.)?(?:(?:path(?:\.(?:posix|win32))?\.)?(?:join|resolve|dirname|normalize)|(?:url\.)?fileURLToPath|(?:electron\.)?app\.getPath)$/;
const FIXED_PLACE = /^(?:unresolved\.)?(?:(?:os\.)?(?:homedir|tmpdir)|process\.cwd|(?:electron\.)?app\.getAppPath)$/;

/**
 * Whether a path is settled by the source and the machine: literals, the
 * file's own location, the home, temporary and working directories, and
 * `const` names bound to these. Nobody who calls the program can steer it.
 */
export function isFixedPath(ast: ts.SourceFile, expr: ts.Expression, depth = 0): boolean {
  if (depth > 8) return false;
  const fixed = (part: ts.Expression) => isFixedPath(ast, part, depth + 1);
  const inner = unwrap(expr);
  if (constantTexts(ast, inner)) return true;
  if (ts.isIdentifier(inner)) {
    const binding = lookupBinding(inner, inner.text);
    if (binding === undefined) return /^__(?:dirname|filename)$/.test(inner.text);
    if (binding === "parameter" || !binding.initializer || !ts.isIdentifier(binding.name)) return false;
    return (binding.parent.flags & ts.NodeFlags.Const) !== 0 && fixed(binding.initializer);
  }
  if (ts.isPropertyAccessExpression(inner)) return /^import\.meta\.(?:url|dirname|filename)$/.test(inner.getText(ast));
  if (ts.isTemplateExpression(inner)) return inner.templateSpans.every((span) => fixed(span.expression));
  if (ts.isBinaryExpression(inner)) return inner.operatorToken.kind === ts.SyntaxKind.PlusToken && fixed(inner.left) && fixed(inner.right);
  if (ts.isNewExpression(inner)) return inner.expression.getText(ast) === "URL" && (inner.arguments ?? []).every(fixed);
  if (!ts.isCallExpression(inner)) return false;
  const callee = resolveCallee(ast, inner) ?? inner.expression.getText(ast);
  if (FIXED_PLACE.test(callee)) return inner.arguments.length === 0;
  return PATH_FUNCTION.test(callee) && inner.arguments.length > 0 && inner.arguments.every(fixed);
}

/** Whether every `fs` call that is written on a line takes a fixed path. Lines count from zero. */
export function usesFixedPaths(ast: ts.SourceFile | undefined, line: number): boolean {
  if (!ast) return false;
  const calls = callsOnLine(ast, line).filter((call) => /\b(?:fs|fsPromises)\.\w+$/.test(call.expression.getText(ast)));
  return calls.length > 0 && calls.every((call) => call.arguments !== undefined && call.arguments.length > 0 && isFixedPath(ast, call.arguments[0]));
}

/** Whether every `eval` and `new Function` that is written on a line runs code that is written out and calls nothing. */
export function evaluatesInertCode(ast: ts.SourceFile | undefined, line: number): boolean {
  if (!ast) return false;
  const calls = callsOnLine(ast, line).filter((call) => /^(?:eval|Function)$/.test(call.expression.getText(ast)));
  return calls.length > 0 && calls.every((call) => runsInertCode(ast, call));
}

export function runsInertCode(ast: ts.SourceFile, call: ts.CallExpression | ts.NewExpression): boolean {
  return (call.arguments ?? []).every((arg) => constantTexts(ast, arg)?.every(isInert) === true);
}

type AnyCall = ts.CallExpression | ts.NewExpression;
const callsByLine = new WeakMap<ts.SourceFile, Map<number, AnyCall[]>>();

/** Calls by the line their arguments open on, which is where a text pattern sees them. */
export function callsOnLine(ast: ts.SourceFile, line: number): AnyCall[] {
  let known = callsByLine.get(ast);
  if (!known) {
    known = new Map();
    const byLine = known;
    visitAst(ast, (node) => {
      if (!ts.isCallExpression(node) && !ts.isNewExpression(node)) return;
      const at = ast.getLineAndCharacterOfPosition(node.expression.end).line;
      const others = byLine.get(at);
      if (others) others.push(node);
      else byLine.set(at, [node]);
    });
    callsByLine.set(ast, known);
  }
  return known.get(line) ?? [];
}

/** Code that only reads and returns: `return this`, a literal, an empty function. */
function isInert(code: string): boolean {
  if (code.length > 200) return false;
  const parsed = ts.createSourceFile("inline.js", code, ts.ScriptTarget.Latest, false, ts.ScriptKind.JS);
  let inert = true;
  visitAst(parsed, (node) => {
    if (!INERT_NODES.has(node.kind)) inert = false;
  });
  return inert;
}

const INERT_NODES = new Set([
  ts.SyntaxKind.SourceFile,
  ts.SyntaxKind.EndOfFileToken,
  ts.SyntaxKind.ExpressionStatement,
  ts.SyntaxKind.ReturnStatement,
  ts.SyntaxKind.EmptyStatement,
  ts.SyntaxKind.ParenthesizedExpression,
  ts.SyntaxKind.Identifier,
  ts.SyntaxKind.ThisKeyword,
  ts.SyntaxKind.StringLiteral,
  ts.SyntaxKind.NumericLiteral,
  ts.SyntaxKind.TrueKeyword,
  ts.SyntaxKind.FalseKeyword,
  ts.SyntaxKind.NullKeyword,
  ts.SyntaxKind.ArrowFunction,
  ts.SyntaxKind.EqualsGreaterThanToken,
  ts.SyntaxKind.AsyncKeyword,
  ts.SyntaxKind.Block
]);
