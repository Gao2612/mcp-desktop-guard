import ts from "typescript";
import { visitAst } from "./ast.js";

export function lineOf(ast: ts.SourceFile, node: ts.Node): number {
  return ast.getLineAndCharacterOfPosition(node.getStart(ast)).line;
}

/** Broken code can parse into anything, so only a clean parse may clear a text match. */
export function parsedCleanly(ast: ts.SourceFile): boolean {
  const { parseDiagnostics } = ast as ts.SourceFile & { parseDiagnostics?: readonly unknown[] };
  return parseDiagnostics !== undefined && parseDiagnostics.length === 0;
}

interface NamesByLine {
  declared: Set<string>;
  called: Set<string>;
}
const namesByLine = new WeakMap<ts.SourceFile, NamesByLine>();

function collectNamesByLine(ast: ts.SourceFile): NamesByLine {
  const known = namesByLine.get(ast);
  if (known) return known;
  const names: NamesByLine = { declared: new Set(), called: new Set() };
  visitAst(ast, (node) => {
    if (ts.isMethodDeclaration(node) || ts.isMethodSignature(node) || ts.isFunctionDeclaration(node)) {
      if (node.name && ts.isIdentifier(node.name)) names.declared.add(`${lineOf(ast, node.name)}:${node.name.text}`);
    } else if (ts.isCallExpression(node)) {
      const callee = ts.isPropertyAccessExpression(node.expression) ? node.expression.name : node.expression;
      if (ts.isIdentifier(callee)) names.called.add(`${lineOf(ast, callee)}:${callee.text}`);
    }
  });
  namesByLine.set(ast, names);
  return names;
}

/**
 * Whether a (0-based) line declares a method, method signature or function with
 * one of these names and calls none of them.
 */
export function onlyDeclaresOnLine(ast: ts.SourceFile | undefined, line: number, names: readonly string[]): boolean {
  if (!ast || !parsedCleanly(ast)) return false;
  const { declared, called } = collectNamesByLine(ast);
  return names.some((name) => declared.has(`${line}:${name}`)) && !names.some((name) => called.has(`${line}:${name}`));
}

/**
 * Whether every `.listen(...)` on a (0-based) line subscribes to an event, as in
 * `hub.events().listen(NAME, (event) => ...)`, rather than opening a port. The
 * receiver must be an event accessor call, the callback must take the event,
 * and nothing about the first argument may suggest a port.
 */
export function onlySubscribesToEvents(ast: ts.SourceFile | undefined, line: number): boolean {
  if (!ast || !parsedCleanly(ast)) return false;
  const listens: ts.CallExpression[] = [];
  visitAst(ast, (node) => {
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === "listen" &&
      lineOf(ast, node.expression.name) === line
    )
      listens.push(node);
  });
  return listens.length > 0 && listens.every((call) => isEventSubscription(ast, call));
}

function isEventSubscription(ast: ts.SourceFile, call: ts.CallExpression): boolean {
  const receiver = (call.expression as ts.PropertyAccessExpression).expression;
  if (!ts.isCallExpression(receiver) || receiver.arguments.length > 0) return false;
  const accessor = ts.isPropertyAccessExpression(receiver.expression) ? receiver.expression.name : receiver.expression;
  if (!ts.isIdentifier(accessor) || !/^(?:events|eventBus|getCurrent(?:Window|Webview|WebviewWindow))$/.test(accessor.text))
    return false;
  const [topic, handler] = call.arguments;
  if (!topic || !handler || !(ts.isArrowFunction(handler) || ts.isFunctionExpression(handler))) return false;
  if (handler.parameters.length === 0 || ts.isNumericLiteral(topic) || /port/i.test(topic.getText(ast))) return false;
  return !ts.isIdentifier(topic) || !isAssignedNumber(ast, topic.text);
}

function isAssignedNumber(ast: ts.SourceFile, name: string): boolean {
  let numeric = false;
  visitAst(ast, (node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.name.text === name && node.initializer)
      numeric ||= /^\d|^(?:Number|parseInt)\b|process\.env/.test(node.initializer.getText(ast));
  });
  return numeric;
}
