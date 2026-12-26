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
