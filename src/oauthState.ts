import ts from "typescript";
import { visitAst } from "./ast.js";
import { unwrap } from "./moduleCalls.js";

const STATE_SOURCE = /^(?:\w+\.)*(?:searchParams|query)(?:\.get)?\(\s*["']state["']\s*\)$|^(?:\w+\.)*query\.state$/;

export const COMPARISONS = new Set([
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken
]);
const STATE_NAME = /state$/i;
/** `document.readyState` and the like say how far something is, not who asked for it. */
const OTHER_STATE = /^(?:ready|connection|network|visibility|loading|signaling|iceConnection)State$/i;

/**
 * Whether `state` is compared with a value that differs from login to login.
 * A test for `null`, a fixed value or `State.Closed` says nothing about who
 * started the login.
 */
export function comparesState(ast: ts.SourceFile): boolean {
  const states = new Set<string>();
  visitAst(ast, (node) => {
    if (ts.isVariableDeclaration(node) && node.initializer && ts.isIdentifier(node.name) && STATE_SOURCE.test(withoutAwait(node.initializer).getText(ast))) states.add(node.name.text);
  });
  let found = false;
  visitAst(ast, (node) => {
    if (found || !ts.isBinaryExpression(node) || !COMPARISONS.has(node.operatorToken.kind)) return;
    const [left, right] = [withoutFallback(node.left), withoutFallback(node.right)];
    found = !isFixed(left) && !isFixed(right) && (namesState(ast, left, states) || namesState(ast, right, states)) && !isTooLate(ast, node);
  });
  return found;
}

const TRADE = /(?:exchange|authorizationCode|^(?:get|fetch|request|obtain)(?:Access)?Tokens?(?![a-z]))/i;

/** Whether the steps ahead of a comparison, in the blocks around it, already trade the code. */
function isTooLate(ast: ts.SourceFile, comparison: ts.Node): boolean {
  for (let node = comparison; node.parent && !ts.isFunctionLike(node); node = node.parent) {
    if (!ts.isBlock(node.parent)) continue;
    for (const step of node.parent.statements) {
      if (step === node) break;
      if ((ts.isVariableStatement(step) || ts.isExpressionStatement(step)) && tradesCode(ast, step)) return true;
    }
  }
  return false;
}

function tradesCode(ast: ts.SourceFile, step: ts.Statement): boolean {
  let found = false;
  visitOwn(step, (node) => {
    if (found || !ts.isCallExpression(node) || node.arguments.length === 0) return;
    const values = node.arguments.map((argument) => argument.getText(ast)).join();
    const callee = unwrap(node.expression);
    const name = ts.isPropertyAccessExpression(callee) ? callee.name.text : callee.getText(ast);
    found = /["']authorization_code["']/.test(values) || (TRADE.test(name) && /\bcode\b/i.test(values));
  });
  return found;
}

/** `state ?? ""` is still the state. */
function withoutFallback(expr: ts.Expression): ts.Expression {
  const inner = unwrap(expr);
  const isFallback = ts.isBinaryExpression(inner) && (inner.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken || inner.operatorToken.kind === ts.SyntaxKind.BarBarToken);
  return isFallback ? withoutFallback(inner.left) : inner;
}

function namesState(ast: ts.SourceFile, expr: ts.Expression, states: ReadonlySet<string>): boolean {
  if (ts.isElementAccessExpression(expr)) return ts.isStringLiteralLike(expr.argumentExpression) && STATE_NAME.test(expr.argumentExpression.text);
  const name = ts.isPropertyAccessExpression(expr) ? expr.name.text : ts.isIdentifier(expr) ? expr.text : undefined;
  if (name === undefined) return STATE_SOURCE.test(expr.getText(ast));
  return states.has(name) || (STATE_NAME.test(name) && !OTHER_STATE.test(name));
}

/** A literal, nothing at all, `typeof x`, or a member of an enumeration such as `State.Closed`. */
function isFixed(expr: ts.Expression): boolean {
  if (ts.isPropertyAccessExpression(expr)) return ts.isIdentifier(expr.expression) && /^[A-Z]/.test(expr.expression.text) && /^[A-Z]/.test(expr.name.text);
  return (
    ts.isLiteralExpression(expr) ||
    ts.isPrefixUnaryExpression(expr) ||
    ts.isTypeOfExpression(expr) ||
    ts.isVoidExpression(expr) ||
    (ts.isIdentifier(expr) && expr.text === "undefined") ||
    [ts.SyntaxKind.NullKeyword, ts.SyntaxKind.TrueKeyword, ts.SyntaxKind.FalseKeyword].includes(expr.kind)
  );
}

const OPERAND = String.raw`(?:[\w.]|\[[^\][\n]{0,60}\]|\([^()\n]{0,60}\))+`;
const LAST_OPERAND = new RegExp(`(${OPERAND})\\s*$`);
const FIRST_OPERAND = new RegExp(`^\\s*(${OPERAND})`);

/** The same for code that is only at hand as text, such as Python. */
export function comparesStateInText(content: string): boolean {
  for (const { 0: operator, index } of content.matchAll(/(?<![=!<>])[!=]==?(?!=)/g)) {
    const left = LAST_OPERAND.exec(content.slice(Math.max(0, index - 160), index))?.[1];
    const right = FIRST_OPERAND.exec(content.slice(index + operator.length, index + operator.length + 160))?.[1];
    if (left && right && !isFixedText(left) && !isFixedText(right) && (namesStateInText(left) || namesStateInText(right))) return true;
  }
  return false;
}

function namesStateInText(operand: string): boolean {
  if (/[[(]\s*["']\w*state["']\s*(?:,[^()]*)?[\])]$/i.test(operand)) return true;
  const name = /(?:^|\.)(\w+)$/.exec(operand)?.[1] ?? "";
  return STATE_NAME.test(name) && !OTHER_STATE.test(name);
}

function isFixedText(operand: string): boolean {
  return /^(?:\d.*|null|undefined|None|True|False|true|false|[A-Z]\w*\.[A-Z]\w*)$/.test(operand);
}

/** Visits a function's own code, not that of functions inside it. */
export function visitOwn(body: ts.Node, visitor: (node: ts.Node) => void): void {
  const pending = [body];
  for (let node = pending.pop(); node; node = pending.pop()) {
    visitor(node);
    const children: ts.Node[] = [];
    ts.forEachChild(node, (child) => void (ts.isFunctionLike(child) || children.push(child)));
    pending.push(...children.reverse());
  }
}

function withoutAwait(expr: ts.Expression): ts.Expression {
  const inner = unwrap(expr);
  return ts.isAwaitExpression(inner) ? unwrap(inner.expression) : inner;
}

export function leaves(statement: ts.Statement): boolean {
  const last = ts.isBlock(statement) ? statement.statements[statement.statements.length - 1] : statement;
  return last !== undefined && (ts.isThrowStatement(last) || ts.isReturnStatement(last));
}
