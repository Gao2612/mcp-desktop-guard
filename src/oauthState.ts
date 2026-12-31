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

/** Functions that are there to check a state: `verifyState(state)`, `isValidOAuthState(request)`. */
const STATE_CHECK = /^(?:(?:verify|validate|check|assert|ensure|match|compare|consume)(?:OAuth2?|Csrf|Auth|Login|Request|Returned|Callback)?State|isValid(?:OAuth2?|Csrf)?State|isStateValid)(?![a-z])/i;
/** Functions that tell whether two texts are the same, or whether one was signed here. */
const SAME = /equals?(?![a-z])|^(?:safe|constantTime)?compare(?![a-z])|^(?:verify|unseal|unsign|decrypt)(?![a-z])/i;
/** Calls of OAuth libraries that are given the state to expect and check it themselves. */
const LIBRARY_CALL = /^(?:callback|oauthCallback|authorizationCodeGrant|validateAuthResponse)$/;

/**
 * Whether `state` is compared with a value that differs from login to login,
 * or handed to something that does so, before the code is traded and with more
 * than a line in the log to follow. A test for `null`, a fixed value or
 * `State.Closed` says nothing about who started the login.
 */
export function checksState(ast: ts.SourceFile): boolean {
  const states = new Set<string>();
  visitAst(ast, (node) => {
    if (ts.isVariableDeclaration(node) && node.initializer && ts.isIdentifier(node.name) && STATE_SOURCE.test(withoutAwait(node.initializer).getText(ast))) states.add(node.name.text);
    // const { state } = req.query
    if (ts.isBindingElement(node) && ts.isIdentifier(node.name) && (node.propertyName ?? node.name).getText(ast) === "state") {
      const holder = node.parent.parent;
      if (ts.isVariableDeclaration(holder) && holder.initializer && /(?:^|\.)query$/.test(withoutAwait(holder.initializer).getText(ast))) states.add(node.name.text);
    }
  });
  let found = false;
  visitAst(ast, (node) => {
    if (found) return;
    const isCheck = ts.isCallExpression(node) ? callChecks(ast, node, states) : ts.isBinaryExpression(node) && COMPARISONS.has(node.operatorToken.kind) && compares(ast, node, states);
    found = isCheck && !isTooLate(ast, node) && !isOnlyLogged(ast, node);
  });
  return found;
}

function compares(ast: ts.SourceFile, node: ts.BinaryExpression, states: ReadonlySet<string>): boolean {
  const [left, right] = [withoutFallback(node.left), withoutFallback(node.right)];
  return !isFixed(left) && !isFixed(right) && (namesState(ast, left, states) || namesState(ast, right, states));
}

function callChecks(ast: ts.SourceFile, call: ts.CallExpression, states: ReadonlySet<string>): boolean {
  const name = calledName(call);
  if (STATE_CHECK.test(name)) return call.arguments.length > 0;
  const holdsState = (node: ts.Node, isExpected: boolean): boolean => {
    if (ts.isFunctionLike(node)) return false;
    // `callback(uri, params, { state: session.state })`; the state of the request itself is no reason to expect it.
    if (isExpected && (ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node))) {
      const value = ts.isPropertyAssignment(node) ? withoutAwait(node.initializer) : node.name;
      return /^(?:state|expectedState)$/.test(node.name.getText(ast)) && !(ts.isIdentifier(value) && states.has(value.text)) && !STATE_SOURCE.test(value.getText(ast));
    }
    if (!isExpected && ts.isExpression(node) && namesState(ast, node, states)) return true;
    let found = false;
    ts.forEachChild(node, (child) => void (found ||= holdsState(child, isExpected)));
    return found;
  };
  if (SAME.test(name)) return call.arguments.some((argument) => holdsState(argument, false));
  if (LIBRARY_CALL.test(name) && call.arguments.some((argument) => holdsState(argument, true))) return true;
  return call.arguments.some(
    (argument) => (ts.isIdentifier(argument) && argument.text === "expectedState") || (ts.isObjectLiteralExpression(argument) && argument.properties.some((property) => property.name?.getText(ast) === "expectedState"))
  );
}

export function calledName(call: ts.CallExpression): string {
  const callee = unwrap(call.expression);
  return ts.isPropertyAccessExpression(callee) ? callee.name.text : ts.isIdentifier(callee) ? callee.text : "";
}

const LOG_CALL = /^(?:[\w.]*\.)?(?:console|log|logger|debug)(?:\.\w+)?$/i;

/** `if (state !== saved) console.warn("mismatch")`, and on it goes. */
function isOnlyLogged(ast: ts.SourceFile, check: ts.Node): boolean {
  let node = check;
  while (ts.isBinaryExpression(node.parent) || ts.isPrefixUnaryExpression(node.parent) || ts.isParenthesizedExpression(node.parent) || ts.isAwaitExpression(node.parent)) node = node.parent;
  const { parent } = node;
  if (!ts.isIfStatement(parent) || parent.expression !== node || parent.elseStatement) return false;
  const steps = ts.isBlock(parent.thenStatement) ? parent.thenStatement.statements : [parent.thenStatement];
  return steps.every((step) => ts.isExpressionStatement(step) && ts.isCallExpression(step.expression) && LOG_CALL.test(step.expression.expression.getText(ast)));
}

const TRADE = /(?:exchange|authorizationCode|^(?:get|fetch|request|obtain)(?:Access)?Tokens?(?![a-z]))/i;

/** Calls that only write down what is to be sent. */
const PREPARES = /^(?:set|append|push|add|assign|stringify|encode|from|String|concat)$/;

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

/** The answer for each statement; every comparison asks about all that stand ahead of it. */
const trading = new WeakMap<ts.Statement, boolean>();

function tradesCode(ast: ts.SourceFile, step: ts.Statement): boolean {
  let found = trading.get(step);
  if (found !== undefined) return found;
  found = false;
  visitOwn(step, (node) => {
    if (found || !ts.isCallExpression(node) || node.arguments.length === 0) return;
    const values = node.arguments.map((argument) => argument.getText(ast)).join();
    const name = calledName(node);
    if (PREPARES.test(name)) return;
    found = /["']authorization_code["']/.test(values) || (TRADE.test(name) && /\bcode\b/i.test(values));
  });
  trading.set(step, found);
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

const CHECK_IN_TEXT = /(?<!\bdef\s+|\bfunction\s+|[\w$])(?:verify|validate|check|assert|ensure)_?(?:oauth2?_?|csrf_?)?state\s*\(/i;

/** The same for code that is only at hand as text: Python that does not parse, or where there is no Python to parse it. */
export function comparesStateInText(source: string): boolean {
  // What a comment says is no check. A quote before the mark means that it can be part of a string.
  const content = source.replace(/^([^"'`#\n]*)#.*$/gm, "$1").replace(/^([^"'`/\n]*)\/\/.*$/gm, "$1");
  if (CHECK_IN_TEXT.test(content)) return true;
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
