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
  const own = requestNames(ast);
  let found = false;
  visitAst(ast, (node) => {
    if (found) return;
    const isCheck = ts.isCallExpression(node) ? callChecks(ast, node, states) : ts.isBinaryExpression(node) && COMPARISONS.has(node.operatorToken.kind) && compares(ast, node, states, own);
    found = isCheck && !isTooLate(ast, node) && !isOnlyLogged(ast, node) && !(ts.isBinaryExpression(node) && isSkipped(ast, node));
  });
  return found;
}

/** Names that stand for the state of the request wherever a file has them, also by way of another such name. */
function requestNames(ast: ts.SourceFile): ReadonlySet<string> {
  const values = new Map<string, Array<ts.Expression | undefined>>();
  const add = (name: ts.Node, value?: ts.Expression) => {
    if (ts.isIdentifier(name)) values.set(name.text, [...(values.get(name.text) ?? []), value]);
  };
  const own = new Set<string>();
  visitAst(ast, (node) => {
    if (ts.isVariableDeclaration(node)) {
      if (node.initializer) add(node.name, node.initializer);
    } else if (ts.isParameter(node) || ts.isBindingElement(node)) add(node.name);
    else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) add(unwrap(node.left), node.right);
  });
  for (let step = 0, size = -1; step < 8 && size !== own.size; step++) {
    size = own.size;
    for (const [name, list] of values) if (list.every((value) => value && isFromRequest(ast, withoutFallback(withoutAwait(value)), own))) own.add(name);
  }
  return own;
}

function isFromRequest(ast: ts.SourceFile, expr: ts.Expression, own: ReadonlySet<string>): boolean {
  return ts.isIdentifier(expr) ? own.has(expr.text) : STATE_SOURCE.test(expr.getText(ast));
}

function compares(ast: ts.SourceFile, node: ts.BinaryExpression, states: ReadonlySet<string>, own: ReadonlySet<string>): boolean {
  const [left, right] = [withoutFallback(node.left), withoutFallback(node.right)];
  // The state of the request is always the same as itself.
  if (isFromRequest(ast, left, own) && isFromRequest(ast, right, own)) return false;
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

/** The same thing however it is written: `session?.state` and `session.state`. */
function written(ast: ts.SourceFile, expr: ts.Expression): string {
  return withoutFallback(expr).getText(ast).replace(/\?\.(?=[\w$])/g, ".").replace(/\s+/g, "");
}

/** Whether a condition is certain to be this if a value is missing: `!saved || x` is true, `saved && x` is false. */
function withoutValue(ast: ts.SourceFile, condition: ts.Expression, value: string): boolean | undefined {
  const inner = unwrap(condition);
  if (ts.isPrefixUnaryExpression(inner) && inner.operator === ts.SyntaxKind.ExclamationToken) {
    const answer = withoutValue(ast, inner.operand, value);
    return answer === undefined ? undefined : !answer;
  }
  if (!ts.isBinaryExpression(inner)) return written(ast, inner) === value ? false : undefined;
  const { kind } = inner.operatorToken;
  if (kind === ts.SyntaxKind.BarBarToken || kind === ts.SyntaxKind.AmpersandAmpersandToken) {
    const settles = kind === ts.SyntaxKind.BarBarToken;
    const sides = [withoutValue(ast, inner.left, value), withoutValue(ast, inner.right, value)];
    return sides.includes(settles) ? settles : sides.includes(undefined) ? undefined : !settles;
  }
  const isAbsent = (expr: ts.Expression) => /^(?:null|undefined|""|'')$/.test(unwrap(expr).getText(ast));
  if (!COMPARISONS.has(kind) || !((written(ast, inner.left) === value && isAbsent(inner.right)) || (written(ast, inner.right) === value && isAbsent(inner.left)))) return undefined;
  return kind === ts.SyntaxKind.EqualsEqualsToken || kind === ts.SyntaxKind.EqualsEqualsEqualsToken;
}

/**
 * Whether the comparison is only made if there is something to compare, as in
 * `if (session.state && state !== session.state) throw`, and nothing else turns
 * the request away when there is not: whoever leaves it out gets through.
 */
function isSkipped(ast: ts.SourceFile, comparison: ts.BinaryExpression): boolean {
  const { kind } = comparison.operatorToken;
  if (kind !== ts.SyntaxKind.ExclamationEqualsToken && kind !== ts.SyntaxKind.ExclamationEqualsEqualsToken) return false;
  const skips = (condition: ts.Expression, value: string) => withoutValue(ast, condition, value) === false;
  let scope: ts.Node = comparison;
  while (scope.parent && !ts.isFunctionLike(scope)) scope = scope.parent;
  return [comparison.left, comparison.right].some((side) => {
    const value = written(ast, side);
    let isSkippable = false;
    for (let node: ts.Node = comparison; node !== scope && !isSkippable; node = node.parent) {
      const { parent } = node;
      if (ts.isBinaryExpression(parent) && parent.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) isSkippable = skips(parent.left === node ? parent.right : parent.left, value);
      else if (ts.isIfStatement(parent) && parent.thenStatement === node) isSkippable = skips(parent.expression, value) && !(parent.elseStatement && leaves(parent.elseStatement)) && tradesAfter(ast, parent);
    }
    return isSkippable && !isRequired(ast, scope, value);
  });
}

const required = new WeakMap<ts.Node, Map<string, boolean>>();

/** Whether a function turns the request away if a value is missing. */
function isRequired(ast: ts.SourceFile, scope: ts.Node, value: string): boolean {
  const known = required.get(scope) ?? new Map<string, boolean>();
  required.set(scope, known);
  let found = known.get(value);
  if (found === undefined) {
    found = false;
    visitOwn(ts.isFunctionLike(scope) ? ((scope as ts.FunctionLikeDeclaration).body ?? scope) : scope, (node) => {
      if (!found && ts.isIfStatement(node) && leaves(node.thenStatement)) found = withoutValue(ast, node.expression, value) === true;
    });
    known.set(value, found);
  }
  return found;
}

const TRADE = /(?:exchange|authorizationCode|^(?:get|fetch|request|obtain)(?:Access)?Tokens?(?![a-z]))/i;

/** Calls that only write down what is to be sent. */
const PREPARES = /^(?:set|append|push|add|assign|stringify|encode|from|String|concat)$/;

const lastTrades = new WeakMap<ts.Block, number>();

/** Whether the code is traded after a step, where also those get to that the step let pass. */
function tradesAfter(ast: ts.SourceFile, step: ts.Statement): boolean {
  for (let node: ts.Node = step; node.parent && !ts.isFunctionLike(node); node = node.parent) {
    const block = node.parent;
    if (!ts.isBlock(block)) continue;
    let last = lastTrades.get(block);
    if (last === undefined) lastTrades.set(block, (last = block.statements.filter((other) => tradesCode(ast, other)).at(-1)?.pos ?? -1));
    if (last >= node.end) return true;
  }
  return false;
}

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
