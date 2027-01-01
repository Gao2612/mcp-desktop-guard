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
  const idle = new Idle(ast);
  let found = false;
  visitAst(ast, (node) => {
    if (found) return;
    const isCheck = ts.isCallExpression(node) ? callChecks(ast, node, states) : ts.isBinaryExpression(node) && COMPARISONS.has(node.operatorToken.kind) && compares(ast, node, states, own);
    found = isCheck && !isTooLate(ast, node) && !idle.isIdle(node) && !(ts.isBinaryExpression(node) && isSkipped(ast, node));
  });
  return found;
}

/** Names that stand for the state of the request wherever a file has them, also by way of another such name. */
function requestNames(ast: ts.SourceFile): ReadonlySet<string> {
  const values = new Map<string, Array<ts.Expression | undefined>>();
  const add = (name: ts.Node, value?: ts.Expression) => {
    if (!ts.isIdentifier(name)) return;
    const list = values.get(name.text);
    if (list) list.push(value);
    else values.set(name.text, [value]);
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
const MAX_PASSED_ON = 20;
const isLog = (node: ts.Node, ast: ts.SourceFile): boolean => ts.isCallExpression(node) && LOG_CALL.test(node.expression.getText(ast));
const isAssignment = (node: ts.Node): node is ts.BinaryExpression => ts.isBinaryExpression(node) && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && node.operatorToken.kind <= ts.SyntaxKind.LastAssignment;
const isLogical = (node: ts.Node): boolean => ts.isBinaryExpression(node) && [ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken].includes(node.operatorToken.kind);
/** Calls that say whether two values are the same, and do nothing else about it. */
const TELLS = /^(?:timingSafeEqual|constantTimeEqual|safeCompare)$/;

/**
 * Whether a request goes on in the same way whatever a check finds:
 * `if (state !== saved) console.warn("mismatch")`, a result that nobody looks
 * at, or an error that is caught and forgotten before the code is traded.
 */
class Idle {
  private readonly reads = new Map<ts.Node, Map<string, ts.Identifier[]>>();
  private readonly known = new Map<string, boolean>();
  private readonly caught = new Map<ts.Node, boolean>();
  private readonly blocks = new Map<ts.Block, boolean>();
  private depth = 0;

  constructor(private readonly ast: ts.SourceFile) {}

  isIdle(check: ts.Node): boolean {
    let node = check;
    let isJoined = false;
    while ((ts.isBinaryExpression(node.parent) && !isAssignment(node.parent)) || ts.isPrefixUnaryExpression(node.parent) || ts.isParenthesizedExpression(node.parent) || ts.isAwaitExpression(node.parent) || ts.isTemplateSpan(node.parent) || ts.isTemplateExpression(node.parent)) {
      node = node.parent;
      isJoined ||= isLogical(node);
    }
    const { parent } = node;
    if (isLog(parent, this.ast) && (parent as ts.CallExpression).expression !== node) return true;
    if (ts.isIfStatement(parent) && parent.expression === node) return this.doNothing(parent.thenStatement) && (!parent.elseStatement || this.doNothing(parent.elseStatement));
    // A call can throw, a comparison cannot.
    const isCall = ts.isCallExpression(check) && !TELLS.test(calledName(check));
    if (ts.isExpressionStatement(parent)) return isCall ? this.isForgotten(parent) : !isJoined;
    if (isCall) return false;
    if (ts.isVariableDeclaration(parent)) return ts.isIdentifier(parent.name) && this.isUnused(parent.name);
    return isAssignment(parent) && parent.right === node && this.isUnused(parent.left) && ts.isExpressionStatement(parent.parent);
  }

  private doNothing(step: ts.Statement): boolean {
    if (ts.isBlock(step)) {
      let answer = this.blocks.get(step);
      if (answer === undefined) this.blocks.set(step, (answer = step.statements.every((inner) => this.doNothing(inner))));
      return answer;
    }
    if (ts.isEmptyStatement(step)) return true;
    if (ts.isThrowStatement(step)) return this.isForgotten(step);
    if (!ts.isExpressionStatement(step)) return false;
    const inner = unwrap(step.expression);
    return isLog(inner, this.ast) || (isAssignment(inner) && (ts.isLiteralExpression(inner.right) || /^(?:true|false|null|undefined)$/.test(inner.right.getText(this.ast))) && this.isUnused(inner.left));
  }

  /** Whether an error of a step is caught by something that does nothing about it, and the code is traded after that. */
  private isForgotten(step: ts.Statement): boolean {
    for (let node: ts.Node = step; node.parent && !ts.isFunctionLike(node); node = node.parent) {
      const { parent } = node;
      if (!ts.isTryStatement(parent) || parent.tryBlock !== node || !parent.catchClause) continue;
      let answer = this.caught.get(parent);
      if (answer === undefined) this.caught.set(parent, (answer = this.doNothing(parent.catchClause.block) && tradesAfter(this.ast, parent)));
      return answer;
    }
    return false;
  }

  /** Whether a variable of a function is only logged, if it is read at all. */
  private isUnused(name: ts.Node): boolean {
    if (!ts.isIdentifier(name)) return false;
    let scope: ts.Node = name;
    while (scope.parent && !ts.isFunctionLike(scope)) scope = scope.parent;
    const id = `${scope.pos} ${name.text}`;
    let answer = this.known.get(id);
    if (answer === undefined) {
      // A result that is passed on this often is taken as one that somebody looks at.
      if (this.depth === MAX_PASSED_ON) return false;
      this.depth++;
      // What is only read to work itself out is not used either.
      this.known.set(id, true);
      answer = ts.isFunctionLike(scope) && this.isOwn(scope, name.text) && (this.readsIn(scope).get(name.text) ?? []).every((read) => this.isIdle(read) || isTooLate(this.ast, read));
      this.known.set(id, answer);
      this.depth--;
    }
    return answer;
  }

  private isOwn(scope: ts.Node, name: string): boolean {
    return this.readsIn(scope).has(`${name} declared`);
  }

  private readsIn(scope: ts.Node): Map<string, ts.Identifier[]> {
    let reads = this.reads.get(scope);
    if (!reads) {
      const found = (reads = new Map<string, ts.Identifier[]>());
      this.reads.set(scope, found);
      visitAst(scope, (node) => {
        if (!ts.isIdentifier(node)) return;
        const { parent } = node;
        if ((ts.isPropertyAccessExpression(parent) || ts.isPropertyAssignment(parent)) && parent.name === node) return;
        const isDeclared = ts.isVariableDeclaration(parent) && parent.name === node;
        if (!isDeclared && isAssignment(parent) && parent.left === node) return;
        const id = isDeclared ? `${node.text} declared` : node.text;
        const list = found.get(id);
        if (list) list.push(node);
        else found.set(id, [node]);
      });
    }
    return reads;
  }
}

/** The same thing however it is written: `session?.state` and `session.state`. */
function written(ast: ts.SourceFile, expr: ts.Expression): string {
  return withoutFallback(expr).getText(ast).replace(/\?\.(?=[\w$])/g, ".").replace(/\s+/g, "");
}

/** What `a && b && c` joins, in order. Not by recursion, since a chain can have thousands of parts. */
export function joined(condition: ts.Expression, kind: ts.SyntaxKind): ts.Expression[] {
  const [parts, open]: [ts.Expression[], ts.Expression[]] = [[], [condition]];
  for (let next = open.pop(); next; next = open.pop()) {
    const inner = unwrap(next);
    if (ts.isBinaryExpression(inner) && inner.operatorToken.kind === kind) open.push(inner.right, inner.left);
    else parts.push(inner);
  }
  return parts;
}

/** The values that settle a condition by being missing: each of them makes `!a || !b` true, and `a && b` false. */
function settledWithout(ast: ts.SourceFile, condition: ts.Expression, result: boolean): Set<string> {
  const inner = unwrap(condition);
  if (ts.isPrefixUnaryExpression(inner) && inner.operator === ts.SyntaxKind.ExclamationToken) return settledWithout(ast, inner.operand, !result);
  if (!ts.isBinaryExpression(inner)) return new Set(result ? [] : [written(ast, inner)]);
  const { kind } = inner.operatorToken;
  if (kind === ts.SyntaxKind.BarBarToken || kind === ts.SyntaxKind.AmpersandAmpersandToken) {
    const parts = joined(inner, kind);
    const found = new Set<string>();
    // One part is enough for an "or" to be true and for an "and" to be false.
    if (result === (kind === ts.SyntaxKind.BarBarToken)) {
      for (const part of parts) for (const value of settledWithout(ast, part, result)) found.add(value);
      return found;
    }
    let common = settledWithout(ast, parts[0]!, result);
    for (const part of parts.slice(1)) {
      if (common.size === 0) break;
      const others = settledWithout(ast, part, result);
      common = new Set([...common].filter((value) => others.has(value)));
    }
    return common;
  }
  // "state" in session
  if (kind === ts.SyntaxKind.InKeyword) return new Set(!result && ts.isStringLiteralLike(unwrap(inner.left)) ? [`${written(ast, inner.right)}.${(unwrap(inner.left) as ts.StringLiteralLike).text}`] : []);
  const isAbsent = (expr: ts.Expression) => /^(?:null|undefined|""|'')$/.test(unwrap(expr).getText(ast));
  if (!COMPARISONS.has(kind) || result !== (kind === ts.SyntaxKind.EqualsEqualsToken || kind === ts.SyntaxKind.EqualsEqualsEqualsToken)) return new Set();
  return new Set([...(isAbsent(inner.right) ? [written(ast, inner.left)] : []), ...(isAbsent(inner.left) ? [written(ast, inner.right)] : [])]);
}

// Each condition and each function is gone through once, however many comparisons ask for it.
const skippedWithout = new WeakMap<ts.Expression, Set<string>>();
const partsWithout = new WeakMap<ts.Expression, Map<string, ts.Expression | undefined>>();
const required = new WeakMap<ts.Node, Set<string>>();

function skipsWithout(ast: ts.SourceFile, condition: ts.Expression, value: string): boolean {
  let values = skippedWithout.get(condition);
  if (!values) skippedWithout.set(condition, (values = settledWithout(ast, condition, false)));
  return values.has(value);
}

/** Whether another part of `a && b && c` than this one is false if a value is missing. */
function skipsBeside(ast: ts.SourceFile, chain: ts.Expression, own: ts.Expression, value: string): boolean {
  let parts = partsWithout.get(chain);
  if (!parts) {
    partsWithout.set(chain, (parts = new Map()));
    // The part that a value settles, or undefined if there is more than one.
    for (const part of joined(chain, ts.SyntaxKind.AmpersandAmpersandToken)) for (const name of settledWithout(ast, part, false)) parts.set(name, parts.has(name) ? undefined : part);
  }
  return parts.has(value) && parts.get(value) !== own;
}

const isAnd = (node: ts.Node): node is ts.BinaryExpression => ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken;

/**
 * Whether the comparison is only made if there is something to compare, as in
 * `if (session.state && state !== session.state) throw`, and nothing else turns
 * the request away when there is not: whoever leaves it out gets through.
 */
function isSkipped(ast: ts.SourceFile, comparison: ts.BinaryExpression): boolean {
  const { kind } = comparison.operatorToken;
  if (kind !== ts.SyntaxKind.ExclamationEqualsToken && kind !== ts.SyntaxKind.ExclamationEqualsEqualsToken) return false;
  const values = [written(ast, comparison.left), written(ast, comparison.right)];
  const skippable = new Set<string>();
  let node: ts.Node = comparison;
  for (; node.parent && !ts.isFunctionLike(node); node = node.parent) {
    const { parent } = node;
    if (isAnd(parent)) {
      const own = unwrap(node as ts.Expression);
      let chain: ts.Expression = parent;
      while (isAnd(chain.parent) || (ts.isExpression(chain.parent) && unwrap(chain.parent) === unwrap(chain))) chain = chain.parent;
      for (const value of values) if (skipsBeside(ast, chain, own, value)) skippable.add(value);
      node = chain;
    } else if (ts.isIfStatement(parent) && parent.thenStatement === node && !(parent.elseStatement && leaves(parent.elseStatement))) {
      const found = values.filter((value) => skipsWithout(ast, parent.expression, value));
      if (found.length > 0 && tradesAfter(ast, parent)) found.forEach((value) => skippable.add(value));
    }
  }
  return skippable.size > 0 && [...skippable].some((value) => !requiredIn(ast, node).has(value));
}

/** The values without which a function turns the request away. */
export function requiredIn(ast: ts.SourceFile, scope: ts.Node): Set<string> {
  let values = required.get(scope);
  if (!values) {
    const found = (values = new Set<string>());
    required.set(scope, found);
    visitOwn(ts.isFunctionLike(scope) ? ((scope as ts.FunctionLikeDeclaration).body ?? scope) : scope, (node) => {
      if (ts.isIfStatement(node) && leaves(node.thenStatement)) for (const value of settledWithout(ast, node.expression, true)) found.add(value);
    });
  }
  return values;
}

const TRADE = /(?:exchange|authorizationCode|^(?:get|fetch|request|obtain)(?:Access)?Tokens?(?![a-z]))/i;

/** Calls that only write down what is to be sent. */
const PREPARES = /^(?:set|append|push|add|assign|stringify|encode|from|String|concat)$/;

const tradesOf = new WeakMap<ts.Block, readonly [number, number]>();

/** Where the first step of a block that trades the code and goes on starts, and the last that trades it at all. */
function tradesIn(ast: ts.SourceFile, block: ts.Block): readonly [number, number] {
  let places = tradesOf.get(block);
  if (!places) {
    const steps = block.statements.filter((step) => tradesCode(ast, step));
    places = [steps.find((step) => ts.isVariableStatement(step) || ts.isExpressionStatement(step))?.pos ?? Infinity, steps.at(-1)?.pos ?? -1];
    tradesOf.set(block, places);
  }
  return places;
}

/** Whether the code is traded after a step, where also those get to that the step let pass. */
function tradesAfter(ast: ts.SourceFile, step: ts.Statement): boolean {
  for (let node: ts.Node = step; node.parent && !ts.isFunctionLike(node); node = node.parent) {
    if (ts.isBlock(node.parent) && tradesIn(ast, node.parent)[1] >= node.end) return true;
  }
  return false;
}

/** Whether the steps ahead of a check, in the blocks around it, already trade the code. */
function isTooLate(ast: ts.SourceFile, check: ts.Node): boolean {
  for (let node = check; node.parent && !ts.isFunctionLike(node); node = node.parent) {
    if (ts.isBlock(node.parent) && tradesIn(ast, node.parent)[0] < node.pos) return true;
  }
  return false;
}

/** The answer for each statement, which is also part of the ones around it. */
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
