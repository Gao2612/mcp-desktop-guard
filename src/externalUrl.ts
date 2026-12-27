import ts from "typescript";
import { visitAst } from "./ast.js";
import { constantTexts } from "./constantCommand.js";
import { callsOnLine } from "./fixedInputs.js";
import { lookupBinding, unwrap } from "./moduleCalls.js";

const SAFE_PROTOCOL = /^(?:https?|mailto):$/;
const SAFE_START = /^(?:https?|mailto):/i;
/** `^https?:` or `^(?:https?|mailto):`, with no other alternative after it. */
const SAFE_PATTERN = /^\^(?:https\??|mailto|\((?:\?:)?(?:https\??|mailto)(?:\|(?:https\??|mailto))*\)):[^|]*$/;
/** Members and calls that give the same address back, or a part of it that a check can look at. */
const SAME_ADDRESS = /^(?:href|toString|trim|toLowerCase|valueOf)$/;

/** Work allowed per file, in characters looked at, and how deep expressions may nest. Past that an address counts as unchecked. */
const MAX_WORK = 20_000_000;
const MAX_NESTING = 200;
const workDone = new WeakMap<ts.SourceFile, number>();

type Fn = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration;
/** `known`: the address is limited to web and mail protocols here. `exits`: nothing after this runs. `safe`: every value returned as true was. */
interface Flow {
  known: boolean;
  exits: boolean;
  leavesFunction: boolean;
  safe: boolean;
}

/**
 * Whether every `openExternal(url)` on a line runs only after a check that
 * limits `url` to http, https or mailto. A helper such as
 * `isSafeExternalUrl(url)` counts by what its body does, never by its name: one
 * that can return true for another protocol is no check, and neither is one
 * whose body is not in this file. Lines count from zero.
 */
export function opensCheckedUrls(ast: ts.SourceFile | undefined, line: number): boolean {
  if (!ast) return false;
  const calls = callsOnLine(ast, line).filter(isOpenExternal);
  return calls.length > 0 && calls.every((call) => isChecked(ast, call));
}

/** The same for every `openExternal` inside a node, such as a window-open handler. */
export function opensOnlyCheckedUrls(ast: ts.SourceFile, within: ts.Node): boolean {
  const calls: ts.CallExpression[] = [];
  visitAst(within, (node) => {
    if (isOpenExternal(node)) calls.push(node);
  });
  return calls.length > 0 && calls.every((call) => isChecked(ast, call));
}

function isOpenExternal(node: ts.Node): node is ts.CallExpression {
  return ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "openExternal";
}

function isChecked(ast: ts.SourceFile, call: ts.CallExpression): boolean {
  if (!call.arguments[0] || !hasWorkLeft(ast, 1)) return false;
  const check = new ProtocolCheck(ast, addressesOf(ast, call.arguments[0]), 0);
  for (let node: ts.Node = call; node.parent; node = node.parent) {
    const parent = node.parent;
    if (ts.isIfStatement(parent) && node !== parent.expression) {
      if (check.proves(parent.expression, node === parent.thenStatement)) return true;
    } else if (ts.isConditionalExpression(parent) && node !== parent.condition) {
      if (check.proves(parent.condition, node === parent.whenTrue)) return true;
    } else if (ts.isBinaryExpression(parent) && node === parent.right) {
      const operator = parent.operatorToken.kind;
      if (operator === ts.SyntaxKind.AmpersandAmpersandToken && check.proves(parent.left, true)) return true;
      if (operator === ts.SyntaxKind.BarBarToken && check.proves(parent.left, false)) return true;
    } else if (ts.isBlock(parent) || ts.isSourceFile(parent)) {
      const before = parent.statements.slice(0, parent.statements.indexOf(node as ts.Statement));
      if (check.run(before, false).known) return true;
      if (before.some((statement) => check.reassigns(statement))) return false;
    } else if (ts.isFunctionLike(parent)) {
      const inline = ts.isArrowFunction(parent) || ts.isFunctionExpression(parent);
      if (!inline || parent.parameters.some((parameter) => check.isNamedIn(parameter.name))) return false;
    }
  }
  return false;
}

/** What is known about one address, under the names it goes by, from the checks around it. */
class ProtocolCheck {
  private nesting = 0;

  constructor(
    private readonly ast: ts.SourceFile,
    private readonly addresses: ReadonlySet<string>,
    private readonly depth: number
  ) {}

  /** Runs one step of the analysis, or gives up on code built to make it endless. */
  private within<T>(node: ts.Node, step: () => T, otherwise: T): T {
    if (this.nesting >= MAX_NESTING || !hasWorkLeft(this.ast, 20 + (ts.isStatement(node) ? node.end - node.pos : 0))) return otherwise;
    this.nesting += 1;
    try {
      return step();
    } finally {
      this.nesting -= 1;
    }
  }

  /** Whether a condition being true (or false) means that the address has a safe protocol. */
  proves(condition: ts.Expression, truth: boolean): boolean {
    return this.within(condition, () => this.conditionProves(condition, truth), false);
  }

  private conditionProves(condition: ts.Expression, truth: boolean): boolean {
    const expr = unwrap(condition);
    if (isFalsyLiteral(expr)) return truth;
    if (expr.kind === ts.SyntaxKind.TrueKeyword) return !truth;
    if (ts.isPrefixUnaryExpression(expr) && expr.operator === ts.SyntaxKind.ExclamationToken) return this.proves(expr.operand, !truth);
    if (ts.isConditionalExpression(expr))
      return (
        (this.proves(expr.condition, true) || this.proves(expr.whenTrue, truth)) &&
        (this.proves(expr.condition, false) || this.proves(expr.whenFalse, truth))
      );
    if (ts.isBinaryExpression(expr)) return this.binaryProves(expr, truth);
    if (ts.isIdentifier(expr)) {
      const value = constValue(expr);
      return value !== undefined && this.proves(value, truth);
    }
    return truth && ts.isCallExpression(expr) && this.callProves(expr);
  }

  private binaryProves(expr: ts.BinaryExpression, truth: boolean): boolean {
    const { left, right } = expr;
    switch (expr.operatorToken.kind) {
      case ts.SyntaxKind.AmpersandAmpersandToken:
        return truth ? this.proves(left, true) || this.proves(right, true) : this.proves(left, false) && this.proves(right, false);
      case ts.SyntaxKind.BarBarToken:
        return truth ? this.proves(left, true) && this.proves(right, true) : this.proves(left, false) || this.proves(right, false);
      case ts.SyntaxKind.EqualsEqualsToken:
      case ts.SyntaxKind.EqualsEqualsEqualsToken:
        return truth && this.comparesProtocol(left, right);
      case ts.SyntaxKind.ExclamationEqualsToken:
      case ts.SyntaxKind.ExclamationEqualsEqualsToken:
        return !truth && this.comparesProtocol(left, right);
      default:
        return false;
    }
  }

  private comparesProtocol(left: ts.Expression, right: ts.Expression): boolean {
    const wanted = this.isProtocol(left) ? right : this.isProtocol(right) ? left : undefined;
    return wanted !== undefined && allMatch(constantTexts(this.ast, wanted), SAFE_PROTOCOL);
  }

  private callProves(call: ts.CallExpression): boolean {
    const callee = unwrap(call.expression);
    const argument = call.arguments[0];
    if (!argument) return false;
    if (ts.isIdentifier(callee) && callee.text === "Boolean") return this.proves(argument, true);
    if (ts.isPropertyAccessExpression(callee)) {
      const { expression: receiver, name } = callee;
      if (name.text === "includes" || name.text === "has")
        return this.isProtocol(argument) && allMatch(listedTexts(this.ast, receiver), SAFE_PROTOCOL);
      if (name.text === "startsWith")
        return call.arguments.length === 1 && this.isAddress(receiver) && allMatch(constantTexts(this.ast, argument), SAFE_START);
      if (name.text === "test") return this.isAddress(argument) && isSafePattern(receiver);
      if (name.text === "match") return this.isAddress(receiver) && isSafePattern(argument);
    }
    return this.helperProves(call, callee);
  }

  /** Whether a helper defined in this file returns true only for an address with a safe protocol. */
  private helperProves(call: ts.CallExpression, callee: ts.Expression): boolean {
    if (this.depth > 3) return false;
    const helper = localFunction(callee);
    if (!helper?.body || helper.asteriskToken) return false;
    // A promise is always true, whatever it resolves to.
    if (helper.modifiers?.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword) && !ts.isAwaitExpression(call.parent)) return false;
    return call.arguments.some((argument, i) => {
      const parameter = helper.parameters[i];
      if (!parameter || parameter.dotDotDotToken || !ts.isIdentifier(parameter.name) || !this.isAddress(argument)) return false;
      const inside = new ProtocolCheck(this.ast, new Set([parameter.name.text]), this.depth + 1);
      const body = helper.body!;
      return ts.isBlock(body) ? inside.run(body.statements, false).safe : inside.proves(body, true);
    });
  }

  /** Follows statements in order. */
  run(statements: readonly ts.Statement[], known: boolean): Flow {
    let safe = true;
    for (const statement of statements) {
      if (!hasWorkLeft(this.ast, 1)) return { known: false, exits: false, leavesFunction: false, safe: false };
      const flow = this.step(statement, known);
      safe &&= flow.safe;
      if (flow.exits) return { ...flow, safe };
      known = flow.known && !this.reassigns(statement);
    }
    return { known, exits: false, leavesFunction: false, safe };
  }

  private step(statement: ts.Statement, known: boolean): Flow {
    const unclear: Flow = { known: false, exits: false, leavesFunction: false, safe: false };
    return this.within(statement, () => this.follow(statement, known), unclear);
  }

  private follow(statement: ts.Statement, known: boolean): Flow {
    const goesOn: Flow = { known, exits: false, leavesFunction: false, safe: true };
    const leaves: Flow = { known: true, exits: true, leavesFunction: true, safe: true };
    if (ts.isReturnStatement(statement))
      return { ...leaves, safe: known || !statement.expression || this.proves(statement.expression, true) };
    if (ts.isThrowStatement(statement)) return leaves;
    if (ts.isBreakOrContinueStatement(statement)) return { ...leaves, leavesFunction: false };
    if (ts.isBlock(statement)) return this.run(statement.statements, known);
    if (ts.isIfStatement(statement)) {
      const yes = known || this.proves(statement.expression, true);
      const no = known || this.proves(statement.expression, false);
      return either(
        this.step(statement.thenStatement, yes),
        statement.elseStatement ? this.step(statement.elseStatement, no) : { ...goesOn, known: no }
      );
    }
    if (ts.isTryStatement(statement)) {
      const tried = this.run(statement.tryBlock.statements, known);
      const flow = statement.catchClause ? either(tried, this.run(statement.catchClause.block.statements, known)) : tried;
      const last = statement.finallyBlock && this.run(statement.finallyBlock.statements, false);
      if (!last) return flow;
      return last.exits ? { ...last, safe: flow.safe && last.safe } : { ...flow, safe: flow.safe && last.safe };
    }
    if (ts.isSwitchStatement(statement)) return this.stepSwitch(statement, goesOn);
    if (ts.isIterationStatement(statement, false)) return { ...goesOn, safe: this.step(statement.statement, known).safe };
    if (ts.isLabeledStatement(statement)) return { ...goesOn, safe: this.step(statement.statement, known).safe };
    return goesOn;
  }

  private stepSwitch(statement: ts.SwitchStatement, goesOn: Flow): Flow {
    const byProtocol = this.isProtocol(statement.expression);
    let [safe, labelsSafe, exits] = [true, true, true];
    for (const clause of statement.caseBlock.clauses) {
      labelsSafe &&= byProtocol && ts.isCaseClause(clause) && allMatch(constantTexts(this.ast, clause.expression), SAFE_PROTOCOL);
      const flow = this.run(clause.statements, goesOn.known || labelsSafe);
      safe &&= flow.safe;
      if (flow.exits) labelsSafe = true;
      if (flow.exits && !flow.leavesFunction) exits = false;
      if (!flow.exits && clause === statement.caseBlock.clauses.at(-1)) exits = false;
    }
    exits &&= statement.caseBlock.clauses.some(ts.isDefaultClause);
    return exits ? { known: true, exits: true, leavesFunction: true, safe } : { ...goesOn, safe };
  }

  private isAddress(expr: ts.Expression): boolean {
    return [...addressesOf(this.ast, expr)].some((address) => this.addresses.has(address));
  }

  /** `new URL(url).protocol`, directly or through a constant. */
  private isProtocol(expr: ts.Expression): boolean {
    return this.within(expr, () => this.namesProtocol(expr), false);
  }

  private namesProtocol(expr: ts.Expression): boolean {
    const inner = unwrap(expr);
    if (ts.isPropertyAccessExpression(inner)) return inner.name.text === "protocol" && this.isAddress(inner.expression);
    if (ts.isCallExpression(inner)) {
      const callee = unwrap(inner.expression);
      return ts.isPropertyAccessExpression(callee) && callee.name.text === "toLowerCase" && this.isProtocol(callee.expression);
    }
    if (!ts.isIdentifier(inner)) return false;
    const binding = lookupBinding(inner, inner.text);
    if (!binding || binding === "parameter" || !binding.initializer || !isConst(binding)) return false;
    if (ts.isIdentifier(binding.name)) return this.isProtocol(binding.initializer);
    // `const { protocol } = new URL(url)`
    return (
      ts.isObjectBindingPattern(binding.name) &&
      binding.name.elements.some(
        (element) =>
          ts.isIdentifier(element.name) && element.name.text === inner.text && (element.propertyName ?? element.name).getText() === "protocol"
      ) &&
      this.isAddress(binding.initializer)
    );
  }

  /** Whether a statement gives one of the names a new value. */
  reassigns(statement: ts.Node): boolean {
    if (!hasWorkLeft(this.ast, statement.end - statement.pos)) return true;
    let found = false;
    visitAst(statement, (node) => {
      if (
        ts.isBinaryExpression(node) &&
        node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
        node.operatorToken.kind <= ts.SyntaxKind.LastAssignment &&
        this.addresses.has(node.left.getText(this.ast))
      )
        found = true;
    });
    return found;
  }

  isNamedIn(name: ts.BindingName): boolean {
    if (ts.isIdentifier(name)) return [...this.addresses].some((address) => address.split(/[.?]/)[0] === name.text);
    return name.elements.some((element) => ts.isBindingElement(element) && this.isNamedIn(element.name));
  }
}

function hasWorkLeft(ast: ts.SourceFile, work: number): boolean {
  const done = (workDone.get(ast) ?? 0) + work;
  workDone.set(ast, done);
  return done <= MAX_WORK;
}

/** Both ways through a branch. */
function either(a: Flow, b: Flow): Flow {
  return {
    known: a.known && b.known,
    exits: a.exits && b.exits,
    leavesFunction: a.leavesFunction && b.leavesFunction,
    safe: a.safe && b.safe
  };
}

/** The names an address goes by: `parsed.href` is also `parsed` and, for `const parsed = new URL(url)`, `url`. */
function addressesOf(ast: ts.SourceFile, expr: ts.Expression, depth = 0): Set<string> {
  const inner = unwrap(expr);
  if (depth > 6) return new Set();
  const again = (next: ts.Expression) => addressesOf(ast, next, depth + 1);
  if (ts.isIdentifier(inner)) {
    const value = constValue(inner) ?? onlyValue(ast, inner);
    return new Set([inner.text, ...(value ? again(value) : [])]);
  }
  if (ts.isPropertyAccessExpression(inner)) return SAME_ADDRESS.test(inner.name.text) ? again(inner.expression) : new Set([inner.getText(ast)]);
  if (ts.isNewExpression(inner)) return isNamed(inner.expression, "URL") && inner.arguments?.length === 1 ? again(inner.arguments[0]) : new Set();
  if (ts.isCallExpression(inner)) {
    const callee = unwrap(inner.expression);
    if (isNamed(callee, "String") && inner.arguments.length === 1) return again(inner.arguments[0]);
    if (ts.isPropertyAccessExpression(callee) && SAME_ADDRESS.test(callee.name.text)) return again(callee.expression);
  }
  return new Set();
}

function isNamed(expr: ts.Expression, name: string): boolean {
  return ts.isIdentifier(expr) && expr.text === name;
}

function isConst(declaration: ts.VariableDeclaration): boolean {
  return (declaration.parent.flags & ts.NodeFlags.Const) !== 0;
}

/** What a `const` holds. */
function constValue(name: ts.Identifier): ts.Expression | undefined {
  const binding = lookupBinding(name, name.text);
  if (!binding || binding === "parameter" || !isConst(binding) || !ts.isIdentifier(binding.name)) return undefined;
  return binding.initializer;
}

/** The one value of `let parsed; try { parsed = new URL(url) } ...`. */
function onlyValue(ast: ts.SourceFile, name: ts.Identifier): ts.Expression | undefined {
  const binding = lookupBinding(name, name.text);
  if (!binding || binding === "parameter" || binding.initializer || !hasWorkLeft(ast, ast.end)) return undefined;
  const values: ts.Expression[] = [];
  visitAst(ast, (node) => {
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken && isNamed(node.left, name.text))
      if (lookupBinding(node.left, name.text) === binding) values.push(node.right);
  });
  return values.length === 1 ? values[0] : undefined;
}

/** The function a call names, when this file defines it once and for all. */
function localFunction(callee: ts.Expression): Fn | undefined {
  const isMethod = ts.isPropertyAccessExpression(callee) && callee.expression.kind === ts.SyntaxKind.ThisKeyword;
  if (!isMethod && !ts.isIdentifier(callee)) return undefined;
  const name = isMethod ? callee.name.text : (callee as ts.Identifier).text;
  for (let scope: ts.Node | undefined = callee.parent; scope; scope = scope.parent) {
    if (isMethod) {
      if (!ts.isClassLike(scope)) continue;
      const members = scope.members.filter((member) => member.name && ts.isIdentifier(member.name) && member.name.text === name);
      const method = members.find((member): member is ts.MethodDeclaration => ts.isMethodDeclaration(member) && member.body !== undefined);
      return method;
    }
    if (ts.isFunctionLike(scope) && scope.parameters.some((p) => ts.isIdentifier(p.name) && p.name.text === name)) return undefined;
    if (!ts.isBlock(scope) && !ts.isSourceFile(scope)) continue;
    const defined = functionsIn(scope);
    if (defined.has(name)) return defined.get(name);
  }
  return undefined;
}

const functionsByScope = new WeakMap<ts.Node, Map<string, Fn | undefined>>();

/** Functions a block defines, by name; undefined for a name that holds something else or can change. */
function functionsIn(scope: ts.Block | ts.SourceFile): Map<string, Fn | undefined> {
  const known = functionsByScope.get(scope);
  if (known) return known;
  const defined = new Map<string, Fn | undefined>();
  for (const statement of scope.statements) {
    if (ts.isFunctionDeclaration(statement) && statement.name && statement.body) defined.set(statement.name.text, statement);
    if (!ts.isVariableStatement(statement)) continue;
    for (const declaration of statement.declarationList.declarations) {
      if (!ts.isIdentifier(declaration.name)) continue;
      const value = isConst(declaration) && declaration.initializer ? unwrap(declaration.initializer) : undefined;
      defined.set(declaration.name.text, value && (ts.isArrowFunction(value) || ts.isFunctionExpression(value)) ? value : undefined);
    }
  }
  functionsByScope.set(scope, defined);
  return defined;
}

/** The texts in `["https:"]` or `new Set(["https:"])`, or a constant that holds one and is never added to. */
function listedTexts(ast: ts.SourceFile, expr: ts.Expression, depth = 0): string[] | undefined {
  const inner = unwrap(expr);
  if (depth > 4) return undefined;
  if (ts.isArrayLiteralExpression(inner)) {
    const texts = inner.elements.map((element) => constantTexts(ast, element));
    return texts.every((text) => text !== undefined) ? texts.flat() : undefined;
  }
  if (ts.isNewExpression(inner) && isNamed(inner.expression, "Set") && inner.arguments?.length === 1)
    return listedTexts(ast, inner.arguments[0], depth + 1);
  if (ts.isCallExpression(inner) && inner.expression.getText(ast) === "Object.freeze" && inner.arguments.length === 1)
    return listedTexts(ast, inner.arguments[0], depth + 1);
  if (!ts.isIdentifier(inner)) return undefined;
  const value = constValue(inner);
  return value && !isAddedTo(ast, inner.text) ? listedTexts(ast, value, depth + 1) : undefined;
}

const addedTo = new WeakMap<ts.SourceFile, Map<string, boolean>>();

/** Whether a file changes the list that a name holds. */
function isAddedTo(ast: ts.SourceFile, name: string): boolean {
  const known = addedTo.get(ast) ?? new Map<string, boolean>();
  addedTo.set(ast, known);
  let answer = known.get(name);
  if (answer === undefined) {
    const change = `(?<![\\w$.])${name.replace(/\$/g, "\\$&")}\\s*(?:\\.\\s*(?:push|unshift|splice|add|fill)\\b|\\[[^\\]]{0,200}\\]\\s*=(?!=))`;
    answer = !hasWorkLeft(ast, ast.end) || new RegExp(change).test(ast.text);
    known.set(name, answer);
  }
  return answer;
}

function isSafePattern(expr: ts.Expression): boolean {
  const inner = unwrap(expr);
  const literal = ts.isIdentifier(inner) ? constValue(inner) : inner;
  if (!literal || !ts.isRegularExpressionLiteral(literal)) return false;
  const end = literal.text.lastIndexOf("/");
  return !literal.text.slice(end).includes("m") && SAFE_PATTERN.test(literal.text.slice(1, end));
}

function isFalsyLiteral(expr: ts.Expression): boolean {
  return (
    expr.kind === ts.SyntaxKind.FalseKeyword ||
    expr.kind === ts.SyntaxKind.NullKeyword ||
    isNamed(expr, "undefined") ||
    (ts.isStringLiteralLike(expr) && expr.text === "") ||
    (ts.isNumericLiteral(expr) && Number(expr.text) === 0)
  );
}

function allMatch(texts: string[] | undefined, pattern: RegExp): boolean {
  return texts !== undefined && texts.length > 0 && texts.every((text) => pattern.test(text));
}
