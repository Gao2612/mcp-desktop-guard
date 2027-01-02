import ts from "typescript";
import { visitAst } from "./ast.js";
import { unwrap } from "./moduleCalls.js";
import { calledName, COMPARISONS, joined, leaves, requiredIn, visitOwn } from "./oauthState.js";

/**
 * OAuth callbacks in JavaScript and TypeScript that look the `state` they were
 * given up and turn the request away when nothing is stored for it:
 * `const login = await store.take(state)` and then `if (!login) throw ...`.
 * Reading, logging or only requiring a `state` does not count, nor does a check
 * that not every request passes before its code is traded. `pythonState.ts` is
 * the same for Python.
 */

const REQUEST_VALUE = { state: valuePattern("state"), code: valuePattern("code") };
const LOOKUP = /^(?:get|take|find|load|consume|pop|lookup|fetch|read|verify|validate)(?![a-z])/;
/** What tells whether something is there, or was until it is taken away: `logins.delete(state)`. */
const KNOWS = /^(?:has|exists|includes|delete|del)$/;
/** Queries that find one record. Without one there is nothing, or an error if the name says so. */
const FINDS_ONE = /^find(?:One|First|Unique)(?![a-z])/;
const STORES = /^(?:set|put|save|store|add|insert|update|create)(?![a-z])/;
/** What a request brings along is not a store. */
const FROM_REQUEST = /(?:^|\.)(?:searchParams|query|params|body|headers|formData)(?:\(\))?$/;
/** Calls that trade a code even if it is not among their arguments, as in `client.exchange(request)`. */
const TRADES = /exchange|authorizationCode|^(?:get|fetch|request|obtain)(?:Access)?Tokens?(?![a-z])/i;
/** Calls that only look at a code or write it down. */
const LOOKS = /^(?:log|info|warn|error|debug|trace|String|Boolean|test|trim|(?:is|has|assert|validate|check|parse)(?![a-z])\w*|safeParse)$/;
/** Calls that put a code into the form or list they are called on. */
const FILLS = /^(?:set|append|push|add)$/;
const MAX_STEPS = 12;

/** Calls that fail if there is no such record: `findUniqueOrThrow`, and `delete` or `update` of one record with a `where`. */
const isOrThrow = (node: ts.Node): node is ts.CallExpression => ts.isCallExpression(node) && (/^find\w+OrThrow$/.test(calledName(node)) || changesOne(node));

function changesOne(call: ts.CallExpression): boolean {
  const query = call.arguments[0];
  return /^(?:delete|update)$/.test(calledName(call)) && query !== undefined && ts.isObjectLiteralExpression(query) && property(query, "where") !== undefined;
}

function valuePattern(name: string): RegExp {
  return new RegExp(`^(?:\\w+\\.)*(?:searchParams|query)(?:\\.get)?\\(\\s*["']${name}["']\\s*\\)$|^(?:\\w+\\.)*query\\.${name}$`);
}

/** The lines where a function reads a code that it trades only for a state that was stored before. */
export function checkedCodeLines(ast: ts.SourceFile): Set<number> {
  const reads = new Map<ts.Node, ts.Node[]>();
  const functions: ts.FunctionLikeDeclaration[] = [];
  visitAst(ast, (node) => {
    if (!ts.isFunctionLike(node) || !(node as ts.FunctionLikeDeclaration).body) return;
    const own: ts.Node[] = [];
    visitOwn((node as ts.FunctionLikeDeclaration).body!, (inner) => {
      if (isGiven(ast, inner, "code")) own.push(inner);
    });
    functions.push(node as ts.FunctionLikeDeclaration);
    if (own.length > 0) reads.set(node, own);
  });
  const lines = new Set<number>();
  if (reads.size === 0) return lines;
  // A function of this file that reads the code itself is as good as its callers.
  const readers = new Map<string, ts.Node>();
  for (const node of reads.keys()) {
    const name = nameOf(node);
    if (name) readers.set(name, node);
  }
  const checked = new Set<ts.Node>();
  const passed: Array<readonly [number, number]> = [];
  for (const node of functions) {
    const range = new Callback(ast, node, readers).guarded();
    if (!range) continue;
    passed.push(range);
    if (reads.has(node)) checked.add(node);
  }
  if (passed.length === 0) return lines;
  const calls = new Map<string, number[]>();
  visitAst(ast, (node) => {
    if (!ts.isIdentifier(node) || !readers.has(node.text) || ts.isFunctionLike(node.parent) || (ts.isVariableDeclaration(node.parent) && node.parent.name === node)) return;
    const places = calls.get(node.text) ?? [];
    places.push(node.getStart(ast));
    calls.set(node.text, places);
  });
  for (const [name, node] of readers) {
    const places = calls.get(name);
    if (places?.every((place) => passed.some(([from, to]) => place >= from && place < to))) checked.add(node);
  }
  for (const node of checked) for (const read of reads.get(node) ?? []) lines.add(ast.getLineAndCharacterOfPosition(read.getEnd()).line + 1);
  return lines;
}

function nameOf(node: ts.Node): string | undefined {
  const { name } = node as ts.FunctionLikeDeclaration;
  if (name) return ts.isIdentifier(name) || ts.isPrivateIdentifier(name) ? name.text : undefined;
  const holder = node.parent;
  return (ts.isVariableDeclaration(holder) || ts.isPropertyDeclaration(holder)) && ts.isIdentifier(holder.name) ? holder.name.text : undefined;
}

function isGiven(ast: ts.SourceFile, node: ts.Node, name: "state" | "code"): boolean {
  return (ts.isCallExpression(node) || ts.isPropertyAccessExpression(node)) && node.getWidth(ast) < 200 && REQUEST_VALUE[name].test(node.getText(ast));
}

/** `null`, `undefined`, `false`, `""` and `0`. */
function isNothing(expr: ts.Expression): boolean {
  const inner = unwrap(expr);
  return isAbsent(inner) || inner.kind === ts.SyntaxKind.FalseKeyword || (ts.isStringLiteralLike(inner) && inner.text === "") || (ts.isNumericLiteral(inner) && Number(inner.text) === 0);
}

function isAbsent(inner: ts.Expression): boolean {
  return inner.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(inner) && inner.text === "undefined") || ts.isVoidExpression(inner);
}

interface Given {
  at: number;
  /** Missing where it is not known what the name is given. */
  value?: ts.Expression;
  /** Declared without a value, so undefined. */
  isUnset?: boolean;
  /** Taken out of the query under this name, as in `const { state } = req.query`. */
  key?: string;
}
/** What a name can stand for: the state, what is stored under it, or the same with only this in its place if there is nothing. */
type Kind = "state" | "login" | "login or nothing" | "login or null" | "login or undefined";

/** Whether a value can stand for "nothing stored" where the code asks in the way that belongs to a kind. */
function isMissing(expr: ts.Expression, kind: Kind): boolean {
  if (kind === "login" || kind === "state") return isNothing(expr);
  const inner = unwrap(expr);
  return isAbsent(inner) && (kind === "login or nothing" || (kind === "login or null") === (inner.kind === ts.SyntaxKind.NullKeyword));
}

function isAwaited(expr: ts.Expression): boolean {
  let inner = expr;
  while (ts.isParenthesizedExpression(inner) || ts.isAsExpression(inner) || ts.isNonNullExpression(inner)) inner = inner.expression;
  return ts.isAwaitExpression(inner);
}

function opposite(value: boolean | undefined): boolean | undefined {
  return value === undefined ? undefined : !value;
}

class Callback {
  /** What each name is given, and where. */
  private readonly given = new Map<string, Given[]>();
  private readonly own: ts.Node[] = [];
  /** Where a name first holds something of a kind, and where it first holds something else. */
  private readonly known = new Map<string, readonly [number, number]>();
  private storedAt: number | undefined;
  private readonly texts = new Map<string, boolean>();

  constructor(
    private readonly ast: ts.SourceFile,
    private readonly node: ts.FunctionLikeDeclaration,
    private readonly readers: ReadonlyMap<string, ts.Node>
  ) {
    visitOwn(node.body!, (inner) => void this.own.push(inner));
  }

  /** The part of the function that only a request with a stored state gets to, if every code is traded there. */
  guarded(): readonly [number, number] | undefined {
    const conditions = this.own.filter((inner) => ts.isIfStatement(inner) || isOrThrow(inner) || ts.isConditionalExpression(inner) || (ts.isBinaryExpression(inner) && inner.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken));
    // Most functions have no state at all.
    if (conditions.length === 0 || !this.own.some((inner) => isGiven(this.ast, inner, "state") || (ts.isBindingElement(inner) && this.queryKey(inner) === "state"))) return undefined;
    this.collect();
    const ranges = conditions.flatMap((condition) => this.behind(condition));
    const trades = ranges.length > 0 ? this.trades() : undefined;
    if (!trades) return undefined;
    const [first, last] = [Math.min(...trades), Math.max(...trades)];
    return ranges.find((range) => range[0] <= first && last < range[1]);
  }

  /** The places that are only reached if something is stored for the state. */
  private behind(node: ts.Node): Array<readonly [number, number]> {
    const range = (part: ts.Node) => [part.getStart(this.ast), part.getEnd()] as const;
    // `login && exchange(code)`
    if (ts.isBinaryExpression(node)) {
      // The longer chain that this one is the start of has it all.
      if (ts.isBinaryExpression(node.parent) && node.parent.left === node && node.parent.operatorToken.kind === node.operatorToken.kind) return [];
      const parts = joined(node, node.operatorToken.kind);
      const at = parts.findIndex((part) => this.withoutLogin(part) === false);
      return at >= 0 && at < parts.length - 1 ? [[parts[at + 1]!.getStart(this.ast), node.getEnd()] as const] : [];
    }
    if (ts.isConditionalExpression(node)) {
      const answer = this.withoutLogin(node.condition);
      return answer === undefined ? [] : [range(answer ? node.whenFalse : node.whenTrue)];
    }
    if (isOrThrow(node)) {
      let step: ts.Node = node.parent;
      if (!ts.isAwaitExpression(step) || !this.isLookup(node, "login", true)) return [];
      while (ts.isAwaitExpression(step) || ts.isParenthesizedExpression(step) || ts.isVariableDeclaration(step) || ts.isVariableDeclarationList(step)) step = step.parent;
      return ts.isVariableStatement(step) || ts.isExpressionStatement(step) ? this.after(step) : [];
    }
    if (!ts.isIfStatement(node)) return [];
    const answer = this.withoutLogin(node.expression);
    if (answer === undefined) return [];
    const [without, within] = answer ? [node.thenStatement, node.elseStatement] : [node.elseStatement, node.thenStatement];
    return [...(within ? [range(within)] : []), ...(without && leaves(without) ? this.after(node) : [])];
  }

  /** The key of the query that a name in `const { state } = req.query` is taken from. */
  private queryKey(element: ts.BindingElement): string | undefined {
    const holder = element.parent.parent;
    if (element.initializer || element.dotDotDotToken || !ts.isVariableDeclaration(holder) || !holder.initializer) return undefined;
    return /^(?:\w+\.)*query$/.test(unwrap(holder.initializer).getText(this.ast)) ? (element.propertyName ?? element.name).getText(this.ast) : undefined;
  }

  private collect(): void {
    const own = new Set(this.own);
    const add = (name: ts.Node, rest: Omit<Given, "at"> = {}): void => {
      if (ts.isIdentifier(name)) {
        const list = this.given.get(name.text) ?? [];
        list.push({ at: name.getStart(this.ast), ...rest });
        this.given.set(name.text, list);
      }
      else if (ts.isBindingElement(name)) add(name.name, { key: this.queryKey(name) });
      else if (!ts.isPropertyAccessExpression(name) && !ts.isElementAccessExpression(name)) ts.forEachChild(name, (child) => add(child));
    };
    // A function inside this one may run at any time, so what it sets is not known.
    visitAst(this.node.body!, (inner) => {
      if (ts.isVariableDeclaration(inner)) {
        if (own.has(inner) && inner.initializer) add(inner.name, ts.isIdentifier(inner.name) ? { value: inner.initializer } : {});
        else if (ts.isForInStatement(inner.parent.parent) || ts.isForOfStatement(inner.parent.parent)) add(inner.name);
        else if (own.has(inner)) add(inner.name, { isUnset: true });
      } else if (ts.isBinaryExpression(inner) && inner.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && inner.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
        add(unwrap(inner.left), own.has(inner) && inner.operatorToken.kind === ts.SyntaxKind.EqualsToken ? { value: inner.right } : {});
      }
    });
  }

  private holds(name: string, place: number, kind: Kind): boolean {
    const id = `${kind} ${name}`;
    if (!this.known.has(id)) {
      let [right, wrong] = [Infinity, Infinity];
      for (const { at, value, key, isUnset } of this.given.get(name) ?? []) {
        if (kind === "state" ? key === "state" || (value && isGiven(this.ast, unwrap(value), "state")) : value && this.isLookup(value, kind)) right = Math.min(right, at);
        else if (isUnset ? kind === "login or null" : !value || !isMissing(value, kind)) wrong = Math.min(wrong, at);
      }
      this.known.set(id, [right, wrong]);
    }
    const [right, wrong] = this.known.get(id)!;
    return right < place && wrong >= place;
  }

  private isState(expr: ts.Expression): boolean {
    const inner = unwrap(expr);
    // `oauth:${state}`
    if (ts.isTemplateExpression(inner)) return inner.templateSpans.some((span) => this.isState(span.expression));
    // state ?? ""
    if (ts.isBinaryExpression(inner) && (inner.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken || inner.operatorToken.kind === ts.SyntaxKind.BarBarToken))
      return this.isState(inner.left) && ts.isStringLiteralLike(unwrap(inner.right)) && (unwrap(inner.right) as ts.StringLiteralLike).text === "";
    if (ts.isBinaryExpression(inner)) return inner.operatorToken.kind === ts.SyntaxKind.PlusToken && (this.isState(inner.left) || this.isState(inner.right));
    return ts.isIdentifier(inner) ? this.holds(inner.text, inner.getStart(this.ast), "state") : isGiven(this.ast, inner, "state");
  }

  /** `await store.take(state)`, also only if there is a state. A method that rewrites the text it is given does not count. */
  private isLookup(expr: ts.Expression, kind: Kind, isWaited = false): boolean {
    const inner = unwrap(expr);
    // A promise is always something, whatever comes of it.
    const isWaitedFor = isWaited || isAwaited(expr);
    if (ts.isConditionalExpression(inner)) return isMissing(inner.whenFalse, kind) && this.isLookup(inner.whenTrue, kind, isWaitedFor);
    // logins.get(state) ?? null
    if (ts.isBinaryExpression(inner) && (inner.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken || inner.operatorToken.kind === ts.SyntaxKind.BarBarToken))
      return isMissing(inner.right, kind) && this.isLookup(inner.left, kind === "login" ? kind : "login or nothing", isWaitedFor);
    if (!ts.isCallExpression(inner)) return false;
    const caught = this.caught(inner);
    if (caught) {
      const { call, answers } = caught;
      if (!isWaitedFor || answers.some((answer) => (answer ? !isMissing(answer, kind) : kind === "login or null"))) return false;
      // Where only an error says that there is nothing, the answer to it is all that stands for that.
      return this.isLookup(call, isOrThrow(call) ? "login" : kind, true);
    }
    if ((FINDS_ONE.test(calledName(inner)) || changesOne(inner)) && this.query(inner)) return isWaitedFor && this.finds(inner, kind);
    if (!this.answersWith(inner, kind)) return false;
    return LOOKUP.test(calledName(inner)) && this.asksStore(inner) && !inner.arguments.some((argument) => /\b(?:default|fallback)/.test(ts.isObjectLiteralExpression(argument) ? argument.getText(this.ast) : ""));
  }

  /** The lookup in `store.take(state).catch(() => null)`, and all that can come of an error. Missing in there is what a function gives that just ends. */
  private caught(call: ts.CallExpression): { call: ts.CallExpression; answers: Array<ts.Expression | undefined> } | undefined {
    const callee = unwrap(call.expression);
    const lookup = ts.isPropertyAccessExpression(callee) && callee.name.text === "catch" ? unwrap(callee.expression) : undefined;
    const handler = call.arguments[0] && unwrap(call.arguments[0]);
    if (!lookup || !ts.isCallExpression(lookup) || calledName(lookup) === "catch" || !handler) return undefined;
    const isLog = (name: ts.Expression) => /^console\.(?:log|info|warn|error|debug)$/.test(name.getText(this.ast));
    if (isLog(handler)) return { call: lookup, answers: [undefined] };
    if (!(ts.isArrowFunction(handler) || ts.isFunctionExpression(handler)) || handler.asteriskToken || handler.modifiers) return undefined;
    const { body } = handler;
    if (!ts.isBlock(body)) return { call: lookup, answers: [ts.isCallExpression(body) && isLog(body.expression) ? undefined : body] };
    const answers: Array<ts.Expression | undefined> = leaves(body) ? [] : [undefined];
    visitOwn(body, (inner) => void (ts.isReturnStatement(inner) && answers.push(inner.expression)));
    return { call: lookup, answers };
  }

  private query(call: ts.CallExpression): ts.ObjectLiteralExpression | undefined {
    const query = call.arguments[0] && unwrap(call.arguments[0]);
    return query && ts.isObjectLiteralExpression(query) && ts.isPropertyAccessExpression(unwrap(call.expression)) ? query : undefined;
  }

  /**
   * Whether a query finds a record only under the state: `findUnique({ where: { state } })`,
   * `findOne({ state })` or `findFirst({ where: eq(logins.state, state) })`.
   */
  private finds(call: ts.CallExpression, kind: Kind): boolean {
    const [query, name] = [this.query(call)!, calledName(call)];
    const where = property(query, "where");
    if ((!where && !name.startsWith("findOne")) || call.getStart(this.ast) >= this.stored()) return false;
    const condition = where && unwrap(where);
    if (condition && !ts.isObjectLiteralExpression(condition)) return kind !== "login or null" && this.isEqual(condition);
    if (kind === "login or undefined") return false;
    const state = this.stateIn(condition ?? query);
    // A value that is missing can count as no condition at all, and one from `?state[not]=x` as another condition.
    return state !== undefined && (name.startsWith("findUnique") || changesOne(call) || this.isText(state));
  }

  /** `eq(logins.state, state)`, also in an `and(...)` or in a function that gives it. */
  private isEqual(condition: ts.Expression): boolean {
    const inner = unwrap(condition);
    if (ts.isArrowFunction(inner)) return !ts.isBlock(inner.body) && this.isEqual(inner.body);
    if (!ts.isCallExpression(inner)) return false;
    const name = calledName(inner);
    return name === "and" ? inner.arguments.some((part) => this.isEqual(part)) : name === "eq" && inner.arguments.slice(0, 2).some((side) => this.isState(side));
  }

  /** The state where an object asks for a record that has exactly this, whatever else it asks for. */
  private stateIn(condition: ts.ObjectLiteralExpression, isNested = false): ts.Expression | undefined {
    for (const item of condition.properties) {
      const value = ts.isShorthandPropertyAssignment(item) ? item.name : ts.isPropertyAssignment(item) ? unwrap(item.initializer) : undefined;
      const name = item.name && !ts.isComputedPropertyName(item.name) ? item.name.text : "";
      if (!value || name === "" || /^(?:OR|NOT|\$(?!and$|eq$).*)$/.test(name)) continue;
      // In `{ state: { equals: state } }` the name says how, in `{ provider_state: { provider, state } }` it is a column.
      if (this.isState(value) && (!isNested || /^(?:equals|\$eq|\w*state)$/i.test(name))) return value;
      const parts = /^(?:AND|\$and)$/.test(name) && ts.isArrayLiteralExpression(value) ? value.elements.map(unwrap) : [value];
      for (const part of parts) {
        const found = ts.isObjectLiteralExpression(part) ? this.stateIn(part, !/^(?:AND|\$and)$/.test(name)) : undefined;
        if (found) return found;
      }
    }
    return undefined;
  }

  /** Whether a state is a text and not missing, or the function turns the request away. */
  private isText(state: ts.Expression): boolean {
    if (!ts.isIdentifier(state)) return ts.isTemplateExpression(state);
    let answer = this.texts.get(state.text);
    if (answer === undefined) this.texts.set(state.text, (answer = this.isTextName(state.text)));
    return answer;
  }

  private isTextName(name: string): boolean {
    const isAsked = (condition: ts.Expression): boolean =>
      joined(condition, ts.SyntaxKind.BarBarToken).some(
        (part) => ts.isBinaryExpression(part) && /^!==?$/.test(part.operatorToken.getText(this.ast)) && ts.isTypeOfExpression(part.left) && unwrap(part.left.expression).getText(this.ast) === name && ts.isStringLiteralLike(part.right) && part.right.text === "string"
      );
    if (this.own.some((inner) => ts.isIfStatement(inner) && leaves(inner.thenStatement) && isAsked(inner.expression))) return true;
    return requiredIn(this.ast, this.node).has(name) && (this.given.get(name) ?? []).every(({ value }) => value !== undefined && ts.isCallExpression(unwrap(value)));
  }

  /** A Map has undefined for what it does not hold, a key-value store null. The other of the two never comes. */
  private answersWith(call: ts.CallExpression, kind: Kind): boolean {
    const callee = unwrap(call.expression);
    if ((kind !== "login or null" && kind !== "login or undefined") || !ts.isPropertyAccessExpression(callee)) return true;
    const store = callee.expression.getText(this.ast);
    if (kind === "login or undefined") return !/kv|redis|storage/i.test(store);
    return !new RegExp(`(?:^|[^\\w$])${/[\w$]+$/.exec(store)?.[0].replace(/\$/g, "\\$&") ?? "(?!)"}\\s*(?::[^=;\\n]*)?=\\s*new (?:Weak)?Map\\b`).test(this.ast.text);
  }

  /** Whether something other than the request is asked for the state, before the function itself has put anything there. */
  private asksStore(call: ts.CallExpression): boolean {
    const callee = unwrap(call.expression);
    if (!ts.isPropertyAccessExpression(callee) || !call.arguments[0] || FROM_REQUEST.test(callee.expression.getText(this.ast)) || !this.isState(call.arguments[0])) return false;
    return call.getStart(this.ast) < this.stored();
  }

  /** Where the function first puts something under the state itself. */
  private stored(): number {
    if (this.storedAt === undefined) {
      const holdsState = (value: ts.Node): boolean => {
        let found = false;
        visitAst(value, (inner) => void (found ||= ts.isIdentifier(inner) && !(ts.isPropertyAssignment(inner.parent) && inner.parent.name === inner) && this.isState(inner)));
        return found;
      };
      const stores = this.own.filter((inner) => {
        if (ts.isCallExpression(inner) && /^(?:create|insert|save|upsert|add|values)(?![a-z])/.test(calledName(inner)) && this.query(inner)) return holdsState(inner.arguments[0]!);
        if (ts.isCallExpression(inner)) return STORES.test(calledName(inner)) && inner.arguments[0] !== undefined && this.isState(inner.arguments[0]);
        return ts.isBinaryExpression(inner) && inner.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isElementAccessExpression(inner.left) && this.isState(inner.left.argumentExpression);
      });
      this.storedAt = Math.min(...stores.slice(0, 1).map((inner) => inner.getStart(this.ast)), Infinity);
    }
    return this.storedAt;
  }

  /**
   * What a condition comes to if nothing is stored for the state, whatever else
   * holds: `!login || expired` is true then and `login && fresh` is false.
   * Missing where that depends on more.
   */
  private withoutLogin(condition: ts.Expression): boolean | undefined {
    const inner = unwrap(condition);
    if (ts.isPrefixUnaryExpression(inner) && inner.operator === ts.SyntaxKind.ExclamationToken) return opposite(this.withoutLogin(inner.operand));
    if (ts.isIdentifier(inner)) return this.holds(inner.text, inner.getStart(this.ast), "login") ? false : undefined;
    if (ts.isCallExpression(inner)) return KNOWS.test(calledName(inner)) && this.asksStore(inner) ? false : undefined;
    if (!ts.isBinaryExpression(inner)) return undefined;
    const { kind } = inner.operatorToken;
    if (kind === ts.SyntaxKind.BarBarToken || kind === ts.SyntaxKind.AmpersandAmpersandToken) {
      const settles = kind === ts.SyntaxKind.BarBarToken;
      const sides = joined(inner, kind).map((part) => this.withoutLogin(part));
      return sides.includes(settles) ? settles : sides.includes(undefined) ? undefined : !settles;
    }
    if (!COMPARISONS.has(kind)) return undefined;
    const isSame = kind === ts.SyntaxKind.EqualsEqualsToken || kind === ts.SyntaxKind.EqualsEqualsEqualsToken;
    // typeof login === "undefined"
    const [type, text] = [unwrap(inner.left), unwrap(inner.right)];
    if (ts.isTypeOfExpression(type) && ts.isStringLiteralLike(text) && text.text === "undefined") {
      const asked = unwrap(type.expression);
      return ts.isIdentifier(asked) && this.holds(asked.text, inner.getStart(this.ast), "login or undefined") ? isSame : undefined;
    }
    const isStrict = kind === ts.SyntaxKind.EqualsEqualsEqualsToken || kind === ts.SyntaxKind.ExclamationEqualsEqualsToken;
    const [name, value] = isAbsent(unwrap(inner.left)) ? [inner.right, inner.left] : [inner.left, inner.right];
    const [login, absent] = [unwrap(name), unwrap(value)];
    if (!ts.isIdentifier(login) || !isAbsent(absent)) return undefined;
    const isNull = absent.kind === ts.SyntaxKind.NullKeyword;
    return this.holds(login.text, inner.getStart(this.ast), !isStrict ? "login or nothing" : isNull ? "login or null" : "login or undefined") ? isSame : undefined;
  }

  /** The places that may trade the code: calls that are given it, or are named after that. Missing if they cannot be told. */
  private trades(): number[] | undefined {
    const names = new Set<string>();
    const holdsCode = (value: ts.Node): boolean => {
      let found = false;
      visitAst(value, (inner) => void (found ||= isGiven(this.ast, inner, "code") || (ts.isIdentifier(inner) && names.has(inner.text) && !(ts.isPropertyAccessExpression(inner.parent) && inner.parent.name === inner))));
      return found;
    };
    const waiting: Array<{ name: string; value?: ts.Node; key?: string }> = [];
    for (const [name, values] of this.given) waiting.push(...values.map((entry) => ({ name, ...entry })));
    for (const inner of this.own) {
      if (ts.isVariableDeclaration(inner) && inner.initializer && !ts.isIdentifier(inner.name)) for (const name of namesIn(inner.name)) waiting.push({ name, value: inner.initializer });
      if (!ts.isCallExpression(inner) || !FILLS.test(calledName(inner)) || !ts.isPropertyAccessExpression(inner.expression)) continue;
      const form = unwrap(inner.expression.expression);
      if (ts.isIdentifier(form)) for (const value of inner.arguments) waiting.push({ name: form.text, value });
    }
    for (let step = 0, grown = true; grown; step++) {
      if (step === MAX_STEPS) return undefined;
      grown = false;
      for (const { name, value, key } of waiting) {
        if (names.has(name) || !(key === "code" || (value && holdsCode(value)))) continue;
        names.add(name);
        grown = true;
      }
    }
    const found: number[] = [];
    visitAst(this.node.body!, (inner) => {
      if (!ts.isCallExpression(inner) || isGiven(this.ast, inner, "code")) return;
      const name = calledName(inner);
      const isTrade = TRADES.test(name) || this.readers.has(name) || (!LOOKS.test(name) && !FILLS.test(name) && inner.arguments.some(holdsCode));
      if (isTrade) found.push(inner.getStart(this.ast));
    });
    return found;
  }

  /** What is left of the block after a check, and of each block around it that every request leaves only past the check. */
  private after(check: ts.Statement): Array<readonly [number, number]> {
    const ranges: Array<readonly [number, number]> = [];
    let step: ts.Node = check;
    for (;;) {
      const around: ts.Node = step.parent;
      if (ts.isBlock(around) || ts.isCaseOrDefaultClause(around)) ranges.push([step.getEnd(), around.getEnd()]);
      if (!goesOn(step, around)) return ranges;
      step = around;
    }
  }
}

/** Whether whoever gets past a node has gone through this part of it. */
function goesOn(step: ts.Node, around: ts.Node): boolean {
  if (ts.isBlock(around)) return !ts.isFunctionLike(around.parent);
  if (ts.isIfStatement(around)) return around.elseStatement === step ? leaves(around.thenStatement) : around.elseStatement !== undefined && leaves(around.elseStatement);
  // An error in the block goes to the caller, or to a catch that does not go on either.
  return ts.isTryStatement(around) && (around.finallyBlock === step || (around.tryBlock === step && (!around.catchClause || leaves(around.catchClause.block))));
}

function property(object: ts.ObjectLiteralExpression, name: string): ts.Expression | undefined {
  for (const item of object.properties) if (ts.isPropertyAssignment(item) && (ts.isIdentifier(item.name) || ts.isStringLiteralLike(item.name)) && item.name.text === name) return item.initializer;
  return undefined;
}

function namesIn(pattern: ts.BindingName): string[] {
  return ts.isIdentifier(pattern) ? [pattern.text] : pattern.elements.flatMap((element) => (ts.isBindingElement(element) ? namesIn(element.name) : []));
}
