import ts from "typescript";
import { visitAst } from "./ast.js";

/** `module.member` behind each local name, e.g. `cp` is `child_process.*` and `run` is `child_process.exec`. */
const originsByFile = new WeakMap<ts.SourceFile, Map<string, string>>();

/** Wrappers that return a function, or a module, which behaves like the one passed in: by what they are, or by name where that is not known. */
const PROMISIFY = /^(?:util\.promisify|bluebird\.promisify(?:All)?|pify|es6-promisify(?:\.promisify)?|util-promisify)(?:\.\*)?$/;
const PROMISIFY_NAME = /^(?:util\.)?promisify$/;
/** What compilers and bundlers put around `require` so that it reads like an import. */
const MODULE_INTEROP = /^(?:tslib(?:_\d+)?\.)?(?:__toESM|__importStar|__importDefault|_{0,2}interop(?:Require)?(?:Default|Wildcard|Namespace)\w*)$/;
/** Stands for a function made by `createRequire`. */
const REQUIRE = "#require";

function moduleName(node: ts.Node | undefined): string | undefined {
  return node && ts.isStringLiteralLike(node) ? node.text.replace(/^node:/, "") : undefined;
}

export function unwrap(expr: ts.Expression): ts.Expression {
  let inner = expr;
  while (
    ts.isParenthesizedExpression(inner) ||
    ts.isAwaitExpression(inner) ||
    ts.isAsExpression(inner) ||
    ts.isNonNullExpression(inner) ||
    ts.isTypeAssertionExpression(inner) ||
    ts.isSatisfiesExpression(inner)
  )
    inner = inner.expression;
  // `(0, cp.exec)(...)`, as compilers write it.
  return ts.isBinaryExpression(inner) && inner.operatorToken.kind === ts.SyntaxKind.CommaToken ? unwrap(inner.right) : inner;
}

function member(origin: string, name: string): string | undefined {
  if (!origin.endsWith(".*")) return name === "default" ? origin : undefined;
  return name === "default" || name === "promises" ? origin : `${origin.slice(0, -1)}${name}`;
}

/**
 * Where a function kept in an object or on `this` is remembered: by the
 * declaration of that object, or by the class, so that a method of the same
 * name on something else is not taken for it.
 */
function holderKey(expr: ts.Expression): string | undefined {
  if (!ts.isPropertyAccessExpression(expr)) return undefined;
  const owner = unwrap(expr.expression);
  if (owner.kind === ts.SyntaxKind.ThisKeyword) {
    const made = thisOwner(owner);
    return made && memberKey(made.owner, made.isStatic, expr.name.text);
  }
  if (!ts.isIdentifier(owner) || blockDeclaring(owner)) return undefined;
  const binding = lookupBinding(owner, owner.text);
  if (binding === "parameter") return undefined;
  if (binding) return `@${binding.pos}.${expr.name.text}`;
  return owner.text === "exports" ? `exports.${expr.name.text}` : undefined;
}

function memberKey(owner: ts.Node, isStatic: boolean, name: string): string {
  return `${isStatic ? "static" : "this"}@${owner.pos}.${name}`;
}

/** What `this` stands for: the class around it, or else the function or object literal. */
function thisOwner(at: ts.Node): { owner: ts.Node; isStatic: boolean } | undefined {
  for (let node = at.parent; node; node = node.parent) {
    if (ts.isClassElement(node) && ts.isClassLike(node.parent)) return { owner: node.parent, isStatic: isStaticMember(node) };
    if (ts.isObjectLiteralElement(node) && !ts.isPropertyAssignment(node)) return { owner: node.parent, isStatic: false };
    if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)) return { owner: node, isStatic: false };
  }
  return undefined;
}

function isStaticMember(node: ts.Node): boolean {
  return (
    ts.isClassStaticBlockDeclaration(node) ||
    (ts.canHaveModifiers(node) && ts.getModifiers(node)?.some((modifier) => modifier.kind === ts.SyntaxKind.StaticKeyword) === true)
  );
}

/** The function kept under a key; for `this.run` also one that a parent class in the same file keeps. */
function heldOrigin(expr: ts.Expression, names: ReadonlyMap<string, string>): string | undefined {
  const key = holderKey(expr);
  const kept = key && names.get(key);
  if (kept || !ts.isPropertyAccessExpression(expr) || unwrap(expr.expression).kind !== ts.SyntaxKind.ThisKeyword) return kept;
  const made = thisOwner(unwrap(expr.expression));
  let owner = made?.owner;
  for (let depth = 0; owner && ts.isClassLike(owner) && depth < 10; depth++) {
    if (owner.members.some((own) => own.name?.getText() === expr.name.text && isStaticMember(own) === made!.isStatic)) return undefined;
    const parent: ts.Expression | undefined = owner.heritageClauses?.find((clause) => clause.token === ts.SyntaxKind.ExtendsKeyword)?.types[0]?.expression;
    owner = parent && ts.isIdentifier(parent) ? classesOf(expr.getSourceFile()).get(parent.text) : undefined;
    const inherited = owner && names.get(memberKey(owner, made!.isStatic, expr.name.text));
    if (inherited) return inherited;
  }
  return undefined;
}

const classesByFile = new WeakMap<ts.SourceFile, Map<string, ts.ClassLikeDeclaration>>();
function classesOf(ast: ts.SourceFile): Map<string, ts.ClassLikeDeclaration> {
  let known = classesByFile.get(ast);
  if (!known) {
    const found = new Map<string, ts.ClassLikeDeclaration>();
    visitAst(ast, (node) => void (ts.isClassLike(node) && node.name && found.set(node.name.text, node)));
    classesByFile.set(ast, (known = found));
  }
  return known;
}

const blockNamesByNode = new WeakMap<ts.Node, Set<string>>();

/** Names that a loop, `catch` or `switch` declares for what is inside it. */
function blockNames(node: ts.Node): Set<string> | undefined {
  const isLoop = ts.isForOfStatement(node) || ts.isForInStatement(node) || ts.isForStatement(node);
  if (!isLoop && !ts.isCatchClause(node) && !ts.isCaseBlock(node)) return undefined;
  let known = blockNamesByNode.get(node);
  if (known) return known;
  known = new Set();
  const names = known;
  const add = (binding: ts.BindingName): void => {
    if (ts.isIdentifier(binding)) names.add(binding.text);
    else for (const element of binding.elements) if (ts.isBindingElement(element)) add(element.name);
  };
  const addList = (list: ts.Node | undefined): void => {
    if (list && ts.isVariableDeclarationList(list)) for (const declaration of list.declarations) add(declaration.name);
  };
  if (ts.isCatchClause(node)) node.variableDeclaration && add(node.variableDeclaration.name);
  else if (ts.isCaseBlock(node)) {
    for (const clause of node.clauses) for (const statement of clause.statements) if (ts.isVariableStatement(statement)) addList(statement.declarationList);
  } else addList(node.initializer);
  blockNamesByNode.set(node, names);
  return names;
}

/** The loop, `catch` or `switch` that gives a name its meaning, unless something closer to the name does. */
export function blockDeclaring(name: ts.Identifier): ts.Node | undefined {
  for (let at: ts.Node = name.parent; at; at = at.parent) {
    if (blockNames(at)?.has(name.text)) return at;
    if ((ts.isFunctionLike(at) || ts.isBlock(at)) && declaredNames(at).has(name.text)) return undefined;
  }
  return undefined;
}

/** Whether a name or property is given a new value where it stands: assigned, counted up, or a target of destructuring or a loop. */
export function isWriteTarget(expr: ts.Node): boolean {
  let at = expr;
  for (let parent = at.parent; parent; at = parent, parent = parent.parent) {
    if (ts.isBinaryExpression(parent)) {
      const { kind } = parent.operatorToken;
      return parent.left === at && kind >= ts.SyntaxKind.FirstAssignment && kind <= ts.SyntaxKind.LastAssignment;
    }
    if (ts.isForOfStatement(parent) || ts.isForInStatement(parent)) return parent.initializer === at;
    if (ts.isPrefixUnaryExpression(parent) || ts.isPostfixUnaryExpression(parent))
      return parent.operator === ts.SyntaxKind.PlusPlusToken || parent.operator === ts.SyntaxKind.MinusMinusToken;
    if (ts.isDeleteExpression(parent)) return true;
    if (ts.isPropertyAssignment(parent) ? parent.initializer !== at : ts.isShorthandPropertyAssignment(parent) && parent.name !== at) return false;
    const isPattern =
      ts.isPropertyAssignment(parent) ||
      ts.isShorthandPropertyAssignment(parent) ||
      ts.isSpreadAssignment(parent) ||
      ts.isSpreadElement(parent) ||
      ts.isObjectLiteralExpression(parent) ||
      ts.isArrayLiteralExpression(parent) ||
      ts.isParenthesizedExpression(parent) ||
      ts.isAsExpression(parent) ||
      ts.isNonNullExpression(parent) ||
      ts.isSatisfiesExpression(parent) ||
      ts.isTypeAssertionExpression(parent);
    if (!isPattern) return false;
  }
  return false;
}

function originOf(expr: ts.Expression, names: ReadonlyMap<string, string>, depth = 0): string | undefined {
  if (depth > 50) return undefined;
  const again = (next: ts.Expression) => originOf(next, names, depth + 1);
  const inner = unwrap(expr);
  if (ts.isIdentifier(inner)) return isParameterName(inner) ? parameterOrigin(inner, [], names) : names.get(inner.text);
  if (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) {
    const name = ts.isPropertyAccessExpression(inner)
      ? inner.name.text
      : ts.isStringLiteralLike(inner.argumentExpression)
        ? inner.argumentExpression.text
        : undefined;
    const base = name === undefined ? undefined : again(inner.expression);
    if (base) return member(base, name!);
    const given = givenMember(inner);
    return given ? parameterOrigin(given.parameter, given.path, names) : heldOrigin(inner, names);
  }
  // `process.env.SYNC ? execSync : exec`, `options.exec ?? exec`
  if (ts.isConditionalExpression(inner)) return again(inner.whenTrue) ?? again(inner.whenFalse);
  if (ts.isBinaryExpression(inner) && CHOICES.has(inner.operatorToken.kind)) return again(inner.left) ?? again(inner.right);
  // `{ ...cp }`
  if (ts.isObjectLiteralExpression(inner))
    return inner.properties.map((p) => (ts.isSpreadAssignment(p) ? again(p.expression) : undefined)).find((origin) => origin?.endsWith(".*"));
  if (ts.isCallExpression(inner) && inner.arguments.length > 0) {
    const callee = unwrap(inner.expression);
    // `fn.bind(...)` is still that function, unless `bind` is one that is kept here.
    const isBind = ts.isPropertyAccessExpression(callee) && callee.name.text === "bind";
    const wrapper = isBind ? heldOrigin(callee, names) : again(callee);
    if (isBind && wrapper === undefined) return again(callee.expression);
    if ((ts.isIdentifier(callee) && callee.text === "require") || callee.kind === ts.SyntaxKind.ImportKeyword || wrapper === REQUIRE) {
      const name = moduleName(inner.arguments[0]);
      return name && `${name}.*`;
    }
    if (wrapper === "module.createRequire") return REQUIRE;
    const name = writtenName(callee);
    const isWrapper = wrapper !== undefined ? PROMISIFY.test(wrapper) : PROMISIFY_NAME.test(name) || MODULE_INTEROP.test(name);
    if (isWrapper) return again(inner.arguments[0]);
  }
  return undefined;
}

/** `promisify` or `util.promisify` as written; empty for anything longer, whose text is not worth copying at every link of a chain. */
function writtenName(callee: ts.Expression): string {
  const isShort = ts.isIdentifier(callee) || (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression));
  return isShort ? callee.getText() : "";
}

const CHOICES = new Set([ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.AmpersandAmpersandToken]);

function isParameterName(name: ts.Identifier): boolean {
  return lookupBinding(name, name.text) === "parameter" && !blockDeclaring(name);
}

/** `opts.sh.run` where `opts` is a parameter, as the parameter and the way from it. */
function givenMember(expr: ts.Expression): { parameter: ts.Identifier; path: string[] } | undefined {
  const path: string[] = [];
  let inner = expr;
  for (; ts.isPropertyAccessExpression(inner); inner = unwrap(inner.expression)) path.unshift(inner.name.text);
  return ts.isIdentifier(inner) && isParameterName(inner) ? { parameter: inner, path } : undefined;
}

type FunctionWithBody = ts.FunctionLikeDeclaration;
/** One value a parameter can have, and the way from that value to what the name stands for. */
export interface Given {
  value: ts.Expression;
  path: string[];
}

/** What has been worked out per file, and the questions that are being answered right now. */
const parameterOrigins = new WeakMap<ts.SourceFile, Map<string, string | undefined>>();
const asking = new Set<string>();
let ranInCircle = false;
let parameterSteps = 0;
/** Callers of callers fan out; a parameter that takes this many steps is not worth following. */
const MAX_PARAMETER_STEPS = 5000;
/** A function that calls itself with a part of what it was given adds a key each time round, so no question comes up twice. */
const MAX_KEYS = 8;
const MAX_OPEN_QUESTIONS = 60;

/**
 * What a parameter stands for when this file itself hands a function over: as
 * the default value, in a call, or as a fallback inside the function. Callers
 * in other files are not seen, and add nothing.
 */
function parameterOrigin(name: ts.Identifier, path: readonly string[], names: ReadonlyMap<string, string>): string | undefined {
  const owner = functionDeclaring(name);
  if (!owner) return undefined;
  const ast = name.getSourceFile();
  let known = parameterOrigins.get(ast);
  if (!known) parameterOrigins.set(ast, (known = new Map()));
  const key = [owner.pos, name.text, ...path].join(".");
  if (known.has(key)) return known.get(key);
  if (asking.has(key) || path.length > MAX_KEYS || asking.size >= MAX_OPEN_QUESTIONS) {
    ranInCircle = true;
    return undefined;
  }
  const isFirst = asking.size === 0;
  if (isFirst) {
    ranInCircle = false;
    parameterSteps = 0;
  }
  asking.add(key);
  try {
    let origin: string | undefined;
    for (const given of givenValues(owner, name.text)) {
      if (parameterSteps > MAX_PARAMETER_STEPS) break;
      origin = originAt(given.value, [...given.path, ...path], names);
      if (origin) break;
    }
    if (origin || isFirst || !ranInCircle) known.set(key, origin);
    return origin;
  } finally {
    asking.delete(key);
  }
}

function functionDeclaring(name: ts.Identifier): FunctionWithBody | undefined {
  for (let at: ts.Node = name.parent; at; at = at.parent) if (ts.isFunctionLike(at) && declaredNames(at).has(name.text)) return at as FunctionWithBody;
  return undefined;
}

/** What `value.a.b` stands for. */
function originAt(value: ts.Expression, path: readonly string[], names: ReadonlyMap<string, string>): string | undefined {
  if (++parameterSteps > MAX_PARAMETER_STEPS) return undefined;
  const inner = unwrap(value);
  if (ts.isIdentifier(inner)) {
    if (isParameterName(inner)) return parameterOrigin(inner, path, names);
    if (blockDeclaring(inner)) return undefined;
  }
  const isHidden = ts.isIdentifier(inner) && isShadowed(inner, inner.text, names);
  if (path.length === 0) return isHidden ? undefined : originOf(inner, names);
  if (ts.isObjectLiteralExpression(inner)) {
    for (const property of inner.properties) {
      if (!property.name || !(ts.isIdentifier(property.name) || ts.isStringLiteral(property.name)) || property.name.text !== path[0]) continue;
      if (ts.isPropertyAssignment(property)) return originAt(property.initializer, path.slice(1), names);
      if (ts.isShorthandPropertyAssignment(property)) return originAt(property.name, path.slice(1), names);
    }
  }
  if (ts.isBinaryExpression(inner) && CHOICES.has(inner.operatorToken.kind)) return originAt(inner.left, path, names) ?? originAt(inner.right, path, names);
  if (ts.isIdentifier(inner)) {
    const binding = lookupBinding(inner, inner.text);
    if (binding && binding !== "parameter" && ts.isIdentifier(binding.name)) {
      const kept = path.length === 1 ? names.get(`@${binding.pos}.${path[0]}`) : undefined;
      if (kept) return kept;
      if (binding.initializer && ts.isObjectLiteralExpression(unwrap(binding.initializer))) return originAt(binding.initializer, path, names);
    }
  }
  if (isHidden) return undefined;
  return path.reduce<string | undefined>((origin, name) => origin && member(origin, name), originOf(inner, names));
}

/** Every value this file gives a name that a function's parameters declare. */
function givenValues(owner: FunctionWithBody, name: string): Given[] {
  const values: Given[] = [];
  owner.parameters.forEach((parameter, index) => {
    const found = wayTo(parameter.name, name);
    if (!found || parameter.dotDotDotToken) return;
    if (found.fallback) values.push({ value: found.fallback, path: [] });
    if (parameter.initializer) values.push({ value: parameter.initializer, path: found.path });
    for (const args of argumentsOf(owner)) {
      const spread = args.findIndex(ts.isSpreadElement);
      if (args[index] && (spread === -1 || spread > index)) values.push({ value: args[index], path: found.path });
    }
  });
  // `run = run ?? exec`
  for (const value of writesOf(owner.getSourceFile()).get(owner)?.get(name) ?? []) values.push({ value, path: [] });
  return values;
}

/** What this file passes for a parameter, each with the keys that lead from there to the name. */
export function valuesOfParameter(name: ts.Identifier): Given[] {
  const owner = functionDeclaring(name);
  return owner ? givenValues(owner, name.text) : [];
}

/** The class, object or function that `this` belongs to. */
export function ownerOfThis(at: ts.Node): ts.Node | undefined {
  return thisOwner(at)?.owner;
}

/** The keys that lead from a parameter to a name it declares, and the default at that name. */
function wayTo(binding: ts.BindingName, name: string): { path: string[]; fallback?: ts.Expression } | undefined {
  if (ts.isIdentifier(binding)) return binding.text === name ? { path: [] } : undefined;
  if (!ts.isObjectBindingPattern(binding)) return undefined;
  for (const element of binding.elements) {
    const key = element.propertyName ?? element.name;
    const inner = wayTo(element.name, name);
    if (!inner || element.dotDotDotToken || !(ts.isIdentifier(key) || ts.isStringLiteral(key))) continue;
    return { path: [key.text, ...inner.path], fallback: inner.fallback ?? (ts.isIdentifier(element.name) ? element.initializer : undefined) };
  }
  return undefined;
}

interface CallSites {
  /** `show(...)` and `new Git(...)` by the name they are written with. */
  named: Map<string, (ts.CallExpression | ts.NewExpression)[]>;
  /** `this.show(...)` by the class and name. */
  own: Map<string, ts.CallExpression[]>;
  /** `super(...)` by the name of the parent class. */
  parent: Map<string, ts.CallExpression[]>;
}
const callSitesByFile = new WeakMap<ts.SourceFile, CallSites>();

function callSitesOf(ast: ts.SourceFile): CallSites {
  let known = callSitesByFile.get(ast);
  if (known) return known;
  known = { named: new Map(), own: new Map(), parent: new Map() };
  const { named, own, parent } = known;
  const add = <T>(to: Map<string, T[]>, key: string, call: T): void => {
    const others = to.get(key);
    if (others) others.push(call);
    else to.set(key, [call]);
  };
  visitAst(ast, (node) => {
    if (!ts.isCallExpression(node) && !ts.isNewExpression(node)) return;
    const callee = unwrap(node.expression);
    if (ts.isIdentifier(callee)) add(named, callee.text, node);
    else if (ts.isNewExpression(node)) return;
    else if (callee.kind === ts.SyntaxKind.SuperKeyword) {
      const made = thisOwner(callee)?.owner;
      const extended = made && ts.isClassLike(made) ? made.heritageClauses?.find((clause) => clause.token === ts.SyntaxKind.ExtendsKeyword)?.types[0]?.expression : undefined;
      if (extended && ts.isIdentifier(extended)) add(parent, extended.text, node);
    } else if (ts.isPropertyAccessExpression(callee) && unwrap(callee.expression).kind === ts.SyntaxKind.ThisKeyword) {
      const made = thisOwner(callee.expression);
      if (made) add(own, memberKey(made.owner, made.isStatic, callee.name.text), node);
    }
  });
  callSitesByFile.set(ast, known);
  return known;
}

const argumentsByFunction = new WeakMap<ts.Node, (readonly ts.Expression[])[]>();

/** The arguments of each call of a function that this file makes by name, or where it is written. */
function argumentsOf(owner: FunctionWithBody): (readonly ts.Expression[])[] {
  const known = argumentsByFunction.get(owner);
  if (known) return known;
  const found = findArguments(owner);
  argumentsByFunction.set(owner, found);
  return found;
}

function findArguments(owner: FunctionWithBody): (readonly ts.Expression[])[] {
  const { named, own, parent } = callSitesOf(owner.getSourceFile());
  const listOf = (calls: readonly (ts.CallExpression | ts.NewExpression)[] = []) => calls.map((call) => call.arguments ?? []);
  if (ts.isConstructorDeclaration(owner)) {
    const name = ts.isClassLike(owner.parent) ? (owner.parent.name ?? variableOf(owner.parent)?.name) : undefined;
    if (!name || !ts.isIdentifier(name)) return [];
    const isThis = classesOf(owner.getSourceFile()).get(name.text) === owner.parent || !owner.parent.name;
    return isThis ? [...listOf(named.get(name.text)?.filter(ts.isNewExpression)), ...listOf(parent.get(name.text))] : [];
  }
  if (ts.isMethodDeclaration(owner))
    return ts.isClassLike(owner.parent) ? listOf(own.get(memberKey(owner.parent, isStaticMember(owner), owner.name.getText()))) : [];
  if (ts.isFunctionDeclaration(owner)) return owner.name ? listOf(named.get(owner.name.text)?.filter((call) => scopeNaming(call, owner.name!.text) === owner.parent)) : [];
  if (!ts.isArrowFunction(owner) && !ts.isFunctionExpression(owner)) return [];
  const variable = variableOf(owner);
  if (variable && ts.isIdentifier(variable.name)) {
    const { text } = variable.name;
    return listOf(named.get(text)?.filter((call) => lookupBinding(call, text) === variable));
  }
  // `(function (cp) { ... })(require("child_process"))`
  let around: ts.Node = owner.parent;
  while (ts.isParenthesizedExpression(around)) around = around.parent;
  if (ts.isCallExpression(around) && unwrap(around.expression) === owner) return [around.arguments];
  if (!ts.isPropertyAccessExpression(around) || around.name.text !== "call" || !ts.isCallExpression(around.parent) || around.parent.expression !== around) return [];
  return [around.parent.arguments.slice(1)];
}

function variableOf(value: ts.Node): ts.VariableDeclaration | undefined {
  let around = value.parent;
  while (ts.isParenthesizedExpression(around)) around = around.parent;
  return ts.isVariableDeclaration(around) ? around : undefined;
}

function scopeNaming(at: ts.Node, name: string): ts.Node | undefined {
  let scope = scopeAround(at);
  while (scope && !declaredNames(scope).has(name)) scope = scopeAround(scope);
  return scope;
}

type Writes = Map<FunctionWithBody, Map<string, ts.Expression[]>>;
const writesByFile = new WeakMap<ts.SourceFile, Writes>();

/**
 * Plain assignments to parameters, by the function and the name. Sorted once for
 * the whole file: in a bundle, thousands of functions call a parameter `e`.
 */
function writesOf(ast: ts.SourceFile): Writes {
  const known = writesByFile.get(ast);
  if (known) return known;
  const found: Writes = new Map();
  const kinds = [ts.SyntaxKind.EqualsToken, ts.SyntaxKind.BarBarEqualsToken, ts.SyntaxKind.QuestionQuestionEqualsToken];
  visitAst(ast, (node) => {
    if (!ts.isBinaryExpression(node) || !ts.isIdentifier(node.left) || !kinds.includes(node.operatorToken.kind)) return;
    const owner = isParameterName(node.left) ? functionDeclaring(node.left) : undefined;
    if (!owner) return;
    let byName = found.get(owner);
    if (!byName) found.set(owner, (byName = new Map()));
    const others = byName.get(node.left.text);
    if (others) others.push(node.right);
    else byName.set(node.left.text, [node.right]);
  });
  writesByFile.set(ast, found);
  return found;
}

function collectOrigins(ast: ts.SourceFile): Map<string, string> {
  const known = originsByFile.get(ast);
  if (known) return known;
  const names = new Map<string, string>();
  const bind = (name: ts.BindingName, origin: string): void => {
    if (ts.isIdentifier(name)) names.set(name.text, origin);
    else if (ts.isObjectBindingPattern(name))
      for (const element of name.elements) {
        const key = element.propertyName ?? element.name;
        const inner = ts.isIdentifier(key) || ts.isStringLiteral(key) ? member(origin, key.text) : undefined;
        if (inner) bind(element.name, inner);
      }
  };
  // `const sh = { run: exec }`
  const keep = (declaration: ts.VariableDeclaration, value: ts.Expression): void => {
    const object = unwrap(value);
    if (!ts.isObjectLiteralExpression(object)) return;
    for (const property of object.properties) {
      const held = ts.isPropertyAssignment(property) ? property.initializer : ts.isShorthandPropertyAssignment(property) ? property.name : undefined;
      const origin = held && originOf(held, names);
      if (origin && property.name && (ts.isIdentifier(property.name) || ts.isStringLiteral(property.name))) names.set(`@${declaration.pos}.${property.name.text}`, origin);
    }
  };
  const collect = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) && node.importClause) {
      const origin = `${moduleName(node.moduleSpecifier)}.*`;
      const { name, namedBindings } = node.importClause;
      if (name) names.set(name.text, origin);
      if (namedBindings && ts.isNamespaceImport(namedBindings)) names.set(namedBindings.name.text, origin);
      if (namedBindings && ts.isNamedImports(namedBindings))
        for (const element of namedBindings.elements) {
          const imported = member(origin, (element.propertyName ?? element.name).text);
          if (imported) names.set(element.name.text, imported);
        }
    } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
      names.set(node.name.text, `${moduleName(node.moduleReference.expression)}.*`);
    } else if (ts.isVariableDeclaration(node) && node.initializer) {
      const origin = originOf(node.initializer, names);
      if (origin) bind(node.name, origin);
      else if (ts.isIdentifier(node.name)) keep(node, node.initializer);
    } else if (ts.isPropertyDeclaration(node) && node.initializer && (ts.isIdentifier(node.name) || ts.isPrivateIdentifier(node.name))) {
      const origin = originOf(node.initializer, names);
      if (origin) names.set(memberKey(node.parent, isStaticMember(node), node.name.text), origin);
    } else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      // What a parameter is given stays with that parameter.
      const key = ts.isIdentifier(node.left) ? (isParameterName(node.left) ? undefined : node.left.text) : holderKey(node.left);
      const origin = key && originOf(node.right, names);
      if (origin) names.set(key, origin);
    } else if (ts.isParameter(node) && ts.isParameterPropertyDeclaration(node, node.parent) && ts.isIdentifier(node.name)) {
      const origin = parameterOrigin(node.name, [], names);
      if (origin) names.set(memberKey(node.parent.parent, false, node.name.text), origin);
    }
  };
  // Twice, because a function can be handed over before the line that says what it is.
  for (let pass = 0; pass < 2; pass++) {
    visitAst(ast, collect);
    parameterOrigins.delete(ast);
  }
  originsByFile.set(ast, names);
  return names;
}

type Declared = Map<string, ts.VariableDeclaration | undefined>;
const declaredByScope = new WeakMap<ts.Node, Declared>();

/** Names a function's parameters or a block's statements declare, with the variable declaration when there is one. */
function declaredNames(scope: ts.Node): Declared {
  const known = declaredByScope.get(scope);
  if (known) return known;
  const declared: Declared = new Map();
  const add = (binding: ts.BindingName, declaration?: ts.VariableDeclaration): void => {
    if (ts.isIdentifier(binding)) declared.set(binding.text, declaration);
    else for (const element of binding.elements) if (ts.isBindingElement(element)) add(element.name, declaration);
  };
  if (ts.isFunctionLike(scope)) for (const parameter of scope.parameters) add(parameter.name);
  if (ts.isBlock(scope) || ts.isSourceFile(scope))
    for (const statement of scope.statements) {
      if (ts.isFunctionDeclaration(statement) && statement.name) declared.set(statement.name.text, undefined);
      if (ts.isVariableStatement(statement)) for (const d of statement.declarationList.declarations) add(d.name, d);
    }
  declaredByScope.set(scope, declared);
  return declared;
}

/** The nearest function, block or file around a node. Remembered for every node on the way, because expressions nest deeply. */
function scopeAround(node: ts.Node): ts.Node | undefined {
  const passed: ts.Node[] = [];
  let scope: ts.Node | undefined;
  for (let at = node; ; at = at.parent) {
    if (scopeByNode.has(at)) {
      scope = scopeByNode.get(at);
      break;
    }
    passed.push(at);
    if (!at.parent) break;
    if (ts.isFunctionLike(at.parent) || ts.isBlock(at.parent) || ts.isSourceFile(at.parent)) {
      scope = at.parent;
      break;
    }
  }
  if (scopeByNode.size > MAX_REMEMBERED_SCOPES) scopeByNode.clear();
  for (const at of passed) scopeByNode.set(at, scope);
  return scope;
}
const scopeByNode = new Map<ts.Node, ts.Node | undefined>();
/** A scan goes from file to file. Keeping the nodes of all of them fills the memory and slows down each lookup in a big project. */
const MAX_REMEMBERED_SCOPES = 50_000;

/** Leftmost name of `a.b.c`, whose scope decides what the whole expression means. */
function rootName(expr: ts.Expression): string | undefined {
  let inner = unwrap(expr);
  while (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) inner = unwrap(inner.expression);
  return ts.isIdentifier(inner) ? inner.text : undefined;
}

function isParameterRoot(expr: ts.Expression): boolean {
  let inner = unwrap(expr);
  while (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) inner = unwrap(inner.expression);
  return ts.isIdentifier(inner) && isParameterName(inner);
}

/** Whether the nearest declaration of a name is a parameter, function or variable of the file's own. */
function isShadowed(call: ts.Node, name: string, names: ReadonlyMap<string, string>): boolean {
  for (let scope = scopeAround(call); scope; scope = scopeAround(scope)) {
    const declared = declaredNames(scope);
    if (!declared.has(name)) continue;
    const declaration = declared.get(name);
    if (!declaration) return true;
    // `let cp; cp = require(...)` gets its value elsewhere.
    return declaration.initializer ? originOf(declaration.initializer, names) === undefined : !names.has(name);
  }
  return false;
}

/**
 * What a call invokes, as `module.member`: follows imports under any name,
 * `require`, dynamic imports, aliases, `promisify` under any name, bundler
 * helpers, and functions kept in an object or on `this`. For a name the file
 * does not define anywhere, `unresolved.<name>`; undefined for local helpers
 * and methods of unknown objects.
 */
export function resolveCallee(ast: ts.SourceFile, call: ts.CallExpression): string | undefined {
  const names = collectOrigins(ast);
  const callee = unwrap(call.expression);
  const root = rootName(callee);
  const held = heldOrigin(callee, names);
  if (held) return held.replace(/\.\*$/, "");
  if (root !== undefined && isParameterRoot(callee)) return originOf(callee, names)?.replace(/\.\*$/, "");
  if (root !== undefined && isShadowed(call, root, names)) return undefined;
  const origin = originOf(callee, names);
  if (origin) return origin.replace(/\.\*$/, "");
  if (ts.isIdentifier(callee)) return names.has(callee.text) ? undefined : `unresolved.${callee.text}`;
  if (ts.isPropertyAccessExpression(callee) && root !== undefined && !names.has(root))
    return `unresolved.${callee.getText(ast)}`;
  return undefined;
}

/** The nearest declaration of a name: a parameter, a variable, or undefined for anything else. */
export function lookupBinding(at: ts.Node, name: string): "parameter" | ts.VariableDeclaration | undefined {
  for (let scope = scopeAround(at); scope; scope = scopeAround(scope)) {
    const declared = declaredNames(scope);
    if (declared.has(name)) return declared.get(name) ?? (ts.isFunctionLike(scope) ? "parameter" : undefined);
  }
  return undefined;
}

/** What an expression refers to, as `module.member`; also for modules that are global, such as `process`. */
export function resolveName(ast: ts.SourceFile, expr: ts.Expression): string | undefined {
  const inner = unwrap(expr);
  if (!ts.isIdentifier(inner) && !ts.isPropertyAccessExpression(inner) && !ts.isElementAccessExpression(inner)) return undefined;
  const names = collectOrigins(ast);
  const root = rootName(inner);
  if (root === undefined) return undefined;
  if (isParameterRoot(inner)) return originOf(inner, names);
  if (isShadowed(expr, root, names)) return undefined;
  return originOf(inner, names) ?? (names.has(root) ? undefined : inner.getText(ast));
}
