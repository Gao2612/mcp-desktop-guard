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

/** `sh.run` for a function kept in an object or on `this`. */
function holderKey(expr: ts.Expression): string | undefined {
  if (!ts.isPropertyAccessExpression(expr)) return undefined;
  const owner = unwrap(expr.expression);
  if (owner.kind === ts.SyntaxKind.ThisKeyword) return `this.${expr.name.text}`;
  return ts.isIdentifier(owner) ? `${owner.text}.${expr.name.text}` : undefined;
}

function originOf(expr: ts.Expression, names: ReadonlyMap<string, string>, depth = 0): string | undefined {
  if (depth > 50) return undefined;
  const again = (next: ts.Expression) => originOf(next, names, depth + 1);
  const inner = unwrap(expr);
  if (ts.isIdentifier(inner)) return names.get(inner.text);
  if (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) {
    const name = ts.isPropertyAccessExpression(inner)
      ? inner.name.text
      : ts.isStringLiteralLike(inner.argumentExpression)
        ? inner.argumentExpression.text
        : undefined;
    const base = name === undefined ? undefined : again(inner.expression);
    if (base) return member(base, name!);
    const key = holderKey(inner);
    return key && names.get(key);
  }
  // `process.env.SYNC ? execSync : exec`, `options.exec ?? exec`
  if (ts.isConditionalExpression(inner)) return again(inner.whenTrue) ?? again(inner.whenFalse);
  if (ts.isBinaryExpression(inner) && CHOICES.has(inner.operatorToken.kind)) return again(inner.left) ?? again(inner.right);
  // `{ ...cp }`
  if (ts.isObjectLiteralExpression(inner))
    return inner.properties.map((p) => (ts.isSpreadAssignment(p) ? again(p.expression) : undefined)).find((origin) => origin?.endsWith(".*"));
  if (ts.isCallExpression(inner) && inner.arguments.length > 0) {
    const callee = unwrap(inner.expression);
    const wrapper = again(callee);
    if ((ts.isIdentifier(callee) && callee.text === "require") || callee.kind === ts.SyntaxKind.ImportKeyword || wrapper === REQUIRE) {
      const name = moduleName(inner.arguments[0]);
      return name && `${name}.*`;
    }
    if (wrapper === "module.createRequire") return REQUIRE;
    const isWrapper = wrapper !== undefined ? PROMISIFY.test(wrapper) : PROMISIFY_NAME.test(callee.getText()) || MODULE_INTEROP.test(callee.getText());
    if (isWrapper) return again(inner.arguments[0]);
    // `fn.bind(...)` is still that function.
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === "bind") return again(callee.expression);
  }
  return undefined;
}

const CHOICES = new Set([ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.AmpersandAmpersandToken]);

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
  const keep = (owner: string, value: ts.Expression): void => {
    const object = unwrap(value);
    if (!ts.isObjectLiteralExpression(object)) return;
    for (const property of object.properties) {
      const held = ts.isPropertyAssignment(property) ? property.initializer : ts.isShorthandPropertyAssignment(property) ? property.name : undefined;
      const origin = held && originOf(held, names);
      if (origin && property.name && (ts.isIdentifier(property.name) || ts.isStringLiteral(property.name))) names.set(`${owner}.${property.name.text}`, origin);
    }
  };
  visitAst(ast, (node) => {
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
      else if (ts.isIdentifier(node.name)) keep(node.name.text, node.initializer);
    } else if (ts.isPropertyDeclaration(node) && node.initializer && ts.isIdentifier(node.name)) {
      const origin = originOf(node.initializer, names);
      if (origin) names.set(`this.${node.name.text}`, origin);
    } else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const key = ts.isIdentifier(node.left) ? node.left.text : holderKey(node.left);
      const origin = key && originOf(node.right, names);
      if (origin) names.set(key, origin);
    }
  });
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
  for (const at of passed) scopeByNode.set(at, scope);
  return scope;
}
const scopeByNode = new WeakMap<ts.Node, ts.Node | undefined>();

/** Leftmost name of `a.b.c`, whose scope decides what the whole expression means. */
function rootName(expr: ts.Expression): string | undefined {
  let inner = unwrap(expr);
  while (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) inner = unwrap(inner.expression);
  return ts.isIdentifier(inner) ? inner.text : undefined;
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
  const held = holderKey(callee);
  if (held !== undefined && names.has(held) && (root === undefined || lookupBinding(call, root) !== "parameter")) {
    const kept = originOf(callee, names);
    if (kept) return kept.replace(/\.\*$/, "");
  }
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
  if (root === undefined || isShadowed(expr, root, names)) return undefined;
  return originOf(inner, names) ?? (names.has(root) ? undefined : inner.getText(ast));
}
