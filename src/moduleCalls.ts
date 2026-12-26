import ts from "typescript";
import { visitAst } from "./ast.js";

/** `module.member` behind each local name, e.g. `cp` is `child_process.*` and `run` is `child_process.exec`. */
const originsByFile = new WeakMap<ts.SourceFile, Map<string, string>>();

/** Wrappers that return a function which behaves like the one passed in. */
const TRANSPARENT_WRAPPERS = /^(?:util\.)?promisify$/;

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

function originOf(expr: ts.Expression, names: ReadonlyMap<string, string>): string | undefined {
  const inner = unwrap(expr);
  if (ts.isIdentifier(inner)) return names.get(inner.text);
  if (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) {
    const name = ts.isPropertyAccessExpression(inner)
      ? inner.name.text
      : ts.isStringLiteralLike(inner.argumentExpression)
        ? inner.argumentExpression.text
        : undefined;
    const base = name === undefined ? undefined : originOf(inner.expression, names);
    return base && member(base, name!);
  }
  if (ts.isCallExpression(inner) && inner.arguments.length > 0) {
    const callee = inner.expression;
    if ((ts.isIdentifier(callee) && callee.text === "require") || callee.kind === ts.SyntaxKind.ImportKeyword) {
      const name = moduleName(inner.arguments[0]);
      return name && `${name}.*`;
    }
    if (TRANSPARENT_WRAPPERS.test(callee.getText())) return originOf(inner.arguments[0], names);
    // `fn.bind(...)` is still that function.
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === "bind") return originOf(callee.expression, names);
  }
  return undefined;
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
    } else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(node.left)
    ) {
      const origin = originOf(node.right, names);
      if (origin) names.set(node.left.text, origin);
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
 * `require`, dynamic imports, aliases and `promisify`. For a name the file
 * does not define anywhere, `unresolved.<name>`; undefined for local helpers
 * and methods of unknown objects.
 */
export function resolveCallee(ast: ts.SourceFile, call: ts.CallExpression): string | undefined {
  const names = collectOrigins(ast);
  const callee = unwrap(call.expression);
  const root = rootName(callee);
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
