import ts from "typescript";
import { getPropertyName, visitAst } from "./ast.js";

/**
 * Recognizes one safe download shape for MCP-003: the requested URL comes from
 * a manifest of literal https URLs in the same file, each paired with a pinned
 * SHA-256, and the response is hashed and rejected on mismatch. The host is
 * then fixed by the repository rather than by tool input.
 *
 * Every step is resolved from the individual request, so a manifest elsewhere
 * in the file never exempts an unrelated request. Anything that cannot be
 * resolved counts as not pinned and keeps the finding.
 */
export function isPinnedManifestRequest(ast: ts.SourceFile | undefined, line: number): boolean {
  if (!ast) return false;
  const requests: ts.CallExpression[] = [];
  visitAst(ast, (node) => {
    if (
      ts.isCallExpression(node) &&
      /^(?:fetch|axios\.(?:get|post|request))$/.test(node.expression.getText(ast)) &&
      ast.getLineAndCharacterOfPosition(node.getStart(ast)).line === line
    )
      requests.push(node);
  });
  return requests.length > 0 && requests.every((request) => isPinnedRequest(ast, request));
}

type Binding = ts.VariableDeclaration | ts.BindingElement | ts.ParameterDeclaration;
type NamedFunction = ts.FunctionDeclaration | ts.ArrowFunction | ts.FunctionExpression;

function isPinnedRequest(ast: ts.SourceFile, request: ts.CallExpression): boolean {
  const urlArg = request.arguments[0];
  if (!urlArg || !ts.isIdentifier(urlArg)) return false;
  const url = resolveBinding(urlArg);
  if (!url || !ts.isBindingElement(url) || boundProperty(url) !== "url") return false;
  const pin = (url.parent as ts.ObjectBindingPattern).elements.find(
    (element) => boundProperty(element) === "sha256"
  );
  if (!pin || isReassigned(ast, url) || isReassigned(ast, pin)) return false;
  return isManifestEntryPattern(ast, url.parent as ts.ObjectBindingPattern) && isVerified(ast, request, pin);
}

/** `{ url }` and `{ url: renamed }`; defaults and rest elements never qualify. */
function boundProperty(element: ts.BindingElement): string | undefined {
  if (element.initializer || element.dotDotDotToken || !ts.isIdentifier(element.name)) return undefined;
  if (!ts.isObjectBindingPattern(element.parent)) return undefined;
  return element.propertyName ? getPropertyName(element.propertyName) : element.name.text;
}

function isManifestEntryPattern(ast: ts.SourceFile, pattern: ts.ObjectBindingPattern): boolean {
  const owner = pattern.parent;
  if (ts.isVariableDeclaration(owner)) {
    if (owner.initializer) return isManifestValue(ast, owner.initializer);
    return isManifestLoop(ast, owner);
  }
  if (ts.isBindingElement(owner)) {
    // for (const [name, { url, sha256 }] of Object.entries(MANIFEST))
    const declaration = owner.parent.parent;
    return (
      ts.isArrayBindingPattern(owner.parent) &&
      ts.isVariableDeclaration(declaration) &&
      !declaration.initializer &&
      isManifestLoop(ast, declaration)
    );
  }
  if (!ts.isParameter(owner) || owner.initializer || owner.dotDotDotToken) return false;
  const fn = owner.parent;
  if (!ts.isFunctionDeclaration(fn) && !ts.isArrowFunction(fn) && !ts.isFunctionExpression(fn)) return false;
  return isManifestItem(ast, owner) || areCallersPinned(ast, fn, fn.parameters.indexOf(owner));
}

/**
 * A helper taking `{ url, sha256 }` is pinned when it is a named function and
 * each use in this file is a call that passes a manifest entry. Inline
 * callbacks, such as MCP tool handlers, receive caller-controlled values.
 */
function areCallersPinned(ast: ts.SourceFile, fn: NamedFunction, index: number): boolean {
  let name: ts.Identifier | undefined;
  if (ts.isFunctionDeclaration(fn)) name = fn.name;
  else if (ts.isVariableDeclaration(fn.parent) && ts.isIdentifier(fn.parent.name)) name = fn.parent.name;
  if (!name) return false;
  const uses = references(ast, name.text).filter((ref) => ref !== name && !ts.isExportSpecifier(ref.parent));
  // Only called from other files: rely on the manifest declared next to it.
  if (uses.length === 0) return declaresPinnedManifest(ast);
  return uses.every((ref) => {
    const call = ref.parent;
    if (index === 0 && isManifestIteration(ast, call, ref)) return true;
    return (
      ts.isCallExpression(call) &&
      call.expression === ref &&
      call.arguments.length > index &&
      !call.arguments.slice(0, index + 1).some(ts.isSpreadElement) &&
      isManifestValue(ast, call.arguments[index])
    );
  });
}

/** `MANIFEST.map(callback)`: the callback's first argument is a manifest entry. */
function isManifestIteration(ast: ts.SourceFile, call: ts.Node, callback: ts.Node): boolean {
  return (
    ts.isCallExpression(call) &&
    call.arguments[0] === callback &&
    ts.isPropertyAccessExpression(call.expression) &&
    /^(?:map|forEach|flatMap)$/.test(call.expression.name.text) &&
    isManifestValue(ast, call.expression.expression)
  );
}

function isManifestItem(ast: ts.SourceFile, parameter: ts.ParameterDeclaration): boolean {
  const callback = parameter.parent;
  return (
    callback.parameters[0] === parameter &&
    !parameter.initializer &&
    !parameter.dotDotDotToken &&
    isManifestIteration(ast, callback.parent, callback)
  );
}

/** The file declares manifests of url/sha256 pairs, and all of them are fully pinned. */
function declaresPinnedManifest(ast: ts.SourceFile): boolean {
  const manifests = ast.statements
    .flatMap((statement) => (ts.isVariableStatement(statement) ? [...statement.declarationList.declarations] : []))
    .filter((declaration) => {
      let hasPair = false;
      if (declaration.initializer)
        visitAst(declaration.initializer, (node) => {
          if (!ts.isObjectLiteralExpression(node)) return;
          const names = node.properties.map((property) => property.name && getPropertyName(property.name as ts.PropertyName));
          hasPair ||= names.includes("url") && names.includes("sha256");
        });
      return hasPair;
    });
  return (
    manifests.length > 0 &&
    manifests.every(
      (declaration) =>
        ts.isIdentifier(declaration.name) &&
        isConst(declaration) &&
        isPinnedLiteral(ast, declaration.initializer!) &&
        !isMutated(ast, declaration.name.text)
    )
  );
}

function unwrap(expr: ts.Expression): ts.Expression {
  while (
    ts.isParenthesizedExpression(expr) ||
    ts.isAsExpression(expr) ||
    ts.isSatisfiesExpression(expr) ||
    ts.isNonNullExpression(expr)
  )
    expr = expr.expression;
  return expr;
}

/** The manifest itself or anything read out of it: `M`, `M.v1`, `M[name]`, `Object.values(M)`. */
function isManifestValue(ast: ts.SourceFile, value: ts.Expression): boolean {
  const expr = unwrap(value);
  if (ts.isPropertyAccessExpression(expr) || ts.isElementAccessExpression(expr))
    return isManifestValue(ast, expr.expression);
  if (ts.isCallExpression(expr))
    return (
      /^Object\.(?:values|entries)$/.test(expr.expression.getText(ast)) &&
      expr.arguments.length === 1 &&
      isManifestValue(ast, expr.arguments[0])
    );
  if (!ts.isIdentifier(expr)) return false;
  const binding = resolveBinding(expr);
  // `const spec = MANIFEST.v1; spec.url = other` changes the entry in place.
  if (!binding || references(ast, expr.text).some(isAssignmentTarget)) return false;
  if (ts.isParameter(binding)) return isManifestItem(ast, binding);
  if (!ts.isVariableDeclaration(binding) || !isConst(binding)) return false;
  if (!binding.initializer) return isManifestLoop(ast, binding);
  const initializer = unwrap(binding.initializer);
  if (ts.isObjectLiteralExpression(initializer) || ts.isArrayLiteralExpression(initializer))
    return isPinnedLiteral(ast, initializer) && !isMutated(ast, expr.text);
  return isManifestValue(ast, initializer);
}

function isManifestLoop(ast: ts.SourceFile, declaration: ts.VariableDeclaration): boolean {
  const loop = declaration.parent.parent;
  return ts.isForOfStatement(loop) && isManifestValue(ast, loop.expression);
}

/** Every entry must pair a literal https URL with a literal SHA-256. */
function isPinnedLiteral(ast: ts.SourceFile, literal: ts.Expression): boolean {
  let entries = 0;
  const visit = (value: ts.Expression): boolean => {
    const expr = unwrap(value);
    if (ts.isArrayLiteralExpression(expr)) return expr.elements.every(visit);
    if (!ts.isObjectLiteralExpression(expr)) return false;
    const values = new Map<string, ts.Expression>();
    for (const property of expr.properties) {
      const name = ts.isPropertyAssignment(property) ? getPropertyName(property.name) : undefined;
      if (name === undefined) return false;
      values.set(name, (property as ts.PropertyAssignment).initializer);
    }
    const url = values.get("url");
    if (!url) return [...values.values()].every(visit);
    const sha256 = values.get("sha256");
    entries += 1;
    return (
      isFixedHttpsUrl(url) &&
      sha256 !== undefined &&
      ts.isStringLiteralLike(sha256) &&
      /^[0-9a-f]{64}$/i.test(sha256.text)
    );
  };
  return visit(literal) && entries > 0;
}

/** The host must be complete before anything dynamic is appended to the URL. */
function isFixedHttpsUrl(expr: ts.Expression): boolean {
  if (ts.isStringLiteralLike(expr)) return /^https:\/\/[^/?#]+/.test(expr.text);
  if (!ts.isTemplateExpression(expr)) return false;
  let prefix = expr.head.text;
  if (prefix === "") {
    const first = expr.templateSpans[0];
    const root = ts.isIdentifier(first.expression) ? resolveBinding(first.expression) : undefined;
    if (!root || !ts.isVariableDeclaration(root) || !isConst(root) || !root.initializer) return false;
    const value = unwrap(root.initializer);
    if (!ts.isStringLiteralLike(value)) return false;
    prefix = value.text + first.literal.text;
  }
  return /^https:\/\/[^/?#]+\//.test(prefix);
}

/**
 * The response must be hashed and compared with the pin by an `if` that throws
 * on mismatch, in the same function and not nested under another condition.
 */
function isVerified(ast: ts.SourceFile, request: ts.CallExpression, pin: ts.BindingElement): boolean {
  const fn = enclosingFunction(request);
  const scope = fn ?? ast;
  let verified = false;
  visitAst(scope, (node) => {
    if (verified || !ts.isIfStatement(node) || node.pos < request.end) return;
    if (enclosingFunction(node) !== fn || !contains(node.parent, request) || !alwaysThrows(node.thenStatement)) return;
    verified = mismatchOperands(node.expression).some(
      ([left, right]) =>
        (isPin(left, pin) && isResponseDigest(scope, right, request)) ||
        (isPin(right, pin) && isResponseDigest(scope, left, request))
    );
  });
  return verified;
}

function mismatchOperands(condition: ts.Expression): Array<[ts.Expression, ts.Expression]> {
  const expr = unwrap(condition);
  if (!ts.isBinaryExpression(expr)) return [];
  const operator = expr.operatorToken.kind;
  if (operator === ts.SyntaxKind.BarBarToken)
    return [...mismatchOperands(expr.left), ...mismatchOperands(expr.right)];
  return operator === ts.SyntaxKind.ExclamationEqualsEqualsToken || operator === ts.SyntaxKind.ExclamationEqualsToken
    ? [[expr.left, expr.right]]
    : [];
}

function alwaysThrows(statement: ts.Statement): boolean {
  if (ts.isBlock(statement)) {
    const last = statement.statements[statement.statements.length - 1];
    // An earlier branch or return could leave the block without throwing.
    return last !== undefined && ts.isThrowStatement(last) && statement.statements.slice(0, -1).every(ts.isExpressionStatement);
  }
  return ts.isThrowStatement(statement);
}

function isPin(expr: ts.Expression, pin: ts.BindingElement): boolean {
  const value = unwrap(expr);
  return ts.isIdentifier(value) && resolveBinding(value) === pin;
}

function isResponseDigest(scope: ts.Node, value: ts.Expression, request: ts.CallExpression): boolean {
  const expr = unwrap(value);
  if (ts.isIdentifier(expr)) {
    const binding = resolveBinding(expr);
    return (
      binding !== undefined &&
      ts.isVariableDeclaration(binding) &&
      isConst(binding) &&
      binding.initializer !== undefined &&
      isResponseDigest(scope, binding.initializer, request)
    );
  }
  // <hash>.digest("hex"), where <hash> is createHash("sha256") fed with the response
  const digest = methodCall(expr, "digest");
  if (!digest) return false;
  const update = methodCall(digest.receiver, "update");
  if (update) return isSha256(update.receiver) && update.args.some((arg) => dependsOn(arg, request));
  if (!ts.isIdentifier(digest.receiver)) return false;
  const hash = resolveBinding(digest.receiver);
  if (!hash || !ts.isVariableDeclaration(hash) || !hash.initializer || !isSha256(hash.initializer)) return false;
  let fed = false;
  visitAst(scope, (node) => {
    const call = methodCall(node, "update");
    if (call && ts.isIdentifier(call.receiver) && resolveBinding(call.receiver) === hash)
      fed ||= call.args.some((arg) => dependsOn(arg, request));
  });
  return fed;
}

function methodCall(node: ts.Node, name: string): { receiver: ts.Expression; args: readonly ts.Expression[] } | undefined {
  return ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === name
    ? { receiver: node.expression.expression, args: node.arguments }
    : undefined;
}

function isSha256(expr: ts.Expression): boolean {
  return (
    ts.isCallExpression(expr) &&
    /(?:^|\.)createHash$/.test(expr.expression.getText()) &&
    expr.arguments.length > 0 &&
    ts.isStringLiteralLike(expr.arguments[0]) &&
    expr.arguments[0].text.toLowerCase() === "sha256"
  );
}

/** Whether a value is computed from the response, following local declarations. */
function dependsOn(value: ts.Node, request: ts.CallExpression, seen = new Set<ts.Node>()): boolean {
  let found = false;
  visitAst(value, (node) => {
    if (found) return;
    if (node === request) {
      found = true;
    } else if (ts.isIdentifier(node) && !(ts.isPropertyAccessExpression(node.parent) && node.parent.name === node)) {
      const binding = resolveBinding(node);
      if (!binding || seen.has(binding) || !ts.isVariableDeclaration(binding) || !binding.initializer) return;
      seen.add(binding);
      found = dependsOn(binding.initializer, request, seen);
    }
  });
  return found;
}

function enclosingFunction(node: ts.Node): ts.Node | undefined {
  return ts.findAncestor(node.parent, ts.isFunctionLike);
}

function contains(outer: ts.Node, inner: ts.Node): boolean {
  return outer.pos <= inner.pos && inner.end <= outer.end;
}

function isConst(declaration: ts.VariableDeclaration): boolean {
  return ts.isVariableDeclarationList(declaration.parent) && (declaration.parent.flags & ts.NodeFlags.Const) !== 0;
}

function references(ast: ts.SourceFile, name: string): ts.Identifier[] {
  const found: ts.Identifier[] = [];
  visitAst(ast, (node) => {
    if (!ts.isIdentifier(node) || node.text !== name) return;
    if (ts.isPropertyAccessExpression(node.parent) && node.parent.name === node) return;
    if (ts.isPropertyAssignment(node.parent) && node.parent.name === node) return;
    found.push(node);
  });
  return found;
}

function isAssignmentTarget(node: ts.Node): boolean {
  let target = node;
  while (
    (ts.isPropertyAccessExpression(target.parent) || ts.isElementAccessExpression(target.parent)) &&
    target.parent.expression === target
  )
    target = target.parent;
  // Destructuring assignment: ({ url } = other), [url] = other
  while (
    ts.isShorthandPropertyAssignment(target.parent) ||
    (ts.isPropertyAssignment(target.parent) && target.parent.initializer === target) ||
    ts.isObjectLiteralExpression(target.parent) ||
    ts.isArrayLiteralExpression(target.parent) ||
    ts.isSpreadElement(target.parent)
  )
    target = target.parent;
  const parent = target.parent;
  if (ts.isBinaryExpression(parent))
    return (
      parent.left === target &&
      parent.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      parent.operatorToken.kind <= ts.SyntaxKind.LastAssignment
    );
  // `var url = other` in a nested block redeclares the same variable.
  if (ts.isVariableDeclaration(parent))
    return parent.name === target && (ts.getCombinedNodeFlags(parent) & ts.NodeFlags.BlockScoped) === 0;
  return (
    ((ts.isPrefixUnaryExpression(parent) || ts.isPostfixUnaryExpression(parent)) &&
      (parent.operator === ts.SyntaxKind.PlusPlusToken || parent.operator === ts.SyntaxKind.MinusMinusToken)) ||
    ts.isDeleteExpression(parent)
  );
}

function isReassigned(ast: ts.SourceFile, binding: ts.BindingElement): boolean {
  return references(ast, (binding.name as ts.Identifier).text).some(
    (ref) => isAssignmentTarget(ref) && resolveBinding(ref) === binding
  );
}

/** Any write to the manifest, or handing it to code that could write to it. */
function isMutated(ast: ts.SourceFile, name: string): boolean {
  return references(ast, name).some((ref) => {
    if (isAssignmentTarget(ref)) return true;
    const parent = ref.parent;
    if (ts.isCallExpression(parent) && parent.expression !== ref)
      return !/^Object\.(?:values|entries|keys|freeze)$/.test(parent.expression.getText(ast));
    return (
      ts.isPropertyAccessExpression(parent) &&
      ts.isCallExpression(parent.parent) &&
      parent.parent.expression === parent &&
      /^(?:push|unshift|splice|fill|set)$/.test(parent.name.text)
    );
  });
}

/** Nearest declaration of an identifier, walking lexical scopes outward. */
function resolveBinding(identifier: ts.Identifier): Binding | undefined {
  const name = identifier.text;
  for (let scope: ts.Node | undefined = identifier.parent; scope; scope = scope.parent) {
    let lists: readonly ts.Node[] = [];
    if (ts.isFunctionLike(scope)) lists = scope.parameters;
    else if (ts.isCatchClause(scope)) lists = scope.variableDeclaration ? [scope.variableDeclaration] : [];
    else if (ts.isForOfStatement(scope) || ts.isForInStatement(scope) || ts.isForStatement(scope))
      lists = scope.initializer && ts.isVariableDeclarationList(scope.initializer) ? scope.initializer.declarations : [];
    else if (ts.isBlock(scope) || ts.isSourceFile(scope) || ts.isModuleBlock(scope) || ts.isCaseBlock(scope)) {
      const statements = ts.isCaseBlock(scope) ? scope.clauses.flatMap((clause) => [...clause.statements]) : scope.statements;
      lists = statements.flatMap((statement): ts.Node[] =>
        ts.isVariableStatement(statement) ? [...statement.declarationList.declarations] : [statement]
      );
    }
    for (const node of lists) {
      if (ts.isVariableDeclaration(node) || ts.isParameter(node)) {
        const found = findInName(node, name);
        if (found) return found;
      } else if ((ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node)) && node.name?.text === name) {
        return undefined;
      }
    }
  }
  return undefined;
}

function findInName(binding: Binding, name: string): Binding | undefined {
  if (ts.isIdentifier(binding.name)) return binding.name.text === name ? binding : undefined;
  for (const element of binding.name.elements) {
    if (!ts.isBindingElement(element)) continue;
    const found = findInName(element, name);
    if (found) return found;
  }
  return undefined;
}
