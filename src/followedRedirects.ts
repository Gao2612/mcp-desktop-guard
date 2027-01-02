import ts from "typescript";
import { visitAst } from "./ast.js";
import { blockDeclaring, lookupBinding, resolveCallee, unwrap } from "./moduleCalls.js";
import { calledName, leaves } from "./oauthState.js";

/**
 * Requests that follow redirects although the address was checked for private
 * networks before: `if (isPrivateIp(...)) throw ...; await fetch(url)`. The
 * server behind a public address answers with a redirect to `169.254.169.254`,
 * and nobody checks that. `pythonRedirects.ts` is the same for Python.
 */

/** Clients that follow redirects unless they are told not to, and where their options stand. */
const FOLLOWS = /^(?:unresolved\.(?:fetch|globalThis\.fetch)|(?:node-fetch|cross-fetch|undici\.fetch)|(?:unresolved\.)?(?:axios|got|ky)(?:\.(?:get|post|put|patch|delete|request|stream))?)$/;
/** Options that stop redirects, or check the address of each request again. */
const HANDLES = /^(?:redirect|maxRedirects|followRedirect|beforeRedirect|hooks|dispatcher|agent|httpAgent|httpsAgent|lookup|fetch|transport|adapter)$/;
const HANDLED_IN_FILE = /ssrf-req-filter|request-filtering-agent|setGlobalDispatcher|\bglobalAgent\b|\binterceptors\b/;
/** Names of checks for private networks. A check for known hosts is another matter: those do not redirect to anywhere. */
export const PRIVATE_CHECK =
  /ssrf|^_?(?:is|are|in|has)\w*(?:private|loopback|link_?local|reserved|metadata|internal|blocked|unsafe|public)\w*(?:ip|addr|host|network|range|target|dest)|^_?(?:is|are|has)_?(?:private|loopback)\w*ur[li]|^_?(?:assert|ensure|validate|check|verify|guard|reject|block|deny|require|refuse|throw|prevent)\w*(?:private|public|internal|loopback|unsafe)/i;
/** Private networks as they are written in a comparison or a pattern. */
const PRIVATE_RANGE = /169\\?\.254|192\\?\.168|["'^(|:]10\\?\./;
/** Parts of an address, which stand for the address. */
const ADDRESS_PARTS = /\.(?:href|origin|host|hostname|protocol|port|pathname|search|address|addresses|ip|ips|length)$/;
const EACH = /^(?:some|every|find|filter|forEach|map)$/;
const MAX_STEPS = 40;

interface Checks {
  /** What was checked, and where first. */
  before: Map<string, number>;
  /** Whether the code looks at where the answer came from. */
  looksAtAnswer: boolean;
}

export function collectFollowedRedirects(ast: ts.SourceFile): ts.CallExpression[] {
  if (!/\b(?:fetch|axios|got|ky)\b/.test(ast.text) || HANDLED_IN_FILE.test(ast.text)) return [];
  const found: ts.CallExpression[] = [];
  const checkers = new Map<string, ts.Node[]>();
  // const BLOCKED = ["169.254.169.254", ...], and what is made from it
  const ranges = new Set<string>();
  const checksOf = new Map<ts.Node, Checks>();
  visitAst(ast, (node) => {
    if (!ts.isFunctionDeclaration(node) && !ts.isMethodDeclaration(node) && !((ts.isVariableDeclaration(node) || ts.isPropertyDeclaration(node) || ts.isPropertyAssignment(node)) && node.initializer)) return;
    if (!node.name || !(ts.isIdentifier(node.name) || ts.isPrivateIdentifier(node.name))) return;
    const value = ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node) ? node : unwrap(node.initializer!);
    if (ts.isFunctionLike(value)) checkers.set(node.name.text, [...(checkers.get(node.name.text) ?? []), value]);
    else if (ts.isVariableDeclaration(node) && !ts.isStringLiteralLike(value) && !functionAround(node) && (PRIVATE_RANGE.test(value.getText(ast)) || (ranges.size > 0 && [...namesOf(value)].some((name) => ranges.has(name))))) ranges.add(`${node.name.text}@${node.pos}`);
  });
  const rangeNames = new RegExp(`(?<![\\w$.])(?:${[...ranges].map((name) => name.split("@")[0]!.replace(/\$/g, "\\$&")).join("|") || "(?!)"})(?![\\w$])`);
  const looksForPrivate = (text: string): boolean => PRIVATE_RANGE.test(text) || rangeNames.test(text);
  const answers = new Map<string, boolean>();
  const isCheck = (name: string): boolean => {
    let answer = answers.get(name);
    if (answer === undefined) answers.set(name, (answer = PRIVATE_CHECK.test(name) || (checkers.get(name) ?? []).some((node) => looksForPrivate(node.getText(ast)))));
    return answer;
  };
  visitAst(ast, (node) => {
    if (!ts.isCallExpression(node) || node.arguments.length === 0) return;
    const callee = unwrap(node.expression);
    if (ts.isPropertyAccessExpression(callee) && !/^(?:fetch|axios|got|ky|get|post|put|patch|delete|request|stream|default)$/.test(callee.name.text)) return;
    const around = functionAround(node) ?? ast;
    let checks = checksOf.get(around);
    if (!checks) checksOf.set(around, (checks = checksIn(ast, around, isCheck, looksForPrivate)));
    if (checks.before.size === 0 || checks.looksAtAnswer) return;
    const [first] = node.arguments;
    const given = ts.isObjectLiteralExpression(first) ? optionsIn(first)?.get("url") : first;
    const address = given && hostIn(given);
    if (!address || ![...namesOf(address)].some((name) => (checks.before.get(name) ?? Infinity) < node.getStart(ast))) return;
    // Looking up what is called takes longest, so it comes last.
    const target = resolveCallee(ast, node);
    if (target !== undefined && FOLLOWS.test(target) && follows(node, target)) found.push(node);
  });
  return found;
}

/** The part of an address that decides its host. Missing if that is fixed, as in `https://api.example.com/${ip}`. */
function hostIn(address: ts.Expression, depth = 0): ts.Expression | undefined {
  let inner = unwrap(address);
  while (ts.isBinaryExpression(inner) && inner.operatorToken.kind === ts.SyntaxKind.PlusToken) inner = unwrap(inner.left);
  if (ts.isStringLiteralLike(inner)) return undefined;
  if (ts.isTemplateExpression(inner)) {
    if (/^[a-z][a-z\d+.-]*:\/\/[^/?#]+[/?#]/i.test(inner.head.text)) return undefined;
    return inner.head.text === "" ? hostIn(inner.templateSpans[0]!.expression, depth) : inner;
  }
  if (ts.isIdentifier(inner) && depth < 5) {
    const binding = lookupBinding(inner, inner.text);
    if (binding && binding !== "parameter" && ts.isIdentifier(binding.name) && binding.initializer && !blockDeclaring(inner)) return hostIn(binding.initializer, depth + 1) && inner;
  }
  return inner;
}

/** The outermost function around a node. */
function functionAround(node: ts.Node): ts.Node | undefined {
  let outermost: ts.Node | undefined;
  for (let up = node.parent; up; up = up.parent) if (ts.isFunctionLike(up)) outermost = up;
  return outermost;
}

/** Whether nothing in the options of a request stops it from following redirects. Options that are not written out here may. */
function follows(call: ts.CallExpression, target: string): boolean {
  const client = target.replace(/^unresolved\./, "");
  const [first] = call.arguments;
  const own = ts.isObjectLiteralExpression(first) ? first : call.arguments[/^axios\.(?:post|put|patch)$/.test(client) ? 2 : 1];
  // fetch(new Request(url, { redirect: "manual" }))
  const request = made(first);
  const all = [own, ts.isNewExpression(request) && request.expression.getText() === "Request" ? request.arguments?.[1] : undefined];
  return !call.arguments.some(ts.isSpreadElement) && all.every((given) => !given || letsFollow(given));
}

/** What a name is given where it is declared, or the expression itself. */
function made(expr: ts.Expression, depth = 0): ts.Expression {
  const inner = unwrap(expr);
  const binding = ts.isIdentifier(inner) && depth < 5 ? lookupBinding(inner, inner.text) : undefined;
  return binding && binding !== "parameter" && ts.isIdentifier(binding.name) && binding.initializer ? made(binding.initializer, depth + 1) : inner;
}

function letsFollow(given: ts.Expression): boolean {
  const options = optionsIn(given);
  if (!options) return false;
  for (const [name, value] of options) {
    if (!HANDLES.test(name)) continue;
    const inner = value && unwrap(value);
    const isOn = inner && (name === "redirect" ? ts.isStringLiteralLike(inner) && inner.text === "follow" : name === "maxRedirects" ? ts.isNumericLiteral(inner) && Number(inner.text) > 0 : name === "followRedirect" && inner.kind === ts.SyntaxKind.TrueKeyword);
    if (!isOn) return false;
  }
  return true;
}

/** The options written out in an object, also one kept under a name. Missing if there may be others. */
function optionsIn(expr: ts.Expression, depth = 0): Map<string, ts.Expression | undefined> | undefined {
  const inner = unwrap(expr);
  if (ts.isIdentifier(inner)) {
    const binding = depth < 5 ? lookupBinding(inner, inner.text) : undefined;
    if (!binding || binding === "parameter" || !binding.initializer || !ts.isIdentifier(binding.name)) return undefined;
    // settings.redirect = "manual"
    const isChanged = new RegExp(`(?<![\\w$.])${inner.text.replace(/\$/g, "\\$&")}\\s*(?:\\.\\s*\\w+|\\[[^\\]\\n]{0,80}\\])\\s*=[^=]|\\bassign\\(\\s*${inner.text.replace(/\$/g, "\\$&")}\\b`).test(inner.getSourceFile().text);
    return isChanged ? undefined : optionsIn(binding.initializer, depth + 1);
  }
  if (!ts.isObjectLiteralExpression(inner)) return undefined;
  const options = new Map<string, ts.Expression | undefined>();
  for (const item of inner.properties) {
    if (ts.isSpreadAssignment(item)) {
      const others = optionsIn(item.expression, depth + 1);
      if (!others) return undefined;
      for (const [name, value] of others) options.set(name, value);
    } else if (!item.name || ts.isComputedPropertyName(item.name)) return undefined;
    else options.set(item.name.text, ts.isPropertyAssignment(item) ? item.initializer : ts.isShorthandPropertyAssignment(item) ? item.name : undefined);
  }
  return options;
}

function checksIn(ast: ts.SourceFile, around: ts.Node, isCheck: (name: string) => boolean, looksForPrivate: (text: string) => boolean): Checks {
  const before = new Map<string, number>();
  let looksAtAnswer = false;
  const add = (expr: ts.Node, at: ts.Node): void => {
    for (const name of namesOf(expr)) if (!before.has(name)) before.set(name, at.getStart(ast));
  };
  visitAst(around, (node) => {
    if (ts.isPropertyAccessExpression(node) && node.name.text === "redirected") looksAtAnswer = true;
    if (ts.isCallExpression(node)) {
      const callee = unwrap(node.expression);
      if (isCheck(calledName(node))) {
        for (const argument of node.arguments) {
          add(argument, node);
          looksAtAnswer ||= /\bur[li]\b/.test(argument.getText(ast)) && answersOf(ast, argument);
        }
      }
      // addresses.some(isPrivateIp)
      else if (ts.isPropertyAccessExpression(callee) && EACH.test(callee.name.text) && node.arguments[0] && ts.isIdentifier(node.arguments[0]) && isCheck(node.arguments[0].text)) add(callee.expression, node);
    } else if (ts.isIfStatement(node) && leaves(node.thenStatement) && looksForPrivate(node.expression.getText(ast))) add(node.expression, node);
  });
  return { before, looksAtAnswer };
}

/** Whether a check is for the address that an answer came from: `isPrivateHost(new URL(page.url).hostname)`. */
function answersOf(ast: ts.SourceFile, checked: ts.Node): boolean {
  let found = false;
  visitAst(checked, (node) => {
    if (found || !ts.isPropertyAccessExpression(node) || node.name.text !== "url" || !ts.isIdentifier(node.expression)) return;
    const binding = lookupBinding(node.expression, node.expression.text);
    if (!binding || binding === "parameter" || !binding.initializer) return;
    const made = unwrap(binding.initializer);
    found = ts.isCallExpression(made) && FOLLOWS.test(resolveCallee(ast, made) ?? "");
  });
  return found;
}

/**
 * What a value is made from, each name with the place that declares it:
 * `url` for `new URL(url).hostname`, and for `address` after
 * `const { address } = await lookup(new URL(url).hostname)`.
 */
function namesOf(expr: ts.Node): Set<string> {
  const names = new Set<string>();
  const waiting: ts.Node[] = [expr];
  for (let steps = 0; waiting.length > 0 && steps < MAX_STEPS; steps++) {
    const node = waiting.shift()!;
    if (ts.isFunctionLike(node)) {
      if (ts.isArrowFunction(node)) waiting.push(node.body);
      continue;
    }
    if (ts.isIdentifier(node) || ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      const chain = chainOf(node);
      if (!chain) {
        waiting.push((node as ts.PropertyAccessExpression).expression);
        continue;
      }
      const { root, text } = chain;
      const from = sourceOf(root);
      const key = `${text}@${from?.at ?? ""}`;
      if (names.has(key)) continue;
      names.add(key);
      if (from?.value && text === root.text) waiting.push(from.value);
      if (from?.member) names.add(from.member);
      continue;
    }
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const callee = unwrap(node.expression);
      if (ts.isPropertyAccessExpression(callee)) waiting.push(callee.expression);
      waiting.push(...(node.arguments ?? []));
    } else ts.forEachChild(node, (child) => void waiting.push(child));
  }
  return names;
}

/** `options.link`, without the parts that an address has. Missing for what is not a plain chain of names. */
function chainOf(node: ts.Expression): { root: ts.Identifier; text: string } | undefined {
  const parts: string[] = [];
  let inner: ts.Expression = unwrap(node);
  while (!ts.isIdentifier(inner)) {
    if (ts.isPropertyAccessExpression(inner)) parts.push(inner.name.text);
    else if (ts.isElementAccessExpression(inner) && ts.isStringLiteralLike(inner.argumentExpression)) parts.push(inner.argumentExpression.text);
    else return undefined;
    inner = unwrap((inner as ts.PropertyAccessExpression).expression);
  }
  let text = [inner.text, ...parts.reverse()].join(".");
  while (ADDRESS_PARTS.test(text)) text = text.replace(ADDRESS_PARTS, "");
  return { root: inner, text };
}

/** Where a name is declared, and what it is given there. */
function sourceOf(name: ts.Identifier): { at: number; value?: ts.Expression; member?: string } | undefined {
  const block = blockDeclaring(name);
  if (block) return { at: block.pos, value: ts.isForOfStatement(block) ? block.expression : undefined };
  const binding = lookupBinding(name, name.text);
  if (binding === "parameter") return eachOf(name);
  if (!binding) return undefined;
  const { initializer } = binding;
  if (!initializer) return { at: binding.pos };
  const chain = ts.isIdentifier(binding.name) ? undefined : chainOf(initializer);
  // `const { link } = options` is options.link.
  if (chain) return { at: binding.pos, member: `${chain.text}.${keyOf(binding.name as ts.BindingPattern, name.text)}@${placeOf(chain.root)}` };
  return { at: binding.pos, value: initializer };
}

function placeOf(name: ts.Identifier): number | "" {
  const binding = lookupBinding(name, name.text);
  return blockDeclaring(name)?.pos ?? (binding === "parameter" ? eachOf(name)?.at : binding?.pos) ?? "";
}

function keyOf(pattern: ts.BindingPattern, name: string): string {
  for (const element of pattern.elements) if (ts.isBindingElement(element) && ts.isIdentifier(element.name) && element.name.text === name) return element.propertyName?.getText() ?? name;
  return name;
}

/** For the parameter of `found.some((entry) => ...)`, the list. */
function eachOf(name: ts.Identifier): { at: number; value?: ts.Expression } | undefined {
  for (let up: ts.Node | undefined = name.parent; up; up = up.parent) {
    if (!ts.isFunctionLike(up) || !up.parameters.some((parameter) => parameter.name.getText().split(/[^\w$]+/).includes(name.text))) continue;
    const call = up.parent;
    const callee = ts.isCallExpression(call) ? unwrap(call.expression) : undefined;
    return { at: up.pos, value: callee && ts.isPropertyAccessExpression(callee) && EACH.test(callee.name.text) ? callee.expression : undefined };
  }
  return undefined;
}
