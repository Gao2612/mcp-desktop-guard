import ts from "typescript";
import { visitAst } from "./ast.js";
import { blockDeclaring, lookupBinding, resolveCallee, unwrap } from "./moduleCalls.js";
import { calledName, joined, visitOwn } from "./oauthState.js";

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
const EACH = /^(?:some|every|find|findIndex|filter|forEach|map)$/;
/** Names that say what an address is, and names that say what is done about it. */
const IS = /^(?:is|are|in|has)$/;
const DEMANDS = /^(?:assert|ensure|validate|verify|require|check)$/;
const REFUSES = /^(?:reject|block|deny|refuse|throw|prevent|guard)$/;
const PRIVATE_WORD = /^(?:private|loopback|link|linklocal|reserved|metadata|internal|blocked|unsafe|local|localhost|lan|bad|forbidden|denied)$/;
const PUBLIC_WORD = /^(?:public|safe|external|global|allowed|valid)$/;
/** A function of the file is read only up to this length. */
const MAX_CHECKER = 20_000;
const MAX_STEPS = 40;
const MAX_DEPTH = 20;
const MAX_RANGES = 200;
/** Whether a text can hold a check at all. */
const TELLS = /private|loopback|link_?local|reserved|metadata|internal|blocked|unsafe|public|ssrf/i;

export function collectFollowedRedirects(ast: ts.SourceFile): ts.CallExpression[] {
  if (!/\b(?:fetch|axios|got|ky)\b/.test(ast.text) || !(TELLS.test(ast.text) || PRIVATE_RANGE.test(ast.text)) || HANDLED_IN_FILE.test(ast.text)) return [];
  const found: ts.CallExpression[] = [];
  const checkers = new Checkers(ast);
  visitAst(ast, (node) => {
    if (!ts.isCallExpression(node) || node.arguments.length === 0) return;
    const callee = unwrap(node.expression);
    if (ts.isPropertyAccessExpression(callee) && !/^(?:fetch|axios|got|ky|get|post|put|patch|delete|request|stream|default)$/.test(callee.name.text)) return;
    if (ts.isIdentifier(callee) && PRIVATE_CHECK.test(callee.text)) return;
    const { behind, looksAtAnswer } = checkers.checksIn(functionAround(node) ?? ast);
    if (behind.size === 0 || looksAtAnswer) return;
    const [first] = node.arguments;
    const given = ts.isObjectLiteralExpression(first) ? optionsIn(first)?.get("url") : first;
    const address = given && hostIn(given);
    const place = node.getStart(ast);
    if (!address || ![...namesOf(address)].some((name) => behind.get(name)?.some(([from, to]) => from <= place && place < to))) return;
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

/** 1 if something is true for a private address, -1 if it is true for a public one, and 0 if neither is known. */
type Side = 1 | -1 | 0;
const flip = (side: Side): Side => (side === 0 ? 0 : side === 1 ? -1 : 1);

/** `isNotPrivateIp` and `assertPublicUrl`, by their words. */
function wordsOf(name: string): { verb: string; side: Side } {
  const words = name.replace(/([a-z\d])([A-Z])/g, "$1_$2").toLowerCase().split(/[_\W]+/).filter(Boolean);
  const at = words.findIndex((word) => PRIVATE_WORD.test(word) || PUBLIC_WORD.test(word));
  if (at < 0) return { verb: words[0] ?? "", side: 0 };
  const side = PRIVATE_WORD.test(words[at]!) ? 1 : -1;
  return { verb: words[0]!, side: words.slice(0, at).some((word) => /^(?:not|non|no)$/.test(word)) ? flip(side) : side };
}

/** Whether a check by this name lets nobody past with a private address. `requireLoopback` lets nobody past without one. */
function keepsOut(name: string): boolean {
  if (!PRIVATE_CHECK.test(name)) return false;
  const { verb, side } = wordsOf(name);
  return /ssrf/i.test(name) || (DEMANDS.test(verb) && side === -1) || (REFUSES.test(verb) && side !== -1) || (verb === "guard" && side !== 0);
}

/** A part of the code that is only reached with an address that is not private. */
type Range = readonly [number, number];

interface Checks {
  /** For what was checked, the places behind the check. */
  behind: Map<string, Range[]>;
  /** Whether the code looks at where the answer came from. */
  looksAtAnswer: boolean;
  /** Whether a check in there throws, so that it holds for the caller too. */
  throws: boolean;
}

/** What the functions of a file say about private addresses. */
class Checkers {
  private readonly functions = new Map<string, ts.FunctionLikeDeclaration[]>();
  private readonly rangeNames: RegExp;
  private readonly known = new Map<string, { throws: boolean; side: Side }>();
  private readonly checks = new Map<ts.Node, Checks>();
  private depth = 0;

  constructor(private readonly ast: ts.SourceFile) {
    // const BLOCKED = ["169.254.169.254", ...], and what is made from it
    const ranges = new Set<string>();
    visitAst(ast, (node) => {
      if (!ts.isFunctionDeclaration(node) && !ts.isMethodDeclaration(node) && !((ts.isVariableDeclaration(node) || ts.isPropertyDeclaration(node) || ts.isPropertyAssignment(node)) && node.initializer)) return;
      if (!node.name || !(ts.isIdentifier(node.name) || ts.isPrivateIdentifier(node.name))) return;
      const value = ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node) ? node : unwrap(node.initializer!);
      if (ts.isFunctionLike(value)) this.functions.set(node.name.text, [...(this.functions.get(node.name.text) ?? []), value as ts.FunctionLikeDeclaration]);
      else if (ts.isVariableDeclaration(node) && !ts.isStringLiteralLike(value) && !functionAround(node) && (PRIVATE_RANGE.test(value.getText(ast)) || (ranges.size > 0 && [...namesOf(value)].some((name) => ranges.has(name))))) ranges.add(`${node.name.text}@${node.pos}`);
    });
    this.rangeNames = new RegExp(`(?<![\\w$.])(?:${[...ranges].map((name) => name.split("@")[0]!.replace(/\$/g, "\\$&")).join("|") || "(?!)"})(?![\\w$])`);
  }

  checksIn(around: ts.Node): Checks {
    const known = this.checks.get(around);
    if (known) return known;
    const found: Checks = { behind: new Map(), looksAtAnswer: false, throws: false };
    this.checks.set(around, found);
    const add = (checked: readonly ts.Node[], range: Range): void => {
      for (const expr of checked) {
        for (const name of namesOf(expr)) {
          const ranges = found.behind.get(name) ?? [];
          if (ranges.length < MAX_RANGES && !ranges.some(([from, to]) => from <= range[0] && range[1] <= to)) ranges.push(range);
          found.behind.set(name, ranges);
        }
      }
    };
    const whole = (node: ts.Node): Range => [node.getStart(this.ast), node.getEnd()];
    visitAst(around, (node) => {
      if (ts.isPropertyAccessExpression(node)) found.looksAtAnswer ||= node.name.text === "redirected";
      else if (ts.isCallExpression(node)) {
        if (!this.throwsFor(calledName(node))) return;
        add(node.arguments, [node.getEnd(), reach(node, "throw", around)]);
        found.looksAtAnswer ||= node.arguments.some((argument) => answersOf(this.ast, argument));
        found.throws = true;
      } else if (ts.isIfStatement(node) || ts.isConditionalExpression(node)) {
        const condition = ts.isIfStatement(node) ? node.expression : node.condition;
        const side = this.sideOf(condition);
        if (side === 0) return;
        const [yes, no] = ts.isIfStatement(node) ? [node.thenStatement, node.elseStatement] : [node.whenTrue, node.whenFalse];
        const [within, without] = side === 1 ? [yes, no] : [no, yes];
        found.looksAtAnswer ||= answersOf(this.ast, condition);
        if (without) add([condition], whole(without));
        const way = within && ts.isIfStatement(node) ? leavesBy(within as ts.Statement) : undefined;
        if (!way) return;
        add([condition], [node.getEnd(), reach(node, way, around)]);
        found.throws ||= way === "throw";
      } else if (ts.isBinaryExpression(node) && (node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken || node.operatorToken.kind === ts.SyntaxKind.BarBarToken)) {
        // isPublicHost(host) && fetch(url)
        const { kind } = node.operatorToken;
        if (!(ts.isBinaryExpression(node.parent) && node.parent.operatorToken.kind === kind)) {
          for (const part of joined(node, kind).slice(0, MAX_RANGES)) if (this.sideOf(part) === (kind === ts.SyntaxKind.BarBarToken ? 1 : -1)) add([part], [part.getEnd(), node.getEnd()]);
        }
      }
    });
    return found;
  }

  /** Whether calling this ends the work on a private address. */
  private throwsFor(name: string): boolean {
    return keepsOut(name) || this.learn(name).throws;
  }

  /** What a function of this file does with a private address. */
  private learn(name: string): { throws: boolean; side: Side } {
    let answer = this.known.get(name);
    if (answer) return answer;
    // For one that calls itself.
    this.known.set(name, (answer = { throws: false, side: 0 }));
    const nodes = (this.functions.get(name) ?? []).filter((node) => node.body && node.getWidth(this.ast) < MAX_CHECKER && (TELLS.test(node.getText(this.ast)) || this.hasRange(node)));
    if (nodes.length === 0 || this.depth >= MAX_DEPTH) return answer;
    this.depth++;
    const sides = new Set(nodes.map((node) => this.returns(node)));
    answer = { throws: nodes.some((node) => this.checksIn(node).throws), side: sides.size === 1 ? [...sides][0]! : 0 };
    this.depth--;
    this.known.set(name, answer);
    return answer;
  }

  /** What it means if a function answers with yes. */
  private returns(node: ts.FunctionLikeDeclaration): Side {
    const body = node.body!;
    if (!ts.isBlock(body)) return this.sideOf(body);
    const sides = new Set<Side>();
    const answerOf = (statement: ts.Statement | undefined): Side => {
      const last = statement && ts.isBlock(statement) ? statement.statements[statement.statements.length - 1] : statement;
      const value = last && ts.isReturnStatement(last) && last.expression ? unwrap(last.expression).kind : undefined;
      return value === ts.SyntaxKind.TrueKeyword ? 1 : value === ts.SyntaxKind.FalseKeyword ? -1 : 0;
    };
    visitOwn(body, (inner) => {
      if (ts.isReturnStatement(inner) && inner.expression) sides.add(this.sideOf(inner.expression));
      if (!ts.isIfStatement(inner)) return;
      const side = this.sideOf(inner.expression);
      if (side === 0) return;
      const [yes, no] = [answerOf(inner.thenStatement), answerOf(inner.elseStatement)];
      sides.add(yes === 0 ? 0 : side === yes ? 1 : -1);
      sides.add(no === 0 ? 0 : side === no ? -1 : 1);
    });
    sides.delete(0);
    return sides.size === 1 ? [...sides][0]! : 0;
  }

  private hasRange(node: ts.Node): boolean {
    const text = node.getText(this.ast);
    return PRIVATE_RANGE.test(text) || this.rangeNames.test(text);
  }

  /** Which addresses a condition is true for, whatever else it asks. */
  private sideOf(condition: ts.Expression, depth = 0): Side {
    if (depth > MAX_DEPTH) return 0;
    const inner = unwrap(condition);
    const again = (next: ts.Expression) => this.sideOf(next, depth + 1);
    if (ts.isPrefixUnaryExpression(inner)) return inner.operator === ts.SyntaxKind.ExclamationToken ? flip(again(inner.operand)) : 0;
    if (ts.isPropertyAccessExpression(inner) && inner.name.text === "length") return again(inner.expression);
    if (ts.isIdentifier(inner)) {
      const binding = lookupBinding(inner, inner.text);
      return binding && binding !== "parameter" && ts.isIdentifier(binding.name) && binding.initializer && !blockDeclaring(inner) ? again(binding.initializer) : 0;
    }
    if (ts.isCallExpression(inner)) return this.sideOfCall(inner, depth);
    if (!ts.isBinaryExpression(inner)) return 0;
    const { kind } = inner.operatorToken;
    if (kind === ts.SyntaxKind.BarBarToken || kind === ts.SyntaxKind.AmpersandAmpersandToken) {
      const sides = new Set(joined(inner, kind).map(again));
      sides.delete(0);
      return sides.size === 1 ? [...sides][0]! : 0;
    }
    const isUnlike = kind === ts.SyntaxKind.ExclamationEqualsToken || kind === ts.SyntaxKind.ExclamationEqualsEqualsToken;
    const isLike = kind === ts.SyntaxKind.EqualsEqualsToken || kind === ts.SyntaxKind.EqualsEqualsEqualsToken;
    const isMore = kind === ts.SyntaxKind.GreaterThanToken || kind === ts.SyntaxKind.GreaterThanEqualsToken;
    if (!isUnlike && !isLike && !isMore) return 0;
    // isPrivate(host) === false, found.length > 0
    for (const [value, other] of [[inner.left, inner.right], [inner.right, inner.left]] as const) {
      const text = unwrap(value).getText(this.ast);
      if (!/^(?:true|false|null|undefined|0|-1)$/.test(text)) continue;
      if (isMore && value !== inner.right) return 0;
      return (text === "true" || isMore) === !isUnlike ? again(other) : flip(again(other));
    }
    return !isMore && this.hasRange(inner) ? (isLike ? 1 : -1) : 0;
  }

  private sideOfCall(call: ts.CallExpression, depth: number): Side {
    const name = calledName(call);
    const callee = unwrap(call.expression);
    if (name === "Boolean" && call.arguments[0]) return this.sideOf(call.arguments[0], depth + 1);
    // addresses.some(isPrivateIp), addresses.some((entry) => isPrivateIp(entry.address))
    if (ts.isPropertyAccessExpression(callee) && EACH.test(name) && call.arguments[0]) {
      const given = unwrap(call.arguments[0]);
      const side = ts.isIdentifier(given) ? this.sideOfName(given.text) : ts.isArrowFunction(given) || ts.isFunctionExpression(given) ? this.returns(given) : 0;
      if (side !== 0) return side;
    } else {
      const side = this.sideOfName(name);
      if (side !== 0) return side;
    }
    return !this.functions.has(name) && this.hasRange(call) ? 1 : 0;
  }

  private sideOfName(name: string): Side {
    const { side } = this.learn(name);
    if (side !== 0) return side;
    const words = wordsOf(name);
    return PRIVATE_CHECK.test(name) && (IS.test(words.verb) || words.verb === "check") ? words.side : 0;
  }
}

type Way = "throw" | "return" | "loop";

/** How a branch ends, if nothing gets past it. */
function leavesBy(statement: ts.Statement): Way | undefined {
  const last = ts.isBlock(statement) ? statement.statements[statement.statements.length - 1] : statement;
  if (!last) return undefined;
  if (ts.isThrowStatement(last)) return "throw";
  if (ts.isReturnStatement(last)) return "return";
  if (ts.isContinueStatement(last) || ts.isBreakStatement(last)) return "loop";
  if (!ts.isIfStatement(last) || !last.elseStatement) return undefined;
  const ways = [leavesBy(last.thenStatement), leavesBy(last.elseStatement)];
  return ways.includes(undefined) ? undefined : (["loop", "return", "throw"] as const).find((way) => ways.includes(way));
}

/** How far a check holds that leaves like this: an error can be caught, and a loop goes on. */
function reach(check: ts.Node, way: Way, around: ts.Node): number {
  for (let node = check; node !== around && node.parent; node = node.parent) {
    const up = node.parent;
    if (way === "loop" && ts.isIterationStatement(up, false)) return up.getEnd();
    if (way === "return" && ts.isFunctionLike(up)) return up.getEnd();
    if (way === "throw" && ts.isTryStatement(up) && up.tryBlock === node && up.catchClause && !leavesBy(up.catchClause.block)) return node.getEnd();
  }
  return around.getEnd();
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
