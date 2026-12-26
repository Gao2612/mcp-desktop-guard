import ts from "typescript";
import { visitAst } from "./ast.js";
import { declaredNames, resolveCallee, unwrap } from "./moduleCalls.js";

const VERB = String.raw`(?:\.(?:get|post|put|patch|delete|del|head|options|request|stream|fetch))?`;
const CLIENT = new RegExp(
  String.raw`^(?:https?\.(?:get|request)|(?:axios|got|node-fetch|cross-fetch|undici|superagent|needle|request|ky)${VERB}|unresolved\.(?:fetch|globalThis\.fetch|(?:axios|got)${VERB}))$`
);

/** Parameter objects that carry a caller's input. */
const INPUT_OBJECT = /^(?:args|params|input|payload|body|query|toolArgs|userInput)$/;
const REQUEST_OBJECT = /^(?:req|request|ctx|context|c)$/;
const REQUEST_PART = /^(?:query|body|params|headers|searchParams|cookies)$/;
/** Parameters that name a whole address, except the ones that name a configured server. */
const URL_NAME = /^(?:url|uri|href|link|website|webhook|callback)$|(?:Url|URL|Uri|_url|_uri)$/;
const CONFIGURED_URL = /^(?:base|api|server|host|registry|proxy|origin|gateway|service|default|upstream|data|blob|object|endpoint|auth|token|issuer|mcp|ollama|llm)/i;

/** A check in the function that restricts where a request may go. Checking the scheme alone does not. */
const DESTINATION_GUARD =
  /ssrf|private_?ip|isPrivate|isPublic|isInternal|isLoopback|allow(?:ed|list)|whitelist|blocklist|denylist|isBlocked|trusted|isSafe\w*|(?:validate|assert|verify|check|guard|sanitize|ensure)\w*(?:url|uri|host|origin|address)|guardedFetch|169\.254|\.(?:hostname|host|origin)\s*[!=]==?|(?:has|includes|endsWith|startsWith|test)\s*\([^)]{0,200}\b(?:hostname|host|origin)\b|\b(?:hostname|host|origin)\b\s*\.\s*(?:endsWith|match)/i;

/** Calls of HTTP clients whose destination host comes from a caller, with no visible check of it. */
export function collectUncheckedRequests(ast: ts.SourceFile, inBrowser: boolean): ts.CallExpression[] {
  const found: ts.CallExpression[] = [];
  visitAst(ast, (node) => {
    if (!ts.isCallExpression(node) || node.arguments.length === 0) return;
    const target = resolveCallee(ast, node);
    if (target === undefined || !CLIENT.test(target)) return;
    if (inBrowser && target.startsWith("unresolved.")) return;
    const controls = destinations(node.arguments[0]).map((expr) => callerControl(expr, 0));
    // Browser and desktop code passes addresses to plain fetch() between its own helpers all the time.
    if (!controls.includes("input") && !(controls.includes("name") && !target.startsWith("unresolved."))) return;
    if (!DESTINATION_GUARD.test(codeOf(outermostFunction(node), ast))) found.push(node);
  });
  return found;
}

/** The address: the argument itself, or the parts of an options object that decide the host. */
function destinations(arg: ts.Expression): ts.Expression[] {
  if (!ts.isObjectLiteralExpression(arg)) return [arg];
  return arg.properties.flatMap((p) => {
    if (!p.name || !(ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) || !/^(?:url|uri|hostname|host|baseURL)$/.test(p.name.text)) return [];
    if (ts.isShorthandPropertyAssignment(p)) return [p.name];
    return ts.isPropertyAssignment(p) ? [p.initializer] : [];
  });
}

/** Text and expressions a string is put together from, in order. */
function pieces(expr: ts.Expression): Array<string | ts.Expression> {
  const inner = unwrap(expr);
  if (ts.isStringLiteralLike(inner)) return [inner.text];
  if (ts.isTemplateExpression(inner)) return [inner.head.text, ...inner.templateSpans.flatMap((s) => [...pieces(s.expression), s.literal.text])];
  if (ts.isBinaryExpression(inner) && inner.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const rights: ts.Expression[] = [];
    let left: ts.Expression = inner;
    for (; ts.isBinaryExpression(left) && left.operatorToken.kind === ts.SyntaxKind.PlusToken; left = unwrap(left.left)) rights.push(left.right);
    return [left, ...rights.reverse()].flatMap((part) => (part === inner ? [part] : pieces(part)));
  }
  return [inner];
}

/** Input a caller fills in, or a parameter that merely carries the name of an address. */
type Control = "input" | "name" | undefined;

function callerControl(expr: ts.Expression, depth: number): Control {
  if (depth > 8) return undefined;
  const parts = pieces(expr);
  if (parts.length === 1 && typeof parts[0] !== "string") return controlOf(parts[0], depth + 1);
  // Only what comes before the path decides the host.
  let text = "";
  for (const part of parts) {
    if (typeof part === "string") {
      text += part;
      if (/^[a-z][a-z\d+.-]*:\/\/[^/?#]*[/?#]/i.test(text) || /^\/(?!\/)/.test(text)) return undefined;
    } else {
      const control = controlOf(part, depth + 1);
      if (control) return control;
      // An address that starts with something else, such as a configured base.
      if (text === "") return undefined;
      text += "x";
    }
  }
  return undefined;
}

function controlOf(expr: ts.Expression, depth: number): Control {
  if (depth > 8) return undefined;
  const inner = unwrap(expr);
  if (ts.isIdentifier(inner)) return controlOfName(inner, inner.text, depth);
  if (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) {
    if (ts.isPropertyAccessExpression(inner) && /^(?:href|origin)$/.test(inner.name.text)) {
      const control = controlOf(inner.expression, depth + 1);
      if (control) return control;
    }
    return isInputObject(inner.expression, depth) ? "input" : undefined;
  }
  if (ts.isConditionalExpression(inner)) return callerControl(inner.whenTrue, depth + 1) ?? callerControl(inner.whenFalse, depth + 1);
  if (ts.isBinaryExpression(inner) && [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken].includes(inner.operatorToken.kind))
    return callerControl(inner.left, depth + 1) ?? callerControl(inner.right, depth + 1);
  if (ts.isNewExpression(inner) && inner.expression.getText() === "URL" && inner.arguments?.length === 1)
    return callerControl(inner.arguments[0], depth + 1);
  if (ts.isCallExpression(inner)) {
    const callee = inner.expression;
    if (ts.isIdentifier(callee) && /^(?:String|decodeURI|decodeURIComponent)$/.test(callee.text) && inner.arguments[0])
      return callerControl(inner.arguments[0], depth + 1);
    if (ts.isPropertyAccessExpression(callee)) {
      if (/^(?:toString|trim|replace|toLowerCase|slice)$/.test(callee.name.text)) return callerControl(callee.expression, depth + 1);
      if (/^(?:get|query|param|header)$/.test(callee.name.text)) return isRequestInput(callee, depth) ? "input" : undefined;
    }
  }
  return undefined;
}

/** `searchParams.get("url")`, `c.req.query("url")`. */
function isRequestInput(callee: ts.PropertyAccessExpression, depth: number): boolean {
  const base = callee.expression.getText();
  return /(?:^|\.)searchParams$/.test(base) || /^(?:c|ctx|context)\.req$/.test(base) || isInputObject(callee.expression, depth);
}

/** An object whose fields a caller fills in: `args`, `req.query`, or a name bound to one of these. */
function isInputObject(expr: ts.Expression, depth: number): boolean {
  if (depth > 8) return false;
  const inner = unwrap(expr);
  if (ts.isPropertyAccessExpression(inner)) {
    const base = unwrap(inner.expression);
    if (REQUEST_PART.test(inner.name.text) && /^(?:(?:c|ctx|context)\.)?(?:req|request)$|^ctx$/.test(base.getText())) return true;
    return isInputObject(inner.expression, depth + 1);
  }
  if (!ts.isIdentifier(inner)) return false;
  const binding = lookup(inner, inner.text);
  if (binding === "parameter") return INPUT_OBJECT.test(inner.text);
  return binding?.initializer !== undefined && ts.isIdentifier(binding.name) && isInputObject(binding.initializer, depth + 1);
}

function controlOfName(at: ts.Node, name: string, depth: number): Control {
  const binding = lookup(at, name);
  if (binding === "parameter") return URL_NAME.test(name) && !CONFIGURED_URL.test(name) ? "name" : undefined;
  if (!binding?.initializer) return undefined;
  if (ts.isIdentifier(binding.name)) return callerControl(binding.initializer, depth + 1);
  return isInputObject(binding.initializer, depth + 1) ? "input" : undefined;
}

/** The nearest declaration of a name: a parameter, a variable, or undefined for anything else. */
function lookup(at: ts.Node, name: string): "parameter" | ts.VariableDeclaration | undefined {
  for (let scope: ts.Node | undefined = at.parent; scope; scope = scope.parent) {
    const declared = declaredNames(scope);
    if (declared.has(name)) return declared.get(name) ?? (ts.isFunctionLike(scope) ? "parameter" : undefined);
  }
  return undefined;
}

function outermostFunction(node: ts.Node): ts.Node {
  let outermost = node;
  for (let up: ts.Node | undefined = node.parent; up; up = up.parent) if (ts.isFunctionLike(up)) outermost = up;
  return outermost;
}

/** Source text of a node without its comments, so that a remark about a check does not pass for one. */
function codeOf(node: ts.Node, ast: ts.SourceFile): string {
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, true, ast.languageVariant, node.getText(ast));
  const tokens: string[] = [];
  for (let token = scanner.scan(); token !== ts.SyntaxKind.EndOfFileToken; token = scanner.scan()) tokens.push(scanner.getTokenText());
  return tokens.join(" ").replace(/ ?([.()]) ?/g, "$1");
}
