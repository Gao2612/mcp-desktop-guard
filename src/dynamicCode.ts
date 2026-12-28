import ts from "typescript";
import { visitAst } from "./ast.js";
import { constantTexts } from "./constantCommand.js";
import { runsInertCode } from "./fixedInputs.js";
import { lookupBinding, resolveCallee, unwrap } from "./moduleCalls.js";
import { HTTP_CLIENT } from "./outboundRequests.js";

const GLOBAL_OBJECT = /^(?:globalThis|global|window|self|top)$/;
const VM = /^vm\.(?:runIn\w+Context|compileFunction|Script|SourceTextModule)$/;

export interface CodeRun {
  node: ts.Node;
  /** Set when the code is decoded or downloaded first, so that it cannot be read in the source. */
  hidden?: "decoded" | "downloaded";
}

/**
 * Ways to run text as code that do not spell `eval(` or `new Function(`:
 * other names for them, a constructor's constructor, and timers and `vm`
 * calls that are given decoded or downloaded text.
 */
export function collectDisguisedEvaluation(ast: ts.SourceFile): CodeRun[] {
  const found: CodeRun[] = [];
  visitAst(ast, (node) => {
    if (!ts.isCallExpression(node) && !ts.isNewExpression(node)) return;
    const args = [...(node.arguments ?? [])];
    // `.then(eval)`, `list.map(eval)`
    if (args.some((arg) => isEvaluator(ast, arg) && !(ts.isIdentifier(arg) && arg.text === "Function"))) {
      found.push({ node, hidden: args.length > 0 && ts.isCallExpression(node) ? originOfText(ast, node.expression, 0) : undefined });
      return;
    }
    if (args.length === 0) return;
    // `import("data:text/javascript,...")`
    if (node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      if (constantTexts(ast, args[0])?.some((text) => /^data:/i.test(text))) found.push({ node, hidden: "decoded" });
      return;
    }
    const callee = unwrap(node.expression);
    const direct = /^(?:eval|Function)$/.test(node.expression.getText(ast));
    if (!direct && isEvaluator(ast, callee)) {
      const hidden = originOfText(ast, args[args.length - 1], 0);
      // Bundlers shorten `Function` to one letter; there a plain alias says nothing.
      if (hidden || !(isMinified(ast, node) || runsInertCode(ast, node))) found.push({ node, hidden });
      return;
    }
    const isTimer = ts.isIdentifier(callee) && /^set(?:Timeout|Interval|Immediate)$/.test(callee.text);
    const isCompile = ts.isPropertyAccessExpression(callee) && /\b_compile(?:\.(?:call|apply))?$/.test(callee.getText(ast));
    const target = ts.isCallExpression(node) ? resolveCallee(ast, node) : `${callee.getText(ast)}`;
    if (!isTimer && !isCompile && !VM.test(target ?? "")) return;
    // Only the first argument of a timer runs; the others are the delay and what the function is given.
    const hidden = (isTimer ? args.slice(0, 1) : args).map((arg) => originOfText(ast, arg, 0)).find(Boolean);
    if (hidden) found.push({ node, hidden });
  });
  return found;
}

function isMinified(ast: ts.SourceFile, node: ts.Node): boolean {
  const { line } = ast.getLineAndCharacterOfPosition(node.getStart(ast));
  const starts = ast.getLineStarts();
  return (starts[line + 1] ?? ast.end) - starts[line] > 2000;
}

/** `eval` or `Function` under any other spelling. */
function isEvaluator(ast: ts.SourceFile, expr: ts.Expression, depth = 0): boolean {
  let inner = unwrap(expr);
  // `(0, eval)`
  if (ts.isBinaryExpression(inner) && inner.operatorToken.kind === ts.SyntaxKind.CommaToken) inner = unwrap(inner.right);
  if (ts.isIdentifier(inner)) {
    const binding = lookupBinding(inner, inner.text);
    if (binding === undefined) return /^(?:eval|Function)$/.test(inner.text);
    return depth < 4 && binding !== "parameter" && ts.isIdentifier(binding.name) && binding.initializer !== undefined && isEvaluator(ast, binding.initializer, depth + 1);
  }
  // `global[atob("...")](...)`: whatever it names, the name is hidden on purpose.
  if (ts.isElementAccessExpression(inner) && ts.isIdentifier(unwrap(inner.expression)) && GLOBAL_OBJECT.test(unwrap(inner.expression).getText(ast)))
    if (originOfText(ast, inner.argumentExpression, 0) === "decoded") return true;
  const member = memberName(ast, inner);
  if (member === undefined) return false;
  const owner = unwrap((inner as ts.PropertyAccessExpression | ts.ElementAccessExpression).expression);
  if (member === "eval" || member === "Function") {
    // `redis.eval(...)` is not this; a name put together from pieces is.
    if (ts.isElementAccessExpression(inner) && !ts.isStringLiteralLike(inner.argumentExpression)) return true;
    return ts.isIdentifier(owner) && (GLOBAL_OBJECT.test(owner.text) || isGlobalAlias(owner));
  }
  return member === "constructor" && memberName(ast, owner) === "constructor";
}

function isGlobalAlias(name: ts.Identifier): boolean {
  const binding = lookupBinding(name, name.text);
  return binding !== undefined && binding !== "parameter" && binding.initializer !== undefined && GLOBAL_OBJECT.test(unwrap(binding.initializer).getText());
}

function memberName(ast: ts.SourceFile, expr: ts.Expression): string | undefined {
  if (ts.isPropertyAccessExpression(expr)) return expr.name.text;
  if (ts.isElementAccessExpression(expr)) return constantTexts(ast, expr.argumentExpression)?.[0];
  return undefined;
}

/** Whether text is decoded or fetched somewhere in the expression that produces it. */
export function originOfText(ast: ts.SourceFile, expr: ts.Node, depth: number): CodeRun["hidden"] {
  if (depth > 4) return undefined;
  let origin: CodeRun["hidden"];
  const pending: ts.Node[] = [expr];
  for (let node = pending.pop(); node && !origin; node = pending.pop()) {
    // A function is not text, whatever it goes on to decode or fetch.
    if (ts.isFunctionLike(node)) continue;
    ts.forEachChild(node, (child) => void pending.push(child));
    if (ts.isIdentifier(node)) {
      const binding = lookupBinding(node, node.text);
      if (binding && binding !== "parameter" && binding.initializer && !(binding.pos <= node.pos && node.end <= binding.end))
        origin = originOfText(ast, binding.initializer, depth + 1);
      continue;
    }
    if (!ts.isCallExpression(node)) continue;
    origin = originOfCall(ast, node);
  }
  return origin;
}

/** Whether a call decodes text or fetches it. */
export function originOfCall(ast: ts.SourceFile, call: ts.CallExpression): CodeRun["hidden"] {
  const callee = call.expression.getText(ast);
  if (/(?:^|\.)(?:atob|String\.from(?:CharCode|CodePoint))$/.test(callee)) return "decoded";
  if (/(?:^|\.)Buffer\.from$/.test(callee) && call.arguments.slice(1).some((arg) => constantTexts(ast, arg)?.some((text) => /^(?:base64|base64url|hex)$/i.test(text))))
    return "decoded";
  return HTTP_CLIENT.test(resolveCallee(ast, call) ?? "") ? "downloaded" : undefined;
}
