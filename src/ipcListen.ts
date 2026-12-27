import ts from "typescript";
import { constantTexts } from "./constantCommand.js";
import { callsOnLine } from "./fixedInputs.js";
import { lookupBinding, resolveCallee, unwrap } from "./moduleCalls.js";

const IPC_NAME = /endpoint|socket|pipe|sock/i;
const PATH_CALL = /^(?:unresolved\.)?(?:path(?:\.(?:posix|win32))?\.)?(?:join|resolve|normalize)$/;
const OTHER_SERVER = /(?:from\s+|require\(\s*|import\(\s*)["'](?:node:)?(?:https?|http2|express|fastify|koa|hono|@hono\/node-server|restify|polka|ws|socket\.io|tls)["']/;
const NET_SERVER = /(?:from\s+|require\(\s*|import\(\s*)["'](?:node:)?net["']/;

/**
 * Whether every `listen(name)` written on a line opens a Unix socket or named
 * pipe, which only programs on this machine can reach. Node takes a string
 * that is not a number as such a path. The name alone proves nothing: an
 * `endpoint` can hold a port. So the value has to be a path, or, where it is
 * not in view, the server has to be a plain `net` server. Lines count from zero.
 */
export function listensOnLocalSocket(ast: ts.SourceFile | undefined, line: number): boolean {
  if (!ast) return false;
  const calls = callsOnLine(ast, line).filter((call): call is ts.CallExpression => {
    const callee = unwrap(call.expression);
    return ts.isCallExpression(call) && ts.isPropertyAccessExpression(callee) && callee.name.text === "listen";
  });
  return calls.length > 0 && calls.every((call) => opensLocalSocket(ast, call));
}

function opensLocalSocket(ast: ts.SourceFile, call: ts.CallExpression): boolean {
  const target = call.arguments[0] && unwrap(call.arguments[0]);
  if (!target) return false;
  const kind = kindOf(ast, target, 0);
  if (kind !== "unknown") return kind === "path";
  const name = ts.isIdentifier(target) ? target.text : ts.isPropertyAccessExpression(target) ? target.name.text : "";
  return IPC_NAME.test(name) && !/port/i.test(name) && isNetServer(ast, (unwrap(call.expression) as ts.PropertyAccessExpression).expression);
}

/** What a listen target holds, as far as the file shows. */
function kindOf(ast: ts.SourceFile, expr: ts.Expression, depth: number): "path" | "port" | "unknown" {
  if (depth > 6) return "unknown";
  const inner = unwrap(expr);
  const texts = constantTexts(ast, inner);
  if (texts) return texts.every((text) => !/^\s*\d*\s*$/.test(text)) ? "path" : "port";
  if (ts.isIdentifier(inner)) {
    const binding = lookupBinding(inner, inner.text);
    const isConst = binding !== undefined && binding !== "parameter" && (binding.parent.flags & ts.NodeFlags.Const) !== 0;
    return isConst && binding.initializer && ts.isIdentifier(binding.name) ? kindOf(ast, binding.initializer, depth + 1) : "unknown";
  }
  if (ts.isConditionalExpression(inner)) return both(kindOf(ast, inner.whenTrue, depth + 1), kindOf(ast, inner.whenFalse, depth + 1));
  if (ts.isBinaryExpression(inner)) {
    const [left, right] = [kindOf(ast, inner.left, depth + 1), kindOf(ast, inner.right, depth + 1)];
    if (inner.operatorToken.kind === ts.SyntaxKind.PlusToken) return left === "path" || right === "path" ? "path" : "unknown";
    // `process.env.APP_SOCKET ?? "/tmp/app.sock"`: the default says what the variable is for, unless its name says port.
    if ([ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken].includes(inner.operatorToken.kind))
      return left === "unknown" && !/port/i.test(inner.left.getText(ast)) ? right : both(left, right);
    return "unknown";
  }
  if (ts.isTemplateExpression(inner))
    return /[^\d\s]/.test(inner.head.text + inner.templateSpans.map((span) => span.literal.text).join("")) ? "path" : "unknown";
  if (ts.isCallExpression(inner)) {
    const callee = resolveCallee(ast, inner) ?? inner.expression.getText(ast);
    if (PATH_CALL.test(callee) && inner.arguments.length > 1) return "path";
    if (/^(?:unresolved\.)?(?:Number(?:\.parseInt)?|parseInt)$/.test(callee)) return "port";
  }
  return "unknown";
}

function both(a: "path" | "port" | "unknown", b: "path" | "port" | "unknown"): "path" | "port" | "unknown" {
  if (a === b) return a;
  return a === "port" || b === "port" ? "port" : "unknown";
}

/** Whether a server comes from `net.createServer`, or, where its origin is not in view, the file knows no other kind. */
function isNetServer(ast: ts.SourceFile, server: ts.Expression): boolean {
  let made = unwrap(server);
  if (ts.isIdentifier(made)) {
    const binding = lookupBinding(made, made.text);
    if (binding && binding !== "parameter" && binding.initializer) made = unwrap(binding.initializer);
  }
  if (ts.isCallExpression(made)) return /^net\.(?:createServer|Server)$/.test(resolveCallee(ast, made) ?? "");
  if (ts.isNewExpression(made)) return /(?:^|\.)Server$/.test(made.expression.getText(ast)) && onlyNet(ast);
  return onlyNet(ast);
}

function onlyNet(ast: ts.SourceFile): boolean {
  return NET_SERVER.test(ast.text) && !OTHER_SERVER.test(ast.text);
}
