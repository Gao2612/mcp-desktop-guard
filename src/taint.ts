import ts from "typescript";
import { AuditRule, FileContext, Finding } from "./types.js";
import { createAstFinding, visitAst } from "./ast.js";
import { isFileSystemSink, shellCallAt } from "./shellCalls.js";

const SANITIZER_NAMES = new Set([
  "basename",
  "assertWithinRoot",
  "isPathAllowed",
  "validateUrl",
  "isAllowedUrl",
  "sanitize",
  "sanitizeHtml",
  "encodeURIComponent",
  "escapeShellArg",
  "Number",
  "parseInt",
  "parseFloat"
]);

const TAINT_PARAM_HINT =
  /^(?:args|params|input|payload|req|request|body|query|url|targetUrl|cmd|command|file|filename|filePath|filepath|path|target|code|expr|expression|data|userInput)$/i;

function isSanitizedExpr(expr: ts.Expression, sf: ts.SourceFile): boolean {
  if (ts.isCallExpression(expr)) {
    const callee = expr.expression.getText(sf);
    const tail = callee.split(".").pop() ?? callee;
    if (SANITIZER_NAMES.has(tail)) return true;
  }
  return false;
}

function findTaintedReference(expr: ts.Expression, tainted: Map<string, string[]>, sf: ts.SourceFile): string[] | null {
  if (isSanitizedExpr(expr, sf)) return null;

  if (ts.isIdentifier(expr)) {
    return tainted.get(expr.text) ?? null;
  }
  if (ts.isPropertyAccessExpression(expr)) {
    const full = expr.getText(sf);
    if (tainted.has(full)) return tainted.get(full)!;
    const base = findTaintedReference(expr.expression, tainted, sf);
    if (base) return [...base, full];
  }
  if (ts.isTemplateExpression(expr)) {
    for (const span of expr.templateSpans) {
      const hit = findTaintedReference(span.expression, tainted, sf);
      if (hit) return hit;
    }
  }
  if (ts.isBinaryExpression(expr)) {
    return (
      findTaintedReference(expr.left, tainted, sf) ??
      findTaintedReference(expr.right, tainted, sf)
    );
  }
  if (ts.isCallExpression(expr)) {
    for (const arg of expr.arguments) {
      const hit = findTaintedReference(arg, tainted, sf);
      if (hit) return hit;
    }
    // `input.trim()` and `[input].join(" ")` still carry the input.
    if (ts.isPropertyAccessExpression(expr.expression)) return findTaintedReference(expr.expression.expression, tainted, sf);
  }
  if (ts.isConditionalExpression(expr)) {
    return findTaintedReference(expr.whenTrue, tainted, sf) ?? findTaintedReference(expr.whenFalse, tainted, sf);
  }
  if (ts.isArrayLiteralExpression(expr)) {
    for (const element of expr.elements) {
      const hit = findTaintedReference(ts.isSpreadElement(element) ? element.expression : element, tainted, sf);
      if (hit) return hit;
    }
  }
  if (
    ts.isParenthesizedExpression(expr) ||
    ts.isAwaitExpression(expr) ||
    ts.isAsExpression(expr) ||
    ts.isNonNullExpression(expr) ||
    ts.isTypeAssertionExpression(expr) ||
    ts.isElementAccessExpression(expr)
  ) {
    return findTaintedReference(expr.expression, tainted, sf);
  }
  return null;
}

function collectFunctionTaintFindings(
  fnNode: ts.FunctionLikeDeclaration,
  ctx: FileContext,
  cmdRule: Omit<AuditRule, "evaluate">,
  fsRule: Omit<AuditRule, "evaluate">
): Finding[] {
  if (!fnNode.body || !ctx.ast) return [];
  const sf = ctx.ast;
  const tainted = new Map<string, string[]>();

  // Seed taint from suspicious parameter names (and destructured parameter bindings)
  for (const param of fnNode.parameters) {
    if (ts.isIdentifier(param.name)) {
      if (TAINT_PARAM_HINT.test(param.name.text)) {
        tainted.set(param.name.text, [param.name.text]);
      }
    } else if (ts.isObjectBindingPattern(param.name)) {
      for (const elem of param.name.elements) {
        if (ts.isIdentifier(elem.name)) {
          tainted.set(elem.name.text, [`param.${elem.name.text}`]);
        }
      }
    }
  }

  if (tainted.size === 0) return [];

  const bodyText = fnNode.body.getText(sf);
  const hasPathContainmentGuard =
    /startsWith\s*\(|path\.relative\s*\(|assertWithinRoot|isPathAllowed|path\.basename\s*\(/i.test(bodyText);

  const findings: Finding[] = [];

  visitAst(fnNode.body, (node) => {
    // Track taint propagation through variable declarations
    if (ts.isVariableDeclaration(node) && node.initializer) {
      if (ts.isIdentifier(node.name)) {
        const hit = findTaintedReference(node.initializer, tainted, sf);
        if (hit) {
          tainted.set(node.name.text, [...hit, node.name.text]);
        }
      } else if (ts.isObjectBindingPattern(node.name)) {
        const hit = findTaintedReference(node.initializer, tainted, sf);
        if (hit) {
          for (const elem of node.name.elements) {
            if (ts.isIdentifier(elem.name)) {
              tainted.set(elem.name.text, [...hit, elem.name.text]);
            }
          }
        }
      }
      return;
    }

    if (
      ts.isBinaryExpression(node) &&
      [ts.SyntaxKind.EqualsToken, ts.SyntaxKind.PlusEqualsToken].includes(node.operatorToken.kind) &&
      ts.isIdentifier(node.left)
    ) {
      const hit = findTaintedReference(node.right, tainted, sf);
      if (hit) tainted.set(node.left.text, [...hit, node.left.text]);
      return;
    }

    if (!ts.isCallExpression(node) || node.arguments.length === 0) return;
    const callee = node.expression.getText(sf);

    // Sink 1: Shell command execution with tainted argument
    const shellCall = shellCallAt(sf, node);
    if (shellCall) {
      const trace = shellCall.command
        .map((part) => findTaintedReference(part, tainted, sf))
        .find((hit) => hit !== null);
      if (trace) {
        const taintPath = [...trace, `${callee}(...)`];
        const f = createAstFinding(
          ctx,
          cmdRule,
          node,
          `Tainted input flows into shell execution (${taintPath.join(" -> ")}).`
        );
        f.confidence = "high";
        f.taintPath = taintPath;
        findings.push(f);
      }
      return;
    }

    // Sink 2: Filesystem write/read/stream with tainted path variable and no containment guard
    const isFsSink = isFileSystemSink(sf, node);

    if (isFsSink && !hasPathContainmentGuard) {
      const trace = findTaintedReference(node.arguments[0], tainted, sf);
      if (trace) {
        const taintPath = [...trace, `${callee}(...)`];
        const f = createAstFinding(
          ctx,
          fsRule,
          node,
          `Tainted path flows into filesystem sink without root containment (${taintPath.join(" -> ")}).`
        );
        f.confidence = "high";
        f.taintPath = taintPath;
        findings.push(f);
      }
    }
  });

  return findings;
}

export const taintRules: AuditRule[] = [
  {
    id: "TAINT-001",
    title: "Intra-File Taint Flow to Shell Execution (AST Dataflow)",
    category: "mcp",
    severity: "critical",
    cwe: "CWE-78",
    standards: ["OWASP-ASI02", "OWASP-ASI05"],
    languages: ["javascript", "typescript"],
    description:
      "Tracks tainted function parameters through local variable assignments and template strings into shell execution sinks (exec, execSync, spawn with shell: true).",
    remediation:
      "Break shell command injection by using `execFile` / `spawn` with `shell: false` and explicit argument arrays, validating every tainted parameter against strict allowlists.",
    evaluate(ctx) {
      if (!ctx.ast) return [];
      const findings: Finding[] = [];
      const dummyFs = { ...this, id: "__SKIP__" };
      visitAst(ctx.ast, (node) => {
        if (
          ts.isFunctionDeclaration(node) ||
          ts.isArrowFunction(node) ||
          ts.isFunctionExpression(node) ||
          ts.isMethodDeclaration(node)
        ) {
          findings.push(
            ...collectFunctionTaintFindings(node, ctx, this, dummyFs).filter((f) => f.ruleId === "TAINT-001")
          );
        }
      });
      return findings;
    }
  },
  {
    id: "TAINT-002",
    title: "Intra-File Taint Flow to Unbounded Filesystem Sink (AST Dataflow)",
    category: "mcp",
    severity: "high",
    cwe: "CWE-22",
    standards: ["OWASP-ASI02", "OWASP-ASI03"],
    languages: ["javascript", "typescript"],
    description:
      "Tracks tainted function parameters through path.join/path.resolve variable assignments into fs read/write/stream/delete sinks without visible root-directory containment.",
    remediation:
      "Normalize user-controlled filenames with `path.basename()` or canonicalize with `path.resolve()` and enforce `path.relative(rootDir, target)` containment before filesystem access.",
    evaluate(ctx) {
      if (!ctx.ast) return [];
      const findings: Finding[] = [];
      const dummyCmd = { ...this, id: "__SKIP__" };
      visitAst(ctx.ast, (node) => {
        if (
          ts.isFunctionDeclaration(node) ||
          ts.isArrowFunction(node) ||
          ts.isFunctionExpression(node) ||
          ts.isMethodDeclaration(node)
        ) {
          findings.push(
            ...collectFunctionTaintFindings(node, ctx, dummyCmd, this).filter((f) => f.ruleId === "TAINT-002")
          );
        }
      });
      return findings;
    }
  }
];
