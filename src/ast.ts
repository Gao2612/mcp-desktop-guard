import ts from "typescript";
import { AuditRule, FileContext, Finding } from "./types.js";

export function parseJsTsAst(filePath: string, content: string): ts.SourceFile | undefined {
  try {
    const ext = filePath.toLowerCase();
    let scriptKind = ts.ScriptKind.TS;
    if (ext.endsWith(".tsx")) scriptKind = ts.ScriptKind.TSX;
    else if (ext.endsWith(".jsx")) scriptKind = ts.ScriptKind.JSX;
    else if (ext.endsWith(".js") || ext.endsWith(".mjs") || ext.endsWith(".cjs")) {
      scriptKind = ts.ScriptKind.JS;
    }
    return ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true, scriptKind);
  } catch {
    return undefined;
  }
}

/** All nodes of the file at hand, because nearly every rule goes through the whole file. */
let lastFile: { file: ts.SourceFile; nodes: ts.Node[] } | undefined;

/** Calls `visitor` for a node and everything in it, in the order of the source. */
export function visitAst(node: ts.Node, visitor: (n: ts.Node) => void): void {
  if (!ts.isSourceFile(node)) return walk(node, visitor);
  if (lastFile?.file !== node) {
    const nodes: ts.Node[] = [];
    walk(node, (each) => void nodes.push(each));
    lastFile = { file: node, nodes };
  }
  lastFile.nodes.forEach((each) => visitor(each));
}

function walk(node: ts.Node, visitor: (n: ts.Node) => void): void {
  // An explicit stack: a long expression nests deeper than the call stack allows.
  const pending: ts.Node[] = [node];
  for (let next = pending.pop(); next; next = pending.pop()) {
    visitor(next);
    const children: ts.Node[] = [];
    ts.forEachChild(next, (child) => void children.push(child));
    for (let i = children.length - 1; i >= 0; i--) pending.push(children[i]);
  }
}

export function getPropertyName(nameNode: ts.PropertyName): string | undefined {
  if (ts.isIdentifier(nameNode) || ts.isStringLiteral(nameNode) || ts.isNumericLiteral(nameNode)) {
    return nameNode.text;
  }
  return undefined;
}

/**
 * Collects intra-file boolean constant bindings (e.g., `const ENABLE_NODE = true;`)
 * so AST rules can resolve indirect variable references in Electron webPreferences.
 */
export function collectBooleanConstants(sourceFile: ts.SourceFile): Map<string, boolean> {
  const map = new Map<string, boolean>();
  visitAst(sourceFile, (node) => {
    if (!ts.isVariableDeclaration(node) || !ts.isIdentifier(node.name) || !node.initializer) return;
    if (node.initializer.kind === ts.SyntaxKind.TrueKeyword) {
      map.set(node.name.text, true);
    } else if (node.initializer.kind === ts.SyntaxKind.FalseKeyword) {
      map.set(node.name.text, false);
    }
  });
  return map;
}

export function resolveBooleanExpr(expr: ts.Expression, consts: Map<string, boolean>): boolean | undefined {
  if (expr.kind === ts.SyntaxKind.TrueKeyword) return true;
  if (expr.kind === ts.SyntaxKind.FalseKeyword) return false;
  if (ts.isIdentifier(expr) && consts.has(expr.text)) return consts.get(expr.text);
  if (ts.isPrefixUnaryExpression(expr) && expr.operator === ts.SyntaxKind.ExclamationToken) {
    const inner = resolveBooleanExpr(expr.operand, consts);
    if (typeof inner === "boolean") return !inner;
  }
  return undefined;
}

export function createAstFinding(
  ctx: FileContext,
  rule: Omit<AuditRule, "evaluate">,
  node: ts.Node,
  message: string
): Finding {
  const sourceFile = ctx.ast!;
  const { line, character } = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
  const rawLine = ctx.lines[line] ?? node.getText(sourceFile);
  return {
    ruleId: rule.id,
    title: rule.title,
    category: rule.category,
    severity: rule.severity,
    cwe: rule.cwe,
    standards: rule.standards,
    file: ctx.relativePath,
    line: line + 1,
    column: character + 1,
    snippet: rawLine.trim().slice(0, 180),
    message,
    remediation: rule.remediation
  };
}
