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

export function visitAst(node: ts.Node, visitor: (n: ts.Node) => void): void {
  visitor(node);
  ts.forEachChild(node, (child) => visitAst(child, visitor));
}

export function getPropertyName(nameNode: ts.PropertyName): string | undefined {
  if (ts.isIdentifier(nameNode) || ts.isStringLiteral(nameNode) || ts.isNumericLiteral(nameNode)) {
    return nameNode.text;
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
