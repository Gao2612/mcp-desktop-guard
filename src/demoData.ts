import ts from "typescript";
import { visitAst } from "./ast.js";
import { lineOf, parsedCleanly } from "./astQueries.js";

const DEMO_PATH = /(?:^|\/)(?:demos?|mocks?|__mocks__)\//i;
/** Property names for text a person typed, as listed in a dashboard. */
const VISITOR_TEXT = /^(?:question|query|searchTerm|searchQuery)$/;
/** Names that suggest a value is, or sits next to, something a model reads. */
const MODEL_FACING = /tool|prompt|message|instruction|description|system|role|schema|context|agent|llm|chat|completion/i;

/**
 * Whether a phrase on a (0-based) line is certainly sample text in demo data: every
 * string on the line that holds it is a visitor's question in an array of
 * records with counts, in a demo or mock directory, and no enclosing name
 * suggests that a model reads it.
 */
export function isDemoVisitorText(ast: ts.SourceFile | undefined, relativePath: string, line: number, phrase: RegExp): boolean {
  if (!ast || !DEMO_PATH.test(relativePath) || !parsedCleanly(ast)) return false;
  const holders: ts.Node[] = [];
  visitAst(ast, (node) => {
    if (ts.isStringLiteralLike(node) || ts.isTemplateExpression(node) || ts.isJsxText(node)) {
      if (lineOf(ast, node) <= line && ast.getLineAndCharacterOfPosition(node.end).line >= line && phrase.test(node.getText(ast)))
        holders.push(node);
    }
  });
  return holders.length > 0 && holders.every((node) => isVisitorText(ast, node));
}

function isVisitorText(ast: ts.SourceFile, node: ts.Node): boolean {
  const property = node.parent;
  if (!ts.isStringLiteral(node) || !ts.isPropertyAssignment(property) || property.initializer !== node) return false;
  if (!VISITOR_TEXT.test(property.name.getText(ast))) return false;
  const record = property.parent;
  const counted = record.properties.some((p) => ts.isPropertyAssignment(p) && ts.isNumericLiteral(p.initializer));
  if (!counted || !ts.isArrayLiteralExpression(record.parent)) return false;
  if (record.properties.some((p) => p !== property && (!p.name || MODEL_FACING.test(p.name.getText(ast))))) return false;
  for (let up: ts.Node = record.parent; up !== ast; up = up.parent) {
    if (ts.isCallExpression(up) || ts.isNewExpression(up)) {
      if (MODEL_FACING.test(up.expression.getText(ast))) return false;
    }
    const name = (up as { name?: ts.Node }).name;
    if (name && MODEL_FACING.test(name.getText(ast))) return false;
  }
  return true;
}
