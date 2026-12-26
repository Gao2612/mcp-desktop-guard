import ts from "typescript";
import { visitAst } from "./ast.js";

function lineOf(ast: ts.SourceFile, node: ts.Node): number {
  return ast.getLineAndCharacterOfPosition(node.getStart(ast)).line;
}

/** Broken code can parse into anything, so only a clean parse may clear a text match. */
export function parsedCleanly(ast: ts.SourceFile): boolean {
  const { parseDiagnostics } = ast as ts.SourceFile & { parseDiagnostics?: readonly unknown[] };
  return parseDiagnostics !== undefined && parseDiagnostics.length === 0;
}

interface NamesByLine {
  declared: Set<string>;
  called: Set<string>;
}
const namesByLine = new WeakMap<ts.SourceFile, NamesByLine>();

function collectNamesByLine(ast: ts.SourceFile): NamesByLine {
  const known = namesByLine.get(ast);
  if (known) return known;
  const names: NamesByLine = { declared: new Set(), called: new Set() };
  visitAst(ast, (node) => {
    if (ts.isMethodDeclaration(node) || ts.isMethodSignature(node) || ts.isFunctionDeclaration(node)) {
      if (node.name && ts.isIdentifier(node.name)) names.declared.add(`${lineOf(ast, node.name)}:${node.name.text}`);
    } else if (ts.isCallExpression(node)) {
      const callee = ts.isPropertyAccessExpression(node.expression) ? node.expression.name : node.expression;
      if (ts.isIdentifier(callee)) names.called.add(`${lineOf(ast, callee)}:${callee.text}`);
    }
  });
  namesByLine.set(ast, names);
  return names;
}

/**
 * Whether a (0-based) line declares a method, method signature or function with
 * one of these names and calls none of them.
 */
export function onlyDeclaresOnLine(ast: ts.SourceFile | undefined, line: number, names: readonly string[]): boolean {
  if (!ast || !parsedCleanly(ast)) return false;
  const { declared, called } = collectNamesByLine(ast);
  return names.some((name) => declared.has(`${line}:${name}`)) && !names.some((name) => called.has(`${line}:${name}`));
}
