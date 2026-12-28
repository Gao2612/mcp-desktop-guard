import ts from "typescript";
import { visitAst } from "./ast.js";
import { unwrap } from "./moduleCalls.js";

const STATE_SOURCE = /^(?:\w+\.)*(?:searchParams|query)(?:\.get)?\(\s*["']state["']\s*\)$|^(?:\w+\.)*query\.state$/;

/**
 * Whether a callback looks the `state` it was given up and turns the request
 * away when nothing is stored for it: `const login = await store.take(state)`
 * and then `if (!login) throw ...`. Reading, logging or only requiring a
 * `state` does not count.
 */
export function looksUpState(ast: ts.SourceFile): boolean {
  let found = false;
  visitAst(ast, (node) => {
    if (found || !ts.isFunctionLike(node) || !(node as ts.FunctionLikeDeclaration).body) return;
    const body = (node as ts.FunctionLikeDeclaration).body!;
    const states = new Set<string>();
    const looked = new Set<string>();
    visitOwn(body, (inner) => {
      if (!ts.isVariableDeclaration(inner) || !inner.initializer) return;
      const value = withoutAwait(inner.initializer);
      if (ts.isIdentifier(inner.name)) {
        if (STATE_SOURCE.test(value.getText(ast))) states.add(inner.name.text);
        else if (ts.isCallExpression(value) && value.arguments[0] && isState(ast, value.arguments[0], states) && isLookup(value)) looked.add(inner.name.text);
      } else if (ts.isObjectBindingPattern(inner.name) && /^(?:\w+\.)*query$/.test(value.getText(ast))) {
        for (const element of inner.name.elements)
          if ((element.propertyName ?? element.name).getText(ast) === "state" && ts.isIdentifier(element.name)) states.add(element.name.text);
      }
    });
    if (looked.size === 0) return;
    visitOwn(body, (inner) => {
      if (ts.isIfStatement(inner) && leaves(inner.thenStatement) && refusals(inner.expression).some((name) => looked.has(name))) found = true;
    });
  });
  return found;
}

function visitOwn(body: ts.Node, visitor: (node: ts.Node) => void): void {
  const pending = [body];
  for (let node = pending.pop(); node; node = pending.pop()) {
    visitor(node);
    const children: ts.Node[] = [];
    ts.forEachChild(node, (child) => void (ts.isFunctionLike(child) || children.push(child)));
    pending.push(...children.reverse());
  }
}

function withoutAwait(expr: ts.Expression): ts.Expression {
  const inner = unwrap(expr);
  return ts.isAwaitExpression(inner) ? unwrap(inner.expression) : inner;
}

function isState(ast: ts.SourceFile, expr: ts.Expression, states: ReadonlySet<string>): boolean {
  const inner = unwrap(expr);
  return ts.isIdentifier(inner) ? states.has(inner.text) : STATE_SOURCE.test(inner.getText(ast));
}

/** A method that finds something under a key, as opposed to one that rewrites the text it is given. */
function isLookup(call: ts.CallExpression): boolean {
  const callee = unwrap(call.expression);
  return ts.isPropertyAccessExpression(callee) && /^(?:get|take|find|load|consume|pop|lookup|fetch|read|verify|validate)(?![a-z])/.test(callee.name.text);
}

/** Names whose absence alone makes a condition true: `!login`, `!login || expired`. */
function refusals(condition: ts.Expression): string[] {
  const inner = unwrap(condition);
  if (ts.isBinaryExpression(inner) && inner.operatorToken.kind === ts.SyntaxKind.BarBarToken) return [...refusals(inner.left), ...refusals(inner.right)];
  if (!ts.isPrefixUnaryExpression(inner) || inner.operator !== ts.SyntaxKind.ExclamationToken) return [];
  const name = unwrap(inner.operand);
  return ts.isIdentifier(name) ? [name.text] : [];
}

function leaves(statement: ts.Statement): boolean {
  const last = ts.isBlock(statement) ? statement.statements[statement.statements.length - 1] : statement;
  return last !== undefined && (ts.isThrowStatement(last) || ts.isReturnStatement(last));
}
