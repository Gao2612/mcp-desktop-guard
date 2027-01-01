import ts from "typescript";
import { visitAst } from "./ast.js";
import { nameOf } from "./hostOptions.js";
import { unwrap } from "./moduleCalls.js";
import { calledName } from "./oauthState.js";
import { FileContext } from "./types.js";

/**
 * Texts that a program only shows to somebody, such as `Use --host 0.0.0.0 to open
 * it up`. They are not what the program does. `pythonTold.ts` is the same for Python.
 */

/** The method itself: `console.run(...)` does more than tell. */
const TELLS_SOMEBODY = /^(?:log|logger|print|echo|trace|debug|info|success|notice|warn|warning|error|critical|fatal|group|groupCollapsed|table|dir)$/;
const JOINS = new Set([ts.SyntaxKind.PlusToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.AmpersandAmpersandToken]);
/** Calls that only change how a text looks. */
const SHAPES_TEXT = /^(?:(?:chalk|pc|kleur|colors|styles?)\b[\w.]*|.*\.(?:trim|join|padEnd|repeat|toString))$/s;
const DESCRIBES = /^(?:description|usage|example|epilogue|epilog|summary|addHelpText)$/;
const DESCRIPTION_KEYS = /^(?:help|desc|describe|description|usage|summary|hint|message|title|label|example|examples)$/;

/** The parts of each line, as columns from zero, that hold a text which a program only shows to somebody. */
type Told = Map<number, Array<readonly [number, number]>>;
const toldIn = new WeakMap<FileContext, Told>();

/** Whether every 0.0.0.0 on a line, counted from zero, stands in such a text. */
export function isOnlyTold(ctx: FileContext, index: number): boolean {
  const line = ctx.lines[index] ?? "";
  const places = [...line.matchAll(/0\.0\.0\.0/g)].map((match) => match.index);
  if (places.length === 0) return false;
  let told = toldIn.get(ctx);
  if (!told) toldIn.set(ctx, (told = ctx.ast ? toldInScript(ctx.ast) : toldInPython(ctx)));
  // Both in order, so a long line is gone through once.
  const parts = (told.get(index) ?? []).sort(([one], [other]) => one - other);
  let next = 0;
  let end = -1;
  return places.every((place) => {
    for (; next < parts.length && parts[next]![0] <= place; next++) end = Math.max(end, parts[next]![1]);
    return place < end;
  });
}

function addRange(told: Told, [line, column]: readonly [number, number], [endLine, endColumn]: readonly [number, number]): void {
  for (let at = line; at <= endLine; at++) {
    const parts = told.get(at) ?? [];
    parts.push([at === line ? column : 0, at === endLine ? endColumn : Infinity]);
    told.set(at, parts);
  }
}

function toldInPython(ctx: FileContext): Told {
  const told: Told = new Map();
  for (const { kind, line, column, end } of ctx.pythonAstHits ?? []) {
    if (kind === "told" && end) addRange(told, [line - 1, column - 1], [end[0] - 1, end[1] - 1]);
  }
  return told;
}

function toldInScript(ast: ts.SourceFile): Told {
  const told: Told = new Map();
  const shown = new Map<string, Set<ts.Node>>();
  const tell = (value: ts.Expression): void => {
    const inner = unwrap(value);
    if (ts.isIdentifier(inner)) {
      shown.set(inner.text, (shown.get(inner.text) ?? new Set()).add(inner));
      return;
    }
    for (const text of textsIn(ast, inner)) {
      const place = (position: number) => {
        const { line, character } = ast.getLineAndCharacterOfPosition(position);
        return [line, character] as const;
      };
      addRange(told, place(text.getStart(ast)), place(text.getEnd()));
    }
  };
  visitAst(ast, (node) => {
    if (ts.isCallExpression(node)) {
      const name = calledName(node);
      // echo("...").to("start.sh") writes something down that may run later.
      if (ts.isPropertyAccessExpression(node.parent) && /^(?:to|toEnd|exec|pipe)$/.test(node.parent.name.text)) return;
      if (TELLS_SOMEBODY.test(name) || /^process\.std(?:out|err)\.write$/.test(node.expression.getText(ast).slice(0, 40)) || DESCRIBES.test(name)) node.arguments.forEach(tell);
      else if (/^(?:option|requiredOption|argument)$/.test(name) && node.arguments[1] && ts.isStringLiteralLike(unwrap(node.arguments[1]))) tell(node.arguments[1]);
    } else if (ts.isNewExpression(node) && /(?:Error|Exception)$/.test(node.expression.getText(ast))) node.arguments?.forEach(tell);
    else if (ts.isPropertyAssignment(node) && DESCRIPTION_KEYS.test(nameOf(node))) tell(node.initializer);
  });
  if (shown.size === 0) return told;
  // const usage = "...", if this file does nothing but show it.
  const given = new Map<string, ts.VariableDeclaration[]>();
  const used = new Map<string, number>();
  visitAst(ast, (node) => {
    if (!ts.isIdentifier(node) || !shown.has(node.text)) return;
    if (ts.isVariableDeclaration(node.parent) && node.parent.name === node) given.set(node.text, [...(given.get(node.text) ?? []), node.parent]);
    else if (!((ts.isPropertyAccessExpression(node.parent) || ts.isPropertyAssignment(node.parent)) && node.parent.name === node)) used.set(node.text, (used.get(node.text) ?? 0) + 1);
  });
  for (const [name, places] of [...shown]) {
    const [declaration, ...others] = given.get(name) ?? [];
    const isExported = declaration?.parent.parent && ts.isVariableStatement(declaration.parent.parent) && declaration.parent.parent.modifiers?.some((item) => item.kind === ts.SyntaxKind.ExportKeyword);
    if (declaration?.initializer && others.length === 0 && !isExported && used.get(name) === places.size) tell(declaration.initializer);
  }
  return told;
}

/** The texts that a value is made of, but not those that a call in it is given. */
function textsIn(ast: ts.SourceFile, value: ts.Expression): ts.Node[] {
  const inner = unwrap(value);
  if (ts.isStringLiteralLike(inner)) return [inner];
  if (ts.isTemplateExpression(inner)) return [inner.head, ...inner.templateSpans.flatMap((span) => [...textsIn(ast, span.expression), span.literal])];
  if (ts.isBinaryExpression(inner) && JOINS.has(inner.operatorToken.kind)) return [...textsIn(ast, inner.left), ...textsIn(ast, inner.right)];
  if (ts.isConditionalExpression(inner)) return [...textsIn(ast, inner.whenTrue), ...textsIn(ast, inner.whenFalse)];
  if (ts.isArrayLiteralExpression(inner)) return inner.elements.flatMap((element) => textsIn(ast, element));
  if (ts.isCallExpression(inner) && SHAPES_TEXT.test(inner.expression.getText(ast))) return [...inner.arguments.flatMap((argument) => textsIn(ast, argument)), ...(ts.isPropertyAccessExpression(inner.expression) ? textsIn(ast, inner.expression.expression) : [])];
  return [];
}
