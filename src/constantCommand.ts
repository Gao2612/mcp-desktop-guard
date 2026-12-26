import ts from "typescript";
import { visitAst } from "./ast.js";
import { parsedCleanly } from "./astQueries.js";

/**
 * Whether a command written out in full in the source takes nothing from
 * outside. Shell variables, command substitution, a bare interpreter (it reads
 * its program from stdin) and commands that fetch or decode code all still
 * depend on something the source does not show.
 */
export function isSelfContainedCommand(command: string): boolean {
  if (/[$`]|%[^%\s]+%|![^!\s]+!/.test(command)) return false;
  if (/\b(?:curl|wget|iwr|irm|iex|invoke-(?:webrequest|restmethod|expression)|bitsadmin|certutil|mshta|base64|eval)\b/i.test(command))
    return false;
  if (/\s-e(?:c|nc\w*)?\s/i.test(command)) return false;
  const interpreter = /(?:^|[|&;(]\s*)(?:\S*[\\/])?(?:(?:ba|z|da|k|c|fi)?sh|cmd|powershell|pwsh|python[\d.]*|node|perl|ruby|php|osascript)(?:\.exe)?(?:\s+-\w*)*\s*(?:$|[|&;<)])/i;
  return command.trim() !== "" && !interpreter.test(command);
}

/** Options that cannot change which program runs or what it is told to do. */
const NEUTRAL_OPTIONS = new Set(["encoding", "timeout", "maxBuffer", "windowsHide", "killSignal"]);

/** How often each name is bound anywhere in a file, and the initializer of each `const`. */
interface Bindings {
  count: Map<string, number>;
  consts: Map<string, ts.Expression>;
}
const bindingsByFile = new WeakMap<ts.SourceFile, Bindings>();

function collectBindings(ast: ts.SourceFile): Bindings {
  const known = bindingsByFile.get(ast);
  if (known) return known;
  const bindings: Bindings = { count: new Map(), consts: new Map() };
  visitAst(ast, (node) => {
    const name = (node as { name?: ts.Node }).name;
    const binds =
      ts.isVariableDeclaration(node) ||
      ts.isParameter(node) ||
      ts.isBindingElement(node) ||
      ts.isFunctionDeclaration(node) ||
      ts.isFunctionExpression(node) ||
      ts.isClassLike(node) ||
      ts.isImportClause(node) ||
      ts.isImportSpecifier(node) ||
      ts.isNamespaceImport(node);
    if (!binds || !name || !ts.isIdentifier(name)) return;
    bindings.count.set(name.text, (bindings.count.get(name.text) ?? 0) + 1);
    if (ts.isVariableDeclaration(node) && node.initializer && node.parent.flags & ts.NodeFlags.Const)
      bindings.consts.set(name.text, node.initializer);
  });
  bindingsByFile.set(ast, bindings);
  return bindings;
}

/**
 * Every text an expression can have when it is built from literals alone:
 * strings, numbers in templates, concatenation, a choice between literals, or
 * a `const` bound once to one of these. Undefined when any part can vary.
 */
export function constantTexts(ast: ts.SourceFile, expr: ts.Expression, follow = true): string[] | undefined {
  if (ts.isStringLiteralLike(expr) || ts.isNumericLiteral(expr)) return [expr.text];
  if (ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr)) return constantTexts(ast, expr.expression, follow);
  if (ts.isConditionalExpression(expr)) {
    const yes = constantTexts(ast, expr.whenTrue, follow);
    const no = yes && constantTexts(ast, expr.whenFalse, follow);
    return no && [...yes, ...no].slice(0, MAX_VARIANTS);
  }
  if (ts.isTemplateExpression(expr)) {
    let texts: string[] | undefined = [expr.head.text];
    for (const span of expr.templateSpans) texts = joined(joined(texts, constantTexts(ast, span.expression, follow)), [span.literal.text]);
    return texts;
  }
  if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    // Walk down the left side by hand: a long concatenation nests one level per piece.
    const pieces: ts.Expression[] = [];
    let left: ts.Expression = expr;
    for (; ts.isBinaryExpression(left) && left.operatorToken.kind === ts.SyntaxKind.PlusToken; left = left.left) pieces.push(left.right);
    let texts = constantTexts(ast, left, follow);
    for (const piece of pieces.reverse()) texts = joined(texts, texts && constantTexts(ast, piece, follow));
    return texts;
  }
  if (follow && ts.isIdentifier(expr)) {
    const { count, consts } = collectBindings(ast);
    const initializer = consts.get(expr.text);
    if (initializer && count.get(expr.text) === 1) return constantTexts(ast, initializer, false);
  }
  return undefined;
}

const MAX_VARIANTS = 64;

function joined(starts: string[] | undefined, ends: string[] | undefined): string[] | undefined {
  if (!starts || !ends || starts.length * ends.length > MAX_VARIANTS) return undefined;
  return starts.flatMap((start) => ends.map((end) => `${start}${end}`));
}

function isLiteral(expr: ts.Expression): boolean {
  return (
    ts.isStringLiteralLike(expr) ||
    ts.isNumericLiteral(expr) ||
    [ts.SyntaxKind.TrueKeyword, ts.SyntaxKind.FalseKeyword, ts.SyntaxKind.NullKeyword].includes(expr.kind) ||
    (ts.isArrayLiteralExpression(expr) && expr.elements.every(isLiteral))
  );
}

/** Working directory, environment, shell and stdin can all steer a fixed command. */
function areFixedOptions(expr: ts.Expression): boolean {
  return (
    ts.isObjectLiteralExpression(expr) &&
    expr.properties.every((p) => {
      if (!p.name || !(ts.isIdentifier(p.name) || ts.isStringLiteral(p.name))) return false;
      return NEUTRAL_OPTIONS.has(p.name.text) || (ts.isPropertyAssignment(p) && isLiteral(p.initializer));
    })
  );
}

/** Whether an exec/execSync/spawn/spawnSync call runs a command that is fixed in the source. */
export function runsConstantCommand(ast: ts.SourceFile, call: ts.CallExpression): boolean {
  if (!parsedCleanly(ast)) return false;
  const [first, ...rest] = call.arguments;
  let commands = first && constantTexts(ast, first);
  for (const arg of rest) {
    if (ts.isArrayLiteralExpression(arg)) {
      for (const element of arg.elements) commands = joined(joined(commands, [" "]), constantTexts(ast, element));
    } else if (!areFixedOptions(arg) && !ts.isArrowFunction(arg) && !ts.isFunctionExpression(arg)) {
      return false;
    }
  }
  return commands !== undefined && commands.every(isSelfContainedCommand);
}
