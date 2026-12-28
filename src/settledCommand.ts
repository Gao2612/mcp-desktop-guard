import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import { visitAst } from "./ast.js";
import { parsedCleanly } from "./astQueries.js";
import { constantTexts, isSelfContainedCommand } from "./constantCommand.js";
import { blockDeclaring, isWriteTarget, lookupBinding, resolveCallee, resolveName, unwrap } from "./moduleCalls.js";

/**
 * What a command can say when nobody outside the program has a say in it:
 * literals, numbers, facts about the machine such as the platform, the entries
 * of a list written out in the source, and the name and version in the
 * package's own package.json. Numbers and machine facts are stood in for by an
 * example, because no value of theirs can add a second command.
 */

const MAX_VARIANTS = 64;
const MAX_DEPTH = 12;
/** Looking through callers can fan out; a command that takes this many steps is not worth following. */
const MAX_STEPS = 400;
let steps = 0;
const NUMBER = "0";

const MACHINE_FACTS = new Map([
  ["process.platform", "linux"],
  ["process.arch", "x64"],
  ["process.version", "v0"],
  ["process.versions.node", "0"],
  ["process.pid", NUMBER],
  ["process.ppid", NUMBER]
]);
const MACHINE_CALLS = new Map([
  ["os.platform", "linux"],
  ["os.arch", "x64"],
  ["os.type", "Linux"],
  ["process.getuid", NUMBER],
  ["process.getgid", NUMBER]
]);
const NUMBER_CALL = /^(?:parseInt|parseFloat|Number|Number\.parseInt|Number\.parseFloat|Date\.now|Math\.\w+)$/;
const NUMBER_OPERATORS = new Set([
  ts.SyntaxKind.MinusToken,
  ts.SyntaxKind.AsteriskToken,
  ts.SyntaxKind.SlashToken,
  ts.SyntaxKind.PercentToken,
  ts.SyntaxKind.BarToken,
  ts.SyntaxKind.GreaterThanGreaterThanGreaterThanToken
]);
/** Array methods that hand each entry to their callback first. */
const ENTRY_CALLBACK = /^(?:forEach|map|flatMap|filter|find|findIndex|some|every)$/;

type Texts = string[] | undefined;

/** Whether what a shell is given is settled by the source and the machine, and starts no other source of commands. */
export function isSettledCommand(ast: ts.SourceFile, parts: readonly ts.Expression[]): boolean {
  if (!parsedCleanly(ast)) return false;
  steps = 0;
  let commands: Texts = [""];
  for (const part of parts) commands = joined(joined(commands, [" "]), settledTexts(ast, part, 0));
  return commands !== undefined && commands.length > 0 && commands.every((command) => isSelfContainedCommand(command));
}

function joined(starts: Texts, ends: Texts): Texts {
  if (!starts || !ends || starts.length * ends.length > MAX_VARIANTS) return undefined;
  return starts.flatMap((start) => ends.map((end) => start + end));
}

function either(choices: Texts[]): Texts {
  return choices.every((choice) => choice !== undefined) ? [...new Set(choices.flat() as string[])].slice(0, MAX_VARIANTS + 1) : undefined;
}

function settledTexts(ast: ts.SourceFile, expr: ts.Expression, depth: number): Texts {
  if (depth > MAX_DEPTH || ++steps > MAX_STEPS) return undefined;
  const again = (next: ts.Expression) => settledTexts(ast, next, depth + 1);
  const inner = unwrap(expr);
  const fixed = constantTexts(ast, inner);
  if (fixed) return fixed;
  if (ts.isTemplateExpression(inner))
    return inner.templateSpans.reduce<Texts>((texts, span) => joined(joined(texts, again(span.expression)), [span.literal.text]), [inner.head.text]);
  if (ts.isConditionalExpression(inner)) return either([again(inner.whenTrue), again(inner.whenFalse)]);
  if (ts.isPrefixUnaryExpression(inner)) return inner.operator === ts.SyntaxKind.ExclamationToken ? undefined : [NUMBER];
  if (ts.isBinaryExpression(inner)) {
    if (NUMBER_OPERATORS.has(inner.operatorToken.kind)) return [NUMBER];
    if (inner.operatorToken.kind === ts.SyntaxKind.PlusToken) return joined(again(inner.left), again(inner.right));
    return undefined;
  }
  if (ts.isCallExpression(inner)) return callTexts(ast, inner, again);
  if (ts.isPropertyAccessExpression(inner)) {
    const fact = isLoopVariable(inner) ? undefined : MACHINE_FACTS.get(resolveName(ast, inner) ?? "");
    return fact !== undefined ? [fact] : packageField(ast, inner);
  }
  return ts.isIdentifier(inner) ? nameTexts(ast, inner, again) : undefined;
}

function callTexts(ast: ts.SourceFile, call: ts.CallExpression, again: (next: ts.Expression) => Texts): Texts {
  const callee = unwrap(call.expression);
  // `String(pid)`, `pid.toString()`
  if (ts.isPropertyAccessExpression(callee) && callee.name.text === "toString" && call.arguments.length === 0) return again(callee.expression);
  const written = callee.getText(ast);
  if (NUMBER_CALL.test(written) && isGlobal(callee)) return [NUMBER];
  if (written === "String" && isGlobal(callee) && call.arguments.length === 1) return again(call.arguments[0]);
  const fact = isLoopVariable(callee) ? undefined : MACHINE_CALLS.get(resolveCallee(ast, call) ?? "");
  if (fact !== undefined) return call.arguments.length === 0 ? [fact] : undefined;
  const made = ts.isIdentifier(callee) ? functionNamed(ast, callee) : undefined;
  return made && either(returnedValues(made).map((value) => (value === undefined ? undefined : isNothing(value) ? [] : again(value))));
}

/** `os.platform` where `os` is what a loop or a `catch` hands out. */
function isLoopVariable(expr: ts.Expression): boolean {
  let root = expr;
  while (ts.isPropertyAccessExpression(root)) root = unwrap(root.expression);
  return ts.isIdentifier(root) && blockDeclaring(root) !== undefined;
}

function isGlobal(callee: ts.Expression): boolean {
  const root = ts.isPropertyAccessExpression(callee) ? callee.expression : callee;
  return ts.isIdentifier(root) && lookupBinding(root, root.text) === undefined && !declaredFunctions(root.getSourceFile()).has(root.text);
}

/** `null` and `undefined`, which a caller turns away or at worst prints as a word. */
function isNothing(expr: ts.Expression): boolean {
  return expr.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(expr) && expr.text === "undefined");
}

function nameTexts(ast: ts.SourceFile, name: ts.Identifier, again: (next: ts.Expression) => Texts): Texts {
  const block = blockDeclaring(name);
  if (block) {
    if (!ts.isForOfStatement(block) || block.awaitModifier || !isConstList(block.initializer) || !ts.isIdentifier(block.initializer.declarations[0].name)) return undefined;
    return entryTexts(ast, block.expression, again);
  }
  const binding = lookupBinding(name, name.text);
  if (binding === "parameter") return parameterTexts(ast, name, again);
  if (!binding || !ts.isIdentifier(binding.name) || (binding.parent.flags & ts.NodeFlags.Const) === 0) return undefined;
  return binding.initializer && again(binding.initializer);
}

function isConstList(node: ts.Node | undefined): node is ts.VariableDeclarationList {
  return node !== undefined && ts.isVariableDeclarationList(node) && (node.flags & ts.NodeFlags.Const) !== 0;
}

/** A parameter of a callback over a written list, or of a function that only this file calls. */
function parameterTexts(ast: ts.SourceFile, name: ts.Identifier, again: (next: ts.Expression) => Texts): Texts {
  let owner: ts.Node | undefined = name.parent;
  const declares = (node: ts.Node) =>
    ts.isFunctionLike(node) && node.parameters.some((parameter) => ts.isIdentifier(parameter.name) && parameter.name.text === name.text);
  while (owner && !declares(owner)) owner = owner.parent;
  if (!owner || !ts.isFunctionLike(owner) || isRewritten(ast, owner, name.text)) return undefined;
  const at = owner.parameters.findIndex((parameter) => ts.isIdentifier(parameter.name) && parameter.name.text === name.text);
  const { initializer, dotDotDotToken } = owner.parameters[at];
  if (dotDotDotToken) return undefined;

  const call = owner.parent;
  if ((ts.isArrowFunction(owner) || ts.isFunctionExpression(owner)) && ts.isCallExpression(call)) {
    const callee = call.expression;
    if (at !== 0 || call.arguments[0] !== owner || !ts.isPropertyAccessExpression(callee) || !ENTRY_CALLBACK.test(callee.name.text)) return undefined;
    return entryTexts(ast, callee.expression, again);
  }

  if (!ts.isFunctionDeclaration(owner) || !owner.name || functionNamed(ast, owner.name) !== owner) return undefined;
  if (ts.canHaveModifiers(owner) && ts.getModifiers(owner)?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword)) return undefined;
  const passed: Texts[] = [];
  for (const node of mentions(ast, owner.name.text)) {
    if (node === owner.name || (ts.isPropertyAccessExpression(node.parent) && node.parent.name === node)) continue;
    if (!ts.isCallExpression(node.parent) || node.parent.expression !== node || node.parent.arguments.some(ts.isSpreadElement)) return undefined;
    const value = node.parent.arguments[at] ?? initializer;
    const texts = value && again(value);
    if (!texts) return undefined;
    passed.push(texts);
  }
  return passed.length === 0 ? undefined : either(passed);
}

/** The texts in a list written out in the source and changed nowhere. */
function entryTexts(ast: ts.SourceFile, list: ts.Expression, again: (next: ts.Expression) => Texts): Texts {
  let inner = unwrap(list);
  if (ts.isIdentifier(inner)) {
    const name = inner.text;
    const binding = lookupBinding(inner, name);
    if (!binding || binding === "parameter" || !binding.initializer || (binding.parent.flags & ts.NodeFlags.Const) === 0) return undefined;
    if (!isOnlyIterated(ast, name)) return undefined;
    inner = unwrap(binding.initializer);
  }
  if (!ts.isArrayLiteralExpression(inner) || inner.elements.length === 0) return undefined;
  return either(inner.elements.map((element) => again(element)));
}

/** Whether a list is only ever walked over or measured, so that nothing can add to it. */
function isOnlyIterated(ast: ts.SourceFile, name: string): boolean {
  return mentions(ast, name).every((node) => {
    const { parent } = node;
    if (ts.isVariableDeclaration(parent)) return parent.name === node;
    if (ts.isForOfStatement(parent)) return parent.expression === node;
    if (!ts.isPropertyAccessExpression(parent)) return false;
    if (parent.name === node) return true;
    const read = parent.name.text;
    // Callbacks also get the list itself, as their third argument.
    if (ENTRY_CALLBACK.test(read)) return ts.isCallExpression(parent.parent) && parent.parent.arguments.every((arg) => ts.isArrowFunction(arg) && arg.parameters.length < 3);
    return /^(?:join|includes|indexOf)$/.test(read) || (read === "length" && !isWriteTarget(parent));
  });
}

/** Whether a parameter may hold something other than what it was called with. `arguments` and `eval` can change one without naming it. */
function isRewritten(ast: ts.SourceFile, owner: ts.Node, name: string): boolean {
  const isInside = (node: ts.Node) => node.pos >= owner.pos && node.end <= owner.end;
  return writtenNames(ast).has(name) || ["arguments", "eval"].some((hidden) => mentions(ast, hidden).some(isInside));
}

const writtenByFile = new WeakMap<ts.SourceFile, Set<string>>();

/** Names that are given a new value after they are declared, anywhere in the file. */
export function writtenNames(ast: ts.SourceFile): Set<string> {
  let known = writtenByFile.get(ast);
  if (!known) {
    const found = new Set<string>();
    visitAst(ast, (node) => void (ts.isIdentifier(node) && isWriteTarget(node) && found.add(node.text)));
    writtenByFile.set(ast, (known = found));
  }
  return known;
}

const mentionsByFile = new WeakMap<ts.SourceFile, Map<string, ts.Identifier[]>>();

/** Every place a name is written. */
export function mentions(ast: ts.SourceFile, name: string): ts.Identifier[] {
  let known = mentionsByFile.get(ast);
  if (!known) {
    known = new Map();
    const found = known;
    visitAst(ast, (node) => {
      if (!ts.isIdentifier(node)) return;
      const others = found.get(node.text);
      if (others) others.push(node);
      else found.set(node.text, [node]);
    });
    mentionsByFile.set(ast, known);
  }
  return known.get(name) ?? [];
}

const functionsByFile = new WeakMap<ts.SourceFile, Map<string, ts.FunctionDeclaration | null>>();

/** Function declarations by name; null for a name that is also declared or written to in any other way. */
function declaredFunctions(ast: ts.SourceFile): Map<string, ts.FunctionDeclaration | null> {
  let known = functionsByFile.get(ast);
  if (known) return known;
  known = new Map();
  const found = known;
  visitAst(ast, (node) => {
    if (!ts.isIdentifier(node)) return;
    const { parent } = node;
    const declares = (parent as { name?: ts.Node }).name === node;
    if (ts.isFunctionDeclaration(parent) && declares) found.set(node.text, found.has(node.text) ? null : parent);
    else if ((declares && isDeclaration(parent)) || isWriteTarget(node)) found.set(node.text, null);
  });
  functionsByFile.set(ast, found);
  return found;
}

function isDeclaration(node: ts.Node): boolean {
  return (
    ts.isVariableDeclaration(node) ||
    ts.isParameter(node) ||
    ts.isBindingElement(node) ||
    ts.isClassLike(node) ||
    ts.isFunctionExpression(node) ||
    ts.isImportClause(node) ||
    ts.isImportSpecifier(node) ||
    ts.isNamespaceImport(node) ||
    ts.isImportEqualsDeclaration(node) ||
    ts.isEnumDeclaration(node) ||
    ts.isModuleDeclaration(node)
  );
}

export function functionNamed(ast: ts.SourceFile, name: ts.Identifier): ts.FunctionDeclaration | undefined {
  return declaredFunctions(ast).get(name.text) ?? undefined;
}

/** What a function gives back, with undefined for what cannot be told. */
function returnedValues(made: ts.FunctionDeclaration): (ts.Expression | undefined)[] {
  const isAsync = ts.getModifiers(made)?.some((modifier) => modifier.kind === ts.SyntaxKind.AsyncKeyword);
  if (made.asteriskToken || isAsync || !made.body) return [undefined];
  const values: ts.Expression[] = [];
  const pending: ts.Node[] = [made.body];
  for (let node = pending.pop(); node; node = pending.pop()) {
    if (ts.isReturnStatement(node) && node.expression) values.push(unwrap(node.expression));
    ts.forEachChild(node, (child) => {
      if (!ts.isFunctionLike(child)) pending.push(child);
    });
  }
  return values;
}

/** `packageJson.name` and `.version`, read from the package's own file next to or just above the source. */
function packageField(ast: ts.SourceFile, access: ts.PropertyAccessExpression): Texts {
  const field = access.name.text;
  const owner = unwrap(access.expression);
  if (field !== "name" && field !== "version") return undefined;
  const from = ts.isIdentifier(owner) ? packageFileOf(ast, owner) : requiredFile(owner);
  if (from === undefined || !/^(?:\.\/|(?:\.\.\/){1,3})package\.json$/.test(from)) return undefined;
  try {
    const file = path.resolve(path.dirname(ast.fileName), from);
    if (fs.statSync(file).size > 1_000_000) return undefined;
    const value: unknown = JSON.parse(fs.readFileSync(file, "utf8"))[field];
    return typeof value === "string" && /^[@\w./+-]{1,214}$/.test(value) ? [value] : undefined;
  } catch {
    return undefined;
  }
}

function requiredFile(expr: ts.Expression): string | undefined {
  if (!ts.isCallExpression(expr) || expr.expression.getText() !== "require" || expr.arguments.length !== 1) return undefined;
  return ts.isStringLiteralLike(expr.arguments[0]) ? expr.arguments[0].text : undefined;
}

function packageFileOf(ast: ts.SourceFile, name: ts.Identifier): string | undefined {
  let from: string | undefined;
  for (const node of mentions(ast, name.text)) {
    const { parent } = node;
    if (ts.isVariableDeclaration(parent) && parent.name === node) continue;
    if (ts.isImportClause(parent) && ts.isStringLiteral(parent.parent.moduleSpecifier)) {
      from = parent.parent.moduleSpecifier.text;
      continue;
    }
    // A field given a new value, or the object handed to something that may do so.
    if (!ts.isPropertyAccessExpression(parent)) return undefined;
    if (isWriteTarget(parent)) return undefined;
  }
  const binding = lookupBinding(name, name.text);
  if (binding && binding !== "parameter" && binding.initializer) return requiredFile(unwrap(binding.initializer));
  return binding === undefined ? from : undefined;
}
