import ts from "typescript";
import { visitAst } from "./ast.js";
import { constantTexts } from "./constantCommand.js";
import { resolveCallee, resolveName, unwrap } from "./moduleCalls.js";

/** A call that hands text to a command interpreter. */
export interface ShellCall {
  call: ts.CallExpression;
  /** As written in the source, for messages. */
  callee: string;
  /** What the shell interprets: the command string, or the command and its arguments. */
  command: ts.Expression[];
  /** The interpreter is started by name (`spawn("bash", ["-c", ...])`), not by the API. */
  explicit: boolean;
}

export const EXEC = /^(?:(?:child_process|child-process-promise|shelljs)\.exec(?:Sync|Async)?|unresolved\.(?:(?:child_process|childProcess|cp)\.)?exec|unresolved\.(?:.*\.)?execSync)$/;
export const SPAWN = /^(?:(?:child_process|child-process-promise|cross-spawn|unresolved)\.(?:.*\.)?(?:spawn|execFile)(?:Sync)?|cross-spawn)$/;
const INTERPRETER = /^(?:.*[\\/])?(?:(?:ba|z|da|k|a)?sh|cmd|powershell|pwsh)(?:\.exe)?$/i;
/** The next argument is a program for the interpreter, as in `-c`, `-lc`, `/c` and `-Command`. */
const PROGRAM_FLAG = /^(?:-\w*c|\/[ck]|-command)$/i;

const callsByFile = new WeakMap<ts.SourceFile, ShellCall[]>();

export function collectShellCalls(ast: ts.SourceFile): ShellCall[] {
  const known = callsByFile.get(ast);
  if (known) return known;
  const found: ShellCall[] = [];
  visitAst(ast, (node) => {
    if (!ts.isCallExpression(node) || node.arguments.length === 0) return;
    const indirect = calledIndirectly(ast, node);
    const target = indirect ? indirect.target : resolveCallee(ast, node);
    if (target === undefined) return;
    const callee = node.expression.getText(ast);
    const [first, second] = indirect ? indirect.args : node.arguments;
    if (first === undefined) return;
    // An unknown `exec(definition).execute` builds something to run later; it is not a shell.
    if (target === "unresolved.exec" && ts.isPropertyAccessExpression(node.parent) && node.parent.name.text === "execute") return;
    if (EXEC.test(target)) found.push({ call: node, callee, command: [first], explicit: false });
    if (!SPAWN.test(target)) return;
    const args = second && ts.isArrayLiteralExpression(second) ? [...second.elements] : [];
    if ((indirect?.args ?? node.arguments).some(turnsShellOn)) {
      const rest = second && !ts.isObjectLiteralExpression(second) && args.length === 0 ? [second] : args;
      found.push({ call: node, callee, command: [first, ...rest], explicit: false });
    } else if (constantTexts(ast, first)?.some((name) => INTERPRETER.test(name))) {
      const flag = args.findIndex((arg) => constantTexts(ast, arg)?.some((text) => PROGRAM_FLAG.test(text)));
      if (flag !== -1 && flag + 1 < args.length) found.push({ call: node, callee, command: args.slice(flag + 1), explicit: true });
    }
  });
  callsByFile.set(ast, found);
  return found;
}

/** `exec.call(null, command)`, `exec.apply(null, [command])` and `Reflect.apply(exec, null, [command])`. */
function calledIndirectly(ast: ts.SourceFile, call: ts.CallExpression): { target: string | undefined; args: readonly ts.Expression[] } | undefined {
  const callee = unwrap(call.expression);
  if (!ts.isPropertyAccessExpression(callee) || !/^(?:call|apply)$/.test(callee.name.text)) return undefined;
  const isReflect = callee.expression.getText(ast) === "Reflect";
  const target = resolveName(ast, isReflect ? call.arguments[0] : callee.expression);
  if (target === undefined || !(EXEC.test(target) || SPAWN.test(target))) return undefined;
  const passed = call.arguments.slice(isReflect ? 2 : 1);
  if (callee.name.text === "call") return { target, args: passed };
  return { target, args: passed[0] && ts.isArrayLiteralExpression(passed[0]) ? passed[0].elements : passed };
}

function turnsShellOn(arg: ts.Expression): boolean {
  return (
    ts.isObjectLiteralExpression(arg) &&
    arg.properties.some(
      (p) =>
        ts.isPropertyAssignment(p) &&
        (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) &&
        p.name.text === "shell" &&
        (p.initializer.kind === ts.SyntaxKind.TrueKeyword || ts.isStringLiteralLike(p.initializer))
    )
  );
}

/** The shell call a call expression makes, if it makes one. */
export function shellCallAt(ast: ts.SourceFile, call: ts.CallExpression): ShellCall | undefined {
  let byNode = shellCallByNode.get(ast);
  if (!byNode) {
    byNode = new Map(collectShellCalls(ast).map((shellCall) => [shellCall.call, shellCall]));
    shellCallByNode.set(ast, byNode);
  }
  return byNode.get(call);
}
const shellCallByNode = new WeakMap<ts.SourceFile, Map<ts.CallExpression, ShellCall>>();

const FS_SINK =
  /^(?:fs|fsPromises|require\(["'](?:node:)?fs["']\))\.(?:readFile|readFileSync|writeFile|writeFileSync|createWriteStream|createReadStream|unlink|unlinkSync|rm|rmSync)$/;

/** Express and Fastify file responses. With a `root` option they refuse to leave it. */
const FILE_RESPONSE = /^(?:res|response|reply)\.(?:sendFile|download)$/;

/** Whether a call reads, writes, deletes or serves the file its first argument names. */
export function isFileSystemSink(ast: ts.SourceFile, call: ts.CallExpression): boolean {
  const callee = call.expression.getText(ast);
  return FS_SINK.test(callee) || (FILE_RESPONSE.test(callee) && !/\broot\b/.test(call.arguments.slice(1).map((arg) => arg.getText(ast)).join()));
}

/** Whether any part of what the shell interprets is not written out in the source. */
export function hasVariableCommand(ast: ts.SourceFile, { command }: ShellCall): boolean {
  return command.some((part) => constantTexts(ast, part) === undefined);
}
